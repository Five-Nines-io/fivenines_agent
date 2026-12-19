# Tests of fivenines_updater.ps1's functions on a Windows runner (elevated),
# run by windows.yml's test-windows job under Windows PowerShell 5.1.
#
# The script is dot-sourced (it then runs nothing), its directories and
# registry key pointed at a scratch root, and only what would touch the
# machine replaced: msiexec, the installed-product lookup, the service, the
# agent's health and the downloads (served from local "mirrors" signed with
# a throwaway key). Everything else runs as shipped: the handle reader on
# real files, links and ACLs, the signed-release checks on real MSI
# databases, the journal, the kept MSIs, the high-water mark, the failed set,
# the backoffs, the status file and the scheduled task.
#
# Writes $env:RUNNER_TEMP\updater-tests-done last: a run that ends early
# (an exit inside the dot-sourced script, say) leaves no such file, which
# the workflow step checks.

$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot
$updater = Join-Path $repo "fivenines_updater.ps1"
$done = Join-Path $env:RUNNER_TEMP "updater-tests-done"
Remove-Item -LiteralPath $done -Force -ErrorAction SilentlyContinue

$script:failures = 0
function Check {
    param([string]$Label, [scriptblock]$Test)

    try {
        & $Test
        Write-Host ("ok   {0}" -f $Label)
    } catch {
        $script:failures++
        Write-Host ("FAIL {0}: {1}" -f $Label, $_.Exception.Message)
        Write-Host $_.ScriptStackTrace
    }
}
function Assert-Equal {
    param($Actual, $Expected, [string]$What)

    if ("$Actual" -cne "$Expected") { throw ("{0}: '{1}', expected '{2}'" -f $What, $Actual, $Expected) }
}
function Assert-True {
    param($Value, [string]$What)

    if (-not $Value) { throw $What }
}

# --- It parses under this PowerShell, and dot-sourced it runs nothing. ----

$tokens = $null
$parseErrors = $null
[System.Management.Automation.Language.Parser]::ParseFile($updater, [ref]$tokens, [ref]$parseErrors) | Out-Null
if ($parseErrors.Count -gt 0) {
    $parseErrors | ForEach-Object { Write-Host ("{0}:{1}: {2}" -f $_.Extent.StartLineNumber, $_.Extent.StartColumnNumber, $_.Message) }
    throw "fivenines_updater.ps1 does not parse under PowerShell $($PSVersionTable.PSVersion)"
}
Write-Host ("fivenines_updater.ps1 parses under PowerShell {0}." -f $PSVersionTable.PSVersion)

. $updater
if (-not (Get-Command Invoke-UpdaterRun -ErrorAction SilentlyContinue)) { throw "dot-sourcing the updater defined nothing" }
$ErrorActionPreference = "Stop"

# --- The scratch machine. ---------------------------------------------------

$root = Join-Path $env:RUNNER_TEMP ("updater-test-" + [Guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Path $root | Out-Null
$ProgramDataDir = Join-Path $root "ProgramData"
New-Item -ItemType Directory -Path $ProgramDataDir | Out-Null
$AgentConfigDir = Join-Path $ProgramDataDir "fivenines_agent"
$StateDir = Join-Path $ProgramDataDir "fivenines_updater"
$MsiDir = Join-Path $StateDir "msi"
$WorkRoot = Join-Path $root "work"
New-Item -ItemType Directory -Path $WorkRoot | Out-Null
$script:CompileDir = Join-Path $root "compile"
New-Item -ItemType Directory -Path $script:CompileDir | Out-Null
$VetoKey = "HKLM:\SOFTWARE\Five-Nines.io\fivenines-agent-updater-test"
$TaskFolder = "\FiveninesUpdaterTest\"
$MirrorRoot = Join-Path $root "mirrors"
$ReleaseMirrors = @("https://mirror-one.test/releases", "https://mirror-two.test/releases")
$LatestVersionUrl = "https://mirror-one.test/releases/latest/VERSION"

# The agent's account is this runner's own user here: files it "writes" are
# made with that owner.
$script:AgentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
function Get-AgentServiceSid { return $script:AgentSid }

function Set-FileOwner {
    param([string]$Path, [string]$Sid)

    $acl = Get-Acl -LiteralPath $Path
    $acl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier($Sid)))
    Set-Acl -LiteralPath $Path -AclObject $acl
}
function Write-AgentTestFile {
    param([string]$Name, $Content, [string]$Owner = $script:AgentSid)

    if (-not (Test-Path -LiteralPath $AgentConfigDir)) { New-Item -ItemType Directory -Path $AgentConfigDir | Out-Null }
    $path = Join-Path $AgentConfigDir $Name
    Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction SilentlyContinue
    $bytes = if ($Content -is [byte[]]) { $Content } else { [System.Text.Encoding]::ASCII.GetBytes([string]$Content) }
    [System.IO.File]::WriteAllBytes($path, $bytes)
    Set-FileOwner $path $Owner
    return $path
}
function Assert-ReadRefused {
    param([string]$Name, [string]$Pattern)

    $refusal = $null
    try { Read-AgentFile -Name $Name -MaxBytes 256 | Out-Null } catch { $refusal = $_.Exception.GetBaseException().Message }
    if (-not $refusal) { throw "$Name was read" }
    if ($refusal -notmatch $Pattern) { throw "$Name was refused, but for: $refusal" }
}

# --- The agent's files, through handles. ------------------------------------

Check "absent: no request, nothing refused" {
    Assert-True ($null -eq (Read-AgentFile -Name "update_request" -MaxBytes 256)) "a missing config directory read as a file"
    New-Item -ItemType Directory -Path $AgentConfigDir | Out-Null
    Assert-True ($null -eq (Read-AgentFile -Name "update_request" -MaxBytes 256)) "a missing file read as one"
    Assert-True ($null -eq (Read-UpdateRequest)) "a missing request read as one"
}
Check "a plain request is read" {
    Write-AgentTestFile "update_request" "version=1.2.4`nretry=nonce-1`n" | Out-Null
    $request = Read-UpdateRequest
    Assert-Equal $request.Version "1.2.4" "version"
    Assert-Equal $request.Retry "nonce-1" "retry"
}
Check "a request without a valid version, or with a bad nonce" {
    Write-AgentTestFile "update_request" "version=1.2.4-rc1`n" | Out-Null
    Assert-True ($null -eq (Read-UpdateRequest)) "a pre-release was read"
    Write-AgentTestFile "update_request" "version=1.2.4`nretry=a b`n" | Out-Null
    Assert-Equal (Read-UpdateRequest).Retry "" "an invalid nonce kept"
}
Check "an oversized request is refused" {
    Write-AgentTestFile "update_request" ("version=1.2.4`n" + ("x" * 300)) | Out-Null
    Assert-ReadRefused "update_request" "larger than"
    Assert-True ($null -eq (Read-UpdateRequest)) "an oversized request was read"
}
Check "a byte that is not printable ASCII is refused" {
    Write-AgentTestFile "update_request" ([byte[]](0x76, 0x3d, 0xc3, 0xa9, 0x0a)) | Out-Null
    Assert-ReadRefused "update_request" "printable ASCII"
}
Check "a file owned by another account is refused" {
    Write-AgentTestFile "update_request" "version=1.2.4`n" "S-1-5-32-544" | Out-Null
    Assert-ReadRefused "update_request" "not owned"
}
Check "a hard link is refused" {
    $target = Write-AgentTestFile "elsewhere" "version=1.2.4`n"
    $link = Join-Path $AgentConfigDir "update_request"
    Remove-Item -LiteralPath $link -Force -ErrorAction SilentlyContinue
    New-Item -ItemType HardLink -Path $link -Target $target | Out-Null
    Assert-ReadRefused "update_request" "hard link"
}
Check "a symbolic link is refused" {
    $target = Write-AgentTestFile "elsewhere" "version=1.2.4`n"
    $link = Join-Path $AgentConfigDir "update_request"
    Remove-Item -LiteralPath $link -Force -ErrorAction SilentlyContinue
    New-Item -ItemType SymbolicLink -Path $link -Target $target | Out-Null
    Assert-ReadRefused "update_request" "reparse point"
}
Check "a directory at the file's name is refused" {
    $path = Join-Path $AgentConfigDir "update_request"
    Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Path $path | Out-Null
    Assert-ReadRefused "update_request" "not a file"
    Remove-Item -LiteralPath $path -Force
}
Check "a file another process holds open for writing is refused" {
    $path = Write-AgentTestFile "update_request" "version=1.2.4`n"
    $holder = New-Object System.IO.FileStream($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::ReadWrite)
    try { Assert-ReadRefused "update_request" "cannot open" } finally { $holder.Dispose() }
}
Check "a config directory that is a junction is refused" {
    Write-AgentTestFile "update_request" "version=1.2.4`n" | Out-Null
    $real = Join-Path $root "real_agent_dir"
    Move-Item -LiteralPath $AgentConfigDir -Destination $real
    try {
        New-Item -ItemType Junction -Path $AgentConfigDir -Target $real | Out-Null
        Assert-ReadRefused "update_request" "junction or a symbolic link"
    } finally {
        [System.IO.Directory]::Delete($AgentConfigDir)
        Move-Item -LiteralPath $real -Destination $AgentConfigDir
    }
    Assert-Equal (Read-UpdateRequest).Version "1.2.4" "the directory moved back"
}
Check "progress and acked are read to their grammar" {
    Write-AgentTestFile "progress" "pid=4242`nversion=1.2.4`nticks=3`nidle_ticks=0`ninterval=99999999`n" | Out-Null
    $p = Read-Progress
    Assert-Equal $p.Pid 4242 "pid"
    Assert-Equal $p.Interval 60 "an interval out of range"
    Write-AgentTestFile "acked" "pid=4242`nversion=x`nok=2`nnetwork=-1`nanswer=1`n" | Out-Null
    $a = Read-Acked
    Assert-Equal $a.Version "" "an invalid version"
    Assert-Equal $a["ok"] 2 "ok"
    Assert-Equal $a["network"] 0 "a count that is not one"
}
Check "a TOKEN is looked for, not owned by the agent" {
    Assert-True (-not (Test-AgentTokenPresent)) "no TOKEN read as one"
    Write-AgentTestFile "TOKEN" "0123456789abcdef`r`n" "S-1-5-32-544" | Out-Null
    Assert-True (Test-AgentTokenPresent) "the TOKEN was not found"
    Write-AgentTestFile "TOKEN" "not a token`n" | Out-Null
    Assert-True (-not (Test-AgentTokenPresent)) "a TOKEN out of the grammar was taken"
    Write-AgentTestFile "TOKEN" "0123456789abcdef`n" | Out-Null
}
foreach ($name in @("update_request", "progress", "acked", "elsewhere")) {
    Remove-Item -LiteralPath (Join-Path $AgentConfigDir $name) -Force -ErrorAction SilentlyContinue
}

# --- The state directory. ---------------------------------------------------

Check "the state directory is made with its ACL" {
    Initialize-StateDirectory
    $acl = Get-Acl -LiteralPath $StateDir
    Assert-Equal $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value "S-1-5-32-544" "owner"
    Assert-True $acl.AreAccessRulesProtected "the DACL is not protected"
    $sids = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
    Assert-Equal ($sids -join ",") ((@("S-1-5-18", "S-1-5-32-544", $script:AgentSid) | Sort-Object) -join ",") "granted"
    $inherited = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) |
        Where-Object { $_.IdentityReference.Value -eq $script:AgentSid -and [int]$_.InheritanceFlags -ne 0 })
    Assert-Equal $inherited.Count 0 "agent rules its files inherit"
    Assert-True (Test-Path -LiteralPath $MsiDir -PathType Container) "no msi directory"
}
Check "a write grant to the agent is taken back" {
    $acl = Get-Acl -LiteralPath $StateDir
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        (New-Object System.Security.Principal.SecurityIdentifier($script:AgentSid)), "Modify", "ContainerInherit, ObjectInherit", "None", "Allow")))
    Set-Acl -LiteralPath $StateDir -AclObject $acl
    Initialize-StateDirectory
    $writes = @((Get-Acl -LiteralPath $StateDir).GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) |
        Where-Object { $_.IdentityReference.Value -eq $script:AgentSid -and (([int]$_.FileSystemRights -band 0x500D0156) -ne 0 -or [int]$_.InheritanceFlags -ne 0) })
    Assert-Equal $writes.Count 0 "write or inherited rules left to the agent"
}
# Value: protects=a pending reboot being told from a done one by an identity no clock change moves; fails_when=the id is read from the OS's boot time (a clock set moves it, a reboot the updater waits for reads done, or a done one pending), or a missing key reads as the same boot; why_new=the boot time moved with the clock; seam=a test key name; no_claim=that Windows drops the volatile key at a restart, which only a reboot shows
Check "the boot identity holds within a boot and changes when its key goes" {
    $savedKey = $BootKeyName
    $BootKeyName = "fivenines-updater-boot-test"
    try {
        $first = Get-BootId
        Assert-True ($first -cmatch '^[0-9a-f]{32}\z') ("boot id {0}" -f $first)
        Assert-Equal (Get-BootId) $first "a second read"
        [Microsoft.Win32.Registry]::LocalMachine.DeleteSubKey("SOFTWARE\Five-Nines.io\$BootKeyName")
        Assert-True ((Get-BootId) -ne $first) "a new boot read as the same one"
    } finally {
        [Microsoft.Win32.Registry]::LocalMachine.DeleteSubKey("SOFTWARE\Five-Nines.io\$BootKeyName", $false)
        $BootKeyName = $savedKey
    }
}
Check "a state directory of another owner, or a junction, is refused" {
    $saved = $StateDir
    try {
        $StateDir = Join-Path $ProgramDataDir "planted"
        New-Item -ItemType Directory -Path $StateDir | Out-Null
        Set-FileOwner $StateDir $script:AgentSid
        $refusal = $null
        try { Initialize-StateDirectory } catch { $refusal = $_.Exception.Message }
        Assert-True ($refusal -match "is owned by") "another owner's directory was used: $refusal"
        Remove-Item -LiteralPath $StateDir -Recurse -Force
        New-Item -ItemType Junction -Path $StateDir -Target $root | Out-Null
        $refusal = $null
        try { Initialize-StateDirectory } catch { $refusal = $_.Exception.Message }
        Assert-True ($refusal -match "not a plain directory") "a junction was used: $refusal"
        [System.IO.Directory]::Delete($StateDir)
    } finally {
        $StateDir = $saved
    }
}

# Value: protects=the updater's -UnregisterTask and the uninstall script removing the state directory without following a link in it, and leaving one they did not make; fails_when=a junction inside is followed (what it names deleted as SYSTEM) or a directory of another owner, or one another account may write in, is removed; why_new=new helper; seam=none; no_claim=a symbolic link (needs SeCreateSymbolicLink; junctions are what any user can make)
Check "the state directory is removed without following a link in it, and only when it is the updater's" {
    $outside = Join-Path $root "outside"
    New-Item -ItemType Directory -Path $outside | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $outside "keep.txt"), "keep")
    $dir = Join-Path $root "remove-test"
    New-Item -ItemType Directory -Path $dir | Out-Null
    Set-Acl -LiteralPath $dir -AclObject (New-StateDirectorySecurity $script:AgentSid)
    New-Item -ItemType Directory -Path (Join-Path $dir "msi\deeper") | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $dir "msi\deeper\a.msi"), "a")
    [System.IO.File]::WriteAllText((Join-Path $dir "journal"), "phase=installed`n")
    (Get-Item -LiteralPath (Join-Path $dir "journal")).Attributes = "ReadOnly"
    New-Item -ItemType Junction -Path (Join-Path $dir "link") -Target $outside | Out-Null
    New-Item -ItemType Junction -Path (Join-Path $dir "msi\link") -Target $outside | Out-Null
    Assert-Equal (Remove-UpdaterStateDirectory $dir) "removed" "removal"
    Assert-True (-not (Test-Path -LiteralPath $dir)) "the directory is still there"
    Assert-Equal ([System.IO.File]::ReadAllText((Join-Path $outside "keep.txt"))) "keep" "what a junction named"
    Assert-Equal (Remove-UpdaterStateDirectory $dir) "absent" "a second removal"

    # Made by another account, or writable by one: left as it is.
    New-Item -ItemType Directory -Path $dir | Out-Null
    Set-FileOwner $dir $script:AgentSid
    Assert-Equal (Remove-UpdaterStateDirectory $dir) "refused" "another owner's directory"
    Assert-True (Test-Path -LiteralPath $dir) "another owner's directory was removed"
    Set-Acl -LiteralPath $dir -AclObject (New-StateDirectorySecurity $script:AgentSid)
    $acl = Get-Acl -LiteralPath $dir
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        (New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-545")), "CreateFiles, AppendData", "ContainerInherit", "None", "Allow")))
    Set-Acl -LiteralPath $dir -AclObject $acl
    Assert-Equal (Remove-UpdaterStateDirectory $dir) "refused" "a directory Users may write in"
    Assert-True (Test-Path -LiteralPath $dir) "a directory Users may write in was removed"
    Set-Acl -LiteralPath $dir -AclObject (New-StateDirectorySecurity $script:AgentSid)
    Assert-Equal (Remove-UpdaterStateDirectory $dir) "removed" "removal once its ACL is the updater's"
    $junction = Join-Path $root "remove-junction"
    New-Item -ItemType Junction -Path $junction -Target $outside | Out-Null
    Assert-Equal (Remove-UpdaterStateDirectory $junction) "refused" "a junction"
    [System.IO.Directory]::Delete($junction)
    Assert-True (Test-Path -LiteralPath (Join-Path $outside "keep.txt")) "what the junction named"
}

# --- The veto and the status file. ------------------------------------------

$script:Installed = @{ ProductCode = "{11111111-1111-1111-1111-111111111123}"; Version = "1.2.3" }
function Get-InstalledAgent {
    if (-not $script:Installed) { return $null }
    return @{ ProductCode = $script:Installed.ProductCode; Version = $script:Installed.Version }
}

Check "the veto and the status file" {
    Remove-Item -LiteralPath $VetoKey -Recurse -Force -ErrorAction SilentlyContinue
    Assert-True (Test-UpdaterEnabled) "no setting read as disabled"
    Set-UpdaterEnabled $false
    Assert-True (-not (Test-UpdaterEnabled)) "AutoUpdate=0 read as enabled"
    New-ItemProperty -LiteralPath $VetoKey -Name $VetoValue -Value "0" -PropertyType String -Force | Out-Null
    Assert-True (-not (Test-UpdaterEnabled)) "a string 0 read as enabled"
    Write-UpdaterStatus
    $status = ConvertFrom-KeyValue (Read-StateText "status")
    Assert-Equal $status["updater"] "windows" "updater"
    Assert-Equal $status["enabled"] "0" "enabled"
    Assert-Equal $status["updater_version"] "1.2.3" "updater_version"
    $statusAcl = Get-Acl -LiteralPath (Join-Path $StateDir "status")
    Assert-True $statusAcl.AreAccessRulesProtected "the status file's DACL is not protected"
    $agentRules = @($statusAcl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference.Value -eq $script:AgentSid })
    Assert-Equal $agentRules.Count 1 "the agent's rules on the status file"
    Assert-Equal ([int]$agentRules[0].FileSystemRights -band 0x500D0156) 0 "the agent may change the status file"
    Assert-True (([int]$agentRules[0].FileSystemRights -band 1) -ne 0) "the agent cannot read the status file"
    Write-StateText "journal" "phase=installed`n"
    $journalAgent = @((Get-Acl -LiteralPath (Join-Path $StateDir "journal")).GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) |
        Where-Object { $_.IdentityReference.Value -eq $script:AgentSid })
    Assert-Equal $journalAgent.Count 0 "the agent's rules on the journal"
    Clear-Journal
    $keys = @(((Read-StateText "status") -split "`n") | Where-Object { $_ } | ForEach-Object { ($_ -split "=")[0] })
    Assert-Equal ($keys -join ",") "updater,updater_version,enabled,last_run,high_water,on_disk,last_version,last_from,last_result,last_reason,last_at" "keys"
    Set-UpdaterEnabled $true
    Assert-True (Test-UpdaterEnabled) "AutoUpdate=1 read as disabled"
}

# --- The health of a release (a fake clock, the agent's records scripted). --

$realHealth = @{}
foreach ($name in @("Get-Epoch", "Read-Progress", "Read-Acked", "Get-AgentProcessStart")) {
    $realHealth[$name] = (Get-Item ("function:" + $name)).ScriptBlock
}
$script:Now = 1800000000
$script:Progress = $null
$script:Acked = $null
$script:Starts = @{}
$script:OnSleep = {}
function Get-Epoch { return $script:Now }
function Start-Sleep { param([int]$Seconds) $script:Now += $Seconds; & $script:OnSleep }
function Read-Progress { return $script:Progress }
function Read-Acked { return $script:Acked }
function Get-AgentProcessStart { param($ProcessId) return $script:Starts["$ProcessId"] }
function New-HealthJournal { return @{ window_from = [string]$script:Now; window = "300"; phase = "installed"; target = "1.2.4"; from = "1.2.3" } }
function Set-Agent {
    param([int]$ProcessId, [int]$Ticks = 0, [int]$Idle = 0, [int]$Interval = 10, [string]$Version = "1.2.4")

    $script:Progress = @{ Pid = $ProcessId; Version = $Version; Ticks = $Ticks; Idle = $Idle; Interval = $Interval }
    if (-not $script:Starts.ContainsKey("$ProcessId")) { $script:Starts["$ProcessId"] = $script:Now }
}
function Invoke-Health {
    param([switch]$Local)

    $since = $script:Now
    return Wait-AgentHealth -Journal (New-HealthJournal) -Want "1.2.4" -Since $since -Local:$Local
}
function Reset-Health {
    $script:Progress = $null
    $script:Acked = $null
    $script:Starts = @{}
    $script:OnSleep = {}
}

Check "health: ticks and an ok send are healthy" {
    Reset-Health
    Set-Agent 10 -Ticks 2
    $script:Acked = @{ Pid = 10; Version = "1.2.4"; ok = 1; network = 0; answer = 0 }
    Assert-Equal (Invoke-Health) "healthy" "verdict"
}
Check "health: three answer failures are the release's" {
    Reset-Health
    Set-Agent 10 -Ticks 4
    $script:Acked = @{ Pid = 10; Version = "1.2.4"; ok = 0; network = 0; answer = 3 }
    Assert-Equal (Invoke-Health) "answer" "verdict"
}
Check "health: network failures only, the network is the suspect" {
    Reset-Health
    Set-Agent 10 -Ticks 4
    $script:Acked = @{ Pid = 10; Version = "1.2.4"; ok = 0; network = 5; answer = 0 }
    $start = $script:Now
    Assert-Equal (Invoke-Health) "unconfirmed" "verdict"
    Assert-True ($script:Now - $start -ge 300) "judged before the window ended"
}
Check "health: an idle agent (enabled false) is kept" {
    Reset-Health
    Set-Agent 10 -Idle 3
    Assert-Equal (Invoke-Health) "unconfirmed" "verdict"
}
Check "health: ticks without any send outcome time out" {
    Reset-Health
    Set-Agent 10 -Ticks 5
    Assert-Equal (Invoke-Health) "timeout" "verdict"
}
Check "health: no record at all times out" {
    Reset-Health
    Assert-Equal (Invoke-Health) "timeout" "verdict"
}
Check "health: a record of a process older than the install does not count" {
    Reset-Health
    Set-Agent 10 -Ticks 2
    $script:Starts["10"] = $script:Now - 600
    $script:Acked = @{ Pid = 10; Version = "1.2.4"; ok = 1; network = 0; answer = 0 }
    Assert-Equal (Invoke-Health) "timeout" "verdict"
}
Check "health: a third new process is a crash loop" {
    Reset-Health
    Set-Agent 10
    $script:OnSleep = { Set-Agent ($script:Progress.Pid + 1) }
    Assert-Equal (Invoke-Health) "crash_loop" "verdict"
}
Check "health: a longer interval widens the window" {
    Reset-Health
    Set-Agent 10 -Interval 600
    $journal = New-HealthJournal
    Initialize-StateDirectory
    $verdict = Wait-AgentHealth -Journal $journal -Want "1.2.4" -Since $script:Now
    Assert-Equal $journal["window"] "1800" "window"
    Assert-Equal $verdict "timeout" "verdict"
}
Check "health: an interval past the cap needs one tick" {
    Assert-Equal (Get-RequiredTicks 3500) 1 "ticks"
    Assert-Equal (Get-RequiredTicks 60) 2 "ticks"
    Assert-Equal (Get-HealthTimeout 30) 300 "timeout"
    Assert-Equal (Get-HealthTimeout 7200) 3600 "timeout"
}
Check "health: a rollback waits for one tick only" {
    Reset-Health
    Set-Agent 10 -Ticks 1
    Assert-Equal (Invoke-Health -Local) "healthy" "verdict"
    Reset-Health
    Assert-Equal (Invoke-Health -Local) "timeout" "verdict"
}
foreach ($name in $realHealth.Keys) { Set-Item -Path ("function:" + $name) -Value $realHealth[$name] }
Remove-Item -Path function:Start-Sleep

# --- Releases: MSI databases signed into a manifest with a throwaway key. ----

$openssl = (Get-Command openssl -ErrorAction SilentlyContinue).Source
if (-not $openssl) { $openssl = Join-Path $env:ProgramFiles "Git\usr\bin\openssl.exe" }
function Invoke-OpenSsl {
    $ErrorActionPreference = "Continue"
    & $openssl @args 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "openssl $($args -join ' ') failed" }
}
$keyDir = Join-Path $root "keys"
New-Item -ItemType Directory -Path $keyDir | Out-Null
$releaseKey = Join-Path $keyDir "release.key"
$otherKey = Join-Path $keyDir "other.key"
Invoke-OpenSsl ecparam -name prime256v1 -genkey -noout -out $releaseKey
Invoke-OpenSsl ecparam -name prime256v1 -genkey -noout -out $otherKey
Invoke-OpenSsl ec -in $releaseKey -pubout -out (Join-Path $keyDir "release.pub")
$script:ReleasePem = Get-Content -LiteralPath (Join-Path $keyDir "release.pub") -Raw
function Get-ReleaseSigningKey { return $script:ReleasePem }

function Invoke-Com {
    param($Object, [string]$Method, [object[]]$Arguments)

    return $Object.GetType().InvokeMember($Method, "InvokeMethod", $null, $Object, $Arguments)
}
# A minimal MSI database: a Property table with what the updater reads.
function New-TestMsi {
    param([string]$Path, [hashtable]$Properties)

    $installer = New-Object -ComObject WindowsInstaller.Installer
    $database = Invoke-Com $installer "OpenDatabase" @([string]$Path, 3)
    try {
        $statements = @("CREATE TABLE ``Property`` (``Property`` CHAR(72) NOT NULL, ``Value`` LONGCHAR NOT NULL PRIMARY KEY ``Property``)")
        foreach ($name in $Properties.Keys) {
            $statements += ("INSERT INTO ``Property`` (``Property``, ``Value``) VALUES ('{0}', '{1}')" -f $name, $Properties[$name])
        }
        foreach ($sql in $statements) {
            $view = Invoke-Com $database "OpenView" @($sql)
            [void](Invoke-Com $view "Execute" $null)
            [void](Invoke-Com $view "Close" $null)
            [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($view)
        }
        # A summary information stream, as every real package has (template,
        # package code, schema): Authenticode hashes the package's streams.
        $summary = $database.GetType().InvokeMember("SummaryInformation", "GetProperty", $null, $database, @(20))
        foreach ($pair in @(@(2, "fivenines updater test"), @(7, "x64;1033"), @(9, ("{" + [Guid]::NewGuid().ToString().ToUpperInvariant() + "}")), @(14, 200), @(15, 2))) {
            [void]$summary.GetType().InvokeMember("Property", "SetProperty", $null, $summary, @($pair[0], $pair[1]))
        }
        [void](Invoke-Com $summary "Persist" $null)
        [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($summary)
        [void](Invoke-Com $database "Commit" $null)
    } finally {
        [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($database)
        [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($installer)
    }
}
function Get-TestCode {
    param([string]$Version)

    $parts = $Version -split '\.'
    # Braces added outside the format: .NET reads "{2:D4}}}" as the format
    # "D4}", not as an escaped closing brace.
    return "{" + ("11111111-1111-1111-1111-{0:D4}{1:D4}{2:D4}" -f [int]$parts[0], [int]$parts[1], [int]$parts[2]) + "}"
}
function Get-Sha256 {
    param([string]$Path)

    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}
# Publishes release $Version under v$Version/ of $Mirror (a host name). The
# switches make one of the ways a release can be wrong.
function Publish-TestRelease {
    param(
        [string]$Mirror, [string]$Version, [string]$MsiVersion = $Version, [string]$SignedVersion = $Version,
        [switch]$NoUnattended, [switch]$NoVersionListed, [string]$SignWith = $releaseKey, [string]$ServedVersion,
        [string]$CopyMsiFrom, [scriptblock]$BeforeSigning
    )

    $dir = Join-Path $MirrorRoot ("{0}\releases\v{1}" -f $Mirror, $Version)
    Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $msi = Join-Path $dir $MsiName
    if ($CopyMsiFrom) {
        Copy-Item -LiteralPath $CopyMsiFrom -Destination $msi
    } else {
        $properties = @{ ProductVersion = $MsiVersion; ProductCode = (Get-TestCode $MsiVersion); UpgradeCode = "{22222222-2222-2222-2222-222222222222}" }
        if (-not $NoUnattended) { $properties["UNATTENDEDUPGRADE"] = "1" }
        New-TestMsi $msi $properties
    }
    if ($BeforeSigning) { & $BeforeSigning $msi }
    $versionFile = Join-Path $dir "VERSION"
    [System.IO.File]::WriteAllText($versionFile, "$SignedVersion`n", [System.Text.Encoding]::ASCII)
    $lines = @(("{0}  {1}" -f (Get-Sha256 $msi), $MsiName))
    if (-not $NoVersionListed) { $lines += ("{0}  VERSION" -f (Get-Sha256 $versionFile)) }
    $sums = Join-Path $dir "SHA256SUMS"
    [System.IO.File]::WriteAllText($sums, (($lines -join "`n") + "`n"), [System.Text.Encoding]::ASCII)
    Invoke-OpenSsl dgst -sha256 -sign $SignWith -out (Join-Path $dir "SHA256SUMS.sig") $sums
    if ($ServedVersion) { [System.IO.File]::WriteAllText($versionFile, "$ServedVersion`n", [System.Text.Encoding]::ASCII) }
    return $dir
}

Check "the real Get-Download refuses a plain http URL" {
    $refusal = $null
    try { Get-Download -Url "http://mirror-one.test/x" -Path (Join-Path $root "x") -Cap 10 } catch { $refusal = $_.Exception.Message }
    Assert-True ($refusal -match "not an https URL") "an http URL was fetched: $refusal"
}
$script:Downloads = New-Object System.Collections.ArrayList
function Get-Download {
    param([string]$Url, [string]$Path, [long]$Cap, [int]$TimeoutSeconds = 600)

    [void]$script:Downloads.Add($Url)
    if (-not $Url.StartsWith("https://")) { throw "not an https URL: $Url" }
    $source = Join-Path $MirrorRoot ($Url.Substring(8) -replace '/', '\')
    if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw "404: $Url" }
    if ((Get-Item -LiteralPath $source).Length -gt $Cap) { throw ("{0} is larger than {1} bytes" -f $Url, $Cap) }
    Copy-Item -LiteralPath $source -Destination $Path
}
function Assert-Failure {
    param([scriptblock]$Call, [string]$Result, [string]$Reason)

    $failure = $null
    try { & $Call | Out-Null } catch { $failure = $_.Exception }
    if (-not $failure) { throw "accepted" }
    $got = "{0}/{1}" -f $failure.Data["UpdaterResult"], $failure.Data["UpdaterReason"]
    if ($got -ne "$Result/$Reason") { throw ("{0} ({1}), expected {2}/{3}" -f $got, $failure.Message, $Result, $Reason) }
}
function New-Scratch {
    $dir = Join-Path $WorkRoot ([Guid]::NewGuid().ToString("N").Substring(0, 8))
    New-Item -ItemType Directory -Path $dir | Out-Null
    return $dir
}

foreach ($v in @("1.2.2", "1.2.3", "1.2.4", "1.2.5", "1.2.6", "1.2.7", "1.2.8", "1.2.9")) {
    Publish-TestRelease "mirror-one.test" $v | Out-Null
    Publish-TestRelease "mirror-two.test" $v | Out-Null
}

# Value: protects=the release's agent never gets the updater's stdin; fails_when=Invoke-CleanProcess lets the child inherit it, so a child started from a PowerShell job (a synchronous pipe the job host is reading) waits on it and the pre-flight reads version_mismatch (the DC harness's S13 did); why_new=found on Server 2019; seam=powershell.exe stands for the agent; no_claim=the scheduled task's own stdin
Check "a child of the pre-flight reads a closed stdin, even from a PowerShell job" {
    $job = Start-Job -ArgumentList $updater, (New-Scratch) -ScriptBlock {
        param($Updater, $Scratch)
        . $Updater
        $SmokeTimeout = 30
        $exe = Join-Path $PSHOME "powershell.exe"
        Invoke-CleanProcess -Exe $exe -Arguments @("-NoProfile", "-NonInteractive", "-Command", "[Console]::In.ReadToEnd() | Out-Null; 'stdin closed'") -Scratch $Scratch
    }
    if (-not (Wait-Job $job -Timeout 90)) { Stop-Job $job; throw "the job did not end" }
    $run = @(Receive-Job $job)[-1]
    Remove-Job $job -Force
    Assert-Equal $run.Code 0 "exit code ($($run.Output))"
    Assert-True ("$($run.Output)" -match "stdin closed") "output: $($run.Output)"
}

# Value: protects=the journal and the kept-MSI list reading back every field they were saved with (the account a rollback reinstalls under, a kept MSI's digest); fails_when=a field is left out of the journal's keys, or the list's parser drops a key name holding a digit (sha256), so every kept MSI reads as gone; why_new=both were lost on a save and found only through the transactions; seam=none; no_claim=none
Check "the journal and the kept MSIs read back what was saved" {
    Initialize-StateDirectory
    $journal = @{}
    foreach ($key in $JournalKeys) { $journal[$key] = "v-$key" }
    $journal["target"] = "1.2.6"
    $journal["from"] = "1.2.3"
    Save-Journal $journal
    $read = Get-Journal
    foreach ($key in $JournalKeys) { Assert-Equal $read[$key] $journal[$key] "journal $key" }
    Clear-Journal
    $msi = Join-Path $root "kept-test.msi"
    [System.IO.File]::WriteAllText($msi, "kept")
    Add-KeptMsi -Version "1.2.9" -Source $msi -Sha (Get-Sha256 $msi) -Code (Get-TestCode "1.2.9") -Signed $true -Committed $false
    $entry = Get-VerifiedKeptMsi "1.2.9"
    Assert-True $entry "a kept MSI just added reads as gone"
    Assert-Equal "$($entry.Sha) $($entry.Code) $($entry.Signed) $($entry.Committed)" "$(Get-Sha256 $msi) $(Get-TestCode '1.2.9') True False" "kept MSI fields"
    Remove-KeptMsi "1.2.9"
}
Check "a genuine release is verified from the first mirror" {
    $release = Get-VerifiedRelease -Version "1.2.4" -Directory (New-Scratch)
    Assert-Equal $release.Mirror "https://mirror-one.test/releases" "mirror"
    Assert-Equal $release.Code (Get-TestCode "1.2.4") "ProductCode"
    Assert-True (-not $release.Signed) "an unsigned MSI read as signed"
    Assert-Equal $release.Sha (Get-Sha256 $release.Path) "digest"
}
Check "a mirror that does not serve the manifest is skipped" {
    Publish-TestRelease "mirror-two.test" "1.3.0" | Out-Null
    $release = Get-VerifiedRelease -Version "1.3.0" -Directory (New-Scratch)
    Assert-Equal $release.Mirror "https://mirror-two.test/releases" "mirror"
}
Check "a manifest another key signed is refused, the other mirror never mixed in" {
    Publish-TestRelease "mirror-one.test" "1.3.1" -SignWith $otherKey | Out-Null
    Publish-TestRelease "mirror-two.test" "1.3.1" | Out-Null
    $script:Downloads.Clear()
    Assert-Failure { Get-VerifiedRelease -Version "1.3.1" -Directory (New-Scratch) } "refused" "signature"
    Assert-True (-not ($script:Downloads | Where-Object { $_ -like "https://mirror-two.test/*" })) "the second mirror was asked"
}
Check "an older signed release served as a newer one is refused" {
    $dir = Join-Path $MirrorRoot "mirror-one.test\releases\v1.3.2"
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    Copy-Item -Path (Join-Path $MirrorRoot "mirror-one.test\releases\v1.2.4\*") -Destination $dir
    Assert-Failure { Get-VerifiedRelease -Version "1.3.2" -Directory (New-Scratch) } "refused" "version_mismatch"
}
Check "one release's manifest with another release's files is refused" {
    $dir = Publish-TestRelease "mirror-one.test" "1.3.3"
    Copy-Item -LiteralPath (Join-Path $MirrorRoot "mirror-one.test\releases\v1.2.4\$MsiName") -Destination (Join-Path $dir $MsiName) -Force
    Assert-Failure { Get-VerifiedRelease -Version "1.3.3" -Directory (New-Scratch) } "refused" "hash"
    Publish-TestRelease "mirror-one.test" "1.3.3" -ServedVersion "1.3.4" | Out-Null
    Assert-Failure { Get-VerifiedRelease -Version "1.3.3" -Directory (New-Scratch) } "refused" "hash"
}
Check "a manifest that does not list VERSION is refused" {
    Publish-TestRelease "mirror-one.test" "1.3.5" -NoVersionListed | Out-Null
    Assert-Failure { Get-VerifiedRelease -Version "1.3.5" -Directory (New-Scratch) } "refused" "hash"
}
Check "an MSI of another version than the signed VERSION is refused" {
    Publish-TestRelease "mirror-one.test" "1.3.6" -MsiVersion "1.3.5" | Out-Null
    Assert-Failure { Get-VerifiedRelease -Version "1.3.6" -Directory (New-Scratch) } "refused" "version_mismatch"
}
Check "an MSI that does not install without TOKEN is refused" {
    Publish-TestRelease "mirror-one.test" "1.3.7" -NoUnattended | Out-Null
    Assert-Failure { Get-VerifiedRelease -Version "1.3.7" -Directory (New-Scratch) } "refused" "unsupported_msi"
}
Check "no mirror serving the release is a download failure" {
    Assert-Failure { Get-VerifiedRelease -Version "9.9.9" -Directory (New-Scratch) } "failed" "download"
}

# Authenticode: a signature that is not Valid is refused, a Valid one is
# recorded as signed.
$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=fivenines updater test" -CertStoreLocation Cert:\CurrentUser\My
$script:trusted = @()
Check "an MSI whose Authenticode signature is not Valid is refused" {
    Publish-TestRelease "mirror-one.test" "1.4.0" -BeforeSigning {
        param($msi)
        $s = Set-AuthenticodeSignature -LiteralPath $msi -Certificate $cert
        if (-not $s.SignerCertificate) { throw "the test MSI could not be signed: $($s.StatusMessage)" }
        Write-Host ("  the test MSI signed: {0} ({1})" -f (Get-AuthenticodeSignature -LiteralPath $msi).Status, $s.StatusMessage)
    } | Out-Null
    Assert-Failure { Get-VerifiedRelease -Version "1.4.0" -Directory (New-Scratch) } "refused" "authenticode"
}
Check "an MSI with a Valid Authenticode signature is recorded as signed" {
    foreach ($store in @("Root", "TrustedPublisher")) {
        $s = New-Object System.Security.Cryptography.X509Certificates.X509Store($store, "LocalMachine")
        $s.Open("ReadWrite")
        $s.Add($cert)
        $s.Close()
        $script:trusted += $store
    }
    $status = (Get-AuthenticodeSignature -LiteralPath (Join-Path $MirrorRoot "mirror-one.test\releases\v1.4.0\$MsiName")).Status
    if ("$status" -ne "Valid") {
        # The test MSI (a bare database the Windows Installer COM object
        # made) reads HashMismatch right after Set-AuthenticodeSignature on
        # this runner: no Valid signature to record. Said, not hidden.
        Write-Host ("SKIP a Valid signature recorded as signed: the test MSI's signature reads {0} once trusted" -f $status)
        return
    }
    $release = Get-VerifiedRelease -Version "1.4.0" -Directory (New-Scratch)
    Assert-True $release.Signed "a Valid signature read as unsigned"
}

# --- Transactions (msiexec, the service and the health scripted). -----------

$script:Installs = New-Object System.Collections.ArrayList
$script:InstallCodes = @{}
$script:Verdicts = @{}
$script:PreflightFailure = $null
$script:Preflights = New-Object System.Collections.ArrayList
$script:TokenPresent = $true
$script:Boot = "boot-1"
function Get-AgentServiceAccount { return @{ Bare = "fivenines-agent"; Sid = $script:AgentSid } }
function Invoke-Preflight {
    param([string]$MsiPath, [string]$Version, [hashtable]$Account, [string]$Scratch)

    [void]$script:Preflights.Add($Version)
    if ($script:PreflightHook) { & $script:PreflightHook }
    if ($script:PreflightFailure) { throw $script:PreflightFailure }
}
function Test-AgentTokenPresent { return $script:TokenPresent }
function Invoke-AgentInstall {
    param([string]$MsiPath, [string]$Version, [hashtable]$Account, [bool]$Older)

    [void]$script:Installs.Add(("{0}{1}" -f $Version, $(if ($Older) { "<" } else { "" })))
    Assert-True (Test-Path -LiteralPath $MsiPath -PathType Leaf) "msiexec was given no MSI"
    Assert-Equal (Get-MsiProperty -MsiPath $MsiPath -Name "ProductVersion") $Version "the MSI msiexec was given"
    $code = if ($script:InstallCodes.ContainsKey($Version)) { $script:InstallCodes[$Version] } else { 0 }
    if ($code -eq 0 -or $code -eq 3010) { $script:Installed = @{ ProductCode = (Get-TestCode $Version); Version = $Version } }
    return $code
}
function Wait-AgentService { return $true }
function Wait-AgentHealth {
    param([hashtable]$Journal, [string]$Want, [long]$Since, [switch]$Local)

    if ($Local) { return "healthy" }
    if ($script:Verdicts.ContainsKey($Want)) { return $script:Verdicts[$Want] }
    return "healthy"
}
function Get-BootId { return $script:Boot }
function Test-InstallInProgress { return $false }

function Reset-Machine {
    param([string]$Installed = "1.2.3")

    Remove-Item -LiteralPath $StateDir -Recurse -Force -ErrorAction SilentlyContinue
    Initialize-StateDirectory
    Remove-Item -LiteralPath (Join-Path $AgentConfigDir "update_request") -Force -ErrorAction SilentlyContinue
    $script:Installed = @{ ProductCode = (Get-TestCode $Installed); Version = $Installed }
    $script:Installs.Clear()
    $script:Preflights.Clear()
    $script:Downloads.Clear()
    $script:InstallCodes = @{}
    $script:Verdicts = @{}
    $script:PreflightFailure = $null
    $script:PreflightHook = $null
    $script:TokenPresent = $true
    $script:Boot = "boot-1"
    Set-UpdaterEnabled $true
}
function Request-Version {
    param([string]$Version, [string]$Retry = "")

    $text = "version=$Version`n"
    if ($Retry) { $text += "retry=$Retry`n" }
    Write-AgentTestFile "update_request" $text | Out-Null
    Invoke-UpdaterRun -Now $false -NowVersion ""
}
function Get-Last { return Get-StateValues "last" }
function Assert-Last {
    param([string]$Version, [string]$Result, [string]$Reason)

    $last = Get-Last
    Assert-Equal ("{0} {1} {2}" -f $last["version"], $last["result"], $last["reason"]) ("{0} {1} {2}" -f $Version, $Result, $Reason) "last outcome"
}

Check "A to B: installed, committed, kept for a later rollback" {
    Reset-Machine
    Request-Version "1.2.4"
    Assert-Equal ($script:Installs -join ",") "1.2.4" "installs"
    Assert-Last "1.2.4" "installed" ""
    Assert-Equal (Get-HighWater) "1.2.4" "high-water mark"
    Assert-True ($null -eq (Get-Journal)) "the journal is still open"
    $kept = Get-KeptMsis
    Assert-True ($kept["1.2.3"].Committed -and $kept["1.2.4"].Committed) "kept MSIs: $(($kept.Keys | Sort-Object) -join ',')"
    Assert-True (-not ($script:Downloads | Where-Object { $_ -match "TOKEN" })) "a TOKEN was fetched"
    Write-UpdaterStatus
    $status = ConvertFrom-KeyValue (Read-StateText "status")
    Assert-Equal $status["last_result"] "installed" "status last_result"
    Assert-Equal $status["on_disk"] "1.2.3 1.2.4" "status on_disk"
    Request-Version "1.2.4"
    Assert-Equal $script:Installs.Count 1 "the installed version installed again"
}
Check "a release the API refuses is rolled back to the kept MSI, then held" {
    Reset-Machine
    $script:Verdicts["1.2.5"] = "answer"
    Request-Version "1.2.5" "n1"
    Assert-Equal ($script:Installs -join ",") "1.2.5,1.2.3<" "installs"
    Assert-Equal $script:Installed.Version "1.2.3" "installed after the rollback"
    Assert-Last "1.2.5" "rolled_back" "api_error"
    Assert-Equal (Get-FailedSet)["1.2.5"] "n1" "failed set"
    Assert-True (-not (Get-KeptMsis).ContainsKey("1.2.5")) "the rejected MSI is kept"
    Assert-Equal (Get-HighWater) "" "a high-water mark from a rolled back release"
    Request-Version "1.2.5" "n1"
    Assert-Equal $script:Installs.Count 2 "retried on the same nonce"
    Assert-Last "1.2.5" "refused" "failed_before"
    $script:Verdicts.Remove("1.2.5")
    Request-Version "1.2.5" "n2"
    Assert-Equal ($script:Installs -join ",") "1.2.5,1.2.3<,1.2.5" "installs after a new nonce"
    Assert-Last "1.2.5" "installed" ""
    Assert-True (-not (Get-FailedSet).ContainsKey("1.2.5")) "the failed set kept a committed release"
}
Check "a crash loop and a silent release are rolled back too" {
    foreach ($case in @(@("crash_loop", "crash_loop"), @("timeout", "health_timeout"))) {
        Reset-Machine
        $script:Verdicts["1.2.5"] = $case[0]
        Request-Version "1.2.5"
        Assert-Last "1.2.5" "rolled_back" $case[1]
    }
}
Check "a network-only failure is kept unconfirmed" {
    Reset-Machine
    $script:Verdicts["1.2.5"] = "unconfirmed"
    Request-Version "1.2.5"
    Assert-Last "1.2.5" "kept_unconfirmed" ""
    Assert-Equal (Get-HighWater) "1.2.5" "high-water mark"
}
Check "an install that needs a reboot waits for it" {
    Reset-Machine
    $script:InstallCodes["1.2.6"] = 3010
    Request-Version "1.2.6"
    Assert-Last "1.2.6" "in_progress" "reboot_pending"
    Assert-Equal (Get-Journal)["phase"] "reboot_pending" "journal phase"
    Request-Version "1.2.7"
    Assert-Equal ($script:Installs -join ",") "1.2.6" "something new started before the reboot"
    $script:Boot = "boot-2"
    Request-Version "1.2.6"
    Assert-Last "1.2.6" "installed" ""
    Assert-True ($null -eq (Get-Journal)) "the journal is still open"
}
Check "msiexec failing with the earlier release in place" {
    Reset-Machine
    $script:InstallCodes["1.2.6"] = 1603
    Request-Version "1.2.6"
    Assert-Last "1.2.6" "failed" "msiexec"
    Assert-True ((Get-FailedSet).ContainsKey("1.2.6")) "not in the failed set"
    Assert-Equal $script:Installed.Version "1.2.3" "installed"
    Reset-Machine
    $script:InstallCodes["1.2.6"] = 1618
    Request-Version "1.2.6"
    Assert-Last "1.2.6" "failed" "locked"
    Assert-True (-not (Get-FailedSet).ContainsKey("1.2.6")) "a busy Windows Installer held against the release"
    Assert-True ((Get-Backoffs)["1.2.6"].Until -gt (Get-Epoch)) "no backoff"
    Request-Version "1.2.6"
    Assert-Equal $script:Installs.Count 1 "retried during the backoff"
    # The install that held Windows Installer finished meanwhile: left as it is.
    Reset-Machine
    $journal = @{ phase = "installing"; target = "1.2.6"; from = "1.2.3"; from_code = (Get-TestCode "1.2.3"); started = [string](Get-Epoch); window = "300"; account = $script:AgentSid; account_name = "fivenines-agent" }
    Save-Journal $journal
    $script:Installed = @{ ProductCode = (Get-TestCode "1.2.5"); Version = "1.2.5" }
    # The copy this run staged, then an operator's install of that release.
    $staged = Join-Path $root "staged-1.2.6.msi"
    [System.IO.File]::WriteAllText($staged, "staged")
    Add-KeptMsi -Version "1.2.6" -Source $staged -Sha (Get-Sha256 $staged) -Code (Get-TestCode "1.2.6") -Signed $false -Committed $false
    Resolve-FailedInstall $journal 1618
    Assert-Equal $script:Installs.Count 0 "an operator's install was rolled back"
    Assert-Equal $script:Installed.Version "1.2.5" "installed"
    Assert-True ($null -eq (Get-Journal)) "the journal is still open"
    Assert-Last "1.2.6" "failed" "locked"
    $script:Installed = @{ ProductCode = (Get-TestCode "1.2.6"); Version = "1.2.6" }
    Confirm-RollbackTarget -Installed $script:Installed -Scratch (New-Scratch) | Out-Null
    Assert-True ((Get-KeptMsis)["1.2.6"].Committed) "the installed release's staged copy is not kept as committed"
}
# Value: protects=a rollback whose msiexec fails stays open and is retried, nothing new starting; fails_when=the journal closes or a new request installs meanwhile; why_new=every other rollback succeeds; seam=none; no_claim=a real msiexec downgrade (scripted exit codes)
Check "a rollback whose msiexec fails stays open, then is finished" {
    Reset-Machine
    $script:Verdicts["1.2.5"] = "answer"
    $script:InstallCodes["1.2.3"] = 1603
    Request-Version "1.2.5" "n1"
    Assert-Equal ($script:Installs -join ",") "1.2.5,1.2.3<" "installs"
    Assert-Equal (Get-Journal)["phase"] "rolling_back" "journal phase"
    Assert-Last "1.2.5" "failed" "msiexec"
    Request-Version "1.2.6"
    Assert-Equal ($script:Installs -join ",") "1.2.5,1.2.3<,1.2.3<" "something new started under an open rollback"
    Assert-Equal (Get-Journal)["phase"] "rolling_back" "journal phase after a second failure"
    $script:InstallCodes.Remove("1.2.3")
    Request-Version "1.2.5" "n1"
    Assert-Equal ($script:Installs -join ",") "1.2.5,1.2.3<,1.2.3<,1.2.3<" "installs once the rollback works"
    Assert-True ($null -eq (Get-Journal)) "the journal is still open"
    Assert-Equal $script:Installed.Version "1.2.3" "installed after the rollback"
    Assert-Equal (Get-FailedSet)["1.2.5"] "n1" "failed set"
}
# Value: protects=a release no mirror serves backs off 5 min doubling to 6 h and is never held against the release; fails_when=the backoff does not double or cap, or the version enters the failed set; why_new=the no-mirror check asserts only the failure; seam=none; no_claim=real network timeouts (mirrors are local directories)
Check "a download failure backs off, doubling, and is never held against the release" {
    Reset-Machine
    $expected = @(300, 600, 1200)
    foreach ($seconds in $expected) {
        $before = Get-Epoch
        Request-Version "1.9.9"
        Assert-Last "1.9.9" "failed" "download"
        $backoff = (Get-Backoffs)["1.9.9"]
        Assert-True ($backoff.Until -ge $before + $seconds -and $backoff.Until -le (Get-Epoch) + $seconds) "backoff $($backoff.Until - $before)s, expected $seconds"
        Assert-True (-not (Get-FailedSet).ContainsKey("1.9.9")) "a download failure went into the failed set"
        $fetches = $script:Downloads.Count
        Request-Version "1.9.9"
        Assert-Equal $script:Downloads.Count $fetches "fetched during the backoff"
        Save-Backoffs @{ "1.9.9" = @{ Until = (Get-Epoch) - 1; Count = $backoff.Count } }
    }
    Save-Backoffs @{ "1.9.9" = @{ Until = (Get-Epoch) - 1; Count = 20 } }
    $before = Get-Epoch
    Request-Version "1.9.9"
    Assert-True ((Get-Backoffs)["1.9.9"].Until -le (Get-Epoch) + 21600 -and (Get-Backoffs)["1.9.9"].Until -ge $before + 21600) "the backoff is not capped at 6 h"
}
# Value: protects=updater.log stays near 1 MB (rotated to updater.log.1); fails_when=the rotation never triggers; why_new=no test wrote past the cap; seam=none; no_claim=a full disk
Check "updater.log is rotated past 1 MB" {
    $log = Join-Path $StateDir "updater.log"
    [System.IO.File]::WriteAllText($log, ("x" * ($LogCap + 1)), [System.Text.Encoding]::ASCII)
    Write-UpdaterLog "after the cap"
    Assert-Equal (Get-Item -LiteralPath (Join-Path $StateDir "updater.log.1")).Length ($LogCap + 1) "the rotated log"
    Assert-True ((Get-Item -LiteralPath $log).Length -lt 100) "the new log is not small"
}
Check "a service account that needs its password is refused before anything changes" {
    Reset-Machine
    $script:PreflightFailure = New-UpdaterFailure "refused" "needs_password" "the account needs its password"
    Request-Version "1.2.6"
    Assert-Last "1.2.6" "refused" "needs_password"
    Assert-Equal $script:Installs.Count 0 "msiexec ran"
    Assert-True (-not (Test-Path -LiteralPath (Get-KeptMsiPath "1.2.6"))) "the refused MSI is kept"
    Assert-True ((Get-Backoffs)["1.2.6"].Until -ge (Get-Epoch) + 3000) "no hourly backoff"
}
Check "a release whose agent fails its pre-flight goes into the failed set" {
    Reset-Machine
    $script:PreflightFailure = New-UpdaterFailure "failed" "check_imports" "the agent does not import"
    Request-Version "1.2.6" "n1"
    Assert-Last "1.2.6" "failed" "check_imports"
    Assert-Equal (Get-FailedSet)["1.2.6"] "n1" "failed set"
}
Check "no TOKEN to keep: refused" {
    Reset-Machine
    $script:TokenPresent = $false
    Request-Version "1.2.6"
    Assert-Last "1.2.6" "refused" "no_token"
    Assert-Equal $script:Installs.Count 0 "msiexec ran"
}
Check "the veto: no request is acted on" {
    Reset-Machine
    Set-UpdaterEnabled $false
    Request-Version "1.2.6"
    Assert-Equal $script:Installs.Count 0 "msiexec ran"
    Assert-Equal $script:Downloads.Count 0 "something was downloaded"
    Invoke-UpdaterRun -Now $true -NowVersion "1.2.6"
    Assert-Equal ($script:Installs -join ",") "1.2.6" "the operator's -UpdateNow"
}
Check "-UpdateNow without a version takes the latest release, never an older one" {
    Reset-Machine
    $latest = Join-Path $MirrorRoot "mirror-one.test\releases\latest"
    New-Item -ItemType Directory -Path $latest -Force | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $latest "VERSION"), "1.2.2`n")
    Invoke-UpdaterRun -Now $true -NowVersion ""
    Assert-Equal $script:Installs.Count 0 "an older release installed"
    [System.IO.File]::WriteAllText((Join-Path $latest "VERSION"), "1.2.7`n")
    Invoke-UpdaterRun -Now $true -NowVersion ""
    Assert-Equal ($script:Installs -join ",") "1.2.7" "installs"
}
Check "an older signed release is refused below the high-water mark" {
    Reset-Machine
    Request-Version "1.2.6"
    $script:Downloads.Clear()
    Request-Version "1.2.2"
    Assert-Last "1.2.2" "refused" "below_high_water"
    Assert-Equal $script:Downloads.Count 0 "something was downloaded"
    Assert-Equal ($script:Installs -join ",") "1.2.6" "installs"
    Reset-Machine
    Request-Version "1.2.2"
    Assert-Last "1.2.2" "refused" "below_high_water"
}
Check "a release committed here before is installed again from its kept MSI" {
    Reset-Machine
    Request-Version "1.2.4"
    Request-Version "1.2.6"
    $script:Downloads.Clear()
    Request-Version "1.2.4"
    Assert-Equal ($script:Installs -join ",") "1.2.4,1.2.6,1.2.4<" "installs"
    Assert-True (-not ($script:Downloads | Where-Object { $_ -like "*/v1.2.4/*" })) "the kept release was downloaded again"
    Assert-Last "1.2.4" "installed" ""
}
# Value: protects=a release committed here staying reachable after it failed once (its kept MSI, the only way back below the floor), and the high-water mark itself being fetched again when no kept MSI is left; fails_when=a rollback or a failed install deletes a committed release's MSI (refused for good, whatever the retry nonce), or a request for the mark above the installed release is refused as below it; why_new=both were refused that way; seam=the transaction's scripted msiexec and health; no_claim=none
Check "a committed release that fails once stays reachable, and the mark is fetched again" {
    Reset-Machine
    Request-Version "1.2.4"
    Request-Version "1.2.6"
    Request-Version "1.2.4"
    Assert-Equal $script:Installed.Version "1.2.4" "installed after the switch back"
    $script:Verdicts["1.2.6"] = "answer"
    Request-Version "1.2.6" "n1"
    Assert-Last "1.2.6" "rolled_back" "api_error"
    Assert-True ((Get-KeptMsis)["1.2.6"].Committed) "the committed MSI of a release that failed once is gone"
    $script:Verdicts.Remove("1.2.6")
    $script:Downloads.Clear()
    Request-Version "1.2.6" "n2"
    Assert-Last "1.2.6" "installed" ""
    Assert-True (-not ($script:Downloads | Where-Object { $_ -like "*/v1.2.6/*" })) "the kept release was downloaded again"
    Request-Version "1.2.4"
    Remove-KeptMsi "1.2.6"
    $script:Downloads.Clear()
    Request-Version "1.2.6"
    Assert-Last "1.2.6" "installed" ""
    Assert-True ($script:Downloads | Where-Object { $_ -like "*/v1.2.6/*" }) "the mark was not fetched again"
    # Above the floor (an operator's install the mark never followed): the
    # committed copy is used, and kept through a failure.
    Reset-Machine
    Request-Version "1.2.4"
    $script:Installed = @{ ProductCode = (Get-TestCode "1.2.6"); Version = "1.2.6" }
    Request-Version "1.2.4"
    Assert-Equal $script:Installed.Version "1.2.4" "installed after the switch back"
    Assert-True ((Get-KeptMsis)["1.2.6"].Committed) "the operator's release was not kept as committed"
    $script:Downloads.Clear()
    $script:Verdicts["1.2.6"] = "answer"
    Request-Version "1.2.6" "n1"
    Assert-Last "1.2.6" "rolled_back" "api_error"
    Assert-True (-not ($script:Downloads | Where-Object { $_ -like "*/v1.2.6/*" })) "a committed release above the floor was downloaded again"
    Assert-True ((Get-KeptMsis)["1.2.6"].Committed) "a committed release above the floor lost its MSI"
}
# Value: protects=an install an operator makes while the updater downloads and checks a release (minutes) never being replaced, nor rolled back to what was there before; fails_when=the updater runs msiexec on the version and account it read before the pre-flight; why_new=nothing read them again; seam=the scripted pre-flight changes the installed release; no_claim=the window between the check and msiexec, which msiexec's own lock covers
Check "an install made during the pre-flight is left as it is" {
    Reset-Machine
    $script:PreflightHook = { $script:Installed = @{ ProductCode = (Get-TestCode "1.2.5"); Version = "1.2.5" } }
    Request-Version "1.2.4"
    Assert-Last "1.2.4" "refused" "installed_changed"
    Assert-Equal $script:Installs.Count 0 "msiexec ran"
    Assert-True ($null -eq (Get-Journal)) "a journal was left"
    Assert-Equal $script:Installed.Version "1.2.5" "installed"
}
Check "a kept MSI whose digest changed is never installed" {
    Reset-Machine
    Request-Version "1.2.4"
    Request-Version "1.2.6"
    [System.IO.File]::AppendAllText((Get-KeptMsiPath "1.2.4"), "x")
    Request-Version "1.2.4"
    Assert-Last "1.2.4" "refused" "below_high_water"
    Assert-Equal ($script:Installs -join ",") "1.2.4,1.2.6" "installs"
}
Check "the unsigned-MSI ratchet" {
    Reset-Machine -Installed "1.4.0"
    # The installed release's MSI kept as signed (what a Valid signature
    # records; this runner's MSI signing is not relied on here).
    $signedMsi = Join-Path $MirrorRoot "mirror-one.test\releases\v1.4.0\$MsiName"
    Add-KeptMsi -Version "1.4.0" -Source $signedMsi -Sha (Get-Sha256 $signedMsi) -Code (Get-TestCode "1.4.0") -Signed $true -Committed $true
    Publish-TestRelease "mirror-one.test" "1.4.1" | Out-Null
    Request-Version "1.4.1"
    Assert-Last "1.4.1" "refused" "authenticode"
    Assert-Equal $script:Installs.Count 0 "msiexec ran"
    Assert-True ((Get-KeptMsis)["1.4.0"].Signed) "the installed signed MSI is not recorded as signed"
}
Check "a run that died before msiexec is not held against the release" {
    Reset-Machine
    Save-Journal @{ phase = "installing"; target = "1.2.6"; from = "1.2.3"; from_code = (Get-TestCode "1.2.3"); started = [string](Get-Epoch); window = "300"; account = $script:AgentSid; account_name = "fivenines-agent" }
    Invoke-UpdaterRun -Now $false -NowVersion ""
    Assert-Last "1.2.6" "failed" "interrupted"
    Assert-True (-not (Get-FailedSet).ContainsKey("1.2.6")) "held against the release"
    Assert-True ((Get-Backoffs)["1.2.6"].Until -gt (Get-Epoch)) "no backoff"
}
Check "a run that died after msiexec judges the release" {
    Reset-Machine
    Add-KeptMsi -Version "1.2.3" -Source (Join-Path $MirrorRoot "mirror-one.test\releases\v1.2.3\$MsiName") -Sha (Get-Sha256 (Join-Path $MirrorRoot "mirror-one.test\releases\v1.2.3\$MsiName")) -Code (Get-TestCode "1.2.3") -Signed $false -Committed $true
    $script:Installed = @{ ProductCode = (Get-TestCode "1.2.6"); Version = "1.2.6" }
    Save-Journal @{ phase = "installing"; target = "1.2.6"; from = "1.2.3"; from_code = (Get-TestCode "1.2.3"); started = [string](Get-Epoch); window = "300"; account = $script:AgentSid; account_name = "fivenines-agent" }
    $script:Verdicts["1.2.6"] = "answer"
    Invoke-UpdaterRun -Now $false -NowVersion ""
    Assert-Equal ($script:Installs -join ",") "1.2.3<" "installs"
    Assert-Last "1.2.6" "rolled_back" "api_error"
}
Check "a service on another account after the install is rolled back" {
    Reset-Machine
    $saved = $script:AgentSid
    function Invoke-AgentInstall {
        param([string]$MsiPath, [string]$Version, [hashtable]$Account, [bool]$Older)

        [void]$script:Installs.Add(("{0}{1}" -f $Version, $(if ($Older) { "<" } else { "" })))
        $script:Installed = @{ ProductCode = (Get-TestCode $Version); Version = $Version }
        if ($Version -eq "1.2.6") { $script:AgentSid = "S-1-5-21-1-2-3-4242" } else { $script:AgentSid = $saved }
        return 0
    }
    Request-Version "1.2.6"
    $script:AgentSid = $saved
    Assert-Equal ($script:Installs -join ",") "1.2.6,1.2.3<" "installs"
    Assert-Last "1.2.6" "rolled_back" "service_account"
}

# Value: protects=a rollback reinstalling the earlier release under the account the transaction started with, even when the failed release left the service on a built-in account (no lookup of it succeeds), and never starting a service on another account; fails_when=the rollback asks the service for its account (refused/service_account every run, the journal stuck in rolling_back) or passes another account; why_new=the rollback took the service's live account; seam=none; no_claim=a real account change (scripted SIDs)
Check "a rollback reinstalls under the journal's account, whatever the service runs as" {
    Reset-Machine
    $saved = $script:AgentSid
    $accounts = New-Object System.Collections.ArrayList
    function Get-AgentServiceAccount {
        if ($script:AgentSid -ne $saved) { throw (New-UpdaterFailure "refused" "service_account" "not its own account") }
        return @{ Bare = "ops-agent"; Sid = $saved }
    }
    function Invoke-AgentInstall {
        param([string]$MsiPath, [string]$Version, [hashtable]$Account, [bool]$Older)

        [void]$script:Installs.Add(("{0}{1}" -f $Version, $(if ($Older) { "<" } else { "" })))
        [void]$accounts.Add($Account.Bare)
        $script:Installed = @{ ProductCode = (Get-TestCode $Version); Version = $Version }
        if ($Version -eq "1.2.6") { $script:AgentSid = $null } else { $script:AgentSid = $saved }
        return 0
    }
    Request-Version "1.2.6"
    $script:AgentSid = $saved
    Assert-Equal ($script:Installs -join ",") "1.2.6,1.2.3<" "installs"
    Assert-Equal ($accounts -join ",") "ops-agent,ops-agent" "accounts passed to msiexec"
    Assert-Last "1.2.6" "rolled_back" "service_account"
    Assert-True ($null -eq (Get-Journal)) "the journal is still open"

    # After the rollback the service is on yet another account: not started, the transaction closed.
    Reset-Machine
    $script:Verdicts["1.2.6"] = "answer"
    $started = New-Object System.Collections.ArrayList
    function Wait-AgentService { [void]$started.Add(1); return $true }
    function Invoke-AgentInstall {
        param([string]$MsiPath, [string]$Version, [hashtable]$Account, [bool]$Older)

        [void]$script:Installs.Add(("{0}{1}" -f $Version, $(if ($Older) { "<" } else { "" })))
        $script:Installed = @{ ProductCode = (Get-TestCode $Version); Version = $Version }
        if ($Version -eq "1.2.3") { $script:AgentSid = "S-1-5-21-1-2-3-4242" }
        return 0
    }
    Request-Version "1.2.6"
    $script:AgentSid = $saved
    Assert-Equal ($script:Installs -join ",") "1.2.6,1.2.3<" "installs"
    Assert-Equal $started.Count 1 "the service was started on another account after the rollback"
    Assert-Last "1.2.6" "rolled_back" "api_error"
    Assert-True ($null -eq (Get-Journal)) "the journal is still open"
}
# Value: protects=a run that died during the health wait judging the release again from the journal, and a journal without its account dropped rather than used; fails_when=phase installed is not resumed, or a rollback runs with no account; why_new=no test resumed phase installed; seam=none; no_claim=a real kill of the task
Check "a run that died during the health wait judges the release again" {
    Reset-Machine
    Add-KeptMsi -Version "1.2.3" -Source (Join-Path $MirrorRoot "mirror-one.test\releases\v1.2.3\$MsiName") -Sha (Get-Sha256 (Join-Path $MirrorRoot "mirror-one.test\releases\v1.2.3\$MsiName")) -Code (Get-TestCode "1.2.3") -Signed $false -Committed $true
    $script:Installed = @{ ProductCode = (Get-TestCode "1.2.6"); Version = "1.2.6" }
    $journal = @{ phase = "installed"; target = "1.2.6"; from = "1.2.3"; from_code = (Get-TestCode "1.2.3"); started = [string](Get-Epoch); window_from = [string](Get-Epoch); window = "300"; account = $script:AgentSid; account_name = "fivenines-agent" }
    Save-Journal $journal
    Invoke-UpdaterRun -Now $false -NowVersion ""
    Assert-Equal $script:Installs.Count 0 "msiexec ran"
    Assert-Last "1.2.6" "installed" ""
    Assert-Equal (Get-HighWater) "1.2.6" "high-water mark"
    Assert-True ($null -eq (Get-Journal)) "the journal is still open"

    $journal.Remove("account_name")
    Save-Journal $journal
    Invoke-UpdaterRun -Now $false -NowVersion ""
    Assert-True ($null -eq (Get-Journal)) "a journal without its account was kept"
    Assert-Equal $script:Installs.Count 0 "msiexec ran on a journal without its account"
}
# Value: protects=a rollback that needs a reboot waiting for it, nothing new starting meanwhile, then finished after it; fails_when=the rollback is redone in the same boot, a new request installs, or the journal stays open after the reboot; why_new=only the target's 3010 was tested; seam=none; no_claim=a real reboot (scripted boot id)
Check "a rollback that needs a reboot is finished after it" {
    Reset-Machine
    $script:Verdicts["1.2.5"] = "answer"
    $script:InstallCodes["1.2.3"] = 3010
    Request-Version "1.2.5" "n1"
    Assert-Equal ($script:Installs -join ",") "1.2.5,1.2.3<" "installs"
    Assert-Equal (Get-Journal)["phase"] "rolling_back" "journal phase"
    Assert-Last "1.2.5" "in_progress" "reboot_pending"
    Request-Version "1.2.6"
    Assert-Equal ($script:Installs -join ",") "1.2.5,1.2.3<" "something started before the reboot"
    $script:Boot = "boot-2"
    Remove-Item -LiteralPath (Join-Path $AgentConfigDir "update_request") -Force
    Invoke-UpdaterRun -Now $false -NowVersion ""
    Assert-Equal ($script:Installs -join ",") "1.2.5,1.2.3<" "the rollback installed again after the reboot"
    Assert-Last "1.2.5" "rolled_back" "api_error"
    Assert-Equal (Get-FailedSet)["1.2.5"] "n1" "failed set"
    Assert-True ($null -eq (Get-Journal)) "the journal is still open"
}
# Value: protects=the floor being the higher of the high-water mark and the installed release, so a release between them (after an operator's own update past the mark) is never downloaded; fails_when=the floor is the mark alone; why_new=the floor ignored the installed release once a mark existed; seam=none; no_claim=none
Check "nothing below the installed release is downloaded, whatever the high-water mark" {
    Reset-Machine
    Request-Version "1.2.4"
    Assert-Equal (Get-HighWater) "1.2.4" "high-water mark"
    $script:Installed = @{ ProductCode = (Get-TestCode "1.2.8"); Version = "1.2.8" }
    $script:Downloads.Clear()
    Request-Version "1.2.6"
    Assert-Last "1.2.6" "refused" "below_high_water"
    Assert-Equal $script:Downloads.Count 0 "something was downloaded"
    Assert-Equal ($script:Installs -join ",") "1.2.4" "installs"
}

# Value: protects=the health check finding the agent where the MSI put it (the service's executable's directory: an upgrade does not keep a custom INSTALLFOLDER), whatever directory the running updater came from; fails_when=a quoted ImagePath with spaces, or one with arguments, reads as another directory, or no service falls through to anything but the script's own directory; why_new=the check named one directory only; seam=a test service key; no_claim=none
Check "the agent's directory is the service's" {
    $savedService = $ServiceName
    $ServiceName = "fivenines-updater-test-" + [Guid]::NewGuid().ToString("N").Substring(0, 8)
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
    try {
        Assert-Equal (Get-AgentInstallDir) $AgentInstallDir "no service"
        New-Item -Path $key -Force | Out-Null
        New-ItemProperty -LiteralPath $key -Name ImagePath -Value '"C:\Custom Dir\fivenines-agent-service.exe"' -PropertyType ExpandString -Force | Out-Null
        Assert-Equal (Get-AgentInstallDir) "C:\Custom Dir" "a quoted ImagePath"
        New-ItemProperty -LiteralPath $key -Name ImagePath -Value 'C:\Agent\fivenines-agent-service.exe --flag' -PropertyType ExpandString -Force | Out-Null
        Assert-Equal (Get-AgentInstallDir) "C:\Agent" "an ImagePath with arguments"
    } finally {
        Remove-Item -LiteralPath $key -Recurse -Force -ErrorAction SilentlyContinue
        $ServiceName = $savedService
    }
}

# --- The scheduled task. -----------------------------------------------------

Check "the task's definition" {
    $xml = [xml](Get-UpdaterTaskXml "C:\Program Files\fivenines-agent\fivenines_updater.ps1")
    Assert-Equal $xml.Task.Principals.Principal.UserId "S-1-5-18" "principal"
    Assert-Equal $xml.Task.Triggers.BootTrigger.Delay "PT3M" "boot delay"
    Assert-Equal $xml.Task.Triggers.TimeTrigger.Repetition.Interval "PT5M" "repetition"
    Assert-Equal $xml.Task.Settings.MultipleInstancesPolicy "IgnoreNew" "instances"
    Assert-True ($xml.Task.Actions.Exec.Arguments -like '*-File "C:\Program Files\fivenines-agent\fivenines_updater.ps1" -Once') "arguments"
}
# Value: protects=the SYSTEM task never running a script an account other than SYSTEM, Administrators or TrustedInstaller can change (a custom install directory under a user-writable one); fails_when=the task is registered for such a script, or a directory only administrators can change is refused (the default %ProgramFiles%, the Users' AppendData on C:\ included); why_new=the task ran the script wherever the MSI put it; seam=the test's own copies of the script; no_claim=none
Check "the task is not registered for a script others can change" {
    $scriptPath = Join-Path $root "fivenines_updater.ps1"
    Copy-Item -LiteralPath $updater -Destination $scriptPath
    Assert-True (Get-UnsafeScriptPath $scriptPath) "a script under the runner's own directory read as safe"
    Register-UpdaterTask $scriptPath 3>$null
    Assert-True (-not (Get-ScheduledTask -TaskPath $TaskFolder -TaskName $TaskName -ErrorAction SilentlyContinue)) "the task was registered"
    $safeDir = Join-Path $env:ProgramFiles ("fivenines-updater-test-" + [Guid]::NewGuid().ToString("N").Substring(0, 8))
    New-Item -ItemType Directory -Path $safeDir | Out-Null
    try {
        Set-FileOwner $safeDir "S-1-5-32-544"
        $safeScript = Join-Path $safeDir "fivenines_updater.ps1"
        Copy-Item -LiteralPath $updater -Destination $safeScript
        Set-FileOwner $safeScript "S-1-5-32-544"
        Assert-Equal (Get-UnsafeScriptPath $safeScript) $null "a script under %ProgramFiles%"
        Register-UpdaterTask $safeScript
        Assert-True (Get-ScheduledTask -TaskPath $TaskFolder -TaskName $TaskName -ErrorAction SilentlyContinue) "the task was not registered"
        $acl = Get-Acl -LiteralPath $safeDir
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            (New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-545")), "Modify", "None", "None", "Allow")))
        Set-Acl -LiteralPath $safeDir -AclObject $acl
        Assert-Equal (Get-UnsafeScriptPath $safeScript) $safeDir "a directory the Users may change"
        Register-UpdaterTask $safeScript 3>$null
        Assert-True (-not (Get-ScheduledTask -TaskPath $TaskFolder -TaskName $TaskName -ErrorAction SilentlyContinue)) "the task registered before was left to run the script"
    } finally {
        Unregister-UpdaterTask | Out-Null
        Remove-Item -LiteralPath $safeDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
Check "the task registers as SYSTEM and goes away with its folder" {
    $scriptDir = Join-Path $env:ProgramFiles ("fivenines-updater-test-" + [Guid]::NewGuid().ToString("N").Substring(0, 8))
    New-Item -ItemType Directory -Path $scriptDir | Out-Null
    Set-FileOwner $scriptDir "S-1-5-32-544"
    $scriptPath = Join-Path $scriptDir "fivenines_updater.ps1"
    Copy-Item -LiteralPath $updater -Destination $scriptPath
    Set-FileOwner $scriptPath "S-1-5-32-544"
    Register-UpdaterTask $scriptPath
    $task = Get-ScheduledTask -TaskPath $TaskFolder -TaskName $TaskName
    Assert-True ($task.Principal.UserId -in @("SYSTEM", "S-1-5-18", "NT AUTHORITY\SYSTEM")) ("principal {0}" -f $task.Principal.UserId)
    Assert-Equal @($task.Triggers).Count 2 "triggers"
    Register-UpdaterTask $scriptPath
    Unregister-UpdaterTask
    Assert-True (-not (Get-ScheduledTask -TaskPath $TaskFolder -TaskName $TaskName -ErrorAction SilentlyContinue)) "the task is still there"
    $scheduler = New-Object -ComObject Schedule.Service
    $scheduler.Connect()
    $left = $null
    try { $left = $scheduler.GetFolder($TaskFolder.TrimEnd('\')) } catch { }
    Assert-True (-not $left) "the task folder is still there"
    Remove-Item -LiteralPath $scriptDir -Recurse -Force -ErrorAction SilentlyContinue
}

# --- Cleanup. ----------------------------------------------------------------

foreach ($store in $script:trusted) {
    $s = New-Object System.Security.Cryptography.X509Certificates.X509Store($store, "LocalMachine")
    $s.Open("ReadWrite")
    $s.Remove($cert)
    $s.Close()
}
Remove-Item -LiteralPath ("Cert:\CurrentUser\My\" + $cert.Thumbprint) -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath $VetoKey -Recurse -Force -ErrorAction SilentlyContinue

if ($script:failures -gt 0) {
    Write-Host ("{0} updater test(s) failed." -f $script:failures)
    exit 1
}
[System.IO.File]::WriteAllText($done, "ok")
Write-Host "Every updater test passed."
exit 0
