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

# --- The three scripts an operator downloads: cut short, they run nothing. ---

# Value: protects=a download cut short running none of the script; fails_when=a cut after any statement still parses, so that the statements before it run; why_new=no other check cuts the scripts; seam=the files as they are, never run
Check "a script cut short does not parse" {
    foreach ($name in "setup", "update", "uninstall") {
        $text = [System.IO.File]::ReadAllText((Join-Path $repo "fivenines_$name.ps1"))
        $read = { param([string]$Part) $seen = $null; $wrong = $null; @([System.Management.Automation.Language.Parser]::ParseInput($Part, [ref]$seen, [ref]$wrong), $wrong.Count) }
        $whole, $wrong = & $read $text
        Assert-Equal $wrong 0 "fivenines_$name.ps1: what does not parse"
        $statements = @($whole.EndBlock.Statements[-1].PipelineElements[0].CommandElements[0].ScriptBlock.EndBlock.Statements)
        Assert-True ($statements.Count -gt 30) "fivenines_$name.ps1: its block holds $($statements.Count) statements"
        foreach ($statement in $statements) {
            $part, $wrong = & $read $text.Substring(0, $statement.Extent.EndOffset)
            Assert-True ($wrong -gt 0) "fivenines_$name.ps1 cut after line $($statement.Extent.EndLineNumber) would run"
        }
    }
}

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
# What Windows Installer keeps while an operation is open: never this
# machine's own.
$InstallerOpenFile = Join-Path $root "open.ipi"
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
    $saved = $StateDir, $MsiDir
    try {
        $StateDir = Join-Path $ProgramDataDir "planted"
        $MsiDir = Join-Path $StateDir "msi"
        New-Item -ItemType Directory -Path $StateDir | Out-Null
        Set-FileOwner $StateDir $script:AgentSid
        $refusal = $null
        try { Initialize-StateDirectory } catch { $refusal = $_.Exception.Message }
        Assert-True ($refusal -match "is owned by") "another owner's directory was used: $refusal"
        Remove-Item -LiteralPath $StateDir -Recurse -Force
        # What it names has the very rights of a directory of the updater's.
        $named = Join-Path $root "named"
        [System.IO.Directory]::CreateDirectory($named, (New-StateDirectorySecurity $script:AgentSid)) | Out-Null
        foreach ($kind in "Junction", "SymbolicLink") {
            New-Item -ItemType $kind -Path $StateDir -Target $named | Out-Null
            $refusal = $null
            try { Initialize-StateDirectory } catch { $refusal = $_.Exception.Message }
            Assert-True ($refusal -match "not a plain directory") "a $kind was used: $refusal"
            Assert-Equal @(Get-ChildItem -LiteralPath $named -Force).Count 0 "files made behind the $kind"
            [System.IO.Directory]::Delete($StateDir)
        }
        # One this account may remove and not list.
        $closed = New-Object System.Security.AccessControl.DirectorySecurity
        $closed.SetOwner((New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")))
        $closed.SetAccessRuleProtection($true, $false)
        $closed.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            (New-Object System.Security.Principal.SecurityIdentifier("S-1-5-18")), "FullControl", "Allow")))
        $closed.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            (New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")), "Delete", "Allow")))
        [System.IO.Directory]::CreateDirectory($StateDir, $closed) | Out-Null
        $refusal = $null
        try { Initialize-StateDirectory } catch { $refusal = $_.Exception.Message }
        Assert-True ($refusal -match "cannot open") "a directory that cannot be read was used: $refusal"
        [System.IO.Directory]::Delete($StateDir)
        [System.IO.File]::WriteAllText($StateDir, "a file")
        $refusal = $null
        try { Initialize-StateDirectory } catch { $refusal = $_.Exception.Message }
        Assert-True ($refusal -match "not a plain directory") "a file was used: $refusal"
        Remove-Item -LiteralPath $StateDir -Force
        # Nothing refused stays open.
        Assert-True (-not $script:StateHeld) "a refused directory is still held"
        Assert-True (-not $script:StateReady) "a refused directory reads as ready"
    } finally {
        $StateDir, $MsiDir = $saved
    }
}

# Value: protects=the state directory's name meaning the same directory from the look at it to the end of the run, with what it is, its owner and its rights read on one opening; fails_when=the directory can be renamed or removed during a run, a link's target is what is read, the updater's own files can no longer be written, renamed or removed in it, or a directory whose rights cannot be set is used; why_new=new opening; seam=Set-Acl does nothing in the last case; no_claim=two accounts at once
Check "the state directory is held by one opening until the run ends" {
    Initialize-StateDirectory
    $aside = "$StateDir-aside"
    $moved = $false
    try { [System.IO.Directory]::Move($StateDir, $aside); $moved = $true } catch { }
    Assert-True (-not $moved) "the directory was renamed while it was held"
    # What a run does in it.
    foreach ($text in "a=1`n", "a=2`n") { Write-StateText "held" $text }
    Assert-Equal (Read-StateText "held") "a=2`n" "a file written twice"
    Move-Item -LiteralPath (Join-Path $StateDir "held") -Destination (Join-Path $StateDir "held-2") -Force
    Remove-StateFile "held-2"
    Assert-Equal ((Get-ChildItem -LiteralPath $StateDir -Filter "held*" -Force | ForEach-Object { $_.Name }) -join ",") "" "files that stayed"
    # A second opening, as another run's.
    $second = [FiveninesDirectory]::Open($StateDir)
    Assert-True $second.IsPlain() "the second opening"
    $second.Dispose()
    # A second look by the same run, then the end of it.
    Initialize-StateDirectory
    Close-StateDirectory
    [System.IO.Directory]::Move($StateDir, $aside)
    Assert-True (-not [FiveninesDirectory]::Open($StateDir)) "nothing is there, and something was opened"
    # A link of the agent's to it: the link is what is read.
    New-Item -ItemType Junction -Path $StateDir -Target $aside | Out-Null
    $link = [FiveninesDirectory]::Open($StateDir)
    try {
        Assert-True (-not $link.IsPlain()) "a junction read as a plain directory"
        Assert-True (-not (Get-DirectoryAcl $link).AreAccessRulesProtected) "the rights of what a junction names were read"
    } finally {
        $link.Dispose()
    }
    [System.IO.Directory]::Delete($StateDir)
    [System.IO.Directory]::Move($aside, $StateDir)
    # Rights that cannot be set.
    $acl = Get-Acl -LiteralPath $StateDir
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        (New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-545")), "Modify", "ContainerInherit, ObjectInherit", "None", "Allow")))
    Set-Acl -LiteralPath $StateDir -AclObject $acl
    $refusal = $null
    & {
        function Set-Acl { param($LiteralPath, $AclObject) }
        try { Initialize-StateDirectory } catch { Set-Variable refusal $_.Exception.Message -Scope 1 }
    }
    Assert-True ($refusal -match "could not be set") "a directory others can change was used: $refusal"
    Assert-True (-not $script:StateHeld) "a refused directory is still held"
    Initialize-StateDirectory
    Assert-Equal @((Get-Acl -LiteralPath $StateDir).GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) |
        Where-Object { $_.IdentityReference.Value -eq "S-1-5-32-545" }).Count 0 "rules of others left"
}
# Value: protects=the types compiled once, in a directory of administrators only that goes with the compilation, and a run that compiled nothing opening nothing; fails_when=that directory takes the rights of the one above it, or stays after the compilation or with other rights than asked for, a compilation that fails leaves the state directory open or ready, or a session that has one of the two types never gets the other; why_new=they are compiled before the state directory was looked at; seam=the rights read back in two cases, a PowerShell of its own, a compiler that throws, another release's type; no_claim=which directory the compiler writes in when it runs as SYSTEM
Check "the reading types are compiled in a directory of administrators only, that goes with them" {
    $dir = New-CompileDirectory
    $acl = Get-Acl -LiteralPath $dir
    $sids = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
    Assert-Equal ($sids -join ",") "S-1-5-18,S-1-5-32-544" "granted"
    Remove-Item -LiteralPath $dir -Recurse -Force
    # Rights that cannot be read, or others than those asked for: it goes.
    foreach ($case in @(
        @({ throw "its rights cannot be read" }, "its rights cannot be read"),
        @({ Microsoft.PowerShell.Security\Get-Acl -LiteralPath $root }, "not a directory only administrators can change")
    )) {
        $script:Asked = @()
        $refusal = $null
        & {
            function Get-Acl { param($LiteralPath) $script:Asked += "$LiteralPath|$(Test-Path -LiteralPath $LiteralPath)"; & $case[0] }
            try { New-CompileDirectory | Out-Null } catch { Set-Variable refusal $_.Exception.Message -Scope 1 }
        }
        Assert-True ($refusal -match $case[1]) "a directory with other rights was given: $refusal"
        Assert-Equal $script:Asked.Count 1 "directories whose rights were read"
        $made, $there = $script:Asked[0].Split("|")
        Assert-True ($made -like "*\fivenines-updater-*" -and $there -eq "True") "the rights read: $($script:Asked[0])"
        Assert-True (-not (Test-Path -LiteralPath $made)) "a directory with other rights stayed: $made"
    }
    # This process has both types already.
    $compile = Join-Path $root "compile.ps1"
    [System.IO.File]::WriteAllText($compile, @'
param([string]$Updater, [string]$Base)
. $Updater
$ErrorActionPreference = "Stop"
$StateDir = Join-Path $Base "compiled"
$MsiDir = Join-Path $StateDir "msi"
$script:Made = @()
$script:Real = ${function:New-CompileDirectory}
function New-CompileDirectory { $path = & $script:Real; $script:Made += $path; return $path }
function Get-State { return "held={0} ready={1} there={2} made={3} left={4}" -f [int][bool]$script:StateHeld, [int][bool]$script:StateReady, [int](Test-Path -LiteralPath $StateDir), $script:Made.Count, @($script:Made | Where-Object { Test-Path -LiteralPath $_ }).Count }
Add-Type -TypeDefinition "public static class FiveninesAgentFile { public static int Release() { return 0; } }"
function Add-Type { throw "no compiler" }
try { Initialize-StateDirectory; "used" } catch { $_.Exception.Message }
Get-State
Remove-Item -LiteralPath "function:Add-Type"
Initialize-StateDirectory
Get-State
Initialize-StateDirectory
Close-StateDirectory
Get-State
'@, [System.Text.Encoding]::ASCII)
    $said = @(& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $compile $updater $ProgramDataDir)
    Assert-Equal $LASTEXITCODE 0 ("exit code ({0})" -f ($said -join " / "))
    Assert-Equal ($said -join " / ") ("no compiler / held=0 ready=0 there=0 made=1 left=0 / " +
        "held=1 ready=1 there=1 made=2 left=0 / held=0 ready=0 there=1 made=2 left=0") "without a compiler, with one, and once closed"
    Remove-Item -LiteralPath (Join-Path $ProgramDataDir "compiled") -Recurse -Force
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

# --- The installed product. -------------------------------------------------

# Value: protects=a host where a removal left its line in Apps & Features beside the agent's: it is still updated, and its status still written; fails_when=a line that Windows Installer does not know counts, or one is dropped although it cannot answer, or a lookup that fails stops the status; why_new=two lines of that name ended every run; seam=the registry's lines, Windows Installer's answer in the last three cases; no_claim=how such a line comes to stay
Check "a product Windows Installer does not know is no second agent" {
    $list = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
    $codes = "{11111111-2222-3333-4444-555555555551}", "{11111111-2222-3333-4444-555555555552}"
    Assert-True (-not (Test-ProductInstalled $codes[0])) "Windows Installer knows a product nobody installed"
    try {
        foreach ($i in 0, 1) {
            New-Item -Path "$list\$($codes[$i])" -Force | Out-Null
            New-ItemProperty -LiteralPath "$list\$($codes[$i])" -Name DisplayName -Value "Fivenines Monitoring Agent" | Out-Null
            New-ItemProperty -LiteralPath "$list\$($codes[$i])" -Name DisplayVersion -Value "1.2.$i" | Out-Null
        }
        Assert-True ($null -eq (Get-InstalledAgent)) "a line nobody installed read as the agent"
        function Test-ProductInstalled { param([string]$ProductCode) return $ProductCode -eq $codes[1] }
        Assert-Equal (Get-InstalledAgent).Version "1.2.1" "the agent beside what a removal left"
        Remove-Item -LiteralPath "$list\$($codes[1])" -Recurse -Force
        Assert-True ($null -eq (Get-InstalledAgent)) "what a removal left, alone, read as the agent"
        New-Item -Path "$list\$($codes[1])" -Force | Out-Null
        New-ItemProperty -LiteralPath "$list\$($codes[1])" -Name DisplayName -Value "Fivenines Monitoring Agent" | Out-Null
        New-ItemProperty -LiteralPath "$list\$($codes[1])" -Name DisplayVersion -Value "1.2.1" | Out-Null
        function Test-ProductInstalled { param([string]$ProductCode) return $true }
        $message = ""
        try { Get-InstalledAgent | Out-Null } catch { $message = "$_" }
        Assert-True ($message -like "more than one*") "two agents did not end in an error: '$message'"
        # A question that fails says nothing against the only line.
        Remove-Item -LiteralPath "$list\$($codes[1])" -Recurse -Force
        Assert-Equal (Get-InstalledAgent).Version "1.2.0" "the only line, Windows Installer not answering"
        New-Item -Path "$list\$($codes[1])" -Force | Out-Null
        New-ItemProperty -LiteralPath "$list\$($codes[1])" -Name DisplayName -Value "Fivenines Monitoring Agent" | Out-Null
        New-ItemProperty -LiteralPath "$list\$($codes[1])" -Name DisplayVersion -Value "1.2.1" | Out-Null
        Remove-StateFile "status"
        Write-UpdaterStatus
        $status = ConvertFrom-KeyValue (Read-StateText "status")
        Assert-Equal "$($status["updater"])|$($status["updater_version"])" "windows|" "the status without a version"
    } finally {
        foreach ($code in $codes) { Remove-Item -LiteralPath "$list\$code" -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

# --- The veto and the status file. ------------------------------------------

$script:Installed = @{ ProductCode = "{11111111-1111-1111-1111-111111111123}"; Version = "1.2.3" }
$script:RealInstalledAgent = ${function:Get-InstalledAgent}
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
    Assert-Equal ($keys -join ",") "updater,updater_version,enabled,last_run,high_water,min_version,on_disk,last_version,last_from,last_result,last_reason,last_at" "keys"
    Set-UpdaterEnabled $true
    Assert-True (Test-UpdaterEnabled) "AutoUpdate=1 read as disabled"
}

# --- The health of a release (a fake clock, the agent's records scripted). --

$realHealth = @{}
foreach ($name in @("Get-Epoch", "Read-Progress", "Read-Acked", "Get-AgentProcessStart", "Get-ServiceEnds")) {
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
# The service's ends the SCM would have logged (epochs); they are read from a
# real service below.
$script:Ends = @()
function Get-ServiceEnds { param([long]$Since) return $script:Ends }
function New-HealthJournal { return @{ window_from = [string]$script:Now; window = "300"; phase = "installed"; target = "1.2.4"; from = "1.2.3" } }
function Set-Agent {
    param([int]$ProcessId, [int]$Ticks = 0, [int]$Idle = 0, [int]$Interval = 10, [string]$Version = "1.2.4")

    $script:Progress = @{ Pid = $ProcessId; Version = $Version; Ticks = $Ticks; Idle = $Idle; Interval = $Interval }
    if (-not $script:Starts.ContainsKey("$ProcessId")) { $script:Starts["$ProcessId"] = $script:Now }
}
function Invoke-Health {
    param([switch]$Local, [switch]$CountCrashes)

    $since = $script:Now
    return Wait-AgentHealth -Journal (New-HealthJournal) -Want "1.2.4" -Since $since -Local:$Local -CountCrashes:$CountCrashes
}
function Reset-Health {
    $script:Progress = $null
    $script:Acked = $null
    $script:Starts = @{}
    $script:Ends = @()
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
# Value: protects=a good release an operator restarts three times while it is judged (#517), and the rollback of one whose processes report, then end; fails_when=processes are counted instead of ends, or a reported end is dropped by the filters of the unreported ones, or left out of a resumed run; why_new=the count moved from processes to ends; seam=the clock, the records and the SCM's events are scripted; no_claim=when the SCM writes its events (the real service below)
Check "health: three operator's restarts, each process having reported, are no crash loop" {
    Reset-Health
    Set-Agent 10 -Ticks 1
    $script:OnSleep = {
        if ($script:Progress.Pid -lt 13) {
            Set-Agent ($script:Progress.Pid + 1) -Ticks 1
        } else {
            Set-Agent 13 -Ticks 2
            $script:Acked = @{ Pid = 13; Version = "1.2.4"; ok = 1; network = 0; answer = 0 }
        }
    }
    Assert-Equal (Invoke-Health -CountCrashes) "healthy" "verdict"
}
Check "health: three processes that report, then end, are a crash loop, in a resumed run too" {
    foreach ($fresh in $true, $false) {
        Reset-Health
        Set-Agent 10 -Ticks 1
        $script:OnSleep = {
            $script:Ends += $script:Now - 2
            Set-Agent ($script:Progress.Pid + 1) -Ticks 1
        }
        $start = $script:Now
        Assert-Equal (Invoke-Health -CountCrashes:$fresh) "crash_loop" "verdict (fresh: $fresh)"
        Assert-Equal ($script:Now - $start) (3 * $HealthPoll) "seconds waited"
    }
}
Check "health: which ends count" {
    Reset-Health
    $script:Ends = @(1000, 1300, 1600)
    Assert-Equal (Get-ServiceCrashCount 900) 1 "unreported ends further apart than the gap"
    Assert-Equal (Get-ServiceCrashCount 900 -LastSeen @(1597, 998, 1296)) 3 "reported ends, however far apart"
    Assert-Equal (Get-ServiceCrashCount 900 -LastSeen @(998) -ReportedOnly) 1 "a resumed run, one reported"
    Assert-Equal (Get-ServiceCrashCount 900 -ReportedOnly) 0 "a resumed run, none reported"
    Assert-Equal (Get-ServiceCrashCount 900 -LastSeen @(1010, 1584) -ReportedOnly) 0 "a process seen after the end, one last seen long before it"
    $script:Ends = @(1000, 1011)
    Assert-Equal (Get-ServiceCrashCount 900 -LastSeen @(998) -ReportedOnly) 1 "one process ends once"
    Assert-Equal (Get-ServiceCrashCount 900 -LastSeen @(990, 998) -ReportedOnly) 1 "a process stopped by an operator, then one that ended"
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
# Value: protects=a good release whose machine is suspended or restored while it is judged (its agent starts again then), and the rollback of one that never reports whatever the clock does; fails_when=the time nobody ran is counted in the window, given back without end, or not written to the journal a later run resumes; why_new=the window was the clock's alone; seam=the clock and the records are scripted; no_claim=what a real suspend does to the agent
Check "health: time nobody ran is given back to the window, three times at most" {
    Reset-Health
    Initialize-StateDirectory
    $journal = New-HealthJournal
    $from = $script:Now
    $script:Jumped = $false
    $script:OnSleep = {
        if (-not $script:Jumped) {
            $script:Jumped = $true
            $script:Now += 420
            Set-Agent 11 -Ticks 1
        } elseif ($script:Now -ge $script:Starts["11"] + 60) {
            Set-Agent 11 -Ticks 2
            $script:Acked = @{ Pid = 11; Version = "1.2.4"; ok = 1; network = 0; answer = 0 }
        }
    }
    Assert-Equal (Wait-AgentHealth -Journal $journal -Want "1.2.4" -Since $from) "healthy" "verdict"
    Assert-Equal $journal["window_from"] ([string]($from + 420)) "start of the window"
    Assert-Equal (Get-Journal)["window_from"] $journal["window_from"] "start of the window, in the journal"
    Clear-Journal

    foreach ($local in $true, $false) {
        Reset-Health
        $script:OnSleep = { $script:Now += 95 }
        $start = $script:Now
        Assert-Equal (Invoke-Health -Local:$local) "timeout" "verdict (local: $local)"
        # Looks 100 s apart, 95 s given back three times: the window ends at 585.
        Assert-Equal ($script:Now - $start) 600 "seconds waited (local: $local)"
    }
    Clear-Journal

    Reset-Health
    $script:OnSleep = { $script:Now += 55 }
    $start = $script:Now
    Assert-Equal (Invoke-Health) "timeout" "verdict"
    Assert-Equal ($script:Now - $start) 300 "seconds waited, slow looks"
}
# Value: protects=the rollback of a release that never reports, on time whatever the clock does, and the whole hour given back to a machine really suspended; fails_when=a clock set back, or forward then corrected, leaves the window's end a day away (the silent release stays), in a rollback's wait too, or a real suspension loses its time; why_new=the end followed the clock forward and never came back; seam=the clock and the records are scripted; no_claim=how Windows corrects a clock
Check "health: a clock set back never leaves more than one window to wait" {
    Initialize-StateDirectory
    foreach ($local in $false, $true) {
        foreach ($case in @(
                @{ What = "forward a day, then corrected"; Forward = 86400; Back = 86400; Waited = 350 },
                @{ What = "set back a day"; Forward = 0; Back = 86400; Waited = 350 },
                @{ What = "suspended for an hour"; Forward = 3600; Back = 0; Waited = 300 })) {
            Reset-Health
            $script:Sleeps = 0
            $script:OnSleep = {
                $script:Sleeps++
                if ($script:Sleeps -eq 5) { $script:Now += $case.Forward }
                if ($script:Sleeps -eq 10) { $script:Now -= $case.Back }
            }
            Assert-Equal (Invoke-Health -Local:$local) "timeout" "verdict ($($case.What), local: $local)"
            Assert-Equal ($script:Sleeps * $HealthPoll) $case.Waited "seconds waited ($($case.What), local: $local)"
        }
    }
    Clear-Journal
}
# Value: protects=the same, for a window whose start was written while the clock was ahead: at the install, or by a run that ended before the correction; fails_when=the start a run reads or wrote ahead of the clock is taken as it is; why_new=both writes of the start read the clock; seam=the service, the clock and the records are scripted; no_claim=how Windows corrects a clock
Check "health: a window opened while the clock was ahead ends on time" {
    Initialize-StateDirectory
    function Get-InstalledAgent { return @{ Version = "1.2.4" } }
    function Get-AgentServiceSid { return "S-1-5-21-1-2-3-1001" }
    function Wait-AgentService { return $true }
    function Invoke-Rollback { param($Journal, $Reason) $script:Reason = $Reason }
    foreach ($case in @(
            @{ What = "corrected after the install"; Phase = "installing"; Back = 86400; From = 0; Waited = 305 },
            @{ What = "corrected between two runs"; Phase = "installed"; Back = 0; From = 86400; Waited = 300 })) {
        Reset-Health
        $journal = New-HealthJournal
        $journal["phase"] = $case.Phase
        $journal["account"] = "S-1-5-21-1-2-3-1001"
        $journal["started"] = [string]$script:Now
        $journal["window_from"] = [string]($script:Now + $case.From)
        $script:Reason = ""
        $script:Sleeps = 0
        $script:OnSleep = {
            $script:Sleeps++
            if ($script:Sleeps -eq 1) { $script:Now -= $case.Back }
        }
        Confirm-InstalledRelease $journal
        Assert-Equal $script:Reason "health_timeout" "reason of the rollback ($($case.What))"
        Assert-Equal ($script:Sleeps * $HealthPoll) $case.Waited "seconds waited ($($case.What))"
        Assert-Equal (Get-Journal)["window_from"] $journal["window_from"] "start of the window, in the journal ($($case.What))"
    }
    Clear-Journal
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
Check "health: a service that ends three times before any report is a crash loop, at once" {
    Reset-Health
    $script:OnSleep = { $script:Ends += $script:Now }
    $start = $script:Now
    Assert-Equal (Invoke-Health -CountCrashes) "crash_loop" "verdict"
    Assert-Equal ($script:Now - $start) (3 * $HealthPoll) "seconds waited"
}
Check "health: two ends, then an agent that works, is healthy" {
    Reset-Health
    $script:Ends = @(($script:Now + 1), ($script:Now + 2))
    $script:OnSleep = {
        Set-Agent 10 -Ticks 2
        $script:Acked = @{ Pid = 10; Version = "1.2.4"; ok = 1; network = 0; answer = 0 }
    }
    Assert-Equal (Invoke-Health -CountCrashes) "healthy" "verdict"
}
Check "health: a slow start is waited for" {
    Reset-Health
    $script:SlowUntil = $script:Now + 200
    $script:OnSleep = {
        if ($script:Now -ge $script:SlowUntil) {
            Set-Agent 10 -Ticks 2
            $script:Acked = @{ Pid = 10; Version = "1.2.4"; ok = 1; network = 0; answer = 0 }
        }
    }
    Assert-Equal (Invoke-Health -CountCrashes) "healthy" "verdict"
}
Check "health: a resumed transaction does not count the ends of processes that never reported" {
    Reset-Health
    $script:Ends = @(1..9 | ForEach-Object { $script:Now + $_ })
    Assert-Equal (Invoke-Health) "timeout" "verdict"
}
Check "health: a rollback's wait counts no end" {
    Reset-Health
    Set-Agent 10
    $script:OnSleep = {
        $script:Ends += $script:Now - 2
        Set-Agent ($script:Progress.Pid + 1)
    }
    Assert-Equal (Invoke-Health -Local) "timeout" "verdict"
}
# Value: protects=a service that is stopping read by what comes next: stopped by its operator, running again after a restart, or ended by itself; and a stop that never ends counting as one, after $StopWait seconds; fails_when=a stop under way reads as an agent that runs (the install would start it again), an unanswered look after it too, or is waited for without end; why_new=a stop under way read as not stopped, then one whose next look went unanswered; seam=Win32_Service scripted, the clock too; no_claim=the word Windows gives that state (the real service below)
Check "a service that is stopping is waited for, two minutes at most" {
    $script:OnSleep = {}
    function Get-CimInstance {
        $state = $script:States[[Math]::Min($script:Look, $script:States.Count - 1)]
        $script:Look++
        if ($state -eq "unreadable") { throw "no answer" }
        return [pscustomobject]@{ State = $state; ExitCode = $script:ExitCode; StartMode = $script:StartMode }
    }
    foreach ($case in @(
            @{ States = @("Stopped"); ExitCode = 1067; Stopped = $false; Waited = 0 },
            @{ States = @("Stopped"); ExitCode = 1067; StartMode = "Disabled"; Stopped = $true; Waited = 0 },
            @{ States = @("Running"); ExitCode = 0; StartMode = "Disabled"; Stopped = $false; Waited = 0 },
            @{ States = @("Stop Pending", "Stop Pending", "Stopped"); ExitCode = 0; Stopped = $true; Waited = 4 },
            @{ States = @("Stop Pending", "Start Pending"); ExitCode = 0; Stopped = $false; Waited = 2 },
            @{ States = @("Stop Pending", "Running"); ExitCode = 0; Stopped = $false; Waited = 2 },
            @{ States = @("Stop Pending", "Stopped"); ExitCode = 1067; Stopped = $false; Waited = 2 },
            @{ States = @("Stop Pending", "unreadable"); ExitCode = 0; Stopped = $true; Waited = 2 },
            @{ States = @("unreadable"); ExitCode = 0; Stopped = $false; Waited = 0 },
            @{ States = @("Stop Pending"); ExitCode = 0; Stopped = $true; Waited = 120 },
            @{ States = @("Running"); ExitCode = 0; Stopped = $false; Waited = 0 })) {
        $script:States = $case.States
        $script:ExitCode = $case.ExitCode
        $script:StartMode = if ($case.StartMode) { $case.StartMode } else { "Auto" }
        $script:Look = 0
        $start = $script:Now
        $label = "{0}, exit code {1}, {2}" -f ($case.States -join " then "), $case.ExitCode, $script:StartMode
        Assert-Equal (Test-AgentStoppedByHand) $case.Stopped "read as stopped: $label"
        Assert-Equal ($script:Now - $start) $case.Waited "seconds waited: $label"
    }
}
# Value: protects=a release that starts while its machine is suspended: the wait for its service keeps what was left of it; fails_when=the wait ends on the clock (a good release would be rolled back as service_account and held); why_new=the wait read the clock; seam=the service and the clock scripted, a sleep that lasts an hour; no_claim=a machine really suspended
Check "the wait for the service counts its looks, not the clock" {
    function Test-ServiceRunsAsAgentAccount { return $true }
    function Get-Date { return [datetime]::new(2026, 1, 1).AddSeconds($script:Now - 1800000000) }
    function Get-Service {
        $script:Look++
        return [pscustomobject]@{ Status = $(if ($script:Look -ge $script:RunsAt) { "Running" } else { "StartPending" }) }
    }
    $script:Look = 0
    $script:RunsAt = 4
    $script:OnSleep = { if ($script:Look -eq 2) { $script:Now += 3600 } }
    Assert-True (Wait-AgentService -Seconds 20) "a service that started after the suspension was given up"
    $script:Look = 0
    $script:RunsAt = 1000
    $script:OnSleep = {}
    $start = $script:Now
    Assert-True (-not (Wait-AgentService -Seconds 20)) "a service that never runs read as running"
    Assert-Equal ($script:Now - $start) 20 "seconds waited for a service that never runs"
}
foreach ($name in $realHealth.Keys) { Set-Item -Path ("function:" + $name) -Value $realHealth[$name] }
Remove-Item -Path function:Start-Sleep

# --- The count of a service's unexpected ends, on a real service. ------------

# Value: protects=Get-ServiceCrashCount reading what the Service Control Manager logs when a service's process ends by itself, by the service's display name, and nothing for an operator's stop, start or restart; fails_when=the event ids, the provider, the name's place in the event or the time filter is wrong (a release that dies before its first tick would wait for the whole health window), or a stop counts; why_new=the count is new and the checks above script it; seam=a throwaway service that ends itself while a file exists; no_claim=WinSW's own ends (the updater E2E's release that dies at its start)
Check "the Service Control Manager's record of a service that ends by itself" {
    $ServiceName = "fnupd-crash-test"
    $dir = Join-Path $env:SystemRoot ("Temp\fnupd-crash-" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $dir | Out-Null
    $exe = Join-Path $dir "service.exe"
    $flag = Join-Path $dir "crash"
    Add-Type -OutputType ConsoleApplication -OutputAssembly $exe -ReferencedAssemblies "System.ServiceProcess" -TypeDefinition @'
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.ServiceProcess;
using System.Threading;
public class CrashService : ServiceBase {
    protected override void OnStart(string[] args) {
        string dir = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
        string flag = Path.Combine(dir, "crash");
        if (File.Exists(flag)) { File.AppendAllText(Path.Combine(dir, "starts"), "x"); }
        Thread thread = new Thread(delegate() {
            Thread.Sleep(500);
            if (File.Exists(flag)) { Process.GetCurrentProcess().Kill(); }
        });
        thread.IsBackground = true;
        thread.Start();
    }
    protected override void OnStop() {
        string dir = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
        if (File.Exists(Path.Combine(dir, "slow"))) { Thread.Sleep(10000); }
    }
    public static void Main() { ServiceBase.Run(new CrashService()); }
}
'@
    try {
        New-Service -Name $ServiceName -DisplayName "Fnupd Crash Test Service" -BinaryPathName "`"$exe`"" -StartupType Manual | Out-Null
        & sc.exe failure $ServiceName reset= 3600 actions= restart/1000/restart/1000/restart/1000 | Out-Null
        Assert-True (Test-AgentStoppedByHand) "a service nothing has started yet was not read as stopped"
        $since = Get-Epoch
        Start-Service -Name $ServiceName
        Restart-Service -Name $ServiceName
        Restart-Service -Name $ServiceName
        Assert-True (-not (Test-AgentStoppedByHand)) "a running service read as stopped"
        Stop-Service -Name $ServiceName
        Start-Sleep -Seconds 2
        Assert-Equal (Get-ServiceCrashCount $since) 0 "an operator's restarts and stop"
        Assert-True (Test-AgentStoppedByHand) "an operator's stop was not read"
        # A stop under way: waited for, and a stop when it still is then.
        $slow = Join-Path $dir "slow"
        [System.IO.File]::WriteAllText($slow, "")
        Start-Service -Name $ServiceName
        & sc.exe stop $ServiceName | Out-Null
        $StopWait = 0
        Assert-True (Test-AgentStoppedByHand) "a stop still under way after the wait was not read"
        Assert-Equal (Get-CimInstance Win32_Service -Filter "Name = '$ServiceName'").State "Stop Pending" "the state of a service that is stopping"
        $StopWait = 120
        Assert-True (Test-AgentStoppedByHand) "a stop that ends during the wait was not read"
        Assert-Equal (Get-CimInstance Win32_Service -Filter "Name = '$ServiceName'").State "Stopped" "the state after the wait"
        Remove-Item -LiteralPath $slow -Force
        [System.IO.File]::WriteAllText($flag, "")
        $since = Get-Epoch
        Start-Service -Name $ServiceName
        for ($i = 0; $i -lt 60 -and (Get-ServiceCrashCount $since) -lt 3; $i++) { Start-Sleep -Seconds 1 }
        # The wait for the service gives up on it at once.
        function Test-ServiceRunsAsAgentAccount { return $true }
        function Get-Service { return [pscustomobject]@{ Status = "StartPending"; DisplayName = "Fnupd Crash Test Service" } }
        $waited = [System.Diagnostics.Stopwatch]::StartNew()
        Assert-True (-not (Wait-AgentService -Seconds 60 -CrashesSince $since)) "a service that ends at every start read as running"
        Assert-True ($waited.Elapsed.TotalSeconds -lt 30) "the wait for the service did not stop at its third end"
        Remove-Item -Path function:Get-Service
        Assert-True ((Get-ServiceCrashCount $since) -ge 3) ("ends counted after {0} s: {1}" -f $i, (Get-ServiceCrashCount $since))
        # Each end counts once.
        $starts = (Get-Item -LiteralPath (Join-Path $dir "starts")).Length
        $counted = Get-ServiceCrashCount $since
        Write-Host ("  {0} ends counted, {1} processes started" -f $counted, $starts)
        Assert-True ($counted -le $starts + 1) "an end was counted twice"
        $CrashGapMax = 0
        Assert-Equal (Get-ServiceCrashCount $since) 1 "ends further apart than the gap"
        $first = @(Get-ServiceEnds $since)[0]
        Assert-Equal (Get-ServiceCrashCount $since -LastSeen @($first) -ReportedOnly) 1 "the end of the one process that reported"
        $CrashGapMax = 120
        # No restart any more: it stays ended, by itself.
        & sc.exe failure $ServiceName reset= 0 actions= '""' | Out-Null
        # A restart already due (1 s) may still come: stopped 4 looks in a row.
        $still = 0
        for ($i = 0; $i -lt 30 -and $still -lt 4; $i++) {
            Start-Sleep -Seconds 1
            $ended = Get-CimInstance Win32_Service -Filter "Name = '$ServiceName'"
            $still = if ($ended.State -eq "Stopped") { $still + 1 } else { 0 }
        }
        Write-Host ("  ended by itself: {0}, exit code {1}" -f $ended.State, $ended.ExitCode)
        Assert-Equal $ended.State "Stopped" "the state of a service that ended by itself"
        Assert-Equal $ended.ExitCode 1067 "the exit code of a service that ended by itself"
        Assert-True (-not (Test-AgentStoppedByHand)) "a service that ended by itself read as an operator's stop"
        & sc.exe config $ServiceName start= disabled | Out-Null
        Assert-True (Test-AgentStoppedByHand) "a service disabled after it ended by itself was not read as stopped"
        Remove-Item -LiteralPath $flag -Force
        Start-Sleep -Seconds 3
        Assert-Equal (Get-ServiceCrashCount ((Get-Epoch) + 60)) 0 "ends before the time asked for"
        $ServiceName = "fnupd-no-such-service"
        Assert-True (-not (Test-AgentStoppedByHand)) "a service that does not exist read as stopped"
        Assert-Equal (Get-ServiceCrashCount $since) 0 "a service that does not exist"
    } finally {
        Stop-Service -Name "fnupd-crash-test" -Force -ErrorAction SilentlyContinue
        & sc.exe delete "fnupd-crash-test" | Out-Null
        Start-Sleep -Seconds 1
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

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
# A minimal MSI database: a Property table with what the updater reads, and
# a File table of those sizes when $FileSizes names some.
function New-TestMsi {
    param([string]$Path, [hashtable]$Properties, [hashtable]$FileSizes)

    $installer = New-Object -ComObject WindowsInstaller.Installer
    $database = Invoke-Com $installer "OpenDatabase" @([string]$Path, 3)
    try {
        $statements = @("CREATE TABLE ``Property`` (``Property`` CHAR(72) NOT NULL, ``Value`` LONGCHAR NOT NULL PRIMARY KEY ``Property``)")
        foreach ($name in $Properties.Keys) {
            $statements += ("INSERT INTO ``Property`` (``Property``, ``Value``) VALUES ('{0}', '{1}')" -f $name, $Properties[$name])
        }
        if ($FileSizes) {
            $statements += "CREATE TABLE ``File`` (``File`` CHAR(72) NOT NULL, ``FileSize`` LONG NOT NULL PRIMARY KEY ``File``)"
            foreach ($name in $FileSizes.Keys) {
                $statements += ("INSERT INTO ``File`` (``File``, ``FileSize``) VALUES ('{0}', {1})" -f $name, [long]$FileSizes[$name])
            }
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
        [string]$CopyMsiFrom, [scriptblock]$BeforeSigning, [hashtable]$FileSizes,
        # Its MIN_VERSION ("": a release from before it, which lists none),
        # what is served in its place, or nothing though the manifest lists it.
        [string]$MinVersion, [string]$ServedMinVersion, [switch]$MinVersionNotServed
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
        New-TestMsi $msi $properties $FileSizes
    }
    if ($BeforeSigning) { & $BeforeSigning $msi }
    $versionFile = Join-Path $dir "VERSION"
    [System.IO.File]::WriteAllText($versionFile, "$SignedVersion`n", [System.Text.Encoding]::ASCII)
    $lines = @(("{0}  {1}" -f (Get-Sha256 $msi), $MsiName))
    if (-not $NoVersionListed) { $lines += ("{0}  VERSION" -f (Get-Sha256 $versionFile)) }
    $minVersionFile = Join-Path $dir "MIN_VERSION"
    if ($MinVersion) {
        [System.IO.File]::WriteAllText($minVersionFile, "$MinVersion`n", [System.Text.Encoding]::ASCII)
        $lines += ("{0}  MIN_VERSION" -f (Get-Sha256 $minVersionFile))
    }
    $sums = Join-Path $dir "SHA256SUMS"
    [System.IO.File]::WriteAllText($sums, (($lines -join "`n") + "`n"), [System.Text.Encoding]::ASCII)
    Invoke-OpenSsl dgst -sha256 -sign $SignWith -out (Join-Path $dir "SHA256SUMS.sig") $sums
    if ($ServedVersion) { [System.IO.File]::WriteAllText($versionFile, "$ServedVersion`n", [System.Text.Encoding]::ASCII) }
    if ($ServedMinVersion) { [System.IO.File]::WriteAllText($minVersionFile, "$ServedMinVersion`n", [System.Text.Encoding]::ASCII) }
    if ($MinVersionNotServed) { Remove-Item -LiteralPath $minVersionFile -Force }
    return $dir
}

Check "the real Get-Download refuses a plain http URL" {
    $refusal = $null
    try { Get-Download -Url "http://mirror-one.test/x" -Path (Join-Path $root "x") -Cap 10 } catch { $refusal = $_.Exception.Message }
    Assert-True ($refusal -match "not an https URL") "an http URL was fetched: $refusal"
}
# Value: protects=the daily read's time limit holding for each of its downloads; fails_when=Get-Download starts a request once the limit has passed; why_new=new limit; seam=none (refused before any connection); no_claim=a server that answers slowly
Check "the real Get-Download starts nothing past the daily read's time limit" {
    $script:DownloadsEnd = (Get-Date).AddSeconds(-1)
    $refusal = $null
    try { Get-Download -Url "https://mirror-one.test/x" -Path (Join-Path $root "x") -Cap 10 } catch { $refusal = $_.Exception.Message } finally { $script:DownloadsEnd = $null }
    Assert-True ($refusal -match "no time left") "a request was made: $refusal"
}
$script:Downloads = New-Object System.Collections.ArrayList
# The local mirrors' Get-Download: the file's length stands for the
# response's Content-Length, checked by the updater's own Assert-DownloadRoom
# before anything is written.
function Get-Download {
    param([string]$Url, [string]$Path, [long]$Cap, [int]$TimeoutSeconds = 600, [hashtable]$After)

    [void]$script:Downloads.Add($Url)
    if (-not $Url.StartsWith("https://")) { throw "not an https URL: $Url" }
    $source = Join-Path $MirrorRoot ($Url.Substring(8) -replace '/', '\')
    if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw "404: $Url" }
    $length = (Get-Item -LiteralPath $source).Length
    if ($length -gt $Cap) { throw ("{0} is larger than {1} bytes" -f $Url, $Cap) }
    Assert-DownloadRoom -Path $Path -Length $length -Cap $Cap -After $After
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
$script:RealPreflight = ${function:Invoke-Preflight}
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
    Assert-True ($script:Installed.Version -ne $Version) "msiexec was given the release installed"
    Assert-True (Test-Path -LiteralPath $MsiPath -PathType Leaf) "msiexec was given no MSI"
    Assert-Equal $script:Recoveries 1 "recovery tasks while msiexec runs"
    Assert-Equal (Get-MsiProperty -MsiPath $MsiPath -Name "ProductVersion") $Version "the MSI msiexec was given"
    Assert-True (-not (Test-Path -LiteralPath $InstallerOpenFile)) "msiexec /i ran over an operation still open"
    $code = if ($script:InstallCodes.ContainsKey($Version)) { $script:InstallCodes[$Version] } else { 0 }
    $script:Whole = $code -in @(0, 3010) -or -not $script:BrokenOnFailure
    if ($code -eq 0 -or $code -eq 3010) { $script:Installed = @{ ProductCode = (Get-TestCode $Version); Version = $Version } }
    elseif ($script:RemovedOnFailure) { $script:Installed = $null }
    if ($code -ne 0 -and $script:OpenOnFailure) { Open-Operation $script:OpenOnFailure }
    return $code
}
# An operation Windows Installer was stopped in the middle of; $Undoing: what
# its undoing does to the machine.
$script:Undoing = {}
$script:UndoCode = 0
$script:OpenOnFailure = $null
function Open-Operation {
    param([scriptblock]$Undoing)

    [System.IO.File]::WriteAllText($InstallerOpenFile, "")
    $script:Undoing = $Undoing
}
function Invoke-UndoingInstall {
    param([string]$MsiPath)

    [void]$script:Installs.Add("undo")
    Assert-Equal (Get-MsiProperty -MsiPath $MsiPath -Name "ProductVersion") "1.2.3" "the MSI msiexec /a was given"
    # The updater's own script can go with what is undone.
    Assert-Equal $script:Recoveries 1 "recovery tasks while what was cut is undone"
    # It fails before it undoes anything, or after.
    if ($script:UndoCode -in 1603, 1618) { return $script:UndoCode }
    Remove-Item -LiteralPath $InstallerOpenFile
    & $script:Undoing
    return $script:UndoCode
}
function Invoke-AgentRemoval {
    param([string]$MsiPath, [string]$Version)

    [void]$script:Installs.Add("x$Version")
    Assert-True (-not (Test-Path -LiteralPath $InstallerOpenFile)) "msiexec /x ran over an operation still open"
    Assert-Equal (Get-MsiProperty -MsiPath $MsiPath -Name "ProductVersion") $Version "the MSI msiexec was given"
    $script:Installed = $null
    return 0
}
# Whether a new release's service runs; the one of the release a rollback
# restores does.
$script:ServiceRuns = $true
$script:ServiceWaitSince = 0
function Wait-AgentService {
    param([int]$Seconds, [long]$CrashesSince = 0)

    if ($CrashesSince) { $script:ServiceWaitSince = $CrashesSince }
    return $script:ServiceRuns -or $script:Installed.Version -eq "1.2.3"
}
$script:ServiceCrashes = 0
function Get-ServiceCrashCount { param([long]$Since) return $script:ServiceCrashes }
$script:CountedCrashes = @{}
function Wait-AgentHealth {
    param([hashtable]$Journal, [string]$Want, [long]$Since, [switch]$Local, [switch]$CountCrashes)

    $script:CountedCrashes["$Want$(if ($Local) { ' local' })"] = [bool]$CountCrashes
    if ($Local) { return "healthy" }
    if ($script:Verdicts.ContainsKey($Want)) { return $script:Verdicts[$Want] }
    return "healthy"
}
# The recovery task: there (1) or not (0).
$script:Recoveries = 0
$script:RealRegisterRecovery = ${function:Register-RecoveryTask}
$script:RealUnregisterRecovery = ${function:Unregister-RecoveryTask}
function Register-RecoveryTask { param([string]$From) $script:Recoveries = 1; Write-StateText $RecoveryScriptName "copy" }
function Unregister-RecoveryTask { $script:Recoveries = 0; Remove-StateFile $RecoveryScriptName }
$script:RealTestRecovery = ${function:Test-RecoveryTask}
function Test-RecoveryTask { return $script:Recoveries -gt 0 }
# The rights on the runner's own directory are not the ones checked here.
$script:RealUnsafeRecovery = ${function:Get-UnsafeRecoveryPath}
function Get-UnsafeRecoveryPath { param([string]$From) return $null }
$script:Up = 86400
function Get-SecondsUp { return $script:Up }
# The recovery task's run, once; whether it acted.
function Invoke-Recovery {
    $script:Ran = $false
    Invoke-RecoveryRun
    Remove-EndedRecovery
    return $script:Ran
}
# Whether the release listed as installed is all there.
$script:Whole = $true
$script:RealWhole = ${function:Test-AgentWhole}
function Test-AgentWhole { return $script:Whole }
function Get-BootId { return $script:Boot }
function Test-InstallInProgress { return $false }
# The volumes: the real ones, or, while $script:FakeVolumes lists some
# (@{ Prefix; Name; Free }, longest prefix first), the first whose prefix
# starts the path.
$script:FakeVolumes = $null
$script:RealVolumeRoom = ${function:Get-VolumeRoom}
function Get-VolumeRoom {
    param([string]$Path)

    if (-not $script:FakeVolumes) { return & $script:RealVolumeRoom $Path }
    $full = [System.IO.Path]::GetFullPath($Path).TrimEnd('\') + '\'
    foreach ($volume in $script:FakeVolumes) {
        if ($full.StartsWith($volume.Prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
            if ($null -eq $volume.Free) { throw "the free space cannot be read" }
            return @{ Volume = $volume.Name; Free = [long]$volume.Free }
        }
    }
    throw "no fake volume holds $Path"
}
# The four volumes a transaction writes on, each with $Free bytes free
# unless named in $Low (bytes free there); -Shared puts them on one volume.
function Set-FakeVolumes {
    param([hashtable]$Low = @{}, [long]$Free = 10GB, [switch]$Shared)

    $volumes = @(
        @{ Prefix = $WorkRoot; Name = "work" },
        @{ Prefix = $StateDir; Name = "state" },
        @{ Prefix = $MsiInstallDir; Name = "install" },
        @{ Prefix = $InstallerCacheDir; Name = "system" }
    )
    $script:FakeVolumes = @($volumes | Sort-Object { $_.Prefix.Length } -Descending | ForEach-Object {
        $name = if ($Shared) { "shared" } else { $_.Name }
        $bytes = if ($Low.ContainsKey($_.Name)) { $Low[$_.Name] } else { $Free }
        @{ Prefix = $_.Prefix.TrimEnd('\') + '\'; Name = $name; Free = $bytes }
    })
}

$script:StoppedByHand = $false
$script:StopLook = {}
function Test-AgentStoppedByHand { & $script:StopLook; return $script:StoppedByHand }

function Reset-Machine {
    param([string]$Installed = "1.2.3")

    Close-StateDirectory
    Remove-Item -LiteralPath $StateDir -Recurse -Force -ErrorAction SilentlyContinue
    Initialize-StateDirectory
    Remove-Item -LiteralPath (Join-Path $AgentConfigDir "update_request") -Force -ErrorAction SilentlyContinue
    $script:Installed = @{ ProductCode = (Get-TestCode $Installed); Version = $Installed }
    $script:Installs.Clear()
    $script:Preflights.Clear()
    $script:Downloads.Clear()
    $script:InstallCodes = @{}
    $script:RemovedOnFailure = $false
    $script:OpenOnFailure = $null
    $script:UndoCode = 0
    Remove-Item -LiteralPath $InstallerOpenFile -Force -ErrorAction SilentlyContinue
    $script:Verdicts = @{}
    $script:PreflightFailure = $null
    $script:PreflightHook = $null
    $script:TokenPresent = $true
    $script:Boot = "boot-1"
    $script:FakeVolumes = $null
    $script:ServiceRuns = $true
    $script:StoppedByHand = $false
    $script:StopLook = {}
    $script:ServiceCrashes = 0
    $script:CountedCrashes = @{}
    $script:Recoveries = 0
    $script:Ran = $false
    $script:Whole = $true
    $script:BrokenOnFailure = $false
    $script:Up = 86400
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
Check "a service the operator stopped is left alone until it runs again" {
    Reset-Machine
    $script:StoppedByHand = $true
    Request-Version "1.2.4"
    Request-Version "1.2.4"
    Assert-Equal $script:Installs.Count 0 "installs while the service is stopped"
    Assert-Equal @(Select-String -LiteralPath (Join-Path $StateDir "updater.log") -SimpleMatch "1.2.4 waits until it runs again").Count 1 "times it is said"
    Assert-True ($null -eq (Get-Last)["version"]) "an outcome recorded for an update that only waits"
    $script:StoppedByHand = $false
    Request-Version "1.2.4"
    Assert-Equal ($script:Installs -join ",") "1.2.4" "installs once it runs again"
    Assert-Last "1.2.4" "installed" ""
    # An administrator who asks for it here gets it.
    Reset-Machine
    $script:StoppedByHand = $true
    Invoke-UpdaterRun -Now $true -NowVersion "1.2.4"
    Assert-Equal ($script:Installs -join ",") "1.2.4" "-UpdateNow on a stopped service"
    # Stopped a second time before the same version could be installed.
    Reset-Machine
    foreach ($stopped in $true, $false, $true) {
        $script:StoppedByHand = $stopped
        Request-Version "1.9.9"
    }
    Assert-Equal @(Select-String -LiteralPath (Join-Path $StateDir "updater.log") -SimpleMatch "1.9.9 waits until it runs again").Count 2 "times two stops are said"
}
Check "an update withdrawn, replaced or left without its agent during the pre-flight installs nothing" {
    foreach ($case in @(
            { Remove-Item -LiteralPath (Join-Path $AgentConfigDir "update_request") -Force },
            { Write-AgentTestFile "update_request" "version=1.2.5`n" | Out-Null },
            { $script:StoppedByHand = $true },
            { Set-UpdaterEnabled $false },
            # While a service that is stopping is waited for.
            { $script:StopLook = { Remove-Item -LiteralPath (Join-Path $AgentConfigDir "update_request") -Force } })) {
        Reset-Machine
        $script:PreflightHook = $case
        Request-Version "1.2.4"
        Assert-Equal $script:Installs.Count 0 "installs after: $case"
        Assert-Last "1.2.4" "failed" "interrupted"
        Assert-True ($null -eq (Get-Journal)) "a journal is open after: $case"
        Assert-True (-not (Get-KeptMsis).ContainsKey("1.2.4")) "its MSI is kept after: $case"
        $script:PreflightHook = $null
        $script:StoppedByHand = $false
        $script:StopLook = {}
        Set-UpdaterEnabled $true
        Request-Version "1.2.4"
        Assert-Equal ($script:Installs -join ",") "1.2.4" "installs without a wait after: $case"
    }
    # An administrator's own update has no request.
    Reset-Machine
    $script:PreflightHook = { $script:StoppedByHand = $true; Set-UpdaterEnabled $false }
    Invoke-UpdaterRun -Now $true -NowVersion "1.2.4"
    Assert-Equal ($script:Installs -join ",") "1.2.4" "-UpdateNow"
}
# Value: protects=a release whose machine is suspended while its service starts: it gets its whole health window after that wait; fails_when=the window counts from before the wait (over before the first look: a sound release rolled back and held), or a run that resumes an open window opens it again (a journal that never ends); why_new=the window opened before the wait for the service; seam=the clock, the service and the health scripted; no_claim=a machine really suspended
Check "the health window opens once the agent's service runs" {
    Reset-Machine
    function Get-Epoch { return $script:Now }
    function Wait-AgentService {
        param([int]$Seconds, [long]$CrashesSince = 0)

        $script:Now += 3600
        return $true
    }
    function Wait-AgentHealth {
        param([hashtable]$Journal, [string]$Want, [long]$Since, [switch]$Local, [switch]$CountCrashes)

        $script:Windows = @($Journal["window_from"], (Get-Journal)["window_from"])
        return "healthy"
    }
    Request-Version "1.2.4"
    Assert-Last "1.2.4" "installed" ""
    Assert-Equal ($script:Windows -join " ") ("{0} {0}" -f $script:Now) "start of the window, and in the journal"

    # A run that resumes a window already open leaves its start alone.
    $opened = [string]($script:Now - 100)
    Save-Journal @{ phase = "installed"; target = "1.2.4"; from = "1.2.3"; from_code = (Get-TestCode "1.2.3"); started = $opened; window_from = $opened; window = "300"; account = $script:AgentSid; account_name = "fivenines-agent" }
    Invoke-UpdaterRun -Now $false -NowVersion ""
    Assert-Equal ($script:Windows -join " ") ("{0} {0}" -f $opened) "start of a window already open"
}
# Value: protects=a sound release whose machine restarts during its health window: the window is opened again, whole, on that boot and on no other look; fails_when=the time of the restart counts (the release is rolled back and held before its agent started), the window is opened again on the same boot (a release that never reports is judged late at each run), or a boot that cannot be read opens it again; why_new=the updater only opened it at the install; seam=clock, boot, service, health
Check "a restart of the machine opens the health window again" {
    Reset-Machine
    function Get-Epoch { return $script:Now }
    function Get-BootId { if ($script:Boot -eq "unread") { throw "unread" }; return $script:Boot }
    $script:Looks = New-Object System.Collections.ArrayList
    function Wait-AgentHealth {
        param([hashtable]$Journal, [string]$Want, [long]$Since, [switch]$Local, [switch]$CountCrashes)

        [void]$script:Looks.Add(("{0} {1} {2}" -f ($script:Now - [long]$Journal["window_from"]), ($script:Now - [long](Get-Journal)["window_from"]), (Get-Journal)["window_boot"]))
        # The run ends here, as when the machine goes down.
        throw "cut"
    }
    try { Request-Version "1.2.4" } catch { Assert-Equal $_.Exception.Message "cut" "the end of the run" }
    foreach ($run in @("boot-1", "boot-2", "boot-2", "unread", "boot-3")) {
        $script:Now += 1000
        $script:Boot = $run
        try { Invoke-UpdaterRun -Now $false -NowVersion "" } catch { Assert-Equal $_.Exception.Message "cut" "the end of the run" }
    }
    Assert-Equal ($script:Looks -join ",") "0 0 boot-1,1000 1000 boot-1,0 0 boot-2,1000 1000 boot-2,2000 2000 boot-2,0 0 boot-3" "seconds since the window opened, there and in the journal, and its boot"
    Assert-Equal ($script:Installs -join ",") "1.2.4" "installs"
}
# Value: protects=a sound release on a machine that restarts more than three times while it is judged: from the fourth restart on, its agent still gets the time to report; fails_when=the window that ran out while the machine was off is judged at the first look (the release is rolled back and held), or a restart leaves so much that a release that never reports is not judged on a machine that stays up; why_new=the fourth restart left what remained, often nothing; seam=clock, boot, service, health
Check "three restarts at most open the health window again" {
    Reset-Machine
    function Get-Epoch { return $script:Now }
    function Get-BootId { return $script:Boot }
    $script:Looks = New-Object System.Collections.ArrayList
    function Wait-AgentHealth {
        param([hashtable]$Journal, [string]$Want, [long]$Since, [switch]$Local, [switch]$CountCrashes)

        [void]$script:Looks.Add([string]($script:Now - [long]$Journal["window_from"]))
        # The run ends here, as when the machine goes down.
        throw "cut"
    }
    try { Request-Version "1.2.4" } catch { Assert-Equal $_.Exception.Message "cut" "the end of the run" }
    foreach ($run in 2..6) {
        $script:Now += 1000
        $script:Boot = "boot-$run"
        try { Invoke-UpdaterRun -Now $false -NowVersion "" } catch { Assert-Equal $_.Exception.Message "cut" "the end of the run" }
    }
    # The window is 300 seconds: from the fourth restart on, 200 are left.
    Assert-Equal ($script:Looks -join ",") "0,0,0,0,100,100" "seconds since the window opened, at each boot"
    $script:Looks.Clear()
    # On the same boot nothing is given back, and what was left stays left.
    foreach ($run in "boot-6", "boot-7") {
        $script:Now += 50
        $script:Boot = $run
        try { Invoke-UpdaterRun -Now $false -NowVersion "" } catch { Assert-Equal $_.Exception.Message "cut" "the end of the run" }
    }
    Assert-Equal ($script:Looks -join ",") "150,100" "seconds since the window opened, on the same boot, then on another"
    # An hour, the longest window: two thirds may not hold two long intervals.
    $script:Looks.Clear()
    $journal = Get-Journal
    $journal["window"] = "3600"
    Save-Journal $journal
    $script:Now += 5000
    $script:Boot = "boot-8"
    try { Invoke-UpdaterRun -Now $false -NowVersion "" } catch { Assert-Equal $_.Exception.Message "cut" "the end of the run" }
    Assert-Equal ($script:Looks -join ",") "0" "seconds since an hour's window opened"
    Assert-Equal ($script:Installs -join ",") "1.2.4" "installs"
}
# Value: protects=the end of a transaction on a machine that restarts again and again, sooner than the time each restart gives back: a release that never reports is rolled back; fails_when=every restart gives time again, so that no later release is ever installed there; why_new=the restarts were counted up to three; seam=clock, boot, service, health
Check "a machine that never stays up judges the release in the end" {
    Reset-Machine
    function Get-Epoch { return $script:Now }
    function Get-BootId { return $script:Boot }
    $script:Looks = New-Object System.Collections.ArrayList
    function Wait-AgentHealth {
        param([hashtable]$Journal, [string]$Want, [long]$Since, [switch]$Local, [switch]$CountCrashes)

        if ($Local) { return "healthy" }
        # The machine stays up for 100 seconds, and the agent says nothing.
        $over = $script:Now + 100 - [long]$Journal["window_from"]
        [void]$script:Looks.Add([string]$over)
        if ($over -ge [long]$Journal["window"]) { return "timeout" }
        throw "cut"
    }
    try { Request-Version "1.2.4" } catch { Assert-Equal $_.Exception.Message "cut" "the end of the run" }
    foreach ($run in 2..20) {
        if (-not (Get-Journal)) { break }
        $script:Now += 120
        $script:Boot = "boot-$run"
        try { Invoke-UpdaterRun -Now $false -NowVersion "" } catch { Assert-Equal $_.Exception.Message "cut" "the end of the run" }
    }
    # The window is 300 seconds. Three restarts open it whole, five leave 200.
    Assert-Equal ($script:Looks -join ",") "100,100,100,100,200,200,200,200,200,320" "seconds of the window over at the end of each boot"
    Assert-Equal ($script:Installs -join ",") "1.2.4,1.2.3<" "installs"
    Assert-Last "1.2.4" "rolled_back" "health_timeout"
}
# Value: protects=a host where an earlier removal left its line in Apps & Features, when an update removes the agent and then fails: the earlier release is put back; fails_when=the line left alone reads as another release somebody installed, and the rollback closes with no agent; why_new=two such lines stopped every update; seam=the registry's lines, Windows Installer's answer, msiexec scripted; no_claim=the real registry, which "a product Windows Installer does not know" reads
Check "what a removal left does not stop a rollback" {
    Reset-Machine
    $left = Get-TestCode "1.2.2"
    function Get-ItemProperty {
        param($Path, $LiteralPath, $Name, $ErrorAction)

        if ("$Path" -notlike "*\Uninstall\*") { return Microsoft.PowerShell.Management\Get-ItemProperty @PSBoundParameters }
        $lines = @([pscustomobject]@{ PSChildName = $left; DisplayName = "Fivenines Monitoring Agent"; DisplayVersion = "1.2.2" })
        if ($script:Installed) { $lines += [pscustomobject]@{ PSChildName = $script:Installed.ProductCode; DisplayName = "Fivenines Monitoring Agent"; DisplayVersion = $script:Installed.Version } }
        return $lines
    }
    function Test-ProductInstalled { param([string]$ProductCode) return $ProductCode -ne $left }
    function Get-InstalledAgent { return & $script:RealInstalledAgent }
    $script:InstallCodes["1.2.4"] = 1603
    $script:RemovedOnFailure = $true
    Request-Version "1.2.4"
    Assert-Equal ($script:Installs -join ",") "1.2.4,1.2.3<" "installs"
    Assert-Equal (Get-InstalledAgent).Version "1.2.3" "installed after the rollback"
    Assert-True ($null -eq (Get-Journal)) "the journal is still open"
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
    # The rollback stays the last record, its time included, for the agent to
    # report, and nothing is logged again at every run (#512).
    $record = Get-Last
    $record["at"] = "1700000000"
    Write-StateText "last" (ConvertTo-KeyValue $record @("version", "from", "result", "reason", "at"))
    Request-Version "1.2.5" "n1"
    Assert-Equal $script:Installs.Count 2 "retried on the same nonce"
    Assert-Last "1.2.5" "rolled_back" "api_error"
    Assert-Equal (Get-Last)["at"] "1700000000" "the time of the rollback"
    Assert-Equal @(Select-String -LiteralPath (Join-Path $StateDir "updater.log") -SimpleMatch "failed here before").Count 0 "refusals logged over a rollback on record"
    # A last record about another version, or none: the refusal is written.
    Set-LastOutcome "1.2.9" "1.2.3" "rolled_back" "api_error"
    Request-Version "1.2.5" "n1"
    Assert-Last "1.2.5" "refused" "failed_before"
    Remove-Item -LiteralPath (Join-Path $StateDir "last") -Force
    Request-Version "1.2.5" "n1"
    Assert-Last "1.2.5" "refused" "failed_before"
    # Nor a later attempt's download, which reads as one tried again.
    Set-LastOutcome "1.2.5" "1.2.3" "failed" "download"
    Request-Version "1.2.5" "n1"
    Assert-Last "1.2.5" "refused" "failed_before"
    Assert-Equal $script:Installs.Count 2 "installs after the refusals"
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
    # The wait after a second failure is over.
    $journal = Get-Journal
    Assert-Equal $journal["rollback_failures"] "2" "failures counted"
    $journal["rollback_after"] = [string](Get-Epoch)
    Save-Journal $journal
    $script:InstallCodes.Remove("1.2.3")
    Request-Version "1.2.5" "n1"
    Assert-Equal ($script:Installs -join ",") "1.2.5,1.2.3<,1.2.3<,1.2.3<" "installs once the rollback works"
    Assert-True ($null -eq (Get-Journal)) "the journal is still open"
    Assert-Equal $script:Installed.Version "1.2.3" "installed after the rollback"
    Assert-Equal (Get-FailedSet)["1.2.5"] "n1" "failed set"
}
# Value: protects=a host whose earlier package fails to install again: an installation every 5 minutes, for ever, becomes one an hour, and each of them is still tried; fails_when=the wait does not grow, passes an hour, counts a busy Windows Installer, holds an administrator's run, or survives a clock set back; why_new=the check above fails twice only; seam=the clock, msiexec's exit codes; no_claim=why a real msiexec fails
Check "a rollback whose msiexec keeps failing is tried less and less often" {
    Reset-Machine
    function Get-Epoch { return $script:Now }
    $script:Verdicts["1.2.5"] = "answer"
    $script:InstallCodes["1.2.3"] = 1603
    Request-Version "1.2.5" "n1"
    $began = $script:Now
    $tries = @()
    foreach ($run in 1..60) {
        $script:Now += 300
        $before = $script:Installs.Count
        Invoke-UpdaterRun -Now $false -NowVersion ""
        if ($script:Installs.Count -gt $before) { $tries += ($script:Now - $began) / 60 }
    }
    Assert-Equal ($tries -join ",") "5,15,35,75,135,195,255" "minutes at which the rollback was tried again"
    Assert-Equal (Get-Journal)["phase"] "rolling_back" "journal phase"
    # The clock set back a day: no wait of a day.
    $script:Now -= 86400
    $before = $script:Installs.Count
    Invoke-UpdaterRun -Now $false -NowVersion ""
    Assert-Equal $script:Installs.Count ($before + 1) "installs once the clock was set back"
    # An administrator's run does not wait, and a busy Windows Installer is no failure.
    $script:InstallCodes["1.2.3"] = 1618
    Invoke-UpdaterRun -Now $true -NowVersion "1.2.6"
    Invoke-UpdaterRun -Now $true -NowVersion "1.2.6"
    Assert-Equal $script:Installs.Count ($before + 3) "installs of an administrator's runs"
    Assert-Equal (Get-Journal)["rollback_failures"] "9" "failures counted"
    $script:InstallCodes.Remove("1.2.3")
    Invoke-UpdaterRun -Now $true -NowVersion "1.2.3"
    Assert-True ($null -eq (Get-Journal)) "the journal is still open"
    Assert-Equal $script:Installed.Version "1.2.3" "installed after the rollback"
}
# Value: protects=a host whose restored agent does not start at once after a rollback: the next runs start it again, three in all; fails_when=the rollback is closed at the first start that fails, or is never closed (no update would start any more); why_new=the service always ran after a rollback; seam=the service scripted; no_claim=why a real service does not start
Check "a restored service that does not start is started again by the next runs" {
    foreach ($case in @(
            @{ Starts = "nyy"; Looks = 2; Open = 1 },
            @{ Starts = "nnnnn"; Looks = 3; Open = 2 })) {
        Reset-Machine
        $script:Verdicts["1.2.5"] = "answer"
        $script:Looks = 0
        function Wait-AgentService {
            param([int]$Seconds, [long]$CrashesSince = 0)

            if ($script:Installed.Version -ne "1.2.3") { return $true }
            return $case.Starts[$script:Looks++] -eq "y"
        }
        Request-Version "1.2.5" "n1"
        for ($run = 1; $run -le 4; $run++) {
            Assert-Equal ($null -ne (Get-Journal)) ($run -le $case.Open) "the journal is open after run $run ($($case.Starts))"
            if ($run -le $case.Open) { Assert-True (-not (Get-FailedSet).ContainsKey("1.2.5")) "closed in the failed set only" }
            Request-Version "1.2.5" "n1"
        }
        Assert-Equal $script:Looks $case.Looks "starts ($($case.Starts))"
        Assert-Equal ($script:Installs -join ",") "1.2.5,1.2.3<" "installs ($($case.Starts))"
        Assert-Last "1.2.5" "rolled_back" "api_error"
        Assert-Equal (Get-FailedSet)["1.2.5"] "n1" "failed set ($($case.Starts))"
    }
}
# Value: protects=a restored service that did not start, right after an administrator ended the wait of a rollback whose msiexec had failed: the next run starts it again; fails_when=that run still waits for the next install; why_new=the two waits never met in one play; seam=the service and msiexec scripted; no_claim=why a real service does not start
Check "the wait between two installs of a rollback does not delay a start" {
    Reset-Machine
    $script:Verdicts["1.2.5"] = "answer"
    $script:InstallCodes["1.2.3"] = 1603
    $script:Starts = 0
    function Wait-AgentService {
        param([int]$Seconds, [long]$CrashesSince = 0)

        return $script:Installed.Version -ne "1.2.3" -or ++$script:Starts -gt 1
    }
    Request-Version "1.2.5" "n1"
    # The second failure is the first one with a wait.
    Invoke-UpdaterRun -Now $false -NowVersion ""
    Assert-True ([long](Get-Journal)["rollback_after"] -gt (Get-Epoch)) "no wait before the next install"
    $script:InstallCodes.Remove("1.2.3")
    Invoke-UpdaterRun -Now $true -NowVersion "1.2.3"
    Assert-Equal "$($script:Installed.Version)|$($script:Starts)" "1.2.3|1" "installed, starts after the administrator's run"
    Invoke-UpdaterRun -Now $false -NowVersion ""
    Assert-Equal $script:Starts 2 "starts after the next run"
    Assert-True ($null -eq (Get-Journal)) "the journal is still open"
}
# Value: protects=the release an administrator installs again while a rollback waits for the restored service: it stays; fails_when=the next run takes it for a rollback still to do; why_new=the rollback was closed at the first start; seam=the service and msiexec scripted; no_claim=an install by hand, scripted as the installed version
Check "a release installed by hand after a rollback is not undone" {
    Reset-Machine
    $script:Verdicts["1.2.5"] = "answer"
    function Wait-AgentService {
        param([int]$Seconds, [long]$CrashesSince = 0)

        return $script:Installed.Version -ne "1.2.3"
    }
    Request-Version "1.2.5" "n1"
    Assert-Equal "$($script:Installed.Version)|$((Get-Journal)["rollback_starts"])" "1.2.3|1" "installed, starts after the rollback"
    $script:Installed = @{ ProductCode = (Get-TestCode "1.2.5"); Version = "1.2.5" }
    Invoke-UpdaterRun -Now $false -NowVersion ""
    Assert-Equal $script:Installed.Version "1.2.5" "installed after the next run"
    Assert-Equal ($script:Installs -join ",") "1.2.5,1.2.3<" "installs"
    Assert-True ($null -eq (Get-Journal)) "the journal is still open"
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
# The hour after the last honoured nonce, passed.
function Skip-RetryHour {
    $seen = Get-StateValues "retry_seen"
    Write-StateText "retry_seen" ("nonce={0}`nat={1}`n" -f $seen["nonce"], ([long]$seen["at"] - $RetryInterval))
}
# Value: protects=the "Retry" of the host's page after any failed attempt: a nonce not honoured yet does not wait for the backoff, once an hour at most, and acts once; fails_when=a wait swallows the nonce, ten clicks make ten tries, the same nonce acts again (after a reboot too), or the count that lengthens the waits starts again; why_new=only a version marked failed was retried on a nonce; seam=a version no mirror serves, the hour taken off the record; no_claim=what the server's button writes
Check "a new retry nonce does not wait for the backoff, at most once an hour" {
    Reset-Machine
    Request-Version "1.9.9"
    Assert-Equal (Get-Backoffs)["1.9.9"].Count 0 "the count after one failure"
    $fetches = $script:Downloads.Count
    Request-Version "1.9.9" "n1"
    Assert-True ($script:Downloads.Count -gt $fetches) "the nonce waited"
    Assert-Last "1.9.9" "failed" "download"
    Assert-Equal (Get-StateValues "retry_seen")["nonce"] "n1" "the nonce honoured"
    $backoff = (Get-Backoffs)["1.9.9"]
    Assert-Equal $backoff.Count 1 "the count after the retry"
    Assert-True ($backoff.Until -ge (Get-Epoch) + 600 - 5) "the wait after the retry is not the longer one"
    # Ten clicks within the hour.
    $fetches = $script:Downloads.Count
    foreach ($i in 1..10) { Request-Version "1.9.9" "n$i" }
    Assert-Equal $script:Downloads.Count $fetches "fetched again within the hour"
    # The hour passed, its wait not yet: the same nonce is done, a reboot
    # between them or not, and a new one is not.
    Skip-RetryHour
    $other = (Get-Epoch) + 7777
    Save-Backoffs @{ "1.9.9" = @{ Until = (Get-Epoch) + 9999; Count = 6 }; "1.9.8" = @{ Until = $other; Count = 2 } }
    Request-Version "1.9.9" "n1"
    $script:Boot = "boot-2"
    Request-Version "1.9.9" "n1"
    Request-Version "1.9.9"
    Assert-Equal $script:Downloads.Count $fetches "the same nonce acted twice, or none acted"
    Request-Version "1.9.9" "n11"
    Assert-True ($script:Downloads.Count -gt $fetches) "a new nonce waited"
    Assert-Equal (Get-Backoffs)["1.9.9"].Count 7 "the count after another retry"
    Assert-Equal (Get-Backoffs)["1.9.8"].Until $other "another version's wait"
    # An earlier updater noted the hour alone: it still counts.
    foreach ($age in 0, $RetryInterval) {
        Reset-Machine
        Set-Backoff "1.9.9" 9999 1
        Write-StateText "retry_seen" ("at={0}`n" -f ((Get-Epoch) - $age))
        $fetches = $script:Downloads.Count
        Request-Version "1.9.9" "n1"
        Assert-Equal ($script:Downloads.Count -gt $fetches) ($age -gt 0) "tried $age seconds after an earlier updater's retry"
    }
}
# Value: protects=one press of Retry never making two tries within the hour: the nonce of a try that ended no wait is noted, the hour not started, and so is one pressed during the pre-flight, which that try answers; fails_when=only a nonce that ended a wait is noted (the same one then ends the wait of its own try), or a note that cannot be written holds a try that needed none; why_new=the same nonce made a second try five minutes later; seam=as above; no_claim=none
Check "the retry nonce of a try that ended no wait acts once too" {
    Reset-Machine
    Request-Version "1.9.9" "n1"
    Assert-Last "1.9.9" "failed" "download"
    Assert-Equal (Get-StateValues "retry_seen")["nonce"] "n1" "the nonce noted"
    Assert-Equal (Get-StateValues "retry_seen")["at"] "" "the hour of a try that ended no wait"
    $fetches = $script:Downloads.Count
    Request-Version "1.9.9" "n1"
    Assert-Equal $script:Downloads.Count $fetches "the same nonce made a second try"
    Request-Version "1.9.9" "n2"
    Assert-True ($script:Downloads.Count -gt $fetches) "a new nonce waited"
    # Pressed during the pre-flight: the release that then fails was tried
    # for it.
    Reset-Machine
    $script:Verdicts["1.2.5"] = "answer"
    $script:PreflightHook = { Write-AgentTestFile "update_request" "version=1.2.5`nretry=n2`n" | Out-Null }
    Request-Version "1.2.5" "n1"
    $script:PreflightHook = $null
    Assert-Last "1.2.5" "rolled_back" "api_error"
    Assert-Equal (Get-FailedSet)["1.2.5"] "n2" "the nonce the release failed with"
    Request-Version "1.2.5" "n2"
    Assert-Equal ($script:Installs -join ",") "1.2.5,1.2.3<" "installs on a nonce pressed during the pre-flight"
    # Not noted: a try that waited for nothing goes on.
    Reset-Machine
    New-Item -ItemType Directory -Path (Join-Path $StateDir ".retry_seen.tmp") | Out-Null
    Request-Version "1.2.4" "n1"
    Assert-Equal ($script:Installs -join ",") "1.2.4" "installs when the nonce cannot be noted"
}
# Value: protects=a Retry on a version marked failed that also waits: not swallowed by the wait, and its nonce not burnt by one it does not pass; fails_when=retry_seen is written and the run then returns on the backoff; why_new=both rules on one version; seam=as above; no_claim=none
Check "a retry nonce on a failed version that also waits" {
    Reset-Machine
    Add-Failed "1.9.9" "n1"
    Set-Backoff "1.9.9" 9999 4
    $fetches = $script:Downloads.Count
    Request-Version "1.9.9" "n1"
    Assert-Last "1.9.9" "refused" "failed_before"
    Assert-Equal $script:Downloads.Count $fetches "retried on the nonce it failed with"
    Request-Version "1.9.9" "n2"
    Assert-True ($script:Downloads.Count -gt $fetches) "the nonce waited"
    Assert-Equal (Get-Backoffs)["1.9.9"].Count 5 "the count after the retry"
    $fetches = $script:Downloads.Count
    Skip-RetryHour
    $seen = Read-StateText "retry_seen"
    Request-Version "1.9.9" "n2"
    Assert-Equal $script:Downloads.Count $fetches "the same nonce did not wait"
    Assert-Equal (Read-StateText "retry_seen") $seen "the hour starts again on a nonce that waits"
}
# Value: protects=what a Retry never does: install a release withdrawn, replaced or below the oldest accepted version, or run when it needs its nonce noted and cannot; and what it does on a release that works; fails_when=a nonce passes one of those checks, or a wait stays after the commit; why_new=the new way past the backoff; seam=msiexec and health scripted; no_claim=none
Check "a retry nonce installs only the version still asked for" {
    foreach ($case in @(
            { Remove-Item -LiteralPath (Join-Path $AgentConfigDir "update_request") -Force },
            { Write-AgentTestFile "update_request" "version=1.2.5`n" | Out-Null })) {
        Reset-Machine
        Set-Backoff "1.2.4" 9999 3
        $script:PreflightHook = $case
        Request-Version "1.2.4" "n1"
        Assert-Equal $script:Installs.Count 0 "installs after: $case"
        Assert-Last "1.2.4" "failed" "interrupted"
        Assert-Equal (Get-Backoffs)["1.2.4"].Count 3 "the count an earlier failure left, after: $case"
    }
    Reset-Machine
    Set-MinVersion "1.2.5"
    Set-Backoff "1.2.4" 9999 3
    Request-Version "1.2.4" "n1"
    Assert-Last "1.2.4" "refused" "below_min_version"
    Assert-Equal $script:Installs.Count 0 "installs below the oldest accepted version"
    # A directory where the record is prepared: nothing can be noted.
    Reset-Machine
    Set-Backoff "1.2.4" 9999 3
    $blocked = Join-Path $StateDir ".retry_seen.tmp"
    New-Item -ItemType Directory -Path $blocked | Out-Null
    $stopped = $false
    try { Request-Version "1.2.4" "n1" } catch { $stopped = $true }
    Assert-True $stopped "a nonce that cannot be noted was honoured"
    Assert-Equal $script:Installs.Count 0 "installs on a nonce that cannot be noted"
    Remove-Item -LiteralPath $blocked -Force
    Request-Version "1.2.4"
    Assert-Equal $script:Installs.Count 0 "installs during the wait"
    Request-Version "1.2.4" "n1"
    Assert-Equal ($script:Installs -join ",") "1.2.4" "installs"
    Assert-Last "1.2.4" "installed" ""
    Assert-True (-not (Get-Backoffs).ContainsKey("1.2.4")) "the wait of a committed release"
}
# --- Room on the disk (the volumes scripted, then a real disk image). --------

$script:TestMsiBytes = [long](@("1.2.3", "1.2.4") | ForEach-Object {
    (Get-Item -LiteralPath (Join-Path $MirrorRoot ("mirror-one.test\releases\v{0}\{1}" -f $_, $MsiName))).Length
} | Measure-Object -Maximum).Maximum
function Get-WorkFileCount { return @(Get-ChildItem -LiteralPath $WorkRoot -Recurse -File -Force -ErrorAction SilentlyContinue).Count }
function Assert-RefusedForRoom {
    param([string]$Version, [int]$WorkFiles, [string]$What)

    Assert-Last $Version "failed" "disk_space"
    Assert-Equal $script:Installs.Count 0 "msiexec ran ($What)"
    Assert-True ($null -eq (Get-Journal)) "a journal was opened ($What)"
    Assert-True (-not (Test-Path -LiteralPath (Get-KeptMsiPath $Version))) "the MSI of $Version is kept ($What)"
    Assert-True (-not (Get-FailedSet).ContainsKey($Version)) "$Version went into the failed set ($What)"
    Assert-Equal (Get-WorkFileCount) $WorkFiles "files left in the work directory ($What)"
    $backoff = (Get-Backoffs)[$Version]
    Assert-True ($backoff -and $backoff.Until -ge (Get-Epoch) + $DownloadBackoffMin - 5) "no download backoff ($What)"
}

# Value: protects=a transaction that would fill a volume (the work directory's download and image, the kept MSI, the agent's folder, Windows Installer's copy) is refused failed/disk_space before anything is written there, backed off from 5 min, never held against the release, and goes ahead with room; fails_when=a volume is not checked, the check comes after the download or the pre-flight, the refusal reads failed/error or enters the failed set, or the room check refuses a host with room; why_new=the Windows updater had no disk_space reason; seam=Get-VolumeRoom scripted; no_claim=the real free space (the disk image's checks below)
Check "too little room on any volume: refused before the download, nothing written" {
    foreach ($name in @("work", "state", "install", "system")) {
        Reset-Machine
        $files = Get-WorkFileCount
        Set-FakeVolumes -Low @{ $name = $DiskSpare + $script:TestMsiBytes - 1 }
        Request-Version "1.2.4"
        Assert-RefusedForRoom "1.2.4" $files $name
        Assert-Equal $script:Preflights.Count 0 "the pre-flight ran ($name)"
        Assert-Equal $script:Installed.Version "1.2.3" "installed ($name)"
        $fetches = $script:Downloads.Count
        Request-Version "1.2.4"
        Assert-Equal $script:Downloads.Count $fetches "fetched during the backoff ($name)"
    }
    # The room back: the next try (once backed off) installs.
    Save-Backoffs @{ "1.2.4" = @{ Until = (Get-Epoch) - 1; Count = 0 } }
    Set-FakeVolumes
    Request-Version "1.2.4"
    Assert-Last "1.2.4" "installed" ""
    Assert-Equal ($script:Installs -join ",") "1.2.4" "installs"
}
# Value: protects=what a transaction writes on one volume is added up (download, image, kept copy, install, Windows Installer's copy on one C:); fails_when=each need is checked alone, so a host where each fits but not all is let through to fill its disk; why_new=new check; seam=Get-VolumeRoom scripted; no_claim=the exact peak (the sum is a bound)
Check "the volumes a transaction shares are added up" {
    # One volume, files counted as the MSI's size before it is read: the
    # download, the image and the kept copy at the pre-flight's peak, the
    # kept copy, the installed files and Windows Installer's copy at the
    # install's (the download and the image are gone by then): 3 MSIs each,
    # never the two peaks added up (5 or 6).
    Reset-Machine
    $files = Get-WorkFileCount
    Set-FakeVolumes -Shared -Free ($DiskSpare + 3 * $script:TestMsiBytes - 1)
    Request-Version "1.2.4"
    Assert-RefusedForRoom "1.2.4" $files "one volume"
    Reset-Machine
    Set-FakeVolumes -Shared -Free ($DiskSpare + 3 * $script:TestMsiBytes)
    Request-Version "1.2.4"
    Assert-Last "1.2.4" "installed" ""
}
# Value: protects=the installed files' size, read from the MSI's File table once it is downloaded, is checked before msiexec /a stages them and before msiexec /i installs them; fails_when=only the MSI's size is checked, so a release whose files do not fit is staged or installed; why_new=new check; seam=Get-VolumeRoom scripted, a File table of declared sizes; no_claim=that the File table is the real image's size (cluster rounding is the spare's)
Check "the files' size from the MSI is checked before staging" {
    foreach ($m in @("mirror-one.test", "mirror-two.test")) { Publish-TestRelease $m "1.5.1" -FileSizes @{ a = 600MB; b = 400MB } | Out-Null }
    foreach ($name in @("work", "install")) {
        Reset-Machine
        $files = Get-WorkFileCount
        Set-FakeVolumes -Low @{ $name = $DiskSpare + 500MB }
        Request-Version "1.5.1"
        Assert-RefusedForRoom "1.5.1" $files $name
        Assert-Equal $script:Preflights.Count 0 "the pre-flight ran ($name)"
    }
    Reset-Machine
    Set-FakeVolumes -Low @{ work = $DiskSpare + 1001MB; install = $DiskSpare + 1001MB }
    Request-Version "1.5.1"
    Assert-Last "1.5.1" "installed" ""
}
# Value: protects=the room is read again after the pre-flight, before msiexec /i, and a refusal then drops the copy just kept; fails_when=a volume that filled during the pre-flight's minutes reaches msiexec, or the refused release's MSI stays on the full disk; why_new=new check; seam=Get-VolumeRoom scripted from the pre-flight; no_claim=none
Check "room gone during the pre-flight: refused before msiexec /i" {
    Reset-Machine
    $files = Get-WorkFileCount
    Set-FakeVolumes
    # Windows Installer's copy of the package (the test MSIs list no files).
    $script:PreflightHook = { Set-FakeVolumes -Low @{ system = $DiskSpare } }
    Request-Version "1.2.4"
    Assert-Equal $script:Preflights.Count 1 "pre-flights"
    Assert-RefusedForRoom "1.2.4" $files "after the pre-flight"
}
# Value: protects=a volume whose free space cannot be read is one without room (the Linux updater's rule); fails_when=an unreadable volume lets the transaction write there blind, or ends failed/error; why_new=new check; seam=Get-VolumeRoom scripted; no_claim=none
Check "a volume whose free space cannot be read has no room" {
    Reset-Machine
    $files = Get-WorkFileCount
    Set-FakeVolumes -Low @{ system = $null }
    Request-Version "1.2.4"
    Assert-RefusedForRoom "1.2.4" $files "unreadable"
    # The next refusal, once backed off, waits twice as long.
    Save-Backoffs @{ "1.2.4" = @{ Until = (Get-Epoch) - 1; Count = (Get-Backoffs)["1.2.4"].Count } }
    $before = Get-Epoch
    Request-Version "1.2.4"
    Assert-Last "1.2.4" "failed" "disk_space"
    Assert-True ((Get-Backoffs)["1.2.4"].Until -ge $before + 2 * $DownloadBackoffMin) "the backoff did not double"
}
# Value: protects=a download whose length the server does not send is counted at its cap; fails_when=an unknown length (-1) is counted as nothing, so a response without Content-Length fills the disk; why_new=new check; seam=Get-VolumeRoom scripted; no_claim=none
Check "a download of unknown length counts its cap" {
    Reset-Machine
    Set-FakeVolumes -Low @{ work = $DiskSpare + 1000 }
    $path = Join-Path $WorkRoot "unknown-length"
    Assert-DownloadRoom -Path $path -Length 999 -Cap 5000
    $failure = $null
    try { Assert-DownloadRoom -Path $path -Length -1 -Cap 5000 } catch { $failure = $_.Exception }
    Assert-True ($failure -and $failure.Data["UpdaterReason"] -eq "disk_space") "an unknown length was let through: $failure"
}
# Value: protects=msiexec /a (the pre-flight's staging) ending ERROR_DISK_FULL or ERROR_HANDLE_DISK_FULL is the host's disk, while its other failures stay msiexec; fails_when=112/39 read as msiexec (into the failed set) or 1603 as disk_space; why_new=new reason; seam=the real Invoke-Preflight with msiexec's exit scripted; no_claim=that msiexec /a exits 112 on a full disk
Check "msiexec /a ending with the disk full is disk_space" {
    foreach ($code in @(112, 39, 1603)) {
        function Invoke-Msiexec { param([string[]]$Arguments, [switch]$Quiet) return $code }
        $failure = $null
        try { & $script:RealPreflight -MsiPath (Join-Path $root "none.msi") -Version "1.2.4" -Account @{} -Scratch (Join-Path $root "preflight-a") } catch { $failure = $_.Exception }
        $expected = if ($code -eq 1603) { "msiexec" } else { "disk_space" }
        Assert-True ($failure -and $failure.Data["UpdaterReason"] -eq $expected) "msiexec /a exit $code read as $($failure.Data['UpdaterReason']): $failure"
    }
}
# Value: protects=the pre-flight run as SYSTEM on a host whose profile has no AppData\Roaming\Microsoft (msiexec /a then fails with 1603, Error 1805, #484); fails_when=the helper does not make the folder, makes it anywhere but inside the running account's own profile (a redirected roaming folder, a profile whose name only starts like it, the roaming folder itself when it is missing), replaces what stands at its name, follows a junction out of the profile, throws on a drive the session does not have, makes SysWOW64's copy from a 32-bit PowerShell, or throws when it cannot make it; why_new=new helper; seam=the helper's folder parameters pointed at scratch directories; no_claim=that Windows Installer needs only that folder, which smoke-msi's SYSTEM step shows
Check "the profile folder msiexec /a needs" {
    $base = Join-Path $root "appdata"
    $userProfile = Join-Path $base "profile"
    $roaming = Join-Path $userProfile "AppData\Roaming"
    $folder = Join-Path $roaming "Microsoft"
    New-Item -ItemType Directory -Path $roaming -Force | Out-Null

    $made = Initialize-MsiexecAppData -AppData $roaming -UserProfile $userProfile -Wow64 $false
    Assert-True (Test-Path -LiteralPath $folder -PathType Container) "the folder was not made"
    Assert-True ($made -and -not $made.Warning -and $made.Message -like "*$folder*") "made: $($made.Message)"
    Assert-True ($null -eq (Initialize-MsiexecAppData -AppData $roaming -UserProfile $userProfile -Wow64 $false)) "a folder already there was reported"

    Remove-Item -LiteralPath $folder -Force
    [System.IO.File]::WriteAllText($folder, "x")
    Assert-True ($null -eq (Initialize-MsiexecAppData -AppData $roaming -UserProfile $userProfile -Wow64 $false)) "a file at its name was reported"
    Assert-True (Test-Path -LiteralPath $folder -PathType Leaf) "a file at its name was replaced"
    Remove-Item -LiteralPath $folder -Force

    # Outside the profile: a redirected roaming folder, a sibling profile.
    $elsewhere = Join-Path $base "share\Roaming"
    New-Item -ItemType Directory -Path $elsewhere -Force | Out-Null
    Assert-True ($null -eq (Initialize-MsiexecAppData -AppData $elsewhere -UserProfile $userProfile -Wow64 $false)) "a redirected folder was reported"
    $sibling = Join-Path $base "profile2\AppData\Roaming"
    New-Item -ItemType Directory -Path $sibling -Force | Out-Null
    Assert-True ($null -eq (Initialize-MsiexecAppData -AppData $sibling -UserProfile $userProfile -Wow64 $false)) "a sibling profile was reported"
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $elsewhere "Microsoft")) -and -not (Test-Path -LiteralPath (Join-Path $sibling "Microsoft"))) "a folder was made outside the profile"

    # A drive this session does not have (a folder redirected to a mapped
    # drive the elevated session lacks): no exception, nothing made.
    $absent = [char[]](90..68) | Where-Object { -not (Test-Path -LiteralPath "$($_):\") } | Select-Object -First 1
    Assert-True ($null -ne $absent) "no free drive letter"
    Assert-True ($null -eq (Initialize-MsiexecAppData -AppData "$($absent):\Users\x\Roaming" -UserProfile $userProfile -Wow64 $false)) "a folder on an absent drive was reported"
    $said = Initialize-MsiexecAppData -AppData "$($absent):\Users\x\AppData\Roaming" -UserProfile "$($absent):\Users\x" -Wow64 $false
    Assert-True ($said -and $said.Warning) "a profile on an absent drive: $($said.Message)"

    # The roaming folder itself missing: nothing made, the folder named.
    $missing = Join-Path $userProfile "AppData\Gone"
    $said = Initialize-MsiexecAppData -AppData $missing -UserProfile $userProfile -Wow64 $false
    Assert-True ($said -and $said.Warning -and $said.Message -like "*$missing\Microsoft*") "missing roaming folder: $($said.Message)"
    Assert-True (-not (Test-Path -LiteralPath $missing)) "the missing roaming folder was made"
    $said = Initialize-MsiexecAppData -AppData "" -UserProfile $userProfile -Wow64 $false
    Assert-True ($said -and $said.Warning) "an unknown roaming folder was not said"

    # Through a junction (at Roaming, then at AppData): nothing made where
    # it points.
    $outside = Join-Path $base "outside"
    New-Item -ItemType Directory -Path $outside -Force | Out-Null
    foreach ($linked in @("AppData\Roaming", "AppData")) {
        $linkProfile = Join-Path $base ("linked-" + $linked.Replace('\', '-'))
        $link = Join-Path $linkProfile $linked
        New-Item -ItemType Directory -Path (Split-Path -Parent $link) -Force | Out-Null
        if ($linked -eq "AppData") { New-Item -ItemType Directory -Path (Join-Path $outside "Roaming") -Force | Out-Null }
        New-Item -ItemType Junction -Path $link -Value $outside | Out-Null
        try {
            $said = Initialize-MsiexecAppData -AppData (Join-Path $linkProfile "AppData\Roaming") -UserProfile $linkProfile -Wow64 $false
        } finally {
            [System.IO.Directory]::Delete($link)
        }
        Assert-True ($said -and $said.Warning -and $said.Message -like "*is a link*") "a junction at ${linked}: $($said.Message)"
        Assert-True (-not (Test-Path -LiteralPath (Join-Path $outside "Microsoft")) -and -not (Test-Path -LiteralPath (Join-Path $outside "Roaming\Microsoft"))) "a folder was made through a junction at $linked"
    }

    # A folder it may not make: a warning naming it, never an exception.
    $acl = Get-Acl -LiteralPath $roaming
    $deny = New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier($script:AgentSid)), "CreateDirectories", "Deny")
    $acl.AddAccessRule($deny)
    Set-Acl -LiteralPath $roaming -AclObject $acl
    try {
        $said = Initialize-MsiexecAppData -AppData $roaming -UserProfile $userProfile -Wow64 $false
    } finally {
        $acl = Get-Acl -LiteralPath $roaming
        [void]$acl.RemoveAccessRule($deny)
        Set-Acl -LiteralPath $roaming -AclObject $acl
    }
    Assert-True ($said -and $said.Warning -and $said.Message -like "could not create $folder *") "refused: $($said.Message)"
    Assert-True (-not (Test-Path -LiteralPath $folder)) "the refused folder is there"

    # A 32-bit PowerShell reaches System32's profile through Sysnative.
    $win = Join-Path $base "win"
    $sysProfile = Join-Path $win "System32\config\systemprofile"
    $native = Join-Path $win "Sysnative\config\systemprofile\AppData\Roaming"
    New-Item -ItemType Directory -Path $native -Force | Out-Null
    $made = Initialize-MsiexecAppData -AppData (Join-Path $sysProfile "AppData\Roaming") -UserProfile $sysProfile -SystemRoot $win -Wow64 $true
    Assert-True (Test-Path -LiteralPath (Join-Path $native "Microsoft") -PathType Container) "WOW64: Sysnative's folder was not made"
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $win "System32"))) "WOW64: the redirected path was written"
    Assert-True ($made -and $made.Message -like "*$sysProfile\AppData\Roaming\Microsoft*") "WOW64: $($made.Message)"
    # A profile outside System32 keeps its own path.
    Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue
    $made = Initialize-MsiexecAppData -AppData $roaming -UserProfile $userProfile -SystemRoot $win -Wow64 $true
    Assert-True (Test-Path -LiteralPath $folder -PathType Container) "WOW64: a profile outside System32 did not get its folder"
}
# Value: protects=the updater's pre-flight making the profile folder before its msiexec /a; fails_when=the call goes, or comes after msiexec; why_new=new call; seam=the helper and msiexec scripted; no_claim=none
Check "the pre-flight makes the profile folder before msiexec /a" {
    $script:AppDataMade = $false
    function Initialize-MsiexecAppData { $script:AppDataMade = $true; return @{ Warning = $true; Message = "could not create X" } }
    function Invoke-Msiexec { param([string[]]$Arguments, [switch]$Quiet) if (-not $script:AppDataMade) { throw "msiexec ran first" } return 1603 }
    $failure = $null
    try { & $script:RealPreflight -MsiPath (Join-Path $root "none.msi") -Version "1.2.4" -Account @{} -Scratch (Join-Path $root "preflight-b") } catch { $failure = $_.Exception }
    Assert-True ($failure -and $failure.Data["UpdaterReason"] -eq "msiexec") "a folder it could not make changed the outcome: $failure"
}
# Value: protects=a switch back to a release whose MSI is already kept asks no room for a second copy of it; fails_when=the kept path counts the copy again, so a host with a full state volume can never go back; why_new=new check; seam=Get-VolumeRoom scripted; no_claim=none
Check "a switch back to a kept MSI needs no room for another copy" {
    Reset-Machine
    Request-Version "1.2.4"
    Request-Version "1.2.6"
    Set-FakeVolumes -Low @{ state = $DiskSpare }
    Request-Version "1.2.4"
    Assert-Last "1.2.4" "installed" ""
    Assert-Equal ($script:Installs -join ",") "1.2.4,1.2.6,1.2.4<" "installs"
}
# Value: protects=msiexec /i ending ERROR_DISK_FULL (112) or ERROR_HANDLE_DISK_FULL (39) with the earlier release in place is the host's disk, not the release's (1603 stays msiexec: its cause is only in the localized log); fails_when=it enters the failed set as msiexec, or the kept copy stays on the full disk; why_new=new reason; seam=msiexec's exit scripted; no_claim=that msiexec exits 112 on a full disk
Check "msiexec /i ending with the disk full, the earlier release in place" {
    foreach ($code in @(112, 39)) {
        Reset-Machine
        $script:InstallCodes["1.2.4"] = $code
        Request-Version "1.2.4" "n1"
        Assert-Last "1.2.4" "failed" "disk_space"
        Assert-True (-not (Get-FailedSet).ContainsKey("1.2.4")) "held against the release ($code)"
        Assert-True (-not (Test-Path -LiteralPath (Get-KeptMsiPath "1.2.4"))) "the copy is kept ($code)"
        Assert-True ((Get-Backoffs)["1.2.4"].Until -ge (Get-Epoch) + $DownloadBackoffMin - 5) "no backoff ($code)"
        Assert-Equal $script:Installed.Version "1.2.3" "installed ($code)"
        Assert-True ($null -eq (Get-Journal)) "the journal is still open ($code)"
    }
}
# Value: protects=msiexec /i finding the disk full after the earlier release was removed is rolled back and still the host's, never held against the release; fails_when=the rollback's reason is msiexec, so a release that never ran enters the failed set until a new retry nonce; why_new=new reason; seam=msiexec's exit scripted, the earlier release gone with it; no_claim=that Windows Installer leaves the product removed on a full disk
Check "msiexec /i ending with the disk full, the earlier release removed" {
    foreach ($code in @(112, 39)) {
        Reset-Machine
        $script:InstallCodes["1.2.4"] = $code
        $script:RemovedOnFailure = $true
        Request-Version "1.2.4" "n1"
        Assert-Equal ($script:Installs -join ",") "1.2.4,1.2.3<" "installs ($code)"
        Assert-Last "1.2.4" "failed" "disk_space"
        Assert-True (-not (Get-FailedSet).ContainsKey("1.2.4")) "held against the release ($code)"
        Assert-True (-not (Test-Path -LiteralPath (Get-KeptMsiPath "1.2.4"))) "the copy is kept ($code)"
        Assert-True ((Get-Backoffs)["1.2.4"].Until -ge (Get-Epoch) + $DownloadBackoffMin - 5) "no backoff ($code)"
        Assert-Equal $script:Installed.Version "1.2.3" "installed ($code)"
        Assert-True ($null -eq (Get-Journal)) "the journal is still open ($code)"
    }
    # Any other failure there is still the release's.
    Reset-Machine
    $script:InstallCodes["1.2.4"] = 1603
    $script:RemovedOnFailure = $true
    Request-Version "1.2.4" "n1"
    Assert-Last "1.2.4" "rolled_back" "msiexec"
    Assert-True ((Get-FailedSet).ContainsKey("1.2.4")) "1603 is not held against the release"
}
# Value: protects=a disk_space rollback that cannot complete (another release installed meanwhile, or no kept MSI to go back to) still never holds the release that never ran against it, and the target's copy goes before the rollback needs room; fails_when=those paths Add-Failed the target, so it waits for a new retry nonce after the host has room again; why_new=new reason; seam=Invoke-Rollback driven with a journal; no_claim=none
Check "a disk_space rollback that cannot finish is not held against the release" {
    foreach ($case in @("another", "no_kept")) {
        Reset-Machine
        $staged = Join-Path $root "rollback-1.2.4.msi"
        [System.IO.File]::WriteAllText($staged, "staged")
        Add-KeptMsi -Version "1.2.4" -Source $staged -Sha (Get-Sha256 $staged) -Code (Get-TestCode "1.2.4") -Signed $false -Committed $false
        $journal = @{ phase = "installing"; target = "1.2.4"; from = "1.2.3"; from_code = (Get-TestCode "1.2.3"); started = [string](Get-Epoch); window = "300"; account = $script:AgentSid; account_name = "fivenines-agent"; nonce = "n1" }
        Save-Journal $journal
        if ($case -eq "another") { $script:Installed = @{ ProductCode = (Get-TestCode "1.2.5"); Version = "1.2.5" } } else { $script:Installed = $null }
        Invoke-Rollback $journal "disk_space"
        Assert-True (-not (Get-FailedSet).ContainsKey("1.2.4")) "held against the release ($case)"
        Assert-True ((Get-Backoffs)["1.2.4"].Until -ge (Get-Epoch) + $DownloadBackoffMin - 5) "no backoff ($case)"
        Assert-True (-not (Test-Path -LiteralPath (Get-KeptMsiPath "1.2.4"))) "the target's copy is kept ($case)"
        Assert-True ($null -eq (Get-Journal)) "the journal is still open ($case)"
        Assert-Equal $script:Installs.Count 0 "installs ($case)"
    }
}
# Value: protects=an index of the kept MSIs that cannot be written takes the copy it would name with it; fails_when=a copy no index names stays on a full disk, found by no later run; why_new=the copy alone was cleaned; seam=Save-KeptMsis throwing; no_claim=none
Check "a kept copy whose index cannot be written leaves nothing" {
    Reset-Machine
    $source = Join-Path $root "index-1.2.4.msi"
    [System.IO.File]::WriteAllText($source, "kept")
    function Save-KeptMsis { throw (New-Object System.IO.IOException("x", -2147024784)) }
    $failure = $null
    try { Add-KeptMsi -Version "1.2.4" -Source $source -Sha (Get-Sha256 $source) -Code (Get-TestCode "1.2.4") -Signed $false -Committed $false } catch { $failure = $_.Exception }
    Assert-True (Test-DiskFullError $failure) "the index's failure was not thrown: $failure"
    Assert-True (-not (Test-Path -LiteralPath (Get-KeptMsiPath "1.2.4"))) "a copy no index names was left"
}
# Value: protects=a write that finds no room is told by its Win32 code or HRESULT, whatever the message's language, and nothing else is; fails_when=a localized message is matched, a wrapped exception is not unwrapped, or another IOException reads as a full disk; why_new=new classification; seam=the exceptions thrown from the pre-flight; no_claim=the real exceptions (the disk image's checks below)
Check "a write that finds the disk full is disk_space, whatever its message" {
    $full = @(
        (New-Object System.IO.IOException("Espace insuffisant sur le disque.", -2147024784)),
        (New-Object System.ComponentModel.Win32Exception(112)),
        (New-Object System.Management.Automation.MethodInvocationException("Write", (New-Object System.IO.IOException("x", -2147024857))))
    )
    foreach ($exception in $full) {
        Reset-Machine
        $script:PreflightHook = { throw $exception }
        Request-Version "1.2.4"
        Assert-Last "1.2.4" "failed" "disk_space"
        Assert-True (-not (Get-FailedSet).ContainsKey("1.2.4")) "held against the release"
    }
    Reset-Machine
    $script:PreflightHook = { throw (New-Object System.IO.IOException("There is not enough space on the disk.", -2147024893)) }
    Request-Version "1.2.4"
    Assert-Last "1.2.4" "failed" "error"
}

# A disk image of 128 MB (NTFS leaves about 117 MB of it free: room past
# $DiskSpare), the nearly full volume.
$script:SmallVolume = $null
$script:ImagePath = Join-Path $root "small.vhdx"
Check "a 128 MB disk image is attached" {
    $commands = Join-Path $root "diskpart.txt"
    @("create vdisk file=$($script:ImagePath) maximum=128 type=expandable") | Set-Content -LiteralPath $commands -Encoding ascii
    & diskpart /s $commands | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "diskpart exited $LASTEXITCODE" }
    Mount-DiskImage -ImagePath $script:ImagePath | Out-Null
    $number = (Get-DiskImage -ImagePath $script:ImagePath | Get-Disk).Number
    Initialize-Disk -Number $number -PartitionStyle MBR
    $volume = New-Partition -DiskNumber $number -UseMaximumSize -AssignDriveLetter | Format-Volume -FileSystem NTFS -Confirm:$false
    $script:SmallVolume = "{0}:\" -f $volume.DriveLetter
    Assert-True (Test-Path -LiteralPath $script:SmallVolume) "the image's volume is not mounted"
}
function Fill-Volume {
    param([string]$Path, [long]$Leave)

    for ($i = 0; $i -lt 32; $i++) {
        $free = (& $script:RealVolumeRoom $Path).Free
        if ($free -le $Leave + 4096) { return }
        $want = $free - $Leave
        $stream = [System.IO.File]::Create((Join-Path $Path ("fill-{0}.bin" -f $i)))
        try {
            while ($want -ge 4096) {
                try { $stream.SetLength($want); break } catch { $want = [long]($want / 2) }
            }
        } finally {
            $stream.Dispose()
        }
    }
    # Then a cluster at a time until the volume refuses one.
    for ($i = 0; $i -lt 256; $i++) {
        try { [System.IO.File]::WriteAllBytes((Join-Path $Path ("tail-{0}.bin" -f $i)), (New-Object byte[] 4096)) } catch { return }
    }
}
function Clear-SmallVolume {
    Get-ChildItem -LiteralPath $script:SmallVolume -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notin @("System Volume Information", '$RECYCLE.BIN') } |
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
}

# Value: protects=the real free space and volume of a path: the image's own volume (its GUID name) and free bytes, through a junction on another volume, for a path not made yet; fails_when=GetFinalPathNameByHandle's volume or GetDiskFreeSpaceEx is read for the wrong volume (the runner's), a link is not followed, or a missing directory throws; why_new=new reader; seam=none (a real NTFS volume); no_claim=network shares (no GUID name: refused)
Check "the real free space of a volume, links followed" {
    $small = & $script:RealVolumeRoom $script:SmallVolume
    $runner = & $script:RealVolumeRoom $root
    Assert-True ($small.Volume -cmatch '^\\\\\?\\volume\{[0-9a-f-]{36}\}\\\z') ("the image's volume name: {0}" -f $small.Volume)
    Assert-True ($small.Volume -ne $runner.Volume) "the image read as the runner's volume"
    Assert-True ($small.Free -gt 1MB -and $small.Free -lt 128MB) ("the image's free space: {0}" -f $small.Free)
    Assert-True ($runner.Free -gt 128MB) ("the runner's free space: {0}" -f $runner.Free)
    $inside = Join-Path $script:SmallVolume "inside"
    New-Item -ItemType Directory -Path $inside -Force | Out-Null
    $junction = Join-Path $root "into-the-image"
    & cmd.exe /c mklink /J "$junction" "$inside" | Out-Null
    try {
        Assert-Equal (& $script:RealVolumeRoom (Join-Path $junction "not\made\yet")).Volume $small.Volume "through a junction"
    } finally {
        & cmd.exe /c rmdir "$junction" | Out-Null
    }
    Assert-Equal (& $script:RealVolumeRoom (Join-Path $script:SmallVolume "a\b")).Volume $small.Volume "a path not made yet"
}
# Value: protects=the room check against a real volume: refused past its free space less the spare, two needs there added up, failed/disk_space; fails_when=the spare is not kept, the needs are not added, or the check refuses what fits; why_new=new check; seam=none; no_claim=none
Check "the room check on the image" {
    $free = (& $script:RealVolumeRoom $script:SmallVolume).Free
    $fits = $free - $DiskSpare - 1MB
    Assert-True ($fits -gt 2MB) "the image has no room for the test ($free)"
    Assert-DiskRoom @(@{ Path = $script:SmallVolume; Bytes = $fits; What = "fits" }, @{ Path = $root; Bytes = 1MB; What = "elsewhere" })
    Assert-Failure { Assert-DiskRoom @(@{ Path = $script:SmallVolume; Bytes = $free - $DiskSpare + 1; What = "too big" }) } "failed" "disk_space"
    Assert-Failure { Assert-DiskRoom @(@{ Path = $script:SmallVolume; Bytes = $fits; What = "one" }, @{ Path = (Join-Path $script:SmallVolume "x"); Bytes = 2MB; What = "two" }) } "failed" "disk_space"
}
# Value: protects=the real exceptions of a write past a full volume (Copy-Item, File.WriteAllBytes, a FileStream) are recognized by their code; fails_when=PowerShell or .NET wraps them where Test-DiskFullError does not look; why_new=new classification; seam=none (a real full volume); no_claim=a localized Windows (only the code is read)
Check "a write past a full volume is told by its code" {
    $big = Join-Path $root "big.bin"
    $stream = [System.IO.File]::Create($big)
    try { $stream.SetLength(200MB) } finally { $stream.Dispose() }
    try {
        $failure = $null
        try { Copy-Item -LiteralPath $big -Destination (Join-Path $script:SmallVolume "big.bin") } catch { $failure = $_.Exception }
        Assert-True $failure "a 200 MB copy fit in a 128 MB image"
        Assert-True (Test-DiskFullError $failure) ("Copy-Item's failure: {0} 0x{1:X8}" -f $failure.GetType().FullName, $failure.HResult)
        Clear-SmallVolume
        $failure = $null
        try { [System.IO.File]::WriteAllBytes((Join-Path $script:SmallVolume "bytes.bin"), (New-Object byte[] 160MB)) } catch { $failure = $_.Exception }
        Assert-True $failure "160 MB written in a 128 MB image"
        Assert-True (Test-DiskFullError $failure) ("WriteAllBytes' failure: {0} 0x{1:X8}" -f $failure.GetType().FullName, $failure.HResult)
        Clear-SmallVolume
        $failure = $null
        $out = New-Object System.IO.FileStream((Join-Path $script:SmallVolume "stream.bin"), [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        try {
            $buffer = New-Object byte[] 65536
            for ($i = 0; $i -lt 3000; $i++) { $out.Write($buffer, 0, $buffer.Length) }
            $out.Flush()
        } catch {
            $failure = $_.Exception
        } finally {
            try { $out.Dispose() } catch { if (-not $failure) { $failure = $_.Exception } }
        }
        Assert-True $failure "188 MB streamed into a 128 MB image"
        Assert-True (Test-DiskFullError $failure) ("a FileStream's failure: {0} 0x{1:X8}" -f $failure.GetType().FullName, $failure.HResult)
        Assert-True (-not (Test-DiskFullError (New-Object System.IO.IOException("There is not enough space on the disk.")))) "a message read as the code"
    } finally {
        Remove-Item -LiteralPath $big -Force -ErrorAction SilentlyContinue
        Clear-SmallVolume
    }
}
# Value: protects=a kept copy that finds the disk full after the room check (another process filled it) ends failed/disk_space with no part of the copy left, for the installed release's copy and the target's; fails_when=a partial MSI is left on the full disk, the rollback target's failure reads no_rollback_target, or a raw IOException reads failed/error; why_new=new write path; seam=Assert-DiskRoom passes (the room was there when checked), MsiDir on the image; no_claim=none
Check "a kept copy that finds the disk full leaves no part of it" {
    $MsiDir = Join-Path $script:SmallVolume "msi"
    function Assert-DiskRoom { }
    try {
        Reset-Machine
        Fill-Volume $script:SmallVolume 4096
        Assert-True ((& $script:RealVolumeRoom $script:SmallVolume).Free -lt $script:TestMsiBytes) ("the image is not full: {0} bytes free, the MSI {1}" -f (& $script:RealVolumeRoom $script:SmallVolume).Free, $script:TestMsiBytes)
        Request-Version "1.2.4"
        Assert-Last "1.2.4" "failed" "disk_space"
        Assert-Equal @(Get-ChildItem -LiteralPath $MsiDir -Force).Count 0 "a part of the installed release's copy is left"
        Assert-True (-not (Get-FailedSet).ContainsKey("1.2.4")) "held against the release"
        Clear-SmallVolume
        Reset-Machine
        $source = Join-Path $MirrorRoot ("mirror-one.test\releases\v1.2.3\{0}" -f $MsiName)
        Add-KeptMsi -Version "1.2.3" -Source $source -Sha (Get-Sha256 $source) -Code (Get-TestCode "1.2.3") -Signed $false -Committed $true
        Fill-Volume $script:SmallVolume 4096
        Request-Version "1.2.4"
        Assert-Last "1.2.4" "failed" "disk_space"
        Assert-True (-not (Test-Path -LiteralPath (Get-KeptMsiPath "1.2.4"))) "a part of the target's copy is left"
        Assert-True ($null -ne (Get-VerifiedKeptMsi "1.2.3")) "the installed release's copy is gone"
        Assert-Equal $script:Installs.Count 0 "msiexec ran"
    } finally {
        Clear-SmallVolume
    }
}
# Value: protects=the files' size is read from a real MSI database's File table, 0 without one; fails_when=the query, the sum or the missing-table case breaks; why_new=new reader; seam=none; no_claim=a release MSI's real table (smoke-msi installs one)
Check "the files' size is read from the MSI's File table" {
    $with = Join-Path $root "files.msi"
    New-TestMsi $with @{ ProductVersion = "1.0.0" } @{ a = 1000; b = 2345; c = 0 }
    Assert-Equal (Get-MsiFilesSize $with) 3345 "with a File table"
    $without = Join-Path $root "nofiles.msi"
    New-TestMsi $without @{ ProductVersion = "1.0.0" }
    Assert-Equal (Get-MsiFilesSize $without) 0 "without one"
}
Dismount-DiskImage -ImagePath $script:ImagePath -ErrorAction SilentlyContinue | Out-Null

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
    Request-Version "1.2.6" "n1"
    Assert-Last "1.2.6" "failed" "check_imports"
}
# Value: protects=a check of the release's agent that runs out of time being the host's: refused/check_timeout, never in the failed set, tried again after a doubling wait, while a check that ends badly keeps its word and the failed set; fails_when=the timeout reads as an exit code (version_mismatch, check_imports), the version enters the failed set, or the wait does not double or never ends; why_new=new reason; seam=the real Invoke-Preflight and Invoke-CleanProcess with msiexec /a laying out a small agent of this test, under a limit of 10 s; no_claim=how long a real agent's checks take
Check "a check of the release's agent that runs out of time is tried again, never held against it" {
    # Not $image: Invoke-Preflight, which calls Invoke-Msiexec below, has one.
    $slowAgent = Join-Path $root "slow-agent"
    New-Item -ItemType Directory -Path $slowAgent | Out-Null
    Add-Type -OutputType ConsoleApplication -OutputAssembly (Join-Path $slowAgent $AgentExeName) -TypeDefinition @'
using System;
using System.IO;
using System.Reflection;
using System.Threading;
public class SlowAgent {
    static string Read(string name) {
        string dir = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
        return File.ReadAllText(Path.Combine(dir, name));
    }
    public static int Main(string[] args) {
        string behaviour = Read("behaviour");
        if (behaviour == "slow " + args[0]) { Thread.Sleep(120000); }
        if (args[0] == "--version") { Console.WriteLine("fivenines-agent 1.2.6"); return 0; }
        return behaviour == "fail " + args[0] ? 1 : 0;
    }
}
'@
    [System.IO.File]::WriteAllText((Join-Path $slowAgent "CHECK_IMPORTS"), "pymongo pymysql`n")
    $plan = @{ action = "Rotate"; message = ""; sid = $script:AgentSid; needs_password = $false } | ConvertTo-Json -Compress
    [System.IO.File]::WriteAllText((Join-Path $slowAgent "CreateServiceAccount.ps1"), "param([string]`$ServiceAccount, [string]`$Token, [switch]`$PlanOnly)`n'FIVENINES_PLAN $plan'`n")
    function Set-Behaviour { param([string]$Text) [System.IO.File]::WriteAllText((Join-Path $slowAgent "behaviour"), $Text) }
    function Invoke-Msiexec {
        param([string[]]$Arguments, [switch]$Quiet)

        $target = [regex]::Match(($Arguments -join " "), 'TARGETDIR="([^"]+)"').Groups[1].Value
        Copy-Item -LiteralPath $slowAgent -Destination $target -Recurse
        return 0
    }
    function Invoke-Preflight {
        param([string]$MsiPath, [string]$Version, [hashtable]$Account, [string]$Scratch)

        & $script:RealPreflight -MsiPath $MsiPath -Version $Version -Account $Account -Scratch $Scratch
    }
    $SmokeTimeout = 10

    foreach ($option in "--version", "--check-imports") {
        Reset-Machine
        Set-Behaviour "slow $option"
        $before = Get-Epoch
        Request-Version "1.2.6" "n1"
        Assert-Last "1.2.6" "refused" "check_timeout"
        Assert-True (-not (Get-FailedSet).ContainsKey("1.2.6")) "$option out of time: held against the release"
        Assert-Equal $script:Installs.Count 0 "msiexec /i ran"
        $until = (Get-Backoffs)["1.2.6"].Until
        Assert-True ($until -ge $before + $RefusalBackoff -and $until -le (Get-Epoch) + $RefusalBackoff) "$option out of time: no wait of an hour"
    }
    # Within its wait: not tried.
    $script:Downloads.Clear()
    Request-Version "1.2.6" "n1"
    Assert-Equal $script:Downloads.Count 0 "tried within its wait"
    Assert-Last "1.2.6" "refused" "check_timeout"
    # Past it: tried again by itself, then twice as long.
    Save-Backoffs @{ "1.2.6" = @{ Until = (Get-Epoch) - 1; Count = (Get-Backoffs)["1.2.6"].Count } }
    $before = Get-Epoch
    Request-Version "1.2.6" "n1"
    Assert-Last "1.2.6" "refused" "check_timeout"
    Assert-True ((Get-Backoffs)["1.2.6"].Until -ge $before + 2 * $RefusalBackoff) "the wait did not double"
    # Once its check ends in time, it is installed.
    Save-Backoffs @{ "1.2.6" = @{ Until = (Get-Epoch) - 1; Count = (Get-Backoffs)["1.2.6"].Count } }
    Set-Behaviour "quick"
    Request-Version "1.2.6" "n1"
    Assert-Last "1.2.6" "installed" ""
    # A check that ends with a bad exit is the release's, as before.
    Reset-Machine
    Set-Behaviour "fail --check-imports"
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
# Value: protects=an install an operator makes while the updater downloads and checks a release (minutes) never being replaced, nor rolled back to what was there before; fails_when=the updater runs msiexec on the version and account it read before the pre-flight, or before the wait for a service that is stopping; why_new=nothing read them again; seam=the scripted pre-flight changes the installed release; no_claim=the window between the check and msiexec, which msiexec's own lock covers
Check "an install made during the pre-flight is left as it is" {
    $theirs = { $script:Installed = @{ ProductCode = (Get-TestCode "1.2.5"); Version = "1.2.5" } }
    # The second: while the service their own install stops is waited for.
    foreach ($case in @($theirs, { $script:StopLook = $theirs })) {
        Reset-Machine
        $script:PreflightHook = $case
        Request-Version "1.2.4"
        Assert-Last "1.2.4" "refused" "installed_changed"
        Assert-Equal $script:Installs.Count 0 "msiexec ran"
        Assert-True ($null -eq (Get-Journal)) "a journal was left"
        Assert-Equal $script:Installed.Version "1.2.5" "installed"
    }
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
# Value: protects=a host whose machine stopped while its release was being removed, the updater still there: that release is removed and installed again; fails_when=a listed release counts as installed with its service or files gone (the agent stays down, the update closed); why_new=the list alone was read; seam=msiexec and whether the release is whole, which the check of the real answer below makes; no_claim=what Windows Installer leaves of a real stop
Check "a release listed but no longer whole is installed again" {
    Reset-Machine
    $msi = Join-Path $MirrorRoot "mirror-one.test\releases\v1.2.3\$MsiName"
    Add-KeptMsi -Version "1.2.3" -Source $msi -Sha (Get-Sha256 $msi) -Code (Get-TestCode "1.2.3") -Signed $false -Committed $true
    $script:Whole = $false
    Save-Journal @{ phase = "installing"; target = "1.2.6"; from = "1.2.3"; from_code = (Get-TestCode "1.2.3"); started = [string](Get-Epoch); window = "300"; account = $script:AgentSid; account_name = "fivenines-agent" }
    Invoke-UpdaterRun -Now $false -NowVersion ""
    Assert-Equal ($script:Installs -join ",") "x1.2.3,1.2.3<" "installs"
    Assert-Last "1.2.6" "rolled_back" "interrupted"
}
Check "a run that died after msiexec judges the release" {
    # Its service running or stopped: an open update is always finished.
    foreach ($stopped in $false, $true) {
        Reset-Machine
        $script:StoppedByHand = $stopped
        Add-KeptMsi -Version "1.2.3" -Source (Join-Path $MirrorRoot "mirror-one.test\releases\v1.2.3\$MsiName") -Sha (Get-Sha256 (Join-Path $MirrorRoot "mirror-one.test\releases\v1.2.3\$MsiName")) -Code (Get-TestCode "1.2.3") -Signed $false -Committed $true
        $script:Installed = @{ ProductCode = (Get-TestCode "1.2.6"); Version = "1.2.6" }
        Save-Journal @{ phase = "installing"; target = "1.2.6"; from = "1.2.3"; from_code = (Get-TestCode "1.2.3"); started = [string](Get-Epoch); window = "300"; account = $script:AgentSid; account_name = "fivenines-agent" }
        $script:Verdicts["1.2.6"] = "answer"
        Invoke-UpdaterRun -Now $false -NowVersion ""
        Assert-Equal ($script:Installs -join ",") "1.2.3<" "installs"
        Assert-Last "1.2.6" "rolled_back" "api_error"
    }
}
# An update from 1.2.3 to 1.2.6 the machine stopped in the middle of, with
# $Left installed and the recovery task there.
function Open-CutUpdate {
    param([string]$Left)

    Reset-Machine
    $msi = Join-Path $MirrorRoot "mirror-one.test\releases\v1.2.3\$MsiName"
    Add-KeptMsi -Version "1.2.3" -Source $msi -Sha (Get-Sha256 $msi) -Code (Get-TestCode "1.2.3") -Signed $false -Committed $true
    Save-ReleaseProof "1.2.3"
    $script:Installed = if ($Left) { @{ ProductCode = (Get-TestCode $Left); Version = $Left } } else { $null }
    Register-RecoveryTask "1.2.3"
    Save-Journal @{ phase = "installing"; target = "1.2.6"; from = "1.2.3"; from_code = (Get-TestCode "1.2.3"); started = [string](Get-Epoch); window = "300"; account = $script:AgentSid; account_name = "fivenines-agent" }
}
# Value: protects=a host whose machine stopped while Windows Installer replaced the agent and its updater: the release it had comes back; fails_when=the recovery task's run does nothing, takes a release still listed for one that is there, or leaves its task behind; why_new=no other run starts from the copy; seam=msiexec, the installed product and the clock; no_claim=what Windows Installer does with an install cut by a real stop
Check "an update the machine stopped in the middle of is finished by the recovery task" {
    foreach ($case in @(
        @{ What = "nothing installed"; Left = $null; Installs = "1.2.3<"; Then = "1.2.3"; Last = "1.2.6 rolled_back interrupted" },
        @{ What = "the earlier release listed, not whole"; Left = "1.2.3"; Broken = $true; Installs = "x1.2.3,1.2.3<"; Then = "1.2.3"; Last = "1.2.6 rolled_back interrupted" },
        @{ What = "the earlier release whole"; Left = "1.2.3"; Installs = ""; Then = "1.2.3"; Last = "1.2.6 failed interrupted" },
        @{ What = "the next release installed"; Left = "1.2.6"; Installs = ""; Then = "1.2.6"; Last = "1.2.6 installed " },
        # Windows Installer's own operation still open: undone first.
        @{ What = "the earlier release being removed"; Left = $null; Undoing = { $script:Installed = @{ ProductCode = (Get-TestCode "1.2.3"); Version = "1.2.3" }; $script:Whole = $false }; Installs = "undo,x1.2.3,1.2.3<"; Then = "1.2.3"; Last = "1.2.6 rolled_back interrupted" },
        @{ What = "the next release listed, its install open"; Left = "1.2.6"; Undoing = { $script:Installed = $null }; Installs = "undo,1.2.3<"; Then = "1.2.3"; Last = "1.2.6 rolled_back interrupted" },
        @{ What = "the next release listed, its install open, the undoing msiexec ended there"; Left = "1.2.6"; Undoing = { $script:Installed = $null }; Code = 1604; Installs = "undo,1.2.3<"; Then = "1.2.3"; Last = "1.2.6 rolled_back interrupted" },
        @{ What = "the next release installed, another package's operation open"; Left = "1.2.6"; Undoing = {}; Installs = "undo"; Then = "1.2.6"; Last = "1.2.6 installed " },
        # The rollback itself was cut.
        @{ What = "the next release being removed by the rollback"; Left = $null; Phase = "rolling_back"; Undoing = { $script:Installed = @{ ProductCode = (Get-TestCode "1.2.6"); Version = "1.2.6" } }; Installs = "undo,1.2.3<"; Then = "1.2.3"; Last = "1.2.6 rolled_back interrupted" },
        @{ What = "the earlier release listed, the rollback's install open"; Left = "1.2.3"; Phase = "rolling_back"; Undoing = { $script:Installed = $null }; Installs = "undo,1.2.3<"; Then = "1.2.3"; Last = "1.2.6 rolled_back interrupted" }
    )) {
        Open-CutUpdate $case.Left
        $script:Whole = -not $case.Broken
        if ($case.Undoing) { Open-Operation $case.Undoing }
        if ($case.Code) { $script:UndoCode = $case.Code }
        if ($case.Phase) {
            $journal = Get-Journal
            $journal["phase"] = $case.Phase
            $journal["reason"] = "interrupted"
            Save-Journal $journal
        }
        # Its own task runs the updater: nothing to do here.
        Write-StateText "status" ("last_run={0}`n" -f ((Get-Epoch) - 800))
        Assert-True (-not (Invoke-Recovery)) "acted beside an updater that runs ($($case.What))"
        # The updater has not run, for the machine has only just started.
        Write-StateText "status" ("last_run={0}`n" -f ((Get-Epoch) - 86400))
        $script:Up = 899
        Assert-True (-not (Invoke-Recovery)) "acted before the updater could run ($($case.What))"
        Assert-Equal "$($script:Installs.Count) $script:Recoveries" "0 1" "installs and recovery tasks before it acts ($($case.What))"
        $script:Up = 900
        Assert-True (Invoke-Recovery) "did not act ($($case.What))"
        Assert-Equal ($script:Installs -join ",") $case.Installs "installs ($($case.What))"
        Assert-Equal $script:Installed.Version $case.Then "installed ($($case.What))"
        $last = Get-Last
        Assert-Equal ("{0} {1} {2}" -f $last["version"], $last["result"], $last["reason"]) $case.Last "last outcome ($($case.What))"
        Assert-Equal $script:Recoveries 0 "recovery tasks left ($($case.What))"
    }
}
# Value: protects=a host whose Windows Installer cannot undo at once what a stop cut short: nothing is judged nor installed over it, and a later run tries again; fails_when=the run goes on to msiexec /i or closes the update with the operation still open, or the try is not counted; why_new=the undoing is a step of its own; seam=msiexec's exit code; no_claim=why a real one fails
Check "what was cut short stays open while it cannot be undone" {
    foreach ($left in "1.2.3", "1.2.6", $null) {
        Open-CutUpdate $left
        Open-Operation { $script:Installed = $null }
        $script:UndoCode = 1603
        Assert-True (Invoke-Recovery) "did not act ('$left' listed)"
        Assert-Equal ($script:Installs -join ",") "undo" "installs ('$left' listed)"
        $journal = Get-Journal
        Assert-Equal "$($journal["phase"]) $($journal["reason"]) $($journal["rollback_failures"]) $script:Recoveries" "rolling_back interrupted 1 1" "the update and its recovery task ('$left' listed)"
        Assert-Last "1.2.6" "failed" "msiexec"
        $script:UndoCode = 0
        Assert-True (Invoke-Recovery) "did not act again ('$left' listed)"
        Assert-Equal ($script:Installs -join ",") "undo,undo,1.2.3<" "installs after both runs ('$left' listed)"
        Assert-Last "1.2.6" "rolled_back" "interrupted"
        Assert-Equal $script:Recoveries 0 "recovery tasks left ('$left' listed)"
    }
    # Opened by an updater that makes no recovery task, or ended between its
    # copy and the task: made before the undoing (its stand-in looks).
    foreach ($copied in $false, $true) {
        Open-CutUpdate "1.2.6"
        if ($copied) { $script:Recoveries = 0 } else { Unregister-RecoveryTask }
        Open-Operation { $script:Installed = $null }
        Resolve-Journal | Out-Null
        Assert-Equal ($script:Installs -join ",") "undo,1.2.3<" "installs of an update without a recovery task (its copy there: $copied)"
    }
    # Without the earlier release's MSI nothing could be put back: not undone,
    # whether the next one's is there or not.
    foreach ($kept in $false, $true) {
        Open-CutUpdate "1.2.6"
        if ($kept) {
            $msi = Join-Path $MirrorRoot "mirror-one.test\releases\v1.2.6\$MsiName"
            Add-KeptMsi -Version "1.2.6" -Source $msi -Sha (Get-Sha256 $msi) -Code (Get-TestCode "1.2.6") -Signed $false -Committed $false
        }
        Remove-KeptMsi "1.2.3"
        Open-Operation { throw "undone with nothing to put back" }
        Resolve-Journal | Out-Null
        Assert-Equal ($script:Installs -join ",") "" "installs without the earlier release's MSI (the next one's kept: $kept)"
    }
    # Another msiexec runs: not counted, and looked at again as it was.
    Open-CutUpdate "1.2.3"
    Open-Operation {}
    $script:UndoCode = 1618
    Assert-True (Invoke-Recovery) "did not act beside another install"
    $journal = Get-Journal
    Assert-Equal "$($journal["phase"]) $($journal["rollback_failures"])" "installing " "the update beside another install"
    $script:UndoCode = 0
    Assert-True (Invoke-Recovery) "did not act once it had ended"
    Assert-Equal ($script:Installs -join ",") "undo,undo" "installs once it had ended"
    Assert-Last "1.2.6" "failed" "interrupted"
}
# Value: protects=the machine from a recovery task that never ends: it stays while the earlier release fails to install, and goes after the last try, or when its update was closed without it; fails_when=it goes with tries left, stays after the last one, or acts with no update open; why_new=new task; seam=msiexec's exit code; no_claim=why a real msiexec fails
Check "the recovery task goes after its last try, and when no update is open" {
    Open-CutUpdate $null
    $script:InstallCodes["1.2.3"] = 1603
    $journal = Get-Journal
    $journal["rollback_failures"] = [string]($RecoveryTriesMax - 2)
    Save-Journal $journal
    Assert-True (Invoke-Recovery) "did not act"
    Assert-Equal "$((Get-Journal)["phase"]) $script:Recoveries" "rolling_back 1" "journal phase and recovery tasks after a try that failed"
    # An hour later: the wait between two tries is over.
    $journal = Get-Journal
    $journal["rollback_after"] = "1"
    Save-Journal $journal
    Assert-True (Invoke-Recovery) "did not act again"
    Assert-Equal ($script:Installs -join ",") "1.2.3<,1.2.3<" "installs"
    Assert-Equal $script:Recoveries 0 "recovery tasks after the last try"
    # A Windows Installer that is always busy counts no install that failed.
    Open-CutUpdate $null
    $script:InstallCodes["1.2.3"] = 1618
    $journal = Get-Journal
    $journal["recovery_runs"] = [string]($RecoveryRunsMax - 2)
    Save-Journal $journal
    foreach ($left in 1, 0) {
        Assert-True (Invoke-Recovery) "did not act beside a busy Windows Installer"
        Assert-Equal "$((Get-Journal)["rollback_failures"]) $script:Recoveries" " $left" "installs that failed and recovery tasks"
    }
    # A status that cannot be read says nothing of the updater's last run.
    Open-CutUpdate $null
    Write-StateText "status" ("last_run={0}`n" -f (Get-Epoch))
    $held = New-Object System.IO.FileStream((Join-Path $StateDir "status"), [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::None)
    try { $acted = Invoke-Recovery } finally { $held.Dispose() }
    Assert-True $acted "did not act while the status could not be read"
    # One left by an update that was closed since.
    Open-CutUpdate "1.2.6"
    Clear-Journal
    Assert-True (-not (Invoke-Recovery)) "acted with no update open"
    Assert-Equal "$($script:Installs.Count) $script:Recoveries" "0 0" "installs and recovery tasks with no update open"
}
# Value: protects=what the recovery puts back: the MSI the release key signed for the very release the machine had, never another file nor another version; fails_when=a changed MSI, another key's manifest, or an older release signed by the right key is taken; why_new=an update's own checks are made on a download, not on a kept MSI; seam=a test key and local mirrors; no_claim=the network
Check "the recovery puts back the signed MSI of the release before, and no other" {
    $kept = Get-KeptMsiPath "1.2.3"
    $proofs = $RecoveryProof | ForEach-Object { Join-Path $StateDir $_ }
    foreach ($case in @(
        @{ What = "the signed one"; Change = { }; Installs = "1.2.3<" },
        @{ What = "a changed MSI"; Change = { [System.IO.File]::AppendAllText($kept, "x") }; Installs = "" },
        @{ What = "a changed manifest"; Change = { [System.IO.File]::AppendAllText($proofs[0], "x`n") }; Installs = "" },
        @{ What = "an older release, signed"; Installs = ""; Change = {
                $older = Join-Path $MirrorRoot "mirror-one.test\releases\v1.2.2"
                foreach ($path in $proofs) { Copy-Item -LiteralPath (Join-Path $older (Split-Path -Leaf $path).Substring($RecoveryPrefix.Length)) -Destination $path -Force }
                Copy-Item -LiteralPath (Join-Path $older $MsiName) -Destination $kept -Force
            } }
    )) {
        Open-CutUpdate $null
        & $case.Change
        $acted = Invoke-Recovery
        Assert-Equal ($script:Installs -join ",") $case.Installs "installs with $($case.What)"
        Assert-Equal $acted ([bool]$case.Installs) "acted with $($case.What)"
        Assert-Equal $script:Recoveries 0 "recovery tasks with $($case.What)"
    }
    # A file that cannot be read says nothing of the release: tried again,
    # as many times as an install that fails.
    Open-CutUpdate $null
    Remove-Item -LiteralPath $proofs[0] -Force
    for ($i = 1; $i -lt $RecoveryTriesMax; $i++) {
        Assert-True (-not (Invoke-Recovery)) "acted without the manifest"
        Assert-Equal $script:Recoveries 1 "recovery tasks after $i reads that failed"
    }
    Save-ReleaseProof "1.2.3"
    Assert-True (Invoke-Recovery) "did not act once the manifest was back"
    Assert-Equal ($script:Installs -join ",") "1.2.3<" "installs once the manifest was back"
    Open-CutUpdate $null
    Remove-Item -LiteralPath $proofs[0] -Force
    for ($i = 0; $i -lt $RecoveryTriesMax; $i++) { Invoke-Recovery | Out-Null }
    Assert-Equal "$($script:Installs.Count) $script:Recoveries" "0 0" "installs and recovery tasks after the last read"
}
# Value: protects=a host whose Windows Installer died, not its updater, while the release was being removed: that release is installed again; fails_when=the run closes the update on a release listed as installed without its service, for either code msiexec then gives; why_new=the list alone was read; seam=msiexec's codes and whether the release is whole; no_claim=which code a real one gives
Check "an install that failed on a release no longer whole is rolled back" {
    foreach ($code in 1601, 1603) {
        Reset-Machine
        $script:BrokenOnFailure = $true
        $script:InstallCodes["1.2.6"] = $code
        Request-Version "1.2.6"
        Assert-Equal ($script:Installs -join ",") "1.2.6,x1.2.3,1.2.3<" "installs after $code"
        Assert-Last "1.2.6" "rolled_back" "msiexec"
        # Its operation still open, the release listed.
        Reset-Machine
        $script:OpenOnFailure = { $script:Whole = $false }
        $script:InstallCodes["1.2.6"] = $code
        Request-Version "1.2.6"
        Assert-Equal ($script:Installs -join ",") "1.2.6,undo,x1.2.3,1.2.3<" "installs after $code, an operation open"
        Assert-Last "1.2.6" "rolled_back" "msiexec"
    }
    # Another install that runs holds its own: left alone.
    Reset-Machine
    $script:OpenOnFailure = { throw "another package's install was undone" }
    $script:InstallCodes["1.2.6"] = 1618
    Request-Version "1.2.6"
    Assert-Equal ($script:Installs -join ",") "1.2.6" "installs beside another one"
    Assert-Last "1.2.6" "failed" "locked"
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

# Value: protects=the run that installs a release counting its service's ends, and the reason of one whose service never reaches Running; fails_when=the switch is not passed (the whole window is waited for), a crash loop is reported as service_account, or a service that does not start for another reason as a crash loop; why_new=the count is new; seam=the service and the count scripted; no_claim=the count itself (the real service above)
Check "a release whose service ends at every start is rolled back as a crash loop" {
    Reset-Machine
    $script:Verdicts["1.2.6"] = "crash_loop"
    Request-Version "1.2.6"
    Assert-Last "1.2.6" "rolled_back" "crash_loop"
    Assert-True $script:CountedCrashes["1.2.6"] "the ends were not counted"
    Assert-True (-not $script:CountedCrashes["1.2.3 local"]) "the rollback's wait counts the ends"

    Reset-Machine
    $script:ServiceRuns = $false
    $script:ServiceCrashes = 3
    $script:ServiceWaitSince = 0
    Request-Version "1.2.6"
    Assert-Last "1.2.6" "rolled_back" "crash_loop"
    Assert-True ($script:ServiceWaitSince -gt 0) "the wait for the service does not watch its ends"

    Reset-Machine
    $script:ServiceRuns = $false
    $script:ServiceCrashes = 2
    Request-Version "1.2.6"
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
    $serviceWaits = New-Object System.Collections.ArrayList
    function Wait-AgentService { [void]$serviceWaits.Add(1); return $true }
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
    Assert-Equal $serviceWaits.Count 1 "the service was started on another account after the rollback"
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
    Assert-True (-not $script:CountedCrashes["1.2.6"]) "a resumed transaction counts the ends"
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

# --- The oldest version the updaters accept (MIN_VERSION, #497). ------------

$minContract = [System.IO.File]::ReadAllText((Join-Path $repo "tests\fixtures\min_version_contract.json")) | ConvertFrom-Json
function Assert-MinVersion {
    param([string]$Expected, [string]$What)

    Assert-Equal (Read-StateText "min_version") "version=$Expected`n" $What
}
function Publish-Latest {
    param([string]$Version)

    $dir = Join-Path $MirrorRoot "mirror-one.test\releases\latest"
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $dir "VERSION"), "$Version`n", [System.Text.Encoding]::ASCII)
}

# Value: protects=the file other programs read: its name, content, owner and rights, there from the first run; fails_when=it is not written while the floor is 0.0.0, ends in CR LF, is owned by the user who ran the updater, or grants the agent's account anything; why_new=new contract; seam=none; no_claim=the path under the real %ProgramData%, which the E2E reads
Check "the first run records 0.0.0 as the contract says" {
    Reset-Machine
    # A package without the file: the repository, beside the script here,
    # holds the one the next release states.
    $AgentInstallDir = New-Scratch
    Update-MinVersionFromPackage
    Assert-Equal (Read-StateText "min_version") $minContract.first_content "content"
    Assert-True ((Read-StateText "min_version") -cmatch ("^" + $minContract.content_pattern + "\z")) "the content is outside the contract's pattern"
    Assert-Equal (Split-Path -Leaf $minContract.windows.path) "min_version" "the contract's name"
    $acl = Get-Acl -LiteralPath (Join-Path $StateDir "min_version")
    $sidType = [System.Security.Principal.SecurityIdentifier]
    Assert-True ($acl.GetOwner($sidType).Value -in $minContract.windows.sids) "owner $($acl.GetOwner($sidType).Value)"
    $granted = @($acl.GetAccessRules($true, $true, $sidType) | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
    Assert-Equal ($granted -join ",") ((@($minContract.windows.sids) | Sort-Object) -join ",") "granted"
    Assert-True (Get-Acl -LiteralPath $StateDir).AreAccessRulesProtected "the directory's DACL is not protected"
    # Replaced, it keeps its owner and rights.
    Set-MinVersion "1.0.0"
    $acl = Get-Acl -LiteralPath (Join-Path $StateDir "min_version")
    Assert-True ($acl.GetOwner($sidType).Value -in $minContract.windows.sids) "owner once replaced: $($acl.GetOwner($sidType).Value)"
    $granted = @($acl.GetAccessRules($true, $true, $sidType) | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
    Assert-Equal ($granted -join ",") ((@($minContract.windows.sids) | Sort-Object) -join ",") "granted once replaced"
}
Check "the recorded version goes up, as numbers, and never down" {
    Reset-Machine
    Assert-Equal (Get-MinVersion) "" "nothing recorded"
    Assert-True (-not (Test-BelowMinVersion "0.0.1")) "refused with nothing recorded"
    foreach ($text in @("", "latest", "1.9", "1.9.0.1", "01.9.0", "1.9.0 ", "99999999999.0.0")) { Assert-True (Test-BelowMinVersion $text) "accepted with nothing recorded: [$text]" }
    foreach ($case in @(@("1.9.0", "1.9.0"), @("1.10.0", "1.10.0"), @("1.9.9", "1.10.0"), @("0.0.0", "1.10.0"), @("1.10.0", "1.10.0"))) {
        Set-MinVersion $case[0]
        Assert-MinVersion $case[1] "after $($case[0])"
    }
    Assert-True (Test-BelowMinVersion "1.9.9") "1.9.9 accepted"
    Assert-True (-not (Test-BelowMinVersion "1.10.0")) "the version itself refused"
    foreach ($text in @("", "latest", "1.11", "1.11.0.1", "01.11.0")) { Assert-True (Test-BelowMinVersion $text) "accepted: [$text]" }
    # A damaged record starts again, and says so.
    Write-StateText "min_version" "version=1.x`n"
    $script:StateReady = $true
    Set-MinVersion "1.3.0"
    Assert-MinVersion "1.3.0" "after a damaged record"
    Assert-True ([System.IO.File]::ReadAllText((Join-Path $StateDir "updater.log")) -like "*cannot be read: it starts again at 1.3.0*") "the damaged record was not said"
}
# Value: protects=the floor recorded as soon as the manifest is checked, so a run that ends there has it; fails_when=it is recorded after the MSI is fetched or checked; why_new=new rule; seam=local mirrors; no_claim=a killed process (the failure of the MSI's check stands for it)
Check "a release's MIN_VERSION is recorded before its MSI is fetched" {
    Reset-Machine
    $dir = Publish-TestRelease "mirror-one.test" "2.0.0" -MinVersion "1.2.2"
    [System.IO.File]::WriteAllText((Join-Path $dir $MsiName), "another file")
    Assert-Failure { Get-VerifiedRelease -Version "2.0.0" -Directory (New-Scratch) } "refused" "hash"
    Assert-MinVersion "1.2.2" "recorded"
    $names = @($script:Downloads | ForEach-Object { ($_ -split '/')[-1] })
    Assert-Equal ($names -join ",") "SHA256SUMS,SHA256SUMS.sig,VERSION,MIN_VERSION,$MsiName" "downloads"
}
Check "a release without MIN_VERSION leaves the recorded one" {
    Reset-Machine
    Set-MinVersion "1.2.1"
    Get-VerifiedRelease -Version "1.2.4" -Directory (New-Scratch) | Out-Null
    Assert-MinVersion "1.2.1" "recorded"
    Assert-True (-not ($script:Downloads | Where-Object { $_ -like "*/MIN_VERSION" })) "MIN_VERSION was asked for"
}
# Value: protects=a signed MIN_VERSION that is no version, is above the release's own, does not match the manifest or is not served stopping the update with the floor unchanged; fails_when=any of them is taken, recorded, or passed over; why_new=new file; seam=local mirrors; no_claim=none
Check "a MIN_VERSION that cannot be taken stops the update and records nothing" {
    foreach ($case in @(
        @{ Label = "no version"; Publish = @{ MinVersion = "1.2" }; Result = "refused"; Reason = "version_mismatch" },
        @{ Label = "a leading zero"; Publish = @{ MinVersion = "1.02.3" }; Result = "refused"; Reason = "version_mismatch" },
        @{ Label = "two lines"; Publish = @{ MinVersion = "1.2.3`n1.2.3" }; Result = "refused"; Reason = "version_mismatch" },
        @{ Label = "over 64 bytes"; Publish = @{ MinVersion = ("1.2.3" + (" " * 80)) }; Result = "refused"; Reason = "version_mismatch" },
        @{ Label = "above the release"; Publish = @{ MinVersion = "2.0.2" }; Result = "refused"; Reason = "version_mismatch" },
        @{ Label = "another file served"; Publish = @{ MinVersion = "1.2.2"; ServedMinVersion = "1.2.3" }; Result = "refused"; Reason = "hash" },
        @{ Label = "not served"; Publish = @{ MinVersion = "1.2.2"; MinVersionNotServed = $true }; Result = "failed"; Reason = "download" }
    )) {
        Reset-Machine
        Set-MinVersion "1.0.0"
        $publish = $case.Publish
        Publish-TestRelease "mirror-one.test" "2.0.1" @publish | Out-Null
        Publish-TestRelease "mirror-two.test" "2.0.1" | Out-Null
        Request-Version "2.0.1"
        Assert-Last "2.0.1" $case.Result $case.Reason
        Assert-MinVersion "1.0.0" $case.Label
        Assert-Equal $script:Installs.Count 0 "$($case.Label): msiexec ran"
        Assert-True (-not (Get-FailedSet).ContainsKey("2.0.1")) "$($case.Label): held against the release"
        Assert-True (-not ($script:Downloads | Where-Object { $_ -like "https://mirror-two.test/*/v2.0.1/*" })) "$($case.Label): the second mirror was asked"
    }
}
# Value: protects=a version below the floor refused whoever asks and whatever was committed here, with nothing downloaded; fails_when=a committed release's kept MSI is installed, the refusal enters the failed set, or the status still offers it; why_new=new rule; seam=msiexec and health scripted; no_claim=none
Check "a version below the recorded one is refused, committed here or not" {
    Reset-Machine
    Publish-TestRelease "mirror-one.test" "2.0.2" -MinVersion "2.0.2" | Out-Null
    Request-Version "2.0.2"
    Assert-Last "2.0.2" "installed" ""
    Assert-MinVersion "2.0.2" "recorded"
    Assert-True ((Get-KeptMsis)["1.2.3"].Committed) "1.2.3 is not kept as committed"
    $script:Downloads.Clear()
    foreach ($version in @("1.2.3", "1.2.4")) {
        Request-Version $version "n1"
        Assert-Last $version "refused" "below_min_version"
        Assert-True (-not (Get-FailedSet).ContainsKey($version)) "$version is in the failed set"
        Assert-True (-not (Get-Backoffs).ContainsKey($version)) "$version is backed off"
        Clear-Content -LiteralPath (Join-Path $StateDir "last")
        Invoke-UpdaterRun -Now $true -NowVersion $version
        Assert-Last $version "refused" "below_min_version"
    }
    Assert-Equal ($script:Installs -join ",") "2.0.2" "installs"
    Assert-Equal $script:Downloads.Count 0 "something was downloaded"
    Write-UpdaterStatus
    $status = ConvertFrom-KeyValue (Read-StateText "status")
    Assert-Equal $status["min_version"] "2.0.2" "status min_version"
    Assert-Equal $status["on_disk"] "2.0.2" "status on_disk"
    Assert-Equal $status["last_reason"] "below_min_version" "status last_reason"
}
# Value: protects=the reason the server sees for a version that failed here and has since gone below the floor; fails_when=the rollback kept on record (#512), or the failed set, hides below_min_version, or a new nonce retries the version; why_new=two rules on the same record; seam=msiexec and health scripted; no_claim=none
Check "a failed version that goes below the recorded one is refused for that, over its rollback" {
    Reset-Machine
    $script:Verdicts["1.2.5"] = "answer"
    Request-Version "1.2.5" "n1"
    Assert-Last "1.2.5" "rolled_back" "api_error"
    Set-MinVersion "1.2.5"
    Request-Version "1.2.5" "n1"
    Assert-Last "1.2.5" "rolled_back" "api_error"
    Set-MinVersion "1.2.6"
    foreach ($nonce in @("n1", "n2")) {
        Request-Version "1.2.5" $nonce
        Assert-Last "1.2.5" "refused" "below_min_version"
        Assert-Equal (Get-FailedSet)["1.2.5"] "n1" "failed set"
    }
    Assert-Equal ($script:Installs -join ",") "1.2.5,1.2.3<" "installs"
}
# Value: protects=a floor the update itself raises (the installed release's manifest, read to keep its MSI) holding for that very update; fails_when=an older committed release is installed below it, or the refusal backs the version off; why_new=the first check ran before that read; seam=msiexec scripted; no_claim=none
Check "a version the installed release's own MIN_VERSION refuses is not installed" {
    Reset-Machine -Installed "1.4.1"
    $older = Join-Path (Publish-TestRelease "mirror-one.test" "1.4.0") $MsiName
    Publish-TestRelease "mirror-one.test" "1.4.1" -MinVersion "1.4.1" | Out-Null
    Add-KeptMsi -Version "1.4.0" -Source $older -Sha (Get-Sha256 $older) -Code (Get-TestCode "1.4.0") -Signed $false -Committed $true
    Request-Version "1.4.0"
    Assert-Last "1.4.0" "refused" "below_min_version"
    Assert-MinVersion "1.4.1" "recorded"
    Assert-Equal $script:Installs.Count 0 "installs"
    Assert-True ($null -eq (Get-Journal)) "a journal is open"
    Assert-True (-not (Get-Backoffs).ContainsKey("1.4.0")) "backed off"
    Assert-True (-not (Get-FailedSet).ContainsKey("1.4.0")) "in the failed set"
}
# Value: protects=a host whose new release does not work getting its previous one back, below the floor or not, and staying usable after; fails_when=the rollback reads the floor, the status lists or breaks on the running release, or a request at the floor or above is refused there; why_new=the one exception to the new rule; seam=msiexec and health scripted; no_claim=a real rollback, which the E2E makes
Check "a rollback goes below the recorded version, and the host goes on" {
    Reset-Machine
    Publish-TestRelease "mirror-one.test" "2.0.3" -MinVersion "2.0.3" | Out-Null
    $script:Verdicts["2.0.3"] = "crash_loop"
    Request-Version "2.0.3" "n1"
    Assert-Equal ($script:Installs -join ",") "2.0.3,1.2.3<" "installs"
    Assert-Last "2.0.3" "rolled_back" "crash_loop"
    Assert-Equal $script:Installed.Version "1.2.3" "installed"
    Assert-MinVersion "2.0.3" "recorded"
    Write-UpdaterStatus
    $status = ConvertFrom-KeyValue (Read-StateText "status")
    Assert-Equal "$($status['min_version'])|$($status['on_disk'])" "2.0.3|" "status min_version and on_disk"
    # Its own version asked for: nothing to do, not a refusal.
    Request-Version "1.2.3"
    Assert-Last "2.0.3" "rolled_back" "crash_loop"
    Request-Version "1.2.9"
    Assert-Last "1.2.9" "refused" "below_min_version"
    Publish-TestRelease "mirror-one.test" "2.0.4" -MinVersion "2.0.3" | Out-Null
    Request-Version "2.0.4"
    Assert-Last "2.0.4" "installed" ""
    Assert-Equal $script:Installed.Version "2.0.4" "installed after the update"
}
# Value: protects=a manual install, which shows the updater no manifest, raising the floor through the package's file, and nothing else than a file only administrators can change doing so; fails_when=the file is not read, lowers the floor, is taken from an open directory or through a link, stops the run, or is logged at every run; why_new=new file; seam=a directory under %ProgramFiles% stands for the agent's; no_claim=the MSI placing it, which the E2E checks
Check "the package's MIN_VERSION raises the recorded one" {
    $safeDir = Join-Path $env:ProgramFiles ("fivenines-updater-test-" + [Guid]::NewGuid().ToString("N").Substring(0, 8))
    New-Item -ItemType Directory -Path $safeDir | Out-Null
    try {
        Set-FileOwner $safeDir "S-1-5-32-544"
        $AgentInstallDir = $safeDir
        $file = Join-Path $safeDir "MIN_VERSION"
        Reset-Machine
        Update-MinVersionFromPackage
        Assert-MinVersion "0.0.0" "no file in the package"
        foreach ($case in @(@("1.2.0`n", "1.2.0"), @("1.1.0`n", "1.2.0"), @("1.2.1`r`n", "1.2.1"))) {
            [System.IO.File]::WriteAllText($file, $case[0], [System.Text.Encoding]::ASCII)
            Set-FileOwner $file "S-1-5-32-544"
            Update-MinVersionFromPackage
            Assert-MinVersion $case[1] "after the package's $($case[0].Trim())"
        }
        Assert-True ($null -eq (Read-StateText "min_version_ignored")) "a file it took was recorded as ignored"

        $log = Join-Path $StateDir "updater.log"
        $script:StateReady = $true
        function Get-IgnoredLines { return @(Get-Content -LiteralPath $log -ErrorAction SilentlyContinue | Where-Object { $_ -like "*MIN_VERSION is ignored*" }).Count }
        [System.IO.File]::WriteAllText($file, "9.9`n", [System.Text.Encoding]::ASCII)
        Set-FileOwner $file "S-1-5-32-544"
        $before = Get-IgnoredLines
        foreach ($run in 1..3) { Update-MinVersionFromPackage }
        Assert-MinVersion "1.2.1" "after a file that holds no version"
        Assert-Equal ((Get-IgnoredLines) - $before) 1 "lines about the unusable file"

        # A file Users may change.
        [System.IO.File]::WriteAllText($file, "1.2.2`n", [System.Text.Encoding]::ASCII)
        $acl = Get-Acl -LiteralPath $file
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            (New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-545")), "Modify", "Allow")))
        Set-Acl -LiteralPath $file -AclObject $acl
        Update-MinVersionFromPackage
        Assert-MinVersion "1.2.1" "after a file Users may change"
        Remove-Item -LiteralPath $file -Force
        $target = Join-Path $safeDir "elsewhere"
        [System.IO.File]::WriteAllText($target, "1.2.2`n", [System.Text.Encoding]::ASCII)
        Set-FileOwner $target "S-1-5-32-544"
        New-Item -ItemType SymbolicLink -Path $file -Target $target | Out-Null
        Update-MinVersionFromPackage
        Assert-MinVersion "1.2.1" "after a link"
        (Get-Item -LiteralPath $file -Force).Delete()
        New-Item -ItemType Directory -Path $file | Out-Null
        Update-MinVersionFromPackage
        Assert-MinVersion "1.2.1" "after a directory"
        Remove-Item -LiteralPath $file -Force
        Update-MinVersionFromPackage
        Assert-True ($null -eq (Read-StateText "min_version_ignored")) "the record of an ignored file stayed"
    } finally {
        Remove-Item -LiteralPath $safeDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
# Value: protects=no new request leaving a host that did not ask for the daily read, and one small one a day when it did and nothing is new; fails_when=it is on by default, reads more than latest/VERSION for a release already read, runs twice in a day, installs something, or stops under the local veto; why_new=new read; seam=local mirrors, the state files' times moved back; no_claim=the scheduled task's own runs
Check "the daily read: off by default, small, and it installs nothing" {
    Reset-Machine
    Publish-TestRelease "mirror-one.test" "2.0.5" -MinVersion "1.2.1" | Out-Null
    Publish-Latest "2.0.5"
    Set-UpdaterEnabled $false
    Invoke-MinVersionRead
    Assert-Equal $script:Downloads.Count 0 "requests while it is off"
    Set-MinVersionRefresh $true
    $before = Get-Epoch
    Invoke-MinVersionRead
    $names = @($script:Downloads | ForEach-Object { ($_ -split '/releases/')[-1] })
    Assert-Equal ($names -join ",") "latest/VERSION,v2.0.5/SHA256SUMS,v2.0.5/SHA256SUMS.sig,v2.0.5/VERSION,v2.0.5/MIN_VERSION" "the first read"
    Assert-MinVersion "1.2.1" "recorded under the veto"
    Assert-True ((Read-StateText "min_version_checked") -cmatch '^at=[0-9]+\n\z') "min_version_checked: $(Read-StateText 'min_version_checked')"
    Assert-True ([long](Get-StateValues "min_version_checked")["at"] -ge $before) "the time of the read"
    Assert-True ((Get-Acl -LiteralPath (Join-Path $StateDir "min_version_checked")).GetOwner([System.Security.Principal.SecurityIdentifier]).Value -in $minContract.windows.sids) "min_version_checked's owner"
    Assert-Equal $script:Installs.Count 0 "msiexec ran"
    Assert-Equal $script:Installed.Version "1.2.3" "installed"
    Assert-True ($null -eq (Get-Journal) -and -not (Get-Last)["version"]) "the read left an outcome"
    Assert-True ($null -eq $script:DownloadsEnd) "the read's time limit stayed"
    Invoke-MinVersionRead
    Assert-Equal $script:Downloads.Count 5 "requests within the same day"
    $yesterday = (Get-Epoch) - $MinVersionPeriod - 1
    Write-StateText "min_version_checked" "at=$yesterday`n"
    Write-StateText "min_version_tried" "at=$yesterday`nversion=2.0.5`n"
    $script:Downloads.Clear()
    Invoke-MinVersionRead
    Assert-Equal ($script:Downloads -join ",") "https://mirror-one.test/releases/latest/VERSION" "requests when nothing is new"
    Assert-True ([long](Get-StateValues "min_version_checked")["at"] -ge $before) "a read with nothing new does not count"
    Set-MinVersionRefresh $false
    Write-StateText "min_version_checked" "at=$yesterday`n"
    Write-StateText "min_version_tried" "at=$yesterday`nversion=2.0.5`n"
    Invoke-MinVersionRead
    Assert-Equal $script:Downloads.Count 1 "requests once turned off"
}
Check "a daily read that fails is tried again later, not at once" {
    Reset-Machine
    Set-MinVersionRefresh $true
    Publish-TestRelease "mirror-one.test" "2.0.6" -MinVersion "1.2.2" -SignWith $otherKey | Out-Null
    Publish-Latest "2.0.6"
    $refusal = $null
    try { Invoke-MinVersionRead } catch { $refusal = $_.Exception.Message }
    Assert-True $refusal "a manifest another key signed was taken"
    Assert-Equal (Get-MinVersion) "" "recorded"
    Assert-True ($null -eq (Read-StateText "min_version_checked")) "a failed read counts as one"
    Assert-True ($null -eq $script:DownloadsEnd) "the read's time limit stayed"
    $count = $script:Downloads.Count
    Invoke-MinVersionRead
    Assert-Equal $script:Downloads.Count $count "tried again at once"
    Write-StateText "min_version_tried" ("at={0}`nversion=`n" -f ((Get-Epoch) - $MinVersionRetry - 1))
    Publish-TestRelease "mirror-one.test" "2.0.6" -MinVersion "1.2.2" | Out-Null
    Invoke-MinVersionRead
    Assert-MinVersion "1.2.2" "recorded at the next try"
    # An older release named as the latest is no read, and nothing goes down.
    Write-StateText "min_version_tried" ("at={0}`nversion=2.0.6`n" -f ((Get-Epoch) - $MinVersionPeriod - 1))
    Write-StateText "min_version_checked" ("at={0}`n" -f ((Get-Epoch) - $MinVersionPeriod - 1))
    $checked = Read-StateText "min_version_checked"
    Publish-Latest "2.0.5"
    $refusal = $null
    try { Invoke-MinVersionRead } catch { $refusal = $_.Exception.Message }
    Assert-True ($refusal -match "2\.0\.5") "an older latest release was read: $refusal"
    Assert-Equal (Read-StateText "min_version_checked") $checked "an older latest release counts as a read"
    Assert-MinVersion "1.2.2" "recorded"
}
# Value: protects=a host installed for a server of its own never asking fivenines.io or GitHub for the daily read; fails_when=the read picks an address itself, falls back to the mirrors when the record cannot be used or that server does not answer, or does so while an earlier update stays open; why_new=the read and the recorded server came apart; seam=the registry value is scripted, local mirrors, msiexec and health scripted; no_claim=the registry read and the real downloads, which ci/windows-own-server.ps1 plays
Check "the daily read asks the recorded server alone, whatever happens" {
    $script:Recorded = $null
    function Get-RecordedServer {
        if ($script:Recorded -eq "unusable") { throw "the server recorded for this host is not an address" }
        return $script:Recorded
    }
    function Set-ReadDue {
        $script:Downloads.Clear()
        Write-StateText "min_version_checked" "at=1000`n"
        Write-StateText "min_version_tried" "at=1000`nversion=`n"
    }
    $files = @("latest/VERSION") + @("SHA256SUMS", "SHA256SUMS.sig", "VERSION", "MIN_VERSION" | ForEach-Object { "v2.0.6/$_" })
    $wholeRead = ($files | ForEach-Object { "https://monitor.test/agent/$_" }) -join ","
    $agent = Join-Path $MirrorRoot "monitor.test\agent"
    New-Item -ItemType Directory -Path (Join-Path $agent "latest") -Force | Out-Null
    $released = Publish-TestRelease "monitor.test" "2.0.6" -MinVersion "1.2.1"
    Copy-Item -LiteralPath $released -Destination $agent -Recurse
    $latest = Join-Path $agent "latest\VERSION"
    [System.IO.File]::WriteAllText($latest, "2.0.6`n", [System.Text.Encoding]::ASCII)
    # fivenines.io's mirrors serve another one, which must not be seen.
    Publish-TestRelease "mirror-one.test" "2.0.7" -MinVersion "1.2.2" | Out-Null
    Publish-Latest "2.0.7"

    # An update that stays open: its rollback's msiexec fails at every run.
    Reset-Machine
    $script:Verdicts["1.2.5"] = "answer"
    $script:InstallCodes["1.2.3"] = 1603
    Request-Version "1.2.5" "n1"
    Set-MinVersionRefresh $true
    foreach ($open in @($true, $false)) {
        $what = if ($open) { "an update open" } else { "no update open" }
        if ($open) {
            $script:Recorded = "unusable"
            Invoke-UpdaterRun -Now $false -NowVersion ""
            Assert-Equal (Get-Journal)["phase"] "rolling_back" "journal phase"
        } else {
            Reset-Machine
            Set-MinVersionRefresh $true
        }
        $before = Get-MinVersion
        $script:Recorded = "unusable"
        Set-ReadDue
        Assert-Failure { Invoke-MinVersionRead } "failed" "download"
        Assert-Equal $script:Downloads.Count 0 "requests with a record that cannot be used ($what)"
        Assert-Equal (Read-StateText "min_version_checked") "at=1000`n" "a failed read counts as one ($what)"
        Assert-Equal (Get-MinVersion) $before "recorded by a failed read ($what)"
        Invoke-MinVersionRead
        Assert-Equal $script:Downloads.Count 0 "tried again at once ($what)"

        $script:Recorded = "https://monitor.test"
        Set-ReadDue
        Invoke-MinVersionRead
        Assert-Equal ($script:Downloads -join ",") $wholeRead "requests with a recorded server ($what)"
        Assert-MinVersion "1.2.1" "recorded from it ($what)"
        Assert-True ([long](Get-StateValues "min_version_checked")["at"] -gt 1000) "the read does not count ($what)"
    }
    # It does not answer: no other is tried.
    Remove-Item -LiteralPath $latest -Force
    Set-ReadDue
    $refusal = $null
    try { Invoke-MinVersionRead } catch { $refusal = $_.Exception.Message }
    Assert-True $refusal "a read nobody answered passed"
    Assert-Equal ($script:Downloads -join ",") "https://monitor.test/agent/latest/VERSION" "requests when it does not answer"
}
# Value: protects=a program telling this updater from an earlier one without changing the host; fails_when=-Features prints anything else, fails, or makes the state directory; why_new=new switch; seam=none (a process of its own, on the real %ProgramData%); no_claim=an account that is no administrator
Check "-Features prints what the updater keeps and touches nothing" {
    $copyDir = New-Scratch
    Copy-Item -LiteralPath $updater -Destination $copyDir
    $real = Join-Path $env:ProgramData "fivenines_updater"
    $existed = Test-Path -LiteralPath $real
    $said = & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $copyDir "fivenines_updater.ps1") -Features
    Assert-Equal $LASTEXITCODE 0 "exit code"
    Assert-Equal (@($said) -join "|") $minContract.feature_line "output"
    Assert-Equal (Test-Path -LiteralPath $real) $existed "the state directory's presence"
    Assert-Equal @(Get-ChildItem -LiteralPath $copyDir -Force).Count 1 "files beside the script"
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
# Value: protects=automatic updates staying off for an agent installed below a folder other accounts can change, though the updater itself is under %ProgramFiles%; fails_when=only the script's folder is checked, a task registered before is left, or an agent in a folder only administrators can change loses its task; why_new=the updater's folder and the agent's can be two; seam=a test service key; no_claim=which folder the MSI gives the service, which the smoke-msi-folder job shows
Check "a release is whole with its service and files, and the task is not registered when others can change its folder" {
    $savedService = $ServiceName
    $ServiceName = "fivenines-updater-test-" + [Guid]::NewGuid().ToString("N").Substring(0, 8)
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
    $safeDir = Join-Path $env:ProgramFiles $ServiceName
    $openDir = Join-Path $root $ServiceName
    try {
        foreach ($dir in $safeDir, $openDir) {
            New-Item -ItemType Directory -Path $dir | Out-Null
            Set-Content -LiteralPath (Join-Path $dir $AgentExeName) -Value "x" -Encoding ASCII
        }
        $safeScript = Join-Path $safeDir "fivenines_updater.ps1"
        Copy-Item -LiteralPath $updater -Destination $safeScript
        foreach ($path in $safeDir, $safeScript, (Join-Path $safeDir $AgentExeName)) { Set-FileOwner $path "S-1-5-32-544" }
        New-Item -Path $key -Force | Out-Null
        New-ItemProperty -LiteralPath $key -Name ImagePath -Value "`"$safeDir\fivenines-agent-service.exe`"" -PropertyType ExpandString -Force | Out-Null
        # The same machine: whole, then with one of its parts gone, or a service
        # that Windows Installer made again.
        ${function:Test-AgentWhole} = $script:RealWhole
        $MsiInstallDir = $safeDir
        Assert-True (Test-AgentWhole) "a whole release read as broken"
        foreach ($file in $safeScript, (Join-Path $safeDir $AgentExeName)) {
            Rename-Item -LiteralPath $file -NewName "gone"
            Assert-True (-not (Test-AgentWhole)) "whole without $file"
            Rename-Item -LiteralPath (Join-Path $safeDir "gone") -NewName (Split-Path -Leaf $file)
        }
        New-ItemProperty -LiteralPath $key -Name ObjectName -Value "LocalSystem" -Force | Out-Null
        Assert-True (-not (Test-AgentWhole)) "whole with a service that has no account"
        Remove-ItemProperty -LiteralPath $key -Name ObjectName
        function Test-ServiceRunsAsAgentAccount { return $true }
        foreach ($code in 0, 1056, 1058, 1069) {
            ${function:sc.exe} = { $global:LASTEXITCODE = $code }
            Assert-Equal (Test-AgentWhole) ($code -ne 1069) "whole when its start gives $code"
        }
        Remove-Item -LiteralPath "function:sc.exe"
        $service, $ServiceName = $ServiceName, "$ServiceName-none"
        Assert-True (-not (Test-AgentWhole)) "whole without its service"
        $ServiceName = $service
        Register-UpdaterTask $safeScript
        Assert-True (Get-ScheduledTask -TaskPath $TaskFolder -TaskName $TaskName -ErrorAction SilentlyContinue) "the task was not registered"
        New-ItemProperty -LiteralPath $key -Name ImagePath -Value "`"$openDir\fivenines-agent-service.exe`"" -PropertyType ExpandString -Force | Out-Null
        Register-UpdaterTask $safeScript 3>$null
        Assert-True (-not (Get-ScheduledTask -TaskPath $TaskFolder -TaskName $TaskName -ErrorAction SilentlyContinue)) "the task stayed"
    } finally {
        Unregister-UpdaterTask | Out-Null
        Remove-Item -LiteralPath $key -Recurse -Force -ErrorAction SilentlyContinue
        foreach ($dir in $safeDir, $openDir) { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
        $ServiceName = $savedService
    }
}
# The updater's own file with its state directory under $Base, and these
# checks' own task folder and registry key; the release installed kept.
function New-RecoveryMachine {
    param([string]$Base)

    New-Item -ItemType Directory -Path $Base | Out-Null
    Set-FileOwner $Base "S-1-5-32-544"
    $script:UpdaterScript = Join-Path $Base "updater.ps1"
    $text = [System.IO.File]::ReadAllText($updater, [System.Text.Encoding]::ASCII)
    foreach ($change in @(
        @('[Environment]::GetFolderPath("CommonApplicationData")', "'$Base'"),
        @('$TaskFolder = "\Fivenines\"', "`$TaskFolder = '$TaskFolder'"),
        @('$VetoKey = "HKLM:\SOFTWARE\Five-Nines.io\fivenines-agent"', "`$VetoKey = '$VetoKey'")
    )) {
        Assert-True ($text.Contains($change[0])) "the updater says otherwise: $($change[0])"
        $text = $text.Replace($change[0], $change[1])
    }
    [System.IO.File]::WriteAllText($script:UpdaterScript, $text, [System.Text.Encoding]::ASCII)
    $script:StateDir = Join-Path $Base "fivenines_updater"
    $script:MsiDir = Join-Path $script:StateDir "msi"
    Reset-RecoveryMachine
}
function Reset-RecoveryMachine {
    Reset-Machine
    $msi = Join-Path $MirrorRoot "mirror-one.test\releases\v1.2.3\$MsiName"
    Add-KeptMsi -Version "1.2.3" -Source $msi -Sha (Get-Sha256 $msi) -Code (Get-TestCode "1.2.3") -Signed $false -Committed $true
}
# Runs what the recovery task runs, as this account; its exit code.
function Invoke-RecoveryAction {
    $action = @((Get-ScheduledTask -TaskPath $TaskFolder -TaskName $RecoveryTaskName).Actions)[0]
    return (Start-Process $action.Execute -ArgumentList $action.Arguments -Wait -PassThru -WindowStyle Hidden).ExitCode
}
# Whether the recovery task and its copy are there: "task copy".
function Get-RecoveryLeft {
    $task = Get-ScheduledTask -TaskPath $TaskFolder -TaskName $RecoveryTaskName -ErrorAction SilentlyContinue
    return "{0} {1}" -f [int][bool]$task, [int](Test-Path -LiteralPath (Join-Path $StateDir $RecoveryScriptName))
}
# Value: protects=the recovery task on a real machine: SYSTEM runs the copy made for it, by its full path, only while that file, its directory and the kept MSI are the administrators' alone, never beside another run, and an uninstall takes both away; fails_when=a changed copy runs, a directory or an MSI others can change is used, a run under way is not waited for, a leftover stays, or an uninstall takes files from a directory the updater did not make; why_new=new task; seam=the updater's own file with another %ProgramData%, run as the runner's account; no_claim=an update cut by a real stop
Check "the recovery task runs its own copy only, alone, and goes" {
    ${function:Register-RecoveryTask} = $script:RealRegisterRecovery
    ${function:Unregister-RecoveryTask} = $script:RealUnregisterRecovery
    ${function:Test-RecoveryTask} = $script:RealTestRecovery
    ${function:Get-UnsafeRecoveryPath} = $script:RealUnsafeRecovery
    $saved = @($StateDir, $MsiDir, $UpdaterScript)
    $base = Join-Path $env:ProgramFiles ("fivenines-updater-test-" + [Guid]::NewGuid().ToString("N").Substring(0, 8))
    $users = New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-545")), "Modify", "Allow")
    try {
        New-RecoveryMachine $base
        $copy = Join-Path $StateDir $RecoveryScriptName
        $msi = Get-KeptMsiPath "1.2.3"
        Register-RecoveryTask "1.2.3"
        Assert-Equal (Get-RecoveryLeft) "1 1" "task and copy once made"
        Assert-True (Test-RecoveryTask) "the task and its copy read as missing"
        # The copy without its task, or the task without its copy, is none.
        Unregister-ScheduledTask -TaskPath $TaskFolder -TaskName $RecoveryTaskName -Confirm:$false
        Assert-Equal "$(Get-RecoveryLeft) $(Test-RecoveryTask)" "0 1 False" "task, copy and answer with the copy alone"
        Register-RecoveryTask "1.2.3"
        Remove-Item -LiteralPath $copy -Force
        Assert-Equal "$(Get-RecoveryLeft) $(Test-RecoveryTask)" "1 0 False" "task, copy and answer with the task alone"
        Register-RecoveryTask "1.2.3"
        Assert-Equal "$(Get-RecoveryLeft) $(Test-RecoveryTask)" "1 1 True" "task, copy and answer once made again"
        Assert-Equal (Get-Sha256 $copy) (Get-Sha256 $UpdaterScript) "the copy"
        $task = Get-ScheduledTask -TaskPath $TaskFolder -TaskName $RecoveryTaskName
        Assert-True ($task.Principal.UserId -in @("SYSTEM", "S-1-5-18", "NT AUTHORITY\SYSTEM")) ("principal {0}" -f $task.Principal.UserId)
        Assert-True (@($task.Actions)[0].Arguments -like "*ReadAllBytes('$copy')*-Recover;*") ("arguments {0}" -f @($task.Actions)[0].Arguments)

        # Another run of the updater: nothing is touched.
        $lock = New-Object System.IO.FileStream((Join-Path $StateDir "lock"), [System.IO.FileMode]::OpenOrCreate, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
        try { $code = Invoke-RecoveryAction } finally { $lock.Dispose() }
        Assert-Equal "$code $(Get-RecoveryLeft)" "0 1 1" "exit code, task and copy beside another run"
        # No update open, a task left behind: it goes, by itself.
        Assert-Equal "$(Invoke-RecoveryAction) $(Get-RecoveryLeft)" "0 0 0" "exit code, task and copy with no update open"

        foreach ($path in @($copy, $StateDir, $msi)) {
            Register-RecoveryTask "1.2.3"
            Assert-Equal (Get-RecoveryLeft) "1 1" "task and copy before $path"
            Save-Journal @{ phase = "installing"; target = "1.2.6"; from = "1.2.3"; from_code = (Get-TestCode "1.2.3"); started = "1"; window = "300"; account = $script:AgentSid; account_name = "fivenines-agent" }
            $acl = Get-Acl -LiteralPath $path
            $acl.AddAccessRule($users)
            Set-Acl -LiteralPath $path -AclObject $acl
            Assert-Equal "$(Invoke-RecoveryAction) $(Get-RecoveryLeft)" "1 0 1" "exit code, task and copy when others can change $path"
            Assert-True ([bool](Get-Journal)) "the journal was dropped when others can change $path"
            Clear-Journal
            $acl = Get-Acl -LiteralPath $path
            [void]$acl.RemoveAccessRule($users)
            Set-Acl -LiteralPath $path -AclObject $acl
        }
        # Another file in the copy's place never runs.
        Register-RecoveryTask "1.2.3"
        $ran = Join-Path $base "ran"
        [System.IO.File]::WriteAllText($copy, "Set-Content -LiteralPath '$ran' -Value 1`n")
        Assert-Equal "$(Invoke-RecoveryAction) $(Get-RecoveryLeft)" "1 0 1" "exit code, task and copy with another file there"
        Assert-True (-not (Test-Path -LiteralPath $ran)) "another file ran"
        # The directory gone and a link in its place, to the very same copy.
        Reset-RecoveryMachine
        Register-RecoveryTask "1.2.3"
        $aside = "$StateDir-aside"
        $other = Join-Path $base "other"
        Close-StateDirectory
        Move-Item -LiteralPath $StateDir -Destination $aside
        New-Item -ItemType Directory -Path $other | Out-Null
        Copy-Item -LiteralPath (Join-Path $aside $RecoveryScriptName) -Destination $other
        New-Item -ItemType Junction -Path $StateDir -Value $other | Out-Null
        try {
            Assert-Equal "$(Invoke-RecoveryAction) $(Get-RecoveryLeft)" "1 0 1" "exit code, task and copy behind a link"
            Assert-Equal ((Get-ChildItem -LiteralPath $other -Force | ForEach-Object { $_.Name }) -join ",") $RecoveryScriptName "files behind the link"
        } finally {
            [System.IO.Directory]::Delete($StateDir)
            Move-Item -LiteralPath $aside -Destination $StateDir
        }
        # The MSI's custom action on a full uninstall.
        Register-RecoveryTask "1.2.3"
        Assert-Equal (Get-RecoveryLeft) "1 1" "task and copy before the uninstall"
        Close-StateDirectory
        & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $UpdaterScript -UnregisterTask
        Assert-Equal "$LASTEXITCODE $(Get-RecoveryLeft)" "0 0 0" "exit code, task and copy after the uninstall"
        Assert-True (-not (Test-Path -LiteralPath $StateDir)) "the state directory stayed after the uninstall"
        # A directory the updater did not make keeps its files; the task goes.
        Reset-RecoveryMachine
        Register-RecoveryTask "1.2.3"
        Close-StateDirectory
        $before = (Get-ChildItem -LiteralPath $StateDir -Recurse -Force | ForEach-Object { $_.FullName } | Sort-Object) -join "`n"
        Set-FileOwner $StateDir $script:AgentSid
        & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $UpdaterScript -UnregisterTask
        Assert-Equal "$LASTEXITCODE $(Get-RecoveryLeft)" "0 0 1" "exit code, task and copy after the uninstall, the directory another account's"
        Assert-Equal ((Get-ChildItem -LiteralPath $StateDir -Recurse -Force | ForEach-Object { $_.FullName } | Sort-Object) -join "`n") $before "files of a directory the updater did not make"
        # What a run that ended while it made the task leaves.
        Reset-RecoveryMachine
        New-Item -ItemType Directory -Path (Join-Path $StateDir "work") -Force | Out-Null
        $WorkRoot = Join-Path $StateDir "work"
        Save-ReleaseProof "1.2.3"
        Assert-Equal @(Get-ChildItem -LiteralPath $StateDir -Filter "recovery*").Count 3 "files kept"
        Remove-EndedRecovery
        Assert-Equal @(Get-ChildItem -LiteralPath $StateDir -Filter "recovery*").Count 0 "files left"
        # Nor is one made to run a file others can change.
        Reset-RecoveryMachine
        New-Item -ItemType Directory -Path $WorkRoot -Force | Out-Null
        $acl = Get-Acl -LiteralPath $base
        $acl.AddAccessRule($users)
        Set-Acl -LiteralPath $base -AclObject $acl
        Register-RecoveryTask "1.2.3"
        Assert-Equal (Get-RecoveryLeft) "0 0" "task and copy in a folder others can change"
        $said = [System.IO.File]::ReadAllText((Join-Path $StateDir "updater.log"))
        Assert-True ($said -match "no recovery task for this update: .* can be changed by another account") "why there is none: $said"
    } finally {
        try { Unregister-RecoveryTask } catch { }
        Close-StateDirectory
        $script:StateDir, $script:MsiDir, $script:UpdaterScript = $saved
        Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction SilentlyContinue
        Unregister-UpdaterTask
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
