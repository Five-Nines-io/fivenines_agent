# The next release over a published one, on a real Windows with a real Windows
# Installer and the real %ProgramData% (windows.yml's
# smoke-msi-over-published job).
#
# A published release is installed as an operator installs it and its updater
# runs once, through its scheduled task, as SYSTEM: that run makes the state
# directory. This build's A is installed over it, and A's updater, through its
# own task, goes on with the directory it finds. The server then asks for B,
# which that updater installs, and the agent is uninstalled.
#
# The published updater takes only the packages the release key signed, so it
# is not the one that installs A here. With -Take, in place of A and B, it is:
# the server asks for that version, a published one, and the published updater
# installs it by itself, from the release mirrors.
#
# -Published: the MSI of a published release, its hash checked by the caller.
# -Packages: the updater E2E packages build-msi makes (updater-a.msi,
# updater-b.msi and their throwaway release key; their updater reads
# 127.0.0.1:18443 in place of the release mirrors).
# -Take: a version published after that release.
#
# Run it on a machine that can be thrown away.
param(
    [Parameter(Mandatory = $true)][string]$Published,
    [string]$Packages,
    [string]$Take,
    [Parameter(Mandatory = $true)][string]$Logs
)
$ErrorActionPreference = "Stop"

$Published = (Resolve-Path -LiteralPath $Published).Path
if ([bool]$Packages -eq [bool]$Take) { throw "give -Packages or -Take" }
if ($Packages) { $Packages = (Resolve-Path -LiteralPath $Packages).Path }
New-Item -ItemType Directory -Force -Path $Logs | Out-Null
$Logs = (Resolve-Path -LiteralPath $Logs).Path
. ./ci/windows-agent-running.ps1

$Service = "fivenines-agent"
$Config = Join-Path $env:ProgramData "fivenines_agent"
$State = Join-Path $env:ProgramData "fivenines_updater"
$Folder = Join-Path $env:ProgramFiles "fivenines-agent"
$TaskPath = "\Fivenines\"
$TaskName = "fivenines-agent-updater"
$MsiName = "fivenines-agent-windows-amd64.msi"
$Lab = Join-Path $env:RUNNER_TEMP "over-published"
$Api = Join-Path $Lab "api"
$Mirror = Join-Path $Lab "mirror"
foreach ($dir in $Api, $Mirror) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
$ApiPort = 18771
$Swapped = "ci-over-published-swapped"

function Write-Step([string]$text) { Write-Host ("== {0:HH:mm:ss} {1}" -f (Get-Date), $text) }
function Get-Now { return [double]((Get-Date).ToUniversalTime() - [datetime]"1970-01-01").TotalSeconds }
function Get-Text([string]$path) { try { return [System.IO.File]::ReadAllText($path) } catch { return "" } }
function Get-Task { return Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue }
function Wait-Until([string]$what, [int]$seconds, [scriptblock]$held) {
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    while (-not (& $held)) {
        if ($watch.Elapsed.TotalSeconds -gt $seconds) { throw "not after $seconds seconds: $what" }
        Start-Sleep -Seconds 1
    }
}
function Get-Products {
    return @(Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*" -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -eq "Fivenines Monitoring Agent" })
}
function Get-AccountSid {
    $name = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$Service").ObjectName -replace '^\.\\', "$env:COMPUTERNAME\"
    return (New-Object System.Security.Principal.NTAccount $name).Translate([System.Security.Principal.SecurityIdentifier]).Value
}
function Invoke-Msi([string]$arguments, [string]$log) {
    $process = Start-Process msiexec -ArgumentList "$arguments /qn /norestart /l*v `"$Logs\$log`"" -Wait -PassThru
    if ($process.ExitCode -ne 0) { throw "msiexec $arguments exited $($process.ExitCode)" }
}
function Set-Control($control) { [System.IO.File]::WriteAllText((Join-Path $Api "control.json"), ($control | ConvertTo-Json -Compress)) }
function Get-Requests([double]$since) {
    $path = Join-Path $Api "requests.jsonl"
    if (-not (Test-Path -LiteralPath $path)) { return @() }
    return @(Get-Content -LiteralPath $path | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object { $_.t -ge $since })
}
# A tick of the agent of that version since $since, with the token it was given.
function Test-Tick([string]$version, [double]$since) {
    return @(Get-Requests $since | Where-Object { $_.path -eq "/collect" -and -not $_.get_config -and $_.version -eq $version -and $_.token -ceq $Swapped }).Count -gt 0
}
function Get-StatusValue([string]$key) {
    if ((Get-Text (Join-Path $State "status")) -match "(?m)^$key=([^\r\n]*)") { return $Matches[1] }
    return "(not said)"
}

# What tells one directory from another of the same name.
function Get-DirectoryId([string]$path) {
    $said = (& fsutil.exe file queryFileID $path | Out-String).Trim()
    $ids = @([regex]::Matches($said, "0x[0-9a-fA-F]+") | ForEach-Object { $_.Value })
    if ($LASTEXITCODE -ne 0 -or $ids.Count -ne 1) { throw "fsutil printed no single file id: $said" }
    return $ids[0]
}

# One run of the updater's task, as SYSTEM, started here, after any run in
# progress, and a few seconds after the last one started, so that their times
# tell them apart. Each run writes its status, one that finds nothing to do too:
# one written before this run started is not its own.
function Invoke-Updater([string]$label) {
    $as = (Get-Task).Principal.UserId
    if ($as -notin "SYSTEM", "S-1-5-18", "NT AUTHORITY\SYSTEM") { throw "the updater's task runs as $as ($label)" }
    Wait-Until "the run in progress has ended ($label)" 900 { (Get-Task).State -ne "Running" -and (Get-ScheduledTaskInfo -TaskPath $TaskPath -TaskName $TaskName).LastRunTime -lt (Get-Date).AddSeconds(-4) }
    $before = (Get-Date).AddSeconds(-2)
    $second = [long][Math]::Floor((Get-Now))
    Start-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName
    Wait-Until "the updater's task has run ($label)" 1200 {
        # 267009 and 267045: still running, or started or queued again by its
        # own trigger between these two looks.
        $ended = (Get-Task).State -ne "Running"
        $script:Run = Get-ScheduledTaskInfo -TaskPath $TaskPath -TaskName $TaskName
        $ended -and $script:Run.LastRunTime -ge $before -and $script:Run.LastTaskResult -notin 267009, 267045
    }
    Write-Host ("  the task ended with {0}" -f $script:Run.LastTaskResult)
    Get-Content -LiteralPath (Join-Path $State "updater.log") -Tail 12 -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "    $_" }
    Write-Host ("  status: " + ((Get-Text (Join-Path $State "status")) -replace "\r?\n", " "))
    if ($script:Run.LastTaskResult -ne 0) { throw "the updater's run ended with $($script:Run.LastTaskResult) ($label)" }
    $wrote = Get-StatusValue "last_run"
    if ($wrote -notmatch "^\d+$" -or [long]$wrote -lt $second) { throw "the status is of a run at $wrote, not of this one, started at $second ($label)" }
}

# The updater's task off, and its runs ended. A disabled task does not say that
# it still runs: Task Scheduler is asked for its instances, one accepted just
# before included, and Windows for their processes, until ten looks in a row
# find neither.
function Stop-Updater {
    Get-Task | Disable-ScheduledTask | Out-Null
    $scheduler = New-Object -ComObject Schedule.Service
    $scheduler.Connect()
    $script:Quiet = 0
    Wait-Until "no run of the updater is left" 900 {
        $instances = $scheduler.GetFolder($TaskPath.TrimEnd("\")).GetTask($TaskName).GetInstances(0).Count
        $processes = @(Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" | Where-Object { $_.CommandLine -like "*fivenines_updater.ps1*-Once*" }).Count
        if ($instances + $processes -eq 0) { $script:Quiet++ } else { $script:Quiet = 0 }
        $script:Quiet -ge 10
    }
}

# The state directory as a run of the updater leaves it: a directory of its
# own, owned by SYSTEM or Administrators, that inherits nothing, where those
# two can do everything and the agent's account can read, and no one else
# anything.
function Assert-Rights([string]$label) {
    $item = Get-Item -LiteralPath $State -Force
    if (-not $item.PSIsContainer -or ([int]$item.Attributes -band 0x400) -ne 0) { throw "$State is not a plain directory ($label)" }
    $sids = [System.Security.Principal.SecurityIdentifier]
    $acl = Get-Acl -LiteralPath $State
    Write-Host "  $($acl.Sddl)"
    $owner = $acl.GetOwner($sids).Value
    if ($owner -notin "S-1-5-18", "S-1-5-32-544") { throw "$State is owned by $owner ($label)" }
    if (-not $acl.AreAccessRulesProtected) { throw "$State inherits rights ($label)" }
    $said = @($acl.GetAccessRules($true, $true, $sids) | ForEach-Object { "{0} {1} {2} {3} {4}" -f $_.IdentityReference.Value, $_.AccessControlType, [int]$_.FileSystemRights, [int]$_.InheritanceFlags, [int]$_.PropagationFlags } | Sort-Object)
    $full = [int][System.Security.AccessControl.FileSystemRights]::FullControl
    $read = [int][System.Security.AccessControl.FileSystemRights]"ReadAndExecute, Synchronize"
    $meant = @("S-1-5-18 Allow $full 3 0", "S-1-5-32-544 Allow $full 3 0", "$script:Sid Allow $read 0 0" | Sort-Object)
    if (($said -join ", ") -cne ($meant -join ", ")) { throw "the rights of $State are '$($said -join "', '")', not '$($meant -join "', '")' ($label)" }
}
# And after a run: its status, and nobody holds the directory open any more.
function Assert-State([string]$label, [string]$version) {
    Assert-Rights $label
    if ((Get-StatusValue "updater_version") -ne $version) { throw "the status is of the updater $(Get-StatusValue 'updater_version'), not $version ($label)" }
    # Renamed and put back. The agent reads a file there for a moment.
    Wait-Until "$State is free to be renamed ($label)" 60 {
        try { [System.IO.Directory]::Move($State, "$State-moved"); [System.IO.Directory]::Move("$State-moved", $State); $true } catch { $false }
    }
}

# Not one request with another token since the first agent settled: the server
# would answer it with the token the files are compared to.
function Assert-Token {
    if (-not $script:Settled) { return }
    $others = @(Get-Requests $script:Settled | Where-Object { $_.token -cne $Swapped })
    if ($others.Count -gt 0) { throw "$($others.Count) requests with another token, the first of the agent $($others[0].version) to $($others[0].path)" }
}

# The agent of that version, alone, as the same account, with its files as
# they were, started since and reporting.
function Assert-Agent([string]$version, [datetime]$after) {
    $products = @(Get-Products)
    if ($products.Count -ne 1 -or $products[0].DisplayVersion -ne $version) { throw "installed: $(@($products | ForEach-Object { $_.DisplayVersion }) -join ', '), not $version alone" }
    if ((Get-AccountSid) -ne $script:Sid) { throw "the service runs as another account on $version" }
    foreach ($name in $script:Kept.Keys) {
        if ([System.Convert]::ToBase64String([System.IO.File]::ReadAllBytes((Join-Path $Config $name))) -cne $script:Kept[$name]) { throw "$name is not what it was" }
    }
    $since = Get-Now
    $fault = Get-AgentFault -StartedAfter $after
    if ($fault) { throw "the agent $version does not run: $fault" }
    Wait-Until "a tick of the agent $version" 240 { Test-Tick $version $since }
    Assert-Token
    if (-not (Get-Task)) { throw "the updater's task is gone" }
}

# The server asks for $to, which the updater of $from installs.
function Invoke-Update([string]$from, [string]$to) {
    Write-Step "the server asks for $to"
    Set-Control @{ agent_update = @{ version = $to; retry = "over-1" } }
    Wait-Until "the agent's request for $to" 180 { (Get-Text (Join-Path $Config "update_request")) -match "(?m)^version=$([regex]::Escape($to))\r?$" }
    $began = Get-Date
    Invoke-Updater "$from to $to"
    Assert-Agent $to $began
    $last = "last_version", "last_from", "last_result" | ForEach-Object { Get-StatusValue $_ }
    if (($last -join " ") -ne "$to $from installed") { throw "the status says '$($last -join ' ')'" }
    Assert-State "after the update" $to
    if ((Get-DirectoryId $State) -ne $script:Id) { throw "the update made another $State" }
}

$openssl = (Get-Command openssl -ErrorAction SilentlyContinue).Source
if (-not $openssl) { $openssl = Join-Path $env:ProgramFiles "Git\usr\bin\openssl.exe" }
$env:MSYS_NO_PATHCONV = "1"
$env:MSYS2_ARG_CONV_EXCL = "*"
function Invoke-OpenSsl {
    $ErrorActionPreference = "Continue"
    & $openssl @args 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "openssl $($args -join ' ') failed" }
}

Invoke-Expression ([regex]::Match([System.IO.File]::ReadAllText((Resolve-Path "fivenines_setup.ps1").Path), "(?ms)^function Get-MsiProperty \{.*?^\}").Value)
$Old = [string](Get-MsiProperty -MsiPath $Published -Name "ProductVersion")
if ($Packages) {
    $MsiA = Join-Path $Packages "updater-a.msi"
    $MsiB = Join-Path $Packages "updater-b.msi"
    $A, $B = foreach ($msi in $MsiA, $MsiB) { [string](Get-MsiProperty -MsiPath $msi -Name "ProductVersion") }
}
$next = if ($Take) { $Take } else { $A }
Write-Host "published = $Old, next = $next, on $((Get-CimInstance Win32_OperatingSystem).Caption)"
if ([version]$Old -ge [version]$next) { throw "$Old is no release before $next" }
$programs = @()
$trusted = $null
$Settled = $null
try {
    $programs += Start-Process -FilePath python -ArgumentList @("ci/windows_mock_api.py", $ApiPort, "`"$Api`"", $Swapped) -PassThru -NoNewWindow
    if ($Packages) {
        # A and B, as the release mirrors publish them.
        foreach ($release in @($A, $MsiA), @($B, $MsiB)) {
            $dir = Join-Path $Mirror "releases\v$($release[0])"
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            Copy-Item -LiteralPath $release[1] -Destination (Join-Path $dir $MsiName)
            [System.IO.File]::WriteAllText((Join-Path $dir "VERSION"), "$($release[0])`n")
            $sums = -join ($MsiName, "VERSION" | ForEach-Object { "{0}  {1}`n" -f (Get-FileHash -LiteralPath (Join-Path $dir $_) -Algorithm SHA256).Hash.ToLowerInvariant(), $_ })
            [System.IO.File]::WriteAllText((Join-Path $dir "SHA256SUMS"), $sums)
            Invoke-OpenSsl dgst -sha256 -sign (Join-Path $Packages "release.key") -out (Join-Path $dir "SHA256SUMS.sig") (Join-Path $dir "SHA256SUMS")
        }
        $tlsKey = Join-Path $Lab "tls.key"
        $tlsCrt = Join-Path $Lab "tls.crt"
        Invoke-OpenSsl req -x509 -newkey rsa:2048 -nodes -keyout $tlsKey -out $tlsCrt -days 2 -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1"
        $trusted = Import-Certificate -FilePath $tlsCrt -CertStoreLocation Cert:\LocalMachine\Root
        $server = Join-Path $Lab "mirror_server.py"
        [System.IO.File]::WriteAllText($server, @'
import functools, http.server, ssl, sys
port, root, cert, key = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=root)
httpd = http.server.ThreadingHTTPServer(("127.0.0.1", port), handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(cert, key)
httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
httpd.serve_forever()
'@)
        $programs += Start-Process -FilePath python -ArgumentList @("`"$server`"", 18443, "`"$Mirror`"", "`"$tlsCrt`"", "`"$tlsKey`"") -PassThru -NoNewWindow -RedirectStandardError (Join-Path $Logs "mirror.log")
        Wait-Until "the mirror answers over trusted HTTPS" 30 {
            try { Invoke-WebRequest -Uri "https://127.0.0.1:18443/releases/v$A/VERSION" -UseBasicParsing | Out-Null; $true } catch { $false }
        }
    }

    Write-Step "the published $Old is installed"
    if (@(Get-Products).Count -gt 0) { throw "an agent is already installed here" }
    foreach ($dir in $State, $Config) { if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force } }
    # The published MSI starts its service while it installs, before .env is
    # written: that first start reads the release's own default address, with a
    # token made up here.
    Invoke-Msi "/i `"$Published`" TOKEN=ci-over-published-token" "install-published.log"
    [System.IO.File]::WriteAllText((Join-Path $Config ".env"), "API_URL=localhost:$ApiPort`r`n")
    $began = Get-Date
    Restart-Service -Name $Service
    Wait-Until "the token the server gave" 240 { (Get-Text (Join-Path $Config "TOKEN")).Trim() -ceq $Swapped }
    $script:Sid = Get-AccountSid
    $script:Kept = @{}
    foreach ($name in "TOKEN", ".env", "MACHINE_ID") {
        $path = Join-Path $Config $name
        if (Test-Path -LiteralPath $path) { $script:Kept[$name] = [System.Convert]::ToBase64String([System.IO.File]::ReadAllBytes($path)) }
    }
    Write-Host "  kept across the releases: $(@($script:Kept.Keys | Sort-Object) -join ', ')"
    Assert-Agent $Old $began
    $script:Settled = Get-Now

    Write-Step "the first run of the updater of $Old makes the state directory"
    Invoke-Updater "the published release's"
    Assert-State "after $Old's run" $Old
    $script:Id = Get-DirectoryId $State
    Write-Host "  $State is $($script:Id)"

    if ($Take) {
        Invoke-Update $Old $Take

        Write-Step "the updater of $Take goes on with the same directory"
        Invoke-Updater "$Take's first"
        Assert-State "after $Take's run" $Take
        if ((Get-DirectoryId $State) -ne $script:Id) { throw "the updater of $Take made another $State" }
    } else {
        Write-Step "$A is installed over it"
        # A run in the middle of the install finds the service without its
        # account, and takes that one's right until the next run.
        Stop-Updater
        $began = Get-Date
        Invoke-Msi "/i `"$MsiA`"" "install-a.log"
        Assert-Agent $A $began
        if ((Get-DirectoryId $State) -ne $script:Id) { throw "the install replaced $State" }
        Assert-Rights "after $A's install"
        Get-Task | Enable-ScheduledTask | Out-Null

        Write-Step "the updater of $A goes on with the same directory"
        Invoke-Updater "A's first"
        Assert-State "after $A's run" $A
        if ((Get-DirectoryId $State) -ne $script:Id) { throw "the updater of $A made another $State" }

        Invoke-Update $A $B
    }

    Write-Step "the uninstall"
    # A run would hold the state directory, which an uninstall then leaves,
    # with a warning.
    Stop-Updater
    Invoke-Msi "/x $(@(Get-Products)[0].PSChildName)" "uninstall.log"
    Assert-Token
    if (@(Get-Products).Count -gt 0) { throw "the agent is still listed" }
    if (Get-Service -Name $Service -ErrorAction SilentlyContinue) { throw "the uninstall left the service" }
    $tasks = @(Get-ScheduledTask -TaskPath $TaskPath -ErrorAction SilentlyContinue | ForEach-Object { $_.TaskName })
    if ($tasks.Count -gt 0) { throw "the uninstall left the tasks $($tasks -join ', ')" }
    foreach ($left in $State, $Folder, "HKLM:\SOFTWARE\Five-Nines.io\fivenines-updater-boot") { if (Test-Path -LiteralPath $left) { throw "the uninstall left $left" } }
    Write-Host "$next went over the published $Old in the same state directory, and the uninstall left nothing."
} catch {
    Write-Host "FAILED: $_"
    Write-Host $_.ScriptStackTrace
    Get-AgentHistory | ForEach-Object { Write-Host "    $_" }
    throw
} finally {
    foreach ($from in $State, (Join-Path $Config "logs")) {
        Get-ChildItem -LiteralPath $from -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -eq ".log" -or $_.Name -in "status", "last" } | Copy-Item -Destination $Logs -ErrorAction SilentlyContinue
    }
    Copy-Item -LiteralPath (Join-Path $Api "requests.jsonl") -Destination $Logs -ErrorAction SilentlyContinue
    foreach ($program in $programs) { Stop-Process -Id $program.Id -Force -ErrorAction SilentlyContinue }
    if ($trusted) { Remove-Item -LiteralPath ("Cert:\LocalMachine\Root\" + $trusted.Thumbprint) -ErrorAction SilentlyContinue }
}
