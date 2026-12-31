# The Windows installer, updater and uninstaller with a server of your own
# (fivenines_setup.ps1 -Server), on a real Windows and Windows PowerShell 5.1
# (windows.yml's smoke-msi-own-server job). ci/own_server_lab.py answers on
# loopback, port 443, for that server and for the names of the hosted
# product, and logs every request; the programs an install runs reach no
# address outside this machine.
#
# -Packages: the updater E2E packages build-msi makes (updater-a/b/c.msi, C
# with an agent that ends before its first tick, and their throwaway release
# key). The scripts are copies with that key in place of ours: nothing else
# in them changes. The packages' updater reads 127.0.0.1:18443 in place of
# fivenines.io's mirrors: the lab listens there too, and logs whoever comes.
#
# Every check runs even after another failed, or after a step that broke off
# (once this machine has no way out); the failures are listed at the end. Run
# it on a machine that can be thrown away: it changes the hosts file, the
# firewall and the trusted roots.
param(
    [Parameter(Mandatory = $true)][string]$Packages,
    [Parameter(Mandatory = $true)][string]$Logs
)
$ErrorActionPreference = "Stop"

$Repo = (Get-Location).Path
$Packages = (Resolve-Path -LiteralPath $Packages).Path
New-Item -ItemType Directory -Force -Path $Logs | Out-Null
$Logs = (Resolve-Path -LiteralPath $Logs).Path
$Lab = Join-Path $env:RUNNER_TEMP "own-server"
$Api = Join-Path $Lab "api"
New-Item -ItemType Directory -Force -Path $Api | Out-Null

$Own = "monitor.example.test"
$OwnUrl = "https://$Own"
$SixUrl = "https://[::1]"
$Token = "ci-own-server-token"
$Swapped = "ci-own-server-swapped"
$Config = Join-Path $env:ProgramData "fivenines_agent"
$DotEnv = Join-Path $Config ".env"
$State = Join-Path $env:ProgramData "fivenines_updater"
$Updater = Join-Path $env:ProgramFiles "fivenines-agent\fivenines_updater.ps1"
$AgentKey = "HKLM:\SOFTWARE\Five-Nines.io\fivenines-agent"
$TaskPath = "\Fivenines\"
$TaskName = "fivenines-agent-updater"
$MsiName = "fivenines-agent-windows-amd64.msi"
$RequestLog = Join-Path $Lab "requests"
$script:Failures = @()
$script:Mark = 0
$script:Step = ""
$script:Run = 0
$script:Closed = $false

function Get-Fn([string]$path, [string]$fn) {
    $m = [regex]::Match([System.IO.File]::ReadAllText((Join-Path $Repo $path)), "(?ms)^function $fn \{.*?^\}")
    if (-not $m.Success) { throw "$fn not found in $path" }
    return $m.Value
}

function Read-Shared([string]$path) {
    if (-not (Test-Path -LiteralPath $path)) { return "" }
    $stream = New-Object System.IO.FileStream($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    $reader = New-Object System.IO.StreamReader($stream)
    try { return $reader.ReadToEnd() } finally { $reader.Dispose() }
}

function Get-Log { return @((Read-Shared $RequestLog) -split "\r?\n" | Where-Object { $_ }) }

# What was asked since the step began.
function Get-Asked { return @(Get-Log | Select-Object -Skip $script:Mark) }

# The files and /up asked of the server at $1 since the step began.
function Get-Gets([string]$name = $Own) {
    return @(Get-Asked | Where-Object { $_.StartsWith("GET $name ") } | ForEach-Object { $_.Substring("GET $name ".Length) })
}

function Start-Step([string]$name) {
    $script:Step = $name
    $script:Mark = @(Get-Log).Count
    Write-Host ("== {0:HH:mm:ss} {1}" -f (Get-Date), $name)
}

function Assert([string]$what, $held) {
    if ($held) { Write-Host "  ok: $what"; return }
    Write-Host "  FAILED: $what"
    Get-Asked | Where-Object { $_ -notlike "POST *" } | ForEach-Object { Write-Host "    asked: $_" }
    $script:Failures += "$($script:Step): $what"
}

# Nothing but your server was asked anything, by anybody.
function Assert-OnlyOwn([string]$name = $Own) {
    $others = @(Get-Asked | Where-Object { -not ($_.StartsWith("GET $name ") -or $_.StartsWith("POST $name ")) })
    Assert "nothing is asked but of $name" ($others.Count -eq 0)
}
function Assert-Asked([string]$name, [string[]]$paths) {
    $gets = @(Get-Gets $name)
    $missing = @($paths | Where-Object { $gets -notcontains $_ })
    Assert ("{0} is asked for {1}" -f $name, ($paths -join ", ")) ($missing.Count -eq 0)
}

# A script as an administrator runs it, in a process of its own: its exit
# code, and what it said in $script:Said.
function Invoke-Script([string]$path, [string[]]$with = @(), [string]$from = "powershell.exe") {
    $ErrorActionPreference = "Continue"
    $script:Run++
    # The updater's own task can be at work: asked again until this run is the
    # one that answers.
    for ($try = 1; ; $try++) {
        $script:Said = (& $from -NoProfile -ExecutionPolicy Bypass -File $path @with 2>&1 | ForEach-Object { "$_" }) -join "`n"
        $code = $LASTEXITCODE
        if ($code -ne 0 -or -not (Test-Said "Another run of the updater is in progress.")) { break }
        if ($try -eq 60) { throw "another run of the updater does not end" }
        Start-Sleep -Seconds 5
    }
    [System.IO.File]::WriteAllText((Join-Path $Logs ("{0:D2}.txt" -f $script:Run)), "$($script:Step)`r`nexit $code`r`n$($script:Said)")
    Write-Host ("  exit {0}: {1}" -f $code, (($script:Said -split "\r?\n" | Where-Object { $_ } | Select-Object -Last 6) -join "`n    "))
    return $code
}
# What the script said, whatever the width of the console wrapped it at.
function Test-Said([string]$text) {
    return ($script:Said -replace "\s", "").Contains(($text -replace "\s", ""))
}

function Get-Products {
    return @(Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*" -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -eq "Fivenines Monitoring Agent" })
}
# What tells why the service is not seen running: what each look saw, what
# Windows and the wrapper wrote about it, the agent's log and the updater's.
# Printed, and kept with the logs. They hold no token but this test's own,
# which is made up and masked all the same.
function Save-ServiceState([string[]]$looks) {
    $ErrorActionPreference = "SilentlyContinue"
    $since = (Get-Date).AddMinutes(-10)
    $said = @("looks at the service:") + $looks
    $said += "", "its configuration:"
    $said += & sc.exe qc fivenines-agent
    $said += & sc.exe qfailure fivenines-agent
    $said += & sc.exe qfailureflag fivenines-agent
    $said += "", "processes:"
    $said += Get-CimInstance Win32_Process -Filter "Name LIKE 'fivenines%' OR Name = 'msiexec.exe'" |
        ForEach-Object { "{0} parent {1} {2:HH:mm:ss} {3}" -f $_.ProcessId, $_.ParentProcessId, $_.CreationDate, $_.Name }
    # The install folder: who runs or has loaded something from it, and what
    # of it cannot be opened alone.
    $folder = Join-Path $env:ProgramFiles "fivenines-agent"
    $said += "", "using $($folder):"
    $said += Get-Process | Where-Object { @($_.Modules | Where-Object { $_.FileName -like "$folder\*" }).Count -gt 0 } |
        ForEach-Object { "{0} {1}" -f $_.Id, $_.ProcessName }
    foreach ($file in Get-ChildItem -LiteralPath $folder -File) {
        try { [System.IO.File]::Open($file.FullName, "Open", "Read", "None").Dispose() } catch { $said += "held: $($file.Name) ($($_.Exception.GetBaseException().Message))" }
    }
    foreach ($log in "System", "Application", "Microsoft-Windows-User Profile Service/Operational") {
        $said += "", "$log log:"
        $said += Get-WinEvent -FilterHashtable @{ LogName = $log; StartTime = $since } -MaxEvents 400 |
            Where-Object { $log -like "*Profile*" -or $_.ProviderName -match "^(Service Control Manager|fivenines|\.NET Runtime|Application Error|Windows Error Reporting|Microsoft-Windows-User Profiles? Service|Microsoft-Windows-DistributedCOM)" } |
            Select-Object -First 80 | Sort-Object TimeCreated |
            ForEach-Object { "{0:HH:mm:ss.fff} {1} {2} {3}" -f $_.TimeCreated, $_.ProviderName, $_.Id, ("$($_.Message)" -replace "\s+", " ") }
    }
    foreach ($file in @(Get-ChildItem -LiteralPath (Join-Path $Config "logs") -File) + @(Get-ChildItem -LiteralPath $State -File -Filter "*.log")) {
        $said += "", "$($file.FullName) ($($file.Length) bytes, $($file.LastWriteTime.ToString('HH:mm:ss'))), its last lines:"
        $said += @((Read-Shared $file.FullName) -split "\r?\n") | Select-Object -Last 80
    }
    $text = ($said -join "`r`n").Replace($Token, "[token]").Replace($Swapped, "[token]")
    [System.IO.File]::WriteAllText((Join-Path $Logs ("service-{0:HHmmss}.txt" -f (Get-Date))), "$($script:Step)`r`n$text")
    Write-Host "::group::The service is not running: what it and Windows wrote"
    Write-Host $text
    Write-Host "::endgroup::"
}

# The agent the service runs, as its process ID and start: the wrapper's
# child. Null when there is none.
function Get-AgentProcess {
    $service = Get-CimInstance Win32_Service -Filter "Name = 'fivenines-agent'"
    if (-not $service -or $service.State -ne "Running" -or -not $service.ProcessId) { return $null }
    $agent = @(Get-CimInstance Win32_Process -Filter "ParentProcessId = $($service.ProcessId) AND Name = 'fivenines-agent-windows-amd64.exe'")
    if ($agent.Count -ne 1) { return $null }
    return "{0} {1}" -f $agent[0].ProcessId, $agent[0].CreationDate.Ticks
}
# That version is installed and its agent stays up: one process, ten seconds
# long. The service alone does not tell: it reads Running for a moment at
# each start of an agent that ends at once.
function Test-Installed([string]$version) {
    $products = @(Get-Products)
    if ($products.Count -ne 1 -or $products[0].DisplayVersion -ne $version) { return $false }
    $looks = @()
    $was = $null
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    for ($i = 0; $i -lt 45; $i++) {
        $agent = Get-AgentProcess
        if (-not $agent -or $agent -ne $was) {
            $was = $agent
            $watch.Restart()
        } elseif ($watch.Elapsed.TotalSeconds -ge 10) { return $true }
        $looks += "{0:HH:mm:ss} agent [{1}] {2}" -f (Get-Date), $agent, (((& sc.exe queryex fivenines-agent) -join " ") -replace "\s+", " ")
        Start-Sleep -Seconds 2
    }
    try { Save-ServiceState $looks } catch { Write-Host "  its state could not be read: $_" }
    return $false
}
function Get-Record { return (Get-ItemProperty -LiteralPath $AgentKey -Name Server -ErrorAction SilentlyContinue).Server }
function Get-DotEnv { if (Test-Path -LiteralPath $DotEnv) { return [System.IO.File]::ReadAllText($DotEnv) } return $null }
# The files of the agent's directories the service's account cannot use:
# those of an earlier install whose rights name an account that is gone.
function Get-UnusableFiles {
    $name = (Get-CimInstance Win32_Service -Filter "Name = 'fivenines-agent'").StartName -replace "^\.\\", "$env:COMPUTERNAME\"
    $sid = (New-Object System.Security.Principal.NTAccount $name).Translate([System.Security.Principal.SecurityIdentifier])
    foreach ($file in @(Get-ChildItem -LiteralPath $Config -File -Force) + @(Get-ChildItem -LiteralPath (Join-Path $Config "logs") -File -Force)) {
        try { $acl = [System.IO.File]::GetAccessControl($file.FullName) } catch [System.IO.FileNotFoundException] { continue }
        $rights = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | Where-Object {
                $_.IdentityReference -eq $sid -and $_.AccessControlType -eq "Allow" -and ([int]$_.FileSystemRights -band 0x1F01FF) -eq 0x1F01FF })
        if ($rights.Count -eq 0) { $file.Name }
    }
}
function Install-Msi([string]$log) {
    return (Start-Process msiexec -ArgumentList "/i `"$(Join-Path $Packages 'updater-a.msi')`" TOKEN=$Token /qn /norestart /l*v `"$Logs\$log`"" -Wait -PassThru).ExitCode
}
function Test-NothingThere {
    return (@(Get-Products).Count -eq 0 -and -not (Get-Service -Name "fivenines-agent" -ErrorAction SilentlyContinue) -and
        -not (Get-Record) -and "$(Get-DotEnv)" -notmatch "API_URL")
}

function Get-Sends {
    return @((Read-Shared (Join-Path $Api "requests.jsonl")) -split "\r?\n" | Where-Object { $_ } | ForEach-Object { $_ | ConvertFrom-Json })
}
function Get-Now { return [double]((Get-Date).ToUniversalTime() - [datetime]"1970-01-01").TotalSeconds }
# A tick of the agent of that version, received by your server since $since.
function Wait-Tick([string]$version, [double]$since) {
    $deadline = (Get-Date).AddMinutes(3)
    while ((Get-Date) -lt $deadline) {
        if (@(Get-Sends | Where-Object { $_.t -ge $since -and $_.path -eq "/collect" -and -not $_.get_config -and $_.version -eq $version }).Count -gt 0) { return $true }
        Start-Sleep -Seconds 2
    }
    return $false
}
function Request-Version([string]$version, [string]$retry) {
    $control = @{ agent_update = @{ version = $version; retry = $retry } } | ConvertTo-Json -Compress
    [System.IO.File]::WriteAllText((Join-Path $Api "control.json"), $control)
    $deadline = (Get-Date).AddMinutes(3)
    while ((Get-Date) -lt $deadline) {
        $text = $null
        try { $text = [System.IO.File]::ReadAllText((Join-Path $Config "update_request")) } catch { }
        if ($text -and $text -match "(?m)^version=$([regex]::Escape($version))\r?$") { return }
        Start-Sleep -Seconds 2
    }
    throw "the agent did not write an update request for $version"
}
function Get-Last {
    $status = "$(Read-Shared (Join-Path $State 'status'))"
    return (@("last_version", "last_result", "last_reason") | ForEach-Object { if ($status -match "(?m)^$_=([^\r\n]*)") { $Matches[1] } }) -join " "
}
# The updater through its task, as SYSTEM.
function Invoke-Task {
    $deadline = (Get-Date).AddMinutes(12)
    while ((Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName).State -eq "Running") {
        if ((Get-Date) -gt $deadline) { throw "the updater's task kept running" }
        Start-Sleep -Seconds 2
    }
    $before = (Get-Date).AddSeconds(-2)
    Start-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName
    do {
        Start-Sleep -Seconds 2
        if ((Get-Date) -gt $deadline) { throw "the updater's task did not finish" }
    } while ((Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName).State -eq "Running" -or
        (Get-ScheduledTaskInfo -TaskPath $TaskPath -TaskName $TaskName).LastRunTime -lt $before)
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

Start-Step "the address and .env rules, on Windows PowerShell $($PSVersionTable.PSVersion)"
Invoke-Expression (Get-Fn "fivenines_setup.ps1" "ConvertTo-ServerUrl")
Invoke-Expression (Get-Fn "fivenines_uninstall.ps1" "Get-OtherSettings")
$cases = [System.IO.File]::ReadAllText((Join-Path $Repo "tests\fixtures\server_addresses.json")) | ConvertFrom-Json
$wrong = @()
$count = 0
foreach ($case in $cases.accepted.PSObject.Properties) {
    $want = $case.Value
    $here = @($cases.windows.PSObject.Properties | Where-Object { $_.Name -ceq $case.Name })
    if ($here.Count -eq 1) { $want = $here[0].Value }
    $count++
    if ((ConvertTo-ServerUrl $case.Name) -cne $want) { $wrong += $case.Name }
}
foreach ($address in $cases.refused) {
    $count++
    if ($null -ne (ConvertTo-ServerUrl $address)) { $wrong += $address }
}
Assert ("{0} addresses read as the Linux installers read them ({1})" -f $count, ($wrong -join " | ")) ($count -gt 30 -and $wrong.Count -eq 0)
$latin = [System.Text.Encoding]::GetEncoding(28591)
$bom = -join [char[]](0xEF, 0xBB, 0xBF)
$settings = @(
    @("A=1`nAPI_URL=x`nB=2`n", "A=1`nB=2`n"), @("export API_URL = 'x'`r`nB=2", "B=2"), @("api_url:x`rC=3`r", "C=3`r"),
    @("API_URL_OLD=1`n#API_URL=2`nAPI_URL", "API_URL_OLD=1`n#API_URL=2`n"), @("$($bom)API_URL=q`nLOG_LEVEL=debug`n", "LOG_LEVEL=debug`n"), @("", ""))
$wrong = @($settings | Where-Object { (Get-OtherSettings $latin.GetBytes($_[0])) -cne $_[1] })
Assert "the other settings of a .env are kept byte for byte" ($wrong.Count -eq 0)

# The three releases, as a server of your own publishes them.
Invoke-Expression (Get-Fn "fivenines_setup.ps1" "Get-MsiProperty")
function Write-Sums([string]$dir) {
    $listed = @($MsiName, "VERSION", "MIN_VERSION" | Where-Object { Test-Path -LiteralPath (Join-Path $dir $_) })
    $sums = -join ($listed | ForEach-Object { "{0}  {1}`n" -f (Get-FileHash -LiteralPath (Join-Path $dir $_) -Algorithm SHA256).Hash.ToLowerInvariant(), $_ })
    [System.IO.File]::WriteAllText((Join-Path $dir "SHA256SUMS"), $sums)
    Invoke-OpenSsl dgst -sha256 -sign (Join-Path $Packages "release.key") -out (Join-Path $dir "SHA256SUMS.sig") (Join-Path $dir "SHA256SUMS")
}
$versions = @{}
foreach ($letter in "a", "b", "c") {
    $msi = Join-Path $Packages "updater-$letter.msi"
    $versions[$letter] = [string](Get-MsiProperty -MsiPath $msi -Name "ProductVersion")
    $dir = Join-Path $Lab ("releases\{0}" -f $versions[$letter])
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    Copy-Item -LiteralPath $msi -Destination (Join-Path $dir $MsiName)
    [System.IO.File]::WriteAllText((Join-Path $dir "VERSION"), "$($versions[$letter])`n")
    # A states itself as the oldest version the updaters accept; B and C list
    # no MIN_VERSION, as a release from before it.
    if ($letter -eq "a") { [System.IO.File]::WriteAllText((Join-Path $dir "MIN_VERSION"), "$($versions[$letter])`n") }
    Write-Sums $dir
}
$A, $B, $C = $versions["a"], $versions["b"], $versions["c"]
Write-Host "A = $A, B = $B, C = $C"
function Set-Latest([string]$version) { [System.IO.File]::WriteAllText((Join-Path $Lab "latest"), $version) }
Set-Latest $A

# The scripts, with the packages' release key.
Invoke-OpenSsl ec -in (Join-Path $Packages "release.key") -pubout -out "$Lab\release.pub"
$pub = [System.IO.File]::ReadAllText("$Lab\release.pub").Trim() -replace "\r", ""
foreach ($name in "setup", "update", "uninstall") {
    $text = [System.IO.File]::ReadAllText((Join-Path $Repo "fivenines_$name.ps1"))
    if ($name -ne "uninstall") {
        $text = [regex]::Replace($text, "(?ms)(^function Get-ReleaseSigningKey \{\s*return @')\r?\n.*?\r?\n('@)", { param($m) $m.Groups[1].Value + "`n" + $pub + "`n" + $m.Groups[2].Value })
        if (-not $text.Contains(($pub -split "`n")[1])) { throw "the release key was not replaced in fivenines_$name.ps1" }
    }
    [System.IO.File]::WriteAllText((Join-Path $Lab "$name.ps1"), $text, [System.Text.Encoding]::ASCII)
}
$Setup, $Update, $Uninstall = "setup", "update", "uninstall" | ForEach-Object { Join-Path $Lab "$_.ps1" }

# Authorities that publish no revocation list, as most private ones: yours,
# and one for the hosted names, which nothing here trusts.
foreach ($name in "own", "public") {
    $names = if ($name -eq "own") { "DNS:$Own,IP:::1" } else { "DNS:releases.fivenines.io,DNS:github.com,DNS:api.fivenines.io,DNS:fivenines.io" }
    Invoke-OpenSsl req -x509 -newkey rsa:2048 -nodes -keyout "$Lab\$name-ca.key" -out "$Lab\$name-ca.crt" -days 3 -subj "/CN=Example authority $name" -addext "keyUsage=critical,keyCertSign"
    Invoke-OpenSsl req -newkey rsa:2048 -nodes -keyout "$Lab\$name.key" -out "$Lab\$name.csr" -subj "/CN=$name.example.test"
    [System.IO.File]::WriteAllText("$Lab\$name.ext", "basicConstraints=CA:FALSE`nextendedKeyUsage=serverAuth`nsubjectAltName=$names`n")
    Invoke-OpenSsl x509 -req -in "$Lab\$name.csr" -CA "$Lab\$name-ca.crt" -CAkey "$Lab\$name-ca.key" -CAcreateserial -days 3 -out "$Lab\$name.crt" -extfile "$Lab\$name.ext"
    [System.IO.File]::WriteAllText("$Lab\$name.pem", [System.IO.File]::ReadAllText("$Lab\$name.crt") + [System.IO.File]::ReadAllText("$Lab\$name.key"))
}
$thumbprint = (New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 "$Lab\own-ca.crt").Thumbprint
$machineRoot = "Cert:\LocalMachine\Root\$thumbprint"
$userRoot = "HKCU:\SOFTWARE\Microsoft\SystemCertificates\Root\Certificates\$thumbprint"
$proxyKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"

$hosts = Join-Path $env:SystemRoot "System32\drivers\etc\hosts"
$hostsBefore = [System.IO.File]::ReadAllBytes($hosts)
$profiles = @(Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction)
$processes = @()
$rule = "fivenines own server E2E"

# What an ordinary request of the account running this gets, in a new
# process: Windows keeps what a process trusted, and its proxy.
$ordinary = Join-Path $Lab "ordinary.ps1"
[System.IO.File]::WriteAllText($ordinary, @'
param([string]$Url)
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$request = [Net.HttpWebRequest]::Create($Url)
$request.Timeout = 10000
try { $answer = $request.GetResponse(); "answered $([int]$answer.StatusCode)"; exit 0 } catch { "$($_.Exception.GetBaseException().Message)"; exit 1 }
'@)

# What the installer's check says of your server's certificate when the
# ordinary check of the account running it found nothing wrong: 0 accepted,
# 1 refused. In a new process too.
$judge = Join-Path $Lab "judge.ps1"
[System.IO.File]::WriteAllText($judge, (Get-Fn "fivenines_setup.ps1" "Initialize-ServerCheckType") + @"

`$ErrorActionPreference = "Stop"
Initialize-ServerCheckType
`$certificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new("$Lab\own.crt")
`$chain = [System.Security.Cryptography.X509Certificates.X509Chain]::new()
`$chain.ChainPolicy.RevocationMode = "NoCheck"
[void]`$chain.ChainPolicy.ExtraStore.Add([System.Security.Cryptography.X509Certificates.X509Certificate2]::new("$Lab\own-ca.crt"))
[void]`$chain.Build(`$certificate)
`$with = [object[]]@(`$certificate.PSObject.BaseObject, `$chain.PSObject.BaseObject, [System.Net.Security.SslPolicyErrors]::None)
`$said = [FiveninesServerCheck].GetMethod("Judge", [System.Reflection.BindingFlags]"NonPublic, Static").Invoke(`$null, `$with)
"judged: `$said"
if (`$null -eq `$said) { exit 0 } elseif (`$said -like "chain: *") { exit 1 } else { exit 2 }
"@)

# Trusts your authority for this user alone. Windows takes a user's own root
# only from somebody who answers Yes to its question at the screen, and
# drops one written to the registry: this answers it.
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Text;

    public static class TrustQuestion {
        delegate bool Visit(IntPtr window, IntPtr context);
        [DllImport("user32.dll")] static extern bool EnumWindows(Visit visit, IntPtr context);
        [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr window, out uint process);
        [DllImport("user32.dll")] static extern IntPtr GetDlgItem(IntPtr window, int id);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr window, StringBuilder name, int size);
        [DllImport("user32.dll")] static extern bool PostMessage(IntPtr window, uint message, IntPtr first, IntPtr second);
        // Only the question of that process: no other program's is answered.
        public static int AnswerYes(int asker) {
            int answered = 0;
            EnumWindows(delegate(IntPtr window, IntPtr context) {
                uint process;
                GetWindowThreadProcessId(window, out process);
                if (process != (uint)asker) { return true; }
                StringBuilder name = new StringBuilder(64);
                GetClassName(window, name, name.Capacity);
                IntPtr yes = GetDlgItem(window, 6);
                if (name.ToString() == "#32770" && yes != IntPtr.Zero && PostMessage(window, 0x0111, new IntPtr(6), yes)) { answered++; }
                return true;
            }, IntPtr.Zero);
            return answered;
        }
    }
"@
function Add-UserRoot([string]$file) {
    $adder = Join-Path $Lab "add-root.ps1"
    [System.IO.File]::WriteAllText($adder, @"
`$store = [System.Security.Cryptography.X509Certificates.X509Store]::new("Root", "CurrentUser")
`$store.Open("ReadWrite")
`$store.Add([System.Security.Cryptography.X509Certificates.X509Certificate2]::new("$file"))
"@)
    $adding = Start-Process -FilePath powershell.exe -ArgumentList @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$adder`"") -PassThru -NoNewWindow
    $answered = 0
    for ($i = 0; $i -lt 60 -and -not $adding.HasExited; $i++) {
        Start-Sleep -Milliseconds 500
        $answered += [TrustQuestion]::AnswerYes($adding.Id)
    }
    if (-not $adding.HasExited) { Stop-Process -Id $adding.Id -Force }
    Write-Host "  the question was answered $answered time(s)"
}

try {
    # A statement that throws is a failure like the others, and the next one
    # runs; but nothing is played on a machine whose ways out are open.
    trap {
        if (-not $script:Closed) { break }
        Assert "line $($_.InvocationInfo.ScriptLineNumber) runs ($($_.Exception.Message))" $false
        continue
    }
    $named = "", "127.0.0.1 $Own other.example.test" + (-join ("releases.fivenines.io", "github.com", "objects.githubusercontent.com", "api.fivenines.io", "ip.fivenines.io", "fivenines.io" | ForEach-Object { " $_" })), ""
    [System.IO.File]::AppendAllText($hosts, ($named -join "`r`n"))
    $processes += Start-Process -FilePath python -ArgumentList @("ci/own_server_lab.py", "`"$Lab`"", 443, "--agents", 18768, "--also", 18443) -PassThru -NoNewWindow -RedirectStandardError (Join-Path $Logs "lab.log")
    $processes += Start-Process -FilePath python -ArgumentList @("ci/windows_mock_api.py", 18768, "`"$Api`"", $Swapped) -PassThru -NoNewWindow -RedirectStandardError (Join-Path $Logs "api.log")
    foreach ($port in 443, 18443, 18768) {
        for ($i = 0; ; $i++) {
            $client = New-Object System.Net.Sockets.TcpClient
            try { $client.Connect("127.0.0.1", $port); break } catch { if ($i -eq 30) { throw "nothing listens on port $port" }; Start-Sleep -Seconds 1 } finally { $client.Close() }
        }
    }

    Start-Step "no way out of this machine"
    Assert "before: an address outside answers" ((Invoke-Script $ordinary @("https://1.1.1.1/")) -eq 0)
    $away = "1.0.0.0-126.255.255.255", "128.0.0.0-223.255.255.255", "2000::/3"
    Set-NetFirewallProfile -All -Enabled True -DefaultInboundAction Allow
    foreach ($program in "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe", "$env:SystemRoot\SysWOW64\WindowsPowerShell\v1.0\powershell.exe",
        "$env:SystemRoot\System32\msiexec.exe", "$env:SystemRoot\SysWOW64\msiexec.exe",
        "$env:ProgramFiles\fivenines-agent\fivenines-agent-windows-amd64.exe") {
        New-NetFirewallRule -DisplayName $rule -Direction Outbound -Action Block -Program $program -RemoteAddress $away | Out-Null
    }
    $script:Closed = ((Invoke-Script $ordinary @("https://1.1.1.1/")) -ne 0)
    if (-not $script:Closed) { throw "an address outside still answers" }
    Assert "after: none does" $true

    Start-Step "an address that is none"
    Assert "refused" ((Invoke-Script $Setup @("-Token", $Token, "-Server", "$Own/path")) -eq 1)
    Assert "nothing is asked, nothing changed" (@(Get-Asked).Count -eq 0 -and (Test-NothingThere))

    Start-Step "an authority nothing trusts"
    Assert "refused" ((Invoke-Script $Setup @("-Token", $Token, "-Server", $Own)) -eq 1)
    Assert "it says where the authority goes" (Test-Said "Cert:\LocalMachine\Root")
    Assert "nothing is asked, nothing changed" (@(Get-Asked | Where-Object { $_ -notlike "TLS refused by the client: $Own" }).Count -eq 0 -and (Test-NothingThere))

    # What an administrator whose own store holds the authority meets: the
    # ordinary check passes, the machine's stores do not know it.
    Assert "refused too when this account's own check passes" ((Invoke-Script $judge) -eq 1)

    Start-Step "an authority only this user trusts"
    Add-UserRoot "$Lab\own-ca.crt"
    if ((Invoke-Script $ordinary @("$OwnUrl/up")) -eq 0) {
        Start-Step "an authority only this user trusts, for the installer"
        Assert "refused" ((Invoke-Script $Setup @("-Token", $Token, "-Server", $Own)) -eq 1)
        Assert "it says where the authority goes" (Test-Said "Cert:\LocalMachine\Root")
        Assert "nothing is asked, nothing changed" (@(Get-Asked | Where-Object { $_ -notlike "TLS refused by the client: $Own" }).Count -eq 0 -and (Test-NothingThere))
    } else {
        # The check above holds the rule; this one needs a screen.
        Write-Host "::warning::NOT PLAYED: Windows took no root certificate for this user alone"
    }
    Remove-Item -LiteralPath $userRoot -Recurse -ErrorAction SilentlyContinue

    Import-Certificate -FilePath "$Lab\own-ca.crt" -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
    Assert "in the machine's store, it is accepted" ((Invoke-Script $judge) -eq 0)

    Start-Step "another server's certificate"
    Assert "refused" ((Invoke-Script $Setup @("-Token", $Token, "-Server", "other.example.test")) -eq 1)
    Assert "it says whose certificate it is not" (Test-Said "is not one for other.example.test")
    Assert "nothing changed" (Test-NothingThere)

    Start-Step "an MSI from somewhere else"
    Assert "refused" ((Invoke-Script $Setup @("-Token", $Token, "-Server", $Own, "-MsiUrl", "$OwnUrl/agent/latest/$MsiName")) -eq 1)
    Assert "it says why" (Test-Said "-MsiUrl does not go with a server of your own")
    Assert "nothing is asked, nothing changed" (@(Get-Asked).Count -eq 0 -and (Test-NothingThere))

    # What a hand-made .env left behind names is gone.
    Start-Step "an authority file that is not there"
    New-Item -ItemType Directory -Force -Path $Config | Out-Null
    [System.IO.File]::WriteAllText($DotEnv, "LOG_LEVEL=info`nAPI_CA_FILE='$Lab\gone.crt'`n")
    Assert "refused" ((Invoke-Script $Setup @("-Token", $Token, "-Server", $Own)) -eq 1)
    Assert "it says which line" (Test-Said "API_CA_FILE in $DotEnv names a file that does not exist")
    Assert "nothing is asked, nothing changed" (@(Get-Asked).Count -eq 0 -and (Test-NothingThere))
    Remove-Item -LiteralPath $Config -Recurse -Force

    # A release from before SERVER: A without the property that says it
    # reads it.
    Start-Step "a release too old for a server of your own"
    $old = Join-Path $Lab "releases\old"
    # [string]: a COM call made through InvokeMember refuses what Join-Path
    # gives as it is (DISP_E_TYPEMISMATCH).
    $oldMsi = [string](Join-Path $old $MsiName)
    Copy-Item -LiteralPath (Join-Path $Lab "releases\$A") -Destination $old -Recurse
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $database = $installer.GetType().InvokeMember("OpenDatabase", "InvokeMethod", $null, $installer, @($oldMsi, 1))
    $view = $database.GetType().InvokeMember("OpenView", "InvokeMethod", $null, $database, @("DELETE FROM Property WHERE Property = 'SERVERPROPERTY'"))
    [void]$view.GetType().InvokeMember("Execute", "InvokeMethod", $null, $view, $null)
    [void]$view.GetType().InvokeMember("Close", "InvokeMethod", $null, $view, $null)
    [void]$database.GetType().InvokeMember("Commit", "InvokeMethod", $null, $database, $null)
    foreach ($com in $view, $database, $installer) { [void][System.Runtime.InteropServices.Marshal]::FinalReleaseComObject($com) }
    Write-Sums $old
    Set-Latest "old"
    Assert "refused" ((Invoke-Script $Setup @("-Token", $Token, "-Server", $Own)) -eq 1)
    Assert "it says what to do" (Test-Said "Update that server first")
    Assert "nothing changed" (Test-NothingThere)
    Assert-OnlyOwn
    Set-Latest $A

    Start-Step "install"
    $since = Get-Now
    Assert "installed" ((Invoke-Script $Setup @("-Token", $Token, "-Server", $Own)) -eq 0 -and (Test-Installed $A))
    Assert-Asked $Own @("/up", "/agent/latest/$MsiName", "/agent/latest/SHA256SUMS", "/agent/latest/SHA256SUMS.sig", "/agent/latest/VERSION")
    Assert "it names your server's dashboard" ((Test-Said "the dashboard of $OwnUrl") -and -not (Test-Said "fivenines.io dashboard"))
    Assert ".env names your server" ((Get-DotEnv) -ceq "API_URL=$OwnUrl`n")
    Assert "no other account reads or writes .env" ((Get-Acl -LiteralPath $DotEnv).AreAccessRulesProtected)
    Assert "the updater's record names it" ((Get-Record) -ceq $OwnUrl)
    Assert "the agent reports to it" (Wait-Tick $A $since)
    $tokens = @(Get-Sends | ForEach-Object { $_.token })
    Assert "with the token given, then the one it was sent" ($tokens[0] -ceq $Token -and $tokens[-1] -ceq $Swapped)
    Assert-OnlyOwn

    # The two ways out a download has: a proxy, and a redirect.
    Start-Step "a proxy and a redirect"
    $download = Join-Path $Lab "download.ps1"
    [System.IO.File]::WriteAllText($download, ('$ErrorActionPreference = "Stop"', (Get-Fn "fivenines_setup.ps1" "Save-ServerFile"), @"
. '$Updater'
`$ErrorActionPreference = 'Stop'
function Assert-DownloadRoom { }
Save-ServerFile -Uri '$OwnUrl/up'
Get-Download -Url '$OwnUrl/agent/latest/VERSION' -Path '$Lab\got' -Cap 64
foreach (`$ask in { Save-ServerFile -Uri '$OwnUrl/moved' }, { Get-Download -Url '$OwnUrl/moved' -Path '$Lab\got' -Cap 64 }) {
    try { & `$ask; 'followed'; exit 3 } catch { "refused: `$(`$_.Exception.GetBaseException().Message)" }
}
exit 0
"@ -join "`r`n"))
    $proxyBefore = Get-ItemProperty -LiteralPath $proxyKey
    try {
        Set-ItemProperty -LiteralPath $proxyKey -Name ProxyServer -Value "127.0.0.1:9"
        Set-ItemProperty -LiteralPath $proxyKey -Name ProxyEnable -Value 1
        Assert "an ordinary request goes to the user's proxy, which is dead" ((Invoke-Script $ordinary @("$OwnUrl/up")) -ne 0)
        Assert "the installer's and the updater's go straight to your server, and follow no redirect" ((Invoke-Script $download) -eq 0)
    } finally {
        Set-ItemProperty -LiteralPath $proxyKey -Name ProxyEnable -Value ([int]$proxyBefore.ProxyEnable)
        if ($proxyBefore.ProxyServer) { Set-ItemProperty -LiteralPath $proxyKey -Name ProxyServer -Value $proxyBefore.ProxyServer } else { Remove-ItemProperty -LiteralPath $proxyKey -Name ProxyServer }
    }
    Assert-OnlyOwn

    Start-Step "run again without -Server, then with another"
    Assert "without it: refused" ((Invoke-Script $Setup @("-Token", $Token)) -eq 1)
    Assert "the missing option is named" ((Test-Said "add -Server HOST") -and (Test-Said $OwnUrl))
    Assert "with another: refused" ((Invoke-Script $Setup @("-Token", $Token, "-Server", "[::1]")) -eq 1)
    Assert "nothing was asked for" (@(Get-Gets).Count -eq 0 -and @(Get-Gets "[::1]").Count -eq 0)
    Assert "the agent is as it was" ((Test-Installed $A) -and (Get-Record) -ceq $OwnUrl)

    # .env lost or edited since: the record alone sends no agent anywhere.
    Start-Step "a .env that no longer names your server"
    $was = Get-DotEnv
    foreach ($text in "LOG_LEVEL=info`n", "$($was)API_URL=https://other.example.test`n") {
        [System.IO.File]::WriteAllText($DotEnv, $text)
        Assert "an update stops" ((Invoke-Script $Update) -eq 1)
        Assert "it gives the line to write" (Test-Said "Make API_URL=$OwnUrl its first line")
        Assert "before it asks for anything" (@(Get-Gets).Count -eq 0)
    }
    Assert "an install over the same version stops too" ((Invoke-Script $Setup @("-Token", $Token, "-Server", $Own)) -eq 1)
    Assert "it says the same" (Test-Said "Make API_URL=$OwnUrl its first line")
    Assert "an update from somewhere else too" ((Invoke-Script $Update @("-MsiUrl", "$OwnUrl/agent/latest/$MsiName")) -eq 1 -and (Test-Said "-MsiUrl does not go with"))
    [System.IO.File]::WriteAllText($DotEnv, $was)
    Assert "with it back, the same install goes through" ((Invoke-Script $Setup @("-Token", $Token, "-Server", $Own)) -eq 0 -and (Test-Installed $A))
    Assert-OnlyOwn

    # A setting of the operator's, which every later step must keep.
    [System.IO.File]::AppendAllText($DotEnv, "LOG_LEVEL=info`n")
    $settings = "API_URL=$OwnUrl`nLOG_LEVEL=info`n"

    Start-Step "updated at the server's request, by the updater's task"
    Request-Version $B "own-1"
    $since = Get-Now
    Invoke-Task
    Assert "installed ($(Get-Last))" ((Test-Installed $B) -and (Get-Last).Trim() -eq "$B installed")
    Assert-Asked $Own @("/agent/v$B/SHA256SUMS", "/agent/v$B/SHA256SUMS.sig", "/agent/v$B/VERSION", "/agent/v$B/$MsiName")
    Assert ".env and the record are as they were" ((Get-DotEnv) -ceq $settings -and (Get-Record) -ceq $OwnUrl)
    Assert "the new agent reports to your server" (Wait-Tick $B $since)
    Assert-OnlyOwn
    Disable-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName | Out-Null

    Start-Step "the daily read of the latest MIN_VERSION"
    Assert "turned on" ((Invoke-Script $Updater @("-MinVersionRefresh", "on")) -eq 0)
    Assert "nothing is asked yet" (@(Get-Gets).Count -eq 0)
    Assert "a run goes well" ((Invoke-Script $Updater @("-Once")) -eq 0)
    Assert-Asked $Own @("/agent/latest/VERSION", "/agent/v$A/SHA256SUMS", "/agent/v$A/SHA256SUMS.sig", "/agent/v$A/VERSION", "/agent/v$A/MIN_VERSION")
    Assert "it is recorded" ((Read-Shared (Join-Path $State "min_version")) -ceq "version=$A`n" -and (Test-Path -LiteralPath (Join-Path $State "min_version_checked")))
    Assert "nothing is installed" ((Test-Installed $B) -and @(Get-Gets) -notcontains "/agent/v$A/$MsiName")
    Assert "turned off" ((Invoke-Script $Updater @("-MinVersionRefresh", "off")) -eq 0)
    Assert-OnlyOwn

    Start-Step "a release that ends before its first tick"
    Request-Version $C "own-2"
    Invoke-Script $Updater @("-Once") | Out-Null
    Assert "rolled back ($(Get-Last))" ((Test-Installed $B) -and (Get-Last) -eq "$C rolled_back crash_loop")
    Assert-Asked $Own @("/agent/v$C/$MsiName")
    Assert-OnlyOwn

    Start-Step "the same release, asked for once more"
    $since = Get-Now
    Invoke-Script $Updater @("-UpdateNow", "-Version", $C) | Out-Null
    Assert "rolled back again ($(Get-Last))" ((Test-Installed $B) -and (Get-Last) -eq "$C rolled_back crash_loop")
    Assert-Asked $Own @("/agent/v$C/SHA256SUMS", "/agent/v$C/$MsiName")
    Assert ".env and the record are as they were" ((Get-DotEnv) -ceq $settings -and (Get-Record) -ceq $OwnUrl)
    Assert "the agent reports to your server" (Wait-Tick $B $since)
    Assert-OnlyOwn

    Start-Step "-UpdateNow without a version"
    Set-Latest $B
    Invoke-Script $Updater @("-UpdateNow") | Out-Null
    Assert-Asked $Own @("/agent/latest/VERSION")
    Assert "nothing newer: nothing changes" (Test-Installed $B)
    Assert-OnlyOwn

    Start-Step "uninstall"
    Assert "uninstalled" ((Invoke-Script $Uninstall) -eq 0)
    Assert "neither the record nor the address is left" (Test-NothingThere)
    Assert "the other setting is" ((Get-DotEnv) -ceq "LOG_LEVEL=info`n")

    Start-Step "install by an IPv6 address"
    Set-Latest $A
    $settings = "API_URL=$SixUrl`nLOG_LEVEL=info`n"
    $since = Get-Now
    Assert "installed" ((Invoke-Script $Setup @("-Token", $Token, "-Server", "::1")) -eq 0 -and (Test-Installed $A))
    Assert ".env and the record name it" ((Get-DotEnv) -ceq $settings -and (Get-Record) -ceq $SixUrl)
    Assert "the agent reports to it" (Wait-Tick $A $since)
    Assert-OnlyOwn "[::1]"

    Start-Step "a record that cannot be read"
    Set-ItemProperty -LiteralPath $AgentKey -Name Server -Value "not an address"
    Assert "an update stops" ((Invoke-Script $Update) -eq 1)
    Assert "an install without -Server too" ((Invoke-Script $Setup @("-Token", $Token)) -eq 1)
    Invoke-Script $Updater @("-UpdateNow", "-Version", $B) | Out-Null
    Assert "and the updater" (Test-Installed $A)
    # The daily read too: it fails, the run does not. The updater's task may
    # be the one that makes it, holding the lock.
    Invoke-Script $Updater @("-MinVersionRefresh", "on") | Out-Null
    Assert "a run with the daily read on goes well" ((Invoke-Script $Updater @("-Once")) -eq 0)
    for ($i = 0; $i -lt 30 -and -not (Test-Path -LiteralPath (Join-Path $State "min_version_tried")); $i++) { Start-Sleep -Seconds 2 }
    Assert "the daily read was tried, and failed" ((Test-Path -LiteralPath (Join-Path $State "min_version_tried")) -and -not (Test-Path -LiteralPath (Join-Path $State "min_version_checked")))
    Invoke-Script $Updater @("-MinVersionRefresh", "off") | Out-Null
    Assert "nobody is asked for anything" (@(Get-Asked | Where-Object { $_ -notlike "POST *" }).Count -eq 0)
    Set-ItemProperty -LiteralPath $AgentKey -Name Server -Value $SixUrl

    Start-Step "an update your server does not serve"
    Set-Latest $B
    [System.IO.File]::WriteAllText((Join-Path $Lab "down"), "[::1]")
    Assert "fails" ((Invoke-Script $Update) -ne 0)
    Assert "the agent runs on" (Test-Installed $A)
    Assert-OnlyOwn "[::1]"
    Remove-Item -LiteralPath (Join-Path $Lab "down")

    Start-Step "updated by hand"
    $since = Get-Now
    Assert "updated, nothing typed" ((Invoke-Script $Update) -eq 0 -and (Test-Installed $B))
    Assert-Asked "[::1]" @("/agent/latest/$MsiName", "/agent/latest/SHA256SUMS", "/agent/latest/SHA256SUMS.sig", "/agent/latest/VERSION")
    Assert ".env and the record are as they were" ((Get-DotEnv) -ceq $settings -and (Get-Record) -ceq $SixUrl)
    Assert "the agent reports to your server" (Wait-Tick $B $since)
    Assert-OnlyOwn "[::1]"

    # Another program holds .env: its address stays, so its record does.
    Start-Step "an uninstall that cannot take the address out"
    $held = New-Object System.IO.FileStream($DotEnv, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::None)
    try {
        Assert "it ends in an error" ((Invoke-Script $Uninstall) -eq 1)
    } finally {
        $held.Dispose()
    }
    Assert "the agent is gone, the address and the record are whole" (@(Get-Products).Count -eq 0 -and (Get-DotEnv) -ceq $settings -and (Get-Record) -ceq $SixUrl)
    Assert "an install without -Server is still refused" ((Invoke-Script $Setup @("-Token", $Token)) -eq 1)
    Assert "run again, it finishes" ((Invoke-Script $Uninstall) -eq 0 -and (Test-NothingThere))
    Assert "and keeps the other setting" ((Get-DotEnv) -ceq "LOG_LEVEL=info`n" -and -not (Test-Path -LiteralPath "$DotEnv.fivenines-new"))
    Assert "nobody is asked for anything" (@(Get-Asked | Where-Object { $_ -notlike "POST ``[::1``] *" }).Count -eq 0)

    # Without SERVER, the MSI reads and writes nothing of all this. The
    # account of the agent it installs is a new one: what an uninstall left,
    # .env among it, must be that one's to use.
    Start-Step "the MSI without SERVER"
    Copy-Item -LiteralPath "$Lab\own-ca.crt" -Destination (Join-Path $Config "authority.crt")
    $code = Install-Msi "hosted.log"
    Assert "installed (exit $code)" ($code -eq 0 -and (Test-Installed $A))
    Assert "no record, and .env as it was" ($null -eq (Get-Record) -and (Get-DotEnv) -ceq "LOG_LEVEL=info`n")
    $unusable = @(Get-UnusableFiles)
    Assert "the agent's account can use every file ($($unusable -join ', '))" ($unusable.Count -eq 0)
    $log = [System.IO.File]::ReadAllText("$Logs\hosted.log")
    Assert "the MSI's log says so" ($log.Contains("Kept the .env in $Config, written again for") -and $log.Contains("Left the permissions of .env in $Config as they are"))
    # The other way round: the updater of a host without a server does come
    # to the packages' mirrors, so their silence above meant something.
    Assert "its updater asks the packages' own mirror" ((Invoke-Script $Updater @("-UpdateNow")) -ne 99 -and @(Get-Asked) -contains "PORT 18443")
    Assert "your server hears nothing" (@(Get-Asked | Where-Object { $_ -match "$([regex]::Escape($Own))|\[::1\]" }).Count -eq 0)
    Assert "uninstalled" ((Invoke-Script $Uninstall) -eq 0 -and (Get-DotEnv) -ceq "LOG_LEVEL=info`n")

    Start-Step "setup without -Server, from a 32-bit PowerShell, over the .env an uninstall left"
    Assert "installed" ((Invoke-Script $Setup @("-Token", $Token, "-MsiUrl", "$OwnUrl/agent/latest/$MsiName") "$env:SystemRoot\SysWOW64\WindowsPowerShell\v1.0\powershell.exe") -eq 0 -and (Test-Installed $B))
    Assert "no record, and .env as it was" ($null -eq (Get-Record) -and (Get-DotEnv) -ceq "LOG_LEVEL=info`n")
    $unusable = @(Get-UnusableFiles)
    Assert "the agent's account can use every file ($($unusable -join ', '))" ($unusable.Count -eq 0)
    Assert "uninstalled" ((Invoke-Script $Uninstall) -eq 0)

    # Windows' own list of programs removes the package alone: the address
    # and the record stay, and the account goes with the next uninstall only.
    Start-Step "installed from PowerShell 7, removed by msiexec alone, then the MSI without SERVER"
    Set-Latest $A
    Assert "installed for your server" ((Invoke-Script $Setup @("-Token", $Token, "-Server", $Own) "pwsh.exe") -eq 0 -and (Test-Installed $A))
    $settings = Get-DotEnv
    $code = (Start-Process msiexec -ArgumentList "/x `"$(Join-Path $Packages 'updater-a.msi')`" /qn /norestart /l*v `"$Logs\removed.log`"" -Wait -PassThru).ExitCode
    Assert "removed (exit $code)" ($code -eq 0 -and @(Get-Products).Count -eq 0)
    Assert "the address and the record stay" ($settings -match "^API_URL=$([regex]::Escape($OwnUrl))\n" -and (Get-DotEnv) -ceq $settings -and (Get-Record) -ceq $OwnUrl)
    # As a machine that lost the account since, or was given another one.
    & net.exe user fivenines-agent /delete | Out-Null
    $since = Get-Now
    $code = Install-Msi "again.log"
    Assert "installed again (exit $code)" ($code -eq 0 -and (Test-Installed $A))
    Assert "the address and the record are as they were" ((Get-DotEnv) -ceq $settings -and (Get-Record) -ceq $OwnUrl)
    Assert "the agent reports to your server" (Wait-Tick $A $since)
    Assert "the MSI's log says so" ([System.IO.File]::ReadAllText("$Logs\again.log").Contains("sets API_URL: the agent reports to the server it names"))

    # An administrator's own rights on .env, without the agent's account.
    Start-Step "a .env the agent may not read"
    & icacls.exe $DotEnv /inheritance:r /grant:r "*S-1-5-32-544:F" "*S-1-5-18:F" /remove:g "fivenines-agent" | Out-Null
    & sc.exe stop fivenines-agent | Out-Null
    (Get-Service -Name "fivenines-agent").WaitForStatus("Stopped", [TimeSpan]::FromSeconds(60))
    & sc.exe start fivenines-agent | Out-Null
    $said = $false
    for ($i = 0; $i -lt 30 -and -not $said; $i++) {
        Start-Sleep -Seconds 1
        $said = @(Get-ChildItem -LiteralPath (Join-Path $Config "logs") -File | Where-Object {
                (Read-Shared $_.FullName).Contains("The agent cannot read ${DotEnv}: the account it runs as, fivenines-agent, has no right to.") }).Count -gt 0
    }
    Assert "its log names the file and the account" $said
    Assert "uninstalled" ((Invoke-Script $Uninstall) -eq 0 -and (Test-NothingThere))
} finally {
    [System.IO.File]::WriteAllBytes($hosts, $hostsBefore)
    Remove-NetFirewallRule -DisplayName $rule -ErrorAction SilentlyContinue
    foreach ($was in $profiles) { Set-NetFirewallProfile -Name $was.Name -Enabled $was.Enabled -DefaultInboundAction $was.DefaultInboundAction }
    foreach ($store in $machineRoot, $userRoot) { Remove-Item -LiteralPath $store -Recurse -Force -ErrorAction SilentlyContinue }
    foreach ($p in $processes) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    Copy-Item -LiteralPath $RequestLog -Destination (Join-Path $Logs "requests.txt") -ErrorAction SilentlyContinue
    Copy-Item -Path (Join-Path $State "*.log") -Destination $Logs -ErrorAction SilentlyContinue
}

if ($script:Failures.Count -gt 0) {
    Write-Host "$($script:Failures.Count) check(s) failed:"
    $script:Failures | ForEach-Object { Write-Host "  $_" }
    exit 1
}
Write-Host "Every check passed."
