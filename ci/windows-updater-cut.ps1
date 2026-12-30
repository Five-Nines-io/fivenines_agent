# An update of the agent cut in the middle, then finished by the updater's
# recovery task (fivenines_updater.ps1), on a real Windows with a real
# Windows Installer (windows.yml's smoke-msi-updater-cut job).
#
# Release A is installed and reports. The server asks for B, and the updater's
# own task, as SYSTEM, installs it. At a moment told by a fact, never by a
# delay, Windows Installer (its service, its clients, its custom actions) and
# the updater are ended at once. What stays is what a power cut leaves: the
# updater's journal open and Windows Installer's own operation open, except
# that what was written has reached the disk. Then the recovery task runs, as
# Windows starts it.
#
#   before   msiexec /i has started and A is whole
#   middle   A's service has just gone, A is still listed as installed
#   undone   the same, then another package runs before the recovery task:
#            Windows Installer first undoes what was cut
#   between  A is gone, its folder too, and B has put nothing there yet
#   commit   B has just been listed as installed, by an msiexec that runs
#   after    B is installed and the updater has begun to judge it
#
# Between, the control comes first: with the recovery task off, the updater's
# own task runs and the same check of the agent must find it missing.
#
# -Packages: the updater E2E packages build-msi makes (updater-a.msi,
# updater-b.msi and their throwaway release key; their updater reads
# 127.0.0.1:18443 in place of the release mirrors, and its recovery task waits
# two minutes after the updater's last run, not fifteen).
#
# Every moment is tried even when another failed; the failures are listed at
# the end. Run it on a machine that can be thrown away.
param(
    [Parameter(Mandatory = $true)][string]$Packages,
    [Parameter(Mandatory = $true)][string]$Logs
)
$ErrorActionPreference = "Stop"

$Packages = (Resolve-Path -LiteralPath $Packages).Path
New-Item -ItemType Directory -Force -Path $Logs | Out-Null
$Logs = (Resolve-Path -LiteralPath $Logs).Path
. ./ci/windows-agent-running.ps1

$Service = "fivenines-agent"
$ServicePath = "SYSTEM\CurrentControlSet\Services\$Service"
$UninstallPath = "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
$InstallerOpen = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\InProgress"
$Config = Join-Path $env:ProgramData "fivenines_agent"
$State = Join-Path $env:ProgramData "fivenines_updater"
$Folder = Join-Path $env:ProgramFiles "fivenines-agent"
$Updater = Join-Path $Folder "fivenines_updater.ps1"
$Agent = Join-Path $Folder "fivenines-agent-windows-amd64.exe"
$Copy = Join-Path $State "recovery.ps1"
$TaskPath = "\Fivenines\"
$TaskName = "fivenines-agent-updater"
$RecoveryName = "fivenines-agent-updater-recovery"
$MsiName = "fivenines-agent-windows-amd64.msi"
$MsiA = Join-Path $Packages "updater-a.msi"
$MsiB = Join-Path $Packages "updater-b.msi"
$Lab = Join-Path $env:RUNNER_TEMP "updater-cut"
$Api = Join-Path $Lab "api"
$Mirror = Join-Path $Lab "mirror"
foreach ($dir in $Api, $Mirror) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
$ApiPort = 18769
$Token = "ci-updater-cut-token"
$Swapped = "ci-updater-cut-swapped"
$script:Failures = @()
$script:CutAt = Get-Date
$script:Number = 0

Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32;

public static class Cut {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct Entry {
        public uint Size;
        public uint Usage;
        public uint Id;
        public IntPtr Heap;
        public uint Module;
        public uint Threads;
        public uint Parent;
        public int Priority;
        public uint Flags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string Name;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint id);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, EntryPoint = "Process32FirstW", SetLastError = true)]
    static extern bool First(IntPtr snapshot, ref Entry entry);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, EntryPoint = "Process32NextW", SetLastError = true)]
    static extern bool Next(IntPtr snapshot, ref Entry entry);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenProcess(uint access, bool inherit, uint id);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool TerminateProcess(IntPtr process, uint code);
    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr handle);

    static List<Entry> All() {
        List<Entry> all = new List<Entry>();
        IntPtr snapshot = CreateToolhelp32Snapshot(2, 0);
        if (snapshot == new IntPtr(-1)) throw new System.ComponentModel.Win32Exception();
        try {
            Entry entry = new Entry();
            entry.Size = (uint)Marshal.SizeOf(typeof(Entry));
            for (bool more = First(snapshot, ref entry); more; more = Next(snapshot, ref entry)) all.Add(entry);
        } finally {
            CloseHandle(snapshot);
        }
        return all;
    }

    static bool Terminate(uint id) {
        IntPtr process = OpenProcess(1, false, id);
        if (process == IntPtr.Zero) return false;
        try { return TerminateProcess(process, 1); } finally { CloseHandle(process); }
    }

    static bool Key(string path) {
        using (RegistryKey key = Registry.LocalMachine.OpenSubKey(path)) return key != null;
    }

    // Waits for the moment, then ends the updater, every msiexec and all they
    // started. Returns what it ended, or null when the updater ended first.
    // The journal is told by its presence and its time only: opening it could
    // stop the updater from writing it.
    public static string[] At(string moment, int updater, string journal, string log, string service, string was, string next, string folder, int seconds) {
        Process.EnterDebugMode();
        Process process = Process.GetProcessById(updater);
        IntPtr held = process.Handle;
        DateTime opened = DateTime.MinValue;
        Stopwatch watch = Stopwatch.StartNew();
        while (true) {
            if (opened == DateTime.MinValue && File.Exists(journal)) opened = File.GetLastWriteTimeUtc(journal);
            bool now = false;
            if (opened != DateTime.MinValue) {
                switch (moment) {
                    case "before": now = File.Exists(log); break;
                    case "middle": now = !Key(service) && Key(was); break;
                    case "between": now = !Key(was) && !Directory.Exists(folder); break;
                    case "commit": now = Key(next); break;
                    case "after": now = Key(next) && File.Exists(journal) && File.GetLastWriteTimeUtc(journal) != opened; break;
                    default: throw new ArgumentException(moment);
                }
            }
            if (now) break;
            if (process.HasExited) return null;
            if (watch.Elapsed.TotalSeconds > seconds) throw new TimeoutException("the moment did not come: " + moment);
            Thread.Sleep(1);
        }
        List<string> ended = new List<string>();
        HashSet<uint> doomed = new HashSet<uint>();
        doomed.Add((uint)updater);
        if (Terminate((uint)updater)) ended.Add("updater " + updater);
        for (int round = 0, quiet = 0; quiet < 5; round++) {
            if (round == 500) throw new InvalidOperationException("Windows Installer does not end");
            List<Entry> all = All();
            for (bool more = true; more; ) {
                more = false;
                foreach (Entry entry in all) {
                    if (doomed.Contains(entry.Id)) continue;
                    if (!doomed.Contains(entry.Parent) && !string.Equals(entry.Name, "msiexec.exe", StringComparison.OrdinalIgnoreCase)) continue;
                    doomed.Add(entry.Id);
                    more = true;
                }
            }
            bool any = false;
            foreach (Entry entry in all) {
                if (!doomed.Contains(entry.Id)) continue;
                any = true;
                if (Terminate(entry.Id)) ended.Add(entry.Name + " " + entry.Id);
            }
            quiet = any ? 0 : quiet + 1;
            Thread.Sleep(20);
        }
        GC.KeepAlive(held);
        return ended.ToArray();
    }
}
'@

function Write-Step([string]$text) { Write-Host ("== {0:HH:mm:ss} {1}" -f (Get-Date), $text) }
function Get-Now { return [double]((Get-Date).ToUniversalTime() - [datetime]"1970-01-01").TotalSeconds }
function Get-Task([string]$name) { return Get-ScheduledTask -TaskPath $TaskPath -TaskName $name -ErrorAction SilentlyContinue }
# The PowerShell processes whose command line is like that: a disabled task
# does not say that it still runs.
function Get-Runs([string]$like) {
    return @(Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" | Where-Object { $_.CommandLine -like $like })
}
$OwnRun = "*fivenines_updater.ps1*-Once*"
function Wait-Until([string]$what, [int]$seconds, [scriptblock]$held) {
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    while (-not (& $held)) {
        if ($watch.Elapsed.TotalSeconds -gt $seconds) { throw "not after $seconds seconds: $what" }
        Start-Sleep -Seconds 1
    }
}
function Get-Products {
    return @(Get-ItemProperty "HKLM:\$UninstallPath\*" -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -eq "Fivenines Monitoring Agent" })
}
function Get-AccountSid {
    $name = (Get-ItemProperty "HKLM:\$ServicePath").ObjectName -replace '^\.\\', "$env:COMPUTERNAME\"
    return (New-Object System.Security.Principal.NTAccount $name).Translate([System.Security.Principal.SecurityIdentifier]).Value
}
function Invoke-Msi([string]$arguments, [string]$log) {
    $process = Start-Process msiexec -ArgumentList "$arguments /qn /norestart /l*v `"$Logs\$log`"" -Wait -PassThru
    if ($process.ExitCode -ne 0) { throw "msiexec $arguments exited $($process.ExitCode)" }
}
function Set-Control($control) { [System.IO.File]::WriteAllText((Join-Path $Api "control.json"), ($control | ConvertTo-Json -Compress)) }
function Get-Text([string]$path) { try { return [System.IO.File]::ReadAllText($path) } catch { return "" } }
function Get-Sends {
    $path = Join-Path $Api "requests.jsonl"
    if (-not (Test-Path -LiteralPath $path)) { return @() }
    return @(Get-Content -LiteralPath $path | ForEach-Object { $_ | ConvertFrom-Json })
}
# A tick of the agent of that version since $since.
function Test-Tick([string]$version, [double]$since) {
    return @(Get-Sends | Where-Object { $_.t -ge $since -and $_.path -eq "/collect" -and -not $_.get_config -and $_.version -eq $version }).Count -gt 0
}

# What the machine holds, by the names the table of moments uses.
function Get-Held {
    $journal = Get-Text (Join-Path $State "journal")
    return [ordered]@{
        listed = (@(Get-Products | ForEach-Object { $_.DisplayVersion }) -join ",")
        service = (Test-Path -LiteralPath "HKLM:\$ServicePath")
        agent = (Test-Path -LiteralPath $Agent)
        updater = (Test-Path -LiteralPath $Updater)
        folder = (Test-Path -LiteralPath $Folder)
        phase = $(if ($journal -match "(?m)^phase=([a-z_]+)") { $Matches[1] } else { "" })
        operation = (Test-Path -LiteralPath $InstallerOpen)
        recovery = [bool](Get-Task $RecoveryName)
        copy = (Test-Path -LiteralPath $Copy)
    }
}
function Show-Held([string]$when) {
    $held = Get-Held
    Write-Host ("  {0}: {1}" -f $when, ((@($held.Keys | ForEach-Object { "$_=$($held[$_])" })) -join " "))
    return $held
}

# Why the agent is not back as it was before the update, in $version, or null.
# $after: when its process has to have started since.
function Get-Fault([string]$version, [datetime]$after) {
    $products = @(Get-Products)
    if ($products.Count -ne 1) { return "$($products.Count) agents are listed as installed" }
    if ($products[0].DisplayVersion -ne $version) { return "$($products[0].DisplayVersion) is installed, not $version" }
    foreach ($file in $Agent, $Updater) { if (-not (Test-Path -LiteralPath $file)) { return "$file is not there" } }
    $sid = try { Get-AccountSid } catch { "no account" }
    if ($sid -ne $script:Sid) { return "the service runs as another account ($sid)" }
    foreach ($name in $script:Kept.Keys) {
        $now = try { [System.Convert]::ToBase64String([System.IO.File]::ReadAllBytes((Join-Path $Config $name))) } catch { "" }
        if ($now -cne $script:Kept[$name]) { return "$name is not what it was" }
    }
    $since = Get-Now
    $fault = Get-AgentFault -StartedAfter $after -Since $script:CutAt
    if ($fault) { return $fault }
    try { Wait-Until "a tick of the agent $version" 180 { Test-Tick $version $since } } catch { return "$_" }
    return $null
}

# A alone, installed as an administrator installs it, reporting.
function Install-First {
    Write-Step "the first install of $A"
    foreach ($name in $RecoveryName, $TaskName) {
        if (Get-Task $name) {
            Stop-ScheduledTask -TaskPath $TaskPath -TaskName $name
            Unregister-ScheduledTask -TaskPath $TaskPath -TaskName $name -Confirm:$false
        }
    }
    foreach ($product in Get-Products) { Invoke-Msi "/x $($product.PSChildName)" ("{0}-reset.log" -f $script:Number) }
    foreach ($dir in $State, $Config) { if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force } }
    Set-Control @{}
    Invoke-Msi "/i `"$MsiA`" TOKEN=$Token" ("{0}-first.log" -f $script:Number)
    [System.IO.File]::WriteAllText((Join-Path $Config ".env"), "API_URL=localhost:$ApiPort`r`nLOG_LEVEL=debug`r`n")
    $since = Get-Now
    Restart-Service -Name $Service
    Wait-Until "a tick of the agent $A" 240 { Test-Tick $A $since }
    Wait-Until "the token the server gave" 120 { (Get-Text (Join-Path $Config "TOKEN")).Trim() -ceq $Swapped }
    $script:Sid = Get-AccountSid
    $script:Kept = @{}
    foreach ($name in "TOKEN", ".env", "MACHINE_ID") {
        $path = Join-Path $Config $name
        if (Test-Path -LiteralPath $path) { $script:Kept[$name] = [System.Convert]::ToBase64String([System.IO.File]::ReadAllBytes($path)) }
    }
    $script:First = $false
}

# An update to B, asked for by the server and applied by the updater's task,
# cut at that moment. The recovery task and the updater's are then off: what
# runs next is started here.
function Invoke-CutUpdate([string]$moment) {
    Disable-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName | Out-Null
    Wait-Until "the updater's task has ended" 600 { @(Get-Runs $OwnRun).Count -eq 0 }
    if (Test-Path -LiteralPath $State) { Remove-Item -LiteralPath $State -Recurse -Force }
    # Writes the updater's status too: the recovery task goes by its time.
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $Updater -Enable | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "-Enable failed" }
    $retry = "cut-$($script:Number)"
    Set-Control @{ agent_update = @{ version = $B; retry = $retry } }
    Wait-Until "the agent's request for $B" 180 { (Get-Text (Join-Path $Config "update_request")) -match "(?s)^version=$([regex]::Escape($B))\r?\nretry=$retry\r?\n" }
    Enable-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName | Out-Null
    Start-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName
    Wait-Until "the updater runs" 60 { @(Get-Runs $OwnRun).Count -eq 1 }
    $ended = [Cut]::At($moment, @(Get-Runs $OwnRun)[0].ProcessId, (Join-Path $State "journal"), (Join-Path $State "msi-$B.log"),
        $ServicePath, "$UninstallPath\$CodeA", "$UninstallPath\$CodeB", $Folder, 900)
    $script:CutAt = Get-Date
    Set-Control @{}
    foreach ($name in $RecoveryName, $TaskName) {
        if (Get-Task $name) { Disable-ScheduledTask -TaskPath $TaskPath -TaskName $name | Out-Null }
    }
    if ($null -eq $ended) { throw "the updater ended before the moment came" }
    Write-Host ("  cut at {0:HH:mm:ss.fff}: {1}" -f $script:CutAt, ($ended -join ", "))
    if (@($ended | Where-Object { $_ -like "msiexec*" }).Count -eq 0 -and $moment -ne "after") { throw "no msiexec was running" }
}

# The recovery task as Windows runs it: when the machine starts, then every
# five minutes, here one run after another, until it is gone.
function Invoke-Recovery {
    if (-not (Get-Task $RecoveryName)) { throw "there is no recovery task" }
    Enable-ScheduledTask -TaskPath $TaskPath -TaskName $RecoveryName | Out-Null
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    Wait-Until "the recovery task has done its work and is gone" 1200 {
        $task = Get-Task $RecoveryName
        if (-not $task) { return $true }
        if ([int]$task.State -ne 4) { try { Start-ScheduledTask -TaskPath $TaskPath -TaskName $RecoveryName } catch { } }
        Start-Sleep -Seconds 4
        return $false
    }
    # It takes its own task away before it ends.
    Wait-Until "the recovery task's last run has ended" 60 { @(Get-Runs "*recovery.ps1*-Recover*").Count -eq 0 }
    Write-Host ("  the recovery task was gone after {0:N0} s" -f $watch.Elapsed.TotalSeconds)
}

# The recovery task as it is registered, read once: started by the machine's
# start, as SYSTEM, on the copy by its whole path.
function Assert-RecoveryTask {
    $script:Xml = Export-ScheduledTask -TaskPath $TaskPath -TaskName $RecoveryName
    $script:CopyBytes = [System.IO.File]::ReadAllBytes($Copy)
    $task = ([xml]$script:Xml).Task
    if ($task.Principals.Principal.UserId -ne "S-1-5-18") { throw "the recovery task runs as $($task.Principals.Principal.UserId)" }
    if ($task.Triggers.BootTrigger.Enabled -eq "false" -or $task.Triggers.BootTrigger.Delay -ne "PT3M") { throw "the recovery task does not start with the machine: $($script:Xml)" }
    if ($task.Triggers.TimeTrigger.Repetition.Interval -ne "PT5M") { throw "the recovery task is not repeated: $($script:Xml)" }
    if (-not ($task.Actions.Exec.Arguments -like "*ReadAllBytes('$Copy')*-Recover;*")) { throw "the recovery task runs $($task.Actions.Exec.Arguments)" }
    if ($task.Actions.Exec.Command -ne "$([Environment]::SystemDirectory)\WindowsPowerShell\v1.0\powershell.exe") { throw "the recovery task runs $($task.Actions.Exec.Command)" }
}

function Save-Logs([string]$name) {
    $dir = Join-Path $Logs ("{0}-{1}" -f $script:Number, $name)
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    foreach ($from in $State, (Join-Path $Config "logs")) {
        Get-ChildItem -LiteralPath $from -File -Filter "*.log" -ErrorAction SilentlyContinue | Copy-Item -Destination $dir -ErrorAction SilentlyContinue
    }
    foreach ($file in "status", "last", "journal") { Copy-Item -LiteralPath (Join-Path $State $file) -Destination $dir -ErrorAction SilentlyContinue }
    Get-Content -LiteralPath (Join-Path $State "updater.log") -Tail 40 -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "    $_" }
}

# One moment, from A reporting to the agent back. $held: what the machine must
# hold just after the cut, or the cut came at another moment.
# $outcome: what the updater's status must say in the end, "result reason
# high_water".
function Test-Cut([string]$moment, [hashtable]$held, [string]$version, [string]$outcome) {
    $script:Number++
    if ($script:First) { Install-First }
    if (@(Get-Products)[0].DisplayVersion -ne $A) { Install-First }
    Write-Step "an update to $B, cut: $moment"
    Invoke-CutUpdate $(if ($moment -eq "undone") { "middle" } else { $moment })
    $now = Show-Held "after the cut"
    if ($moment -eq "commit" -and $now.listed -eq $B -and -not $now.operation) {
        # It had ended by then: B is there to stay, and is judged.
        $version, $outcome = $B, "installed  $B"
    }
    foreach ($name in $held.Keys) { if ("$($now[$name])" -cne "$($held[$name])") { throw "the cut came at another moment: $name is '$($now[$name])', not '$($held[$name])'" } }
    if (-not $now.recovery -or -not $now.copy) { throw "the update left no recovery task" }
    if ($moment -eq "before") { Assert-RecoveryTask }
    if ($moment -eq "between") {
        Write-Step "the control: the updater's own task, without the recovery task"
        Enable-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName | Out-Null
        Start-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName
        Wait-Until "the updater's task has run" 600 {
            (Get-ScheduledTaskInfo -TaskPath $TaskPath -TaskName $TaskName).LastRunTime -ge $script:CutAt.AddSeconds(-1) -and @(Get-Runs $OwnRun).Count -eq 0
        }
        Write-Host ("  it ended with {0}" -f (Get-ScheduledTaskInfo -TaskPath $TaskPath -TaskName $TaskName).LastTaskResult)
        Disable-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName | Out-Null
        $fault = Get-Fault $version $script:CutAt
        Show-Held "after the control" | Out-Null
        if (-not $fault) { throw "the control found the agent back without the recovery task: this trial proves nothing" }
        Write-Host "  the control is red, as it must be: $fault"
    }
    if ($moment -eq "undone") {
        Write-Step "another package: an administrative install of B, which installs nothing"
        $other = Start-Process msiexec -ArgumentList "/a `"$MsiB`" TARGETDIR=`"$Lab\image`" /qn /norestart /l*v `"$Logs\undone-other.log`"" -Wait -PassThru
        Show-Held "after the other package, which exited $($other.ExitCode)" | Out-Null
        & sc.exe start $Service
        $started = $LASTEXITCODE
        Write-Host "  sc.exe start: $started"
        # A service made again without its password does not start: A is then
        # put back. One that starts is A as it was.
        if ($started -in 0, 1056) { $outcome = "failed interrupted " }
    }
    Write-Step "the recovery task"
    Invoke-Recovery
    $now = Show-Held "after the recovery"
    # Before, the agent never had to stop; B's started with its install.
    $started = if ($moment -eq "before") { [datetime]::MinValue } elseif ($version -eq $B) { $script:CutAt.AddMinutes(-15) } else { $script:CutAt }
    $fault = Get-Fault $version $started
    if ($fault) { throw "the agent is not back: $fault" }
    if ($now.phase) { throw "the update is still open: $($now.phase)" }
    # Before, nothing of A was touched, and nothing ran since that would close it.
    if ($now.operation -and $moment -ne "before") { throw "Windows Installer's operation is still open" }
    $status = Get-Text (Join-Path $State "status")
    $said = @("last_result", "last_reason", "high_water" | ForEach-Object { if ($status -match "(?m)^$_=([^\r\n]*)") { $Matches[1] } }) -join " "
    if ($said -cne $outcome) { throw "the updater's status says '$said', not '$outcome'" }
    $left = @(Get-ChildItem -LiteralPath $State -Filter "recovery*" -Force | ForEach-Object { $_.Name })
    if ($now.recovery -or $left.Count -gt 0) { throw "the recovery left: $($left -join ', ')" }
    if (-not (Get-Task $TaskName)) { throw "the updater's own task is gone" }
    Write-Host "  ok: the agent $version is back ($moment)"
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

# A and B, as the release mirrors publish them.
Invoke-Expression ([regex]::Match([System.IO.File]::ReadAllText((Resolve-Path "fivenines_setup.ps1").Path), "(?ms)^function Get-MsiProperty \{.*?^\}").Value)
$A, $B = foreach ($msi in $MsiA, $MsiB) { [string](Get-MsiProperty -MsiPath $msi -Name "ProductVersion") }
$CodeA, $CodeB = foreach ($msi in $MsiA, $MsiB) { [string](Get-MsiProperty -MsiPath $msi -Name "ProductCode") }
Write-Host "A = $A $CodeA, B = $B $CodeB"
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
$programs = @()
try {
    $programs += Start-Process -FilePath python -ArgumentList @("`"$server`"", 18443, "`"$Mirror`"", "`"$tlsCrt`"", "`"$tlsKey`"") -PassThru -NoNewWindow -RedirectStandardError (Join-Path $Logs "mirror.log")
    $programs += Start-Process -FilePath python -ArgumentList @("ci/windows_mock_api.py", $ApiPort, "`"$Api`"", $Swapped) -PassThru -NoNewWindow
    Wait-Until "the mirror answers over trusted HTTPS" 30 {
        try { Invoke-WebRequest -Uri "https://127.0.0.1:18443/releases/v$A/VERSION" -UseBasicParsing | Out-Null; $true } catch { $false }
    }

    $script:First = $true
    $moments = @(
        @("before", @{ listed = $A; service = $true; agent = $true; updater = $true; phase = "installing" }, $A, "failed interrupted "),
        @("middle", @{ listed = $A; service = $false; phase = "installing" }, $A, "rolled_back interrupted "),
        @("undone", @{ listed = $A; service = $false; phase = "installing" }, $A, "rolled_back interrupted "),
        @("between", @{ listed = ""; service = $false; folder = $false; phase = "installing" }, $A, "rolled_back interrupted "),
        @("commit", @{ listed = $B; service = $true; phase = "installing" }, $A, "rolled_back interrupted "),
        # Last: B stays.
        @("after", @{ listed = $B; service = $true; agent = $true; updater = $true; phase = "installed" }, $B, "installed  $B")
    )
    foreach ($moment in $moments) {
        try {
            Test-Cut @moment
        } catch {
            Write-Host "  FAILED: $_"
            Write-Host $_.ScriptStackTrace
            Show-Held "at the failure" | Out-Null
            Get-AgentHistory $script:CutAt | ForEach-Object { Write-Host "    $_" }
            $script:Failures += "$($moment[0]): $_"
            # The next moment starts from a new install.
            $script:First = $true
        }
        try { Save-Logs $moment[0] } catch { Write-Host "  the logs were not kept: $_" }
    }

    # An uninstall takes a recovery task left behind, and its copy.
    try {
        Write-Step "an uninstall with a recovery task still there"
        if (-not $script:Xml) { throw "no recovery task was seen" }
        Register-ScheduledTask -TaskPath $TaskPath -TaskName $RecoveryName -Xml $script:Xml -Force | Out-Null
        Disable-ScheduledTask -TaskPath $TaskPath -TaskName $RecoveryName | Out-Null
        [System.IO.File]::WriteAllBytes($Copy, $script:CopyBytes)
        $products = @(Get-Products)
        if ($products.Count -ne 1) { throw "$($products.Count) agents are listed as installed" }
        Invoke-Msi "/x $($products[0].PSChildName)" "uninstall.log"
        foreach ($name in $RecoveryName, $TaskName) { if (Get-Task $name) { throw "the uninstall left the task $name" } }
        if (Test-Path -LiteralPath $State) { throw "the uninstall left $State" }
        Write-Host "  ok: both tasks, the copy and the state are gone"
    } catch {
        Write-Host "  FAILED: $_"
        $script:Failures += "uninstall: $_"
    }
} finally {
    Copy-Item -LiteralPath (Join-Path $Api "requests.jsonl") -Destination $Logs -ErrorAction SilentlyContinue
    foreach ($program in $programs) { Stop-Process -Id $program.Id -Force -ErrorAction SilentlyContinue }
    Remove-Item -LiteralPath ("Cert:\LocalMachine\Root\" + $trusted.Thumbprint) -ErrorAction SilentlyContinue
}
if ($script:Failures.Count -gt 0) {
    Write-Host "Failed:"
    $script:Failures | ForEach-Object { Write-Host "  $_" }
    exit 1
}
Write-Host "Each update that was cut was finished by the recovery task."
exit 0
