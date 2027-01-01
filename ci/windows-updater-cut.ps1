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
# Windows starts it. A cut that came at another moment is made again, three
# times at most.
#
#   before   msiexec /i has started and A is whole
#   middle   A's service has just gone, its files are being removed (Windows
#            Installer takes A off the list first)
#   undone   the same, then another package runs before the recovery task:
#            Windows Installer first undoes what was cut
#   between  A is gone, its folder too, and B has put nothing there yet
#   placed   B's files and its service are there, B is not listed yet; its
#            service is then started, as the machine's start would
#   commit   B has just been listed as installed, by an msiexec that runs
#   twice    placed, then the recovery task's own run is cut too, when it has
#            just listed A again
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
$InstallerOpen = "$env:SystemRoot\Installer\inprogressinstallinfo.ipi"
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
    // SYSTEM_PROCESS_INFORMATION, its first fields. Windows sets them, which
    // the compiler cannot see: a warning, and Add-Type stops at one.
#pragma warning disable 649
    [StructLayout(LayoutKind.Sequential)]
    struct Info {
        public uint Next, Threads;
        public long Private;
        public uint Faults, MostThreads;
        public ulong Cycles;
        public long Born, User, Kernel;
        public ushort NameLength, NameSize;
        public IntPtr Name;
        public int Priority;
        public IntPtr Id, Parent;
    }
#pragma warning restore 649
    struct Entry {
        public uint Id, Parent;
        public long Born;
        public string Name;
    }

    [DllImport("ntdll.dll")]
    static extern int NtQuerySystemInformation(int what, IntPtr buffer, int size, out int needed);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenProcess(uint access, bool inherit, uint id);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool TerminateProcess(IntPtr process, uint code);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetProcessTimes(IntPtr process, out long born, out long ended, out long kernel, out long user);
    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr handle);

    // To end a process, and to read when it was created.
    const uint Access = 0x1001;

    // Every process: its number, its parent's and when it was created, read
    // together. Toolhelp32 does not tell the last.
    static List<Entry> All() {
        for (int size = 1 << 20; size <= 1 << 28; size *= 2) {
            IntPtr buffer = Marshal.AllocHGlobal(size);
            try {
                int needed, status = NtQuerySystemInformation(5, buffer, size, out needed);
                // STATUS_INFO_LENGTH_MISMATCH
                if (status == unchecked((int)0xC0000004)) continue;
                if (status != 0) throw new InvalidOperationException("the processes cannot be read: 0x" + status.ToString("x8"));
                List<Entry> all = new List<Entry>();
                for (IntPtr at = buffer; ; ) {
                    Info info = (Info)Marshal.PtrToStructure(at, typeof(Info));
                    Entry entry = new Entry();
                    entry.Id = (uint)info.Id.ToInt64();
                    entry.Parent = (uint)info.Parent.ToInt64();
                    entry.Born = info.Born;
                    entry.Name = info.Name == IntPtr.Zero ? "" : Marshal.PtrToStringUni(info.Name, info.NameLength / 2);
                    all.Add(entry);
                    if (info.Next == 0) return all;
                    at = IntPtr.Add(at, (int)info.Next);
                }
            } finally {
                Marshal.FreeHGlobal(buffer);
            }
        }
        throw new InvalidOperationException("the processes do not fit in 256 MB");
    }

    // When it was created.
    static long Born(IntPtr process) {
        long born, ended, kernel, user;
        if (!GetProcessTimes(process, out born, out ended, out kernel, out user)) throw new System.ComponentModel.Win32Exception();
        return born;
    }

    // To end that process and no other: none once it has ended, though its
    // number is given again. While the handle is open, it is not.
    static IntPtr Open(Entry entry) {
        IntPtr handle = OpenProcess(Access, false, entry.Id);
        if (handle == IntPtr.Zero || Born(handle) == entry.Born) return handle;
        CloseHandle(handle);
        return IntPtr.Zero;
    }

    static bool Key(string path) {
        using (RegistryKey key = Registry.LocalMachine.OpenSubKey(path)) return key != null;
    }

    static bool Value(string path, string name) {
        using (RegistryKey key = Registry.LocalMachine.OpenSubKey(path)) return key != null && key.GetValue(name) != null;
    }

    // The key comes before its name and its version.
    static bool Listed(string path) { return Value(path, "DisplayName") && Value(path, "DisplayVersion"); }

    // Every msiexec, opened beforehand: a moment can last some 30 ms.
    static Dictionary<uint, IntPtr> Installers(Dictionary<uint, IntPtr> before) {
        foreach (IntPtr handle in before.Values) CloseHandle(handle);
        Dictionary<uint, IntPtr> open = new Dictionary<uint, IntPtr>();
        foreach (Entry entry in All()) {
            if (!string.Equals(entry.Name, "msiexec.exe", StringComparison.OrdinalIgnoreCase)) continue;
            IntPtr handle = Open(entry);
            if (handle != IntPtr.Zero) open[entry.Id] = handle;
        }
        return open;
    }

    // Waits for the moment, then ends the updater, every msiexec and all they
    // started. Returns what it ended, or null when the updater ended first.
    // The journal is told by its presence and its time only: opening it could
    // stop the updater from writing it. log: what msiexec writes from its start.
    public static string[] At(string moment, int updater, string journal, string log, string service, string was, string next, string folder, int seconds) {
        Process.EnterDebugMode();
        Process process;
        IntPtr held;
        try {
            process = Process.GetProcessById(updater);
            held = process.Handle;
        } catch (Exception) {
            return null;
        }
        DateTime opened = DateTime.MinValue;
        bool gone = false, emptied = false;
        Dictionary<uint, IntPtr> installers = new Dictionary<uint, IntPtr>();
        Stopwatch watch = Stopwatch.StartNew();
        long looked = -1000;
        while (true) {
            // Not once the release is being listed: its moment is as short.
            if (watch.ElapsedMilliseconds - looked >= 200 && !(moment == "commit" && Key(next))) {
                installers = Installers(installers);
                looked = watch.ElapsedMilliseconds;
            }
            if (opened == DateTime.MinValue && File.Exists(journal)) opened = File.GetLastWriteTimeUtc(journal);
            bool now = false;
            if (opened != DateTime.MinValue) {
                // From there on, the folder is the next release's.
                emptied = emptied || (!Key(was) && !Directory.Exists(folder));
                switch (moment) {
                    case "before": now = File.Exists(log); break;
                    case "middle": now = !emptied && !Key(service) && !Key(was) && Directory.Exists(folder); break;
                    case "between": now = !Key(was) && !Directory.Exists(folder); break;
                    case "placed":
                        // The last thing set before the install starts it.
                        gone = gone || (!Key(was) && !Key(service));
                        now = gone && Value(service, "FailureActions") && !Key(next);
                        break;
                    case "commit": now = Listed(next) && File.Exists(log); break;
                    case "after": now = Key(next) && File.Exists(journal) && File.GetLastWriteTimeUtc(journal) != opened; break;
                    default: throw new ArgumentException(moment);
                }
            }
            if (now) break;
            if (process.HasExited) return null;
            if (watch.Elapsed.TotalSeconds > seconds) throw new TimeoutException("the moment did not come: " + moment);
            Thread.Sleep(opened == DateTime.MinValue ? 1 : 0);
        }
        List<string> ended = new List<string>();
        // What is ended, by its number: when it was created, and its handle.
        Dictionary<uint, long> doomed = new Dictionary<uint, long>();
        Dictionary<uint, IntPtr> handles = installers;
        handles[(uint)updater] = held;
        if (TerminateProcess(held, 1)) ended.Add("updater " + updater);
        foreach (KeyValuePair<uint, IntPtr> pair in handles) {
            doomed[pair.Key] = Born(pair.Value);
            if (pair.Value != held && TerminateProcess(pair.Value, 1)) ended.Add("msiexec.exe " + pair.Key);
        }
        for (int round = 0, quiet = 0; quiet < 5; round++) {
            if (round == 500) throw new InvalidOperationException("Windows Installer does not end");
            List<Entry> all = All();
            for (bool more = true; more; ) {
                more = false;
                foreach (Entry entry in all) {
                    if (doomed.ContainsKey(entry.Id)) continue;
                    // One older than the process that has its parent's number is
                    // no child of it: its own parent ended long ago.
                    long parent;
                    bool child = doomed.TryGetValue(entry.Parent, out parent) && entry.Born >= parent;
                    if (!child && !string.Equals(entry.Name, "msiexec.exe", StringComparison.OrdinalIgnoreCase)) continue;
                    doomed[entry.Id] = entry.Born;
                    more = true;
                }
            }
            bool any = false;
            foreach (Entry entry in all) {
                if (!doomed.ContainsKey(entry.Id)) continue;
                any = true;
                IntPtr handle;
                if (!handles.TryGetValue(entry.Id, out handle)) {
                    handle = Open(entry);
                    if (handle == IntPtr.Zero) {
                        doomed.Remove(entry.Id);
                        continue;
                    }
                    handles[entry.Id] = handle;
                }
                if (TerminateProcess(handle, 1)) ended.Add(entry.Name + " " + entry.Id);
            }
            quiet = any ? 0 : quiet + 1;
            Thread.Sleep(20);
        }
        foreach (IntPtr handle in handles.Values) if (handle != held) CloseHandle(handle);
        GC.KeepAlive(process);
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
$RecoveryRun = "*recovery.ps1*-Recover*"
# The seconds until the task's next turn: it starts by itself every five
# minutes. Read in its trigger: the task is off while the trial waits.
function Get-SecondsToTurn([string]$name, [datetime]$now = (Get-Date)) {
    $trigger = @((Get-Task $name).Triggers | Where-Object { $_.Repetition.Interval })[0]
    $every = [System.Xml.XmlConvert]::ToTimeSpan($trigger.Repetition.Interval).TotalSeconds
    return $every - ($now - [datetime]$trigger.StartBoundary).TotalSeconds % $every
}
# Whether a run started now is cut, and the tasks off, before that turn. Not in
# the first seconds after one either.
function Test-FarFromTurn([string]$name, [datetime]$now = (Get-Date)) {
    $left = Get-SecondsToTurn $name $now
    return $left -ge 120 -and $left -le 295
}
# Both tasks off, and no run of theirs left: a run goes on when its task is
# turned off, and would do the work that the trial looks at.
function Stop-BothTasks {
    foreach ($name in $RecoveryName, $TaskName) {
        if (Get-Task $name) { Disable-ScheduledTask -TaskPath $TaskPath -TaskName $name | Out-Null }
    }
    foreach ($look in 1..3) {
        $alive = @(@(Get-Runs $OwnRun) + @(Get-Runs $RecoveryRun) | ForEach-Object { "PID {0} since {1:HH:mm:ss.fff}: {2}" -f $_.ProcessId, $_.CreationDate, $_.CommandLine })
        if ($alive.Count -gt 0) { throw "a run of the updater that is not the one cut goes on: $($alive -join '; ')" }
        Start-Sleep -Seconds 1
    }
}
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
    # After a moment that failed, what was cut is undone first; an msiexec may
    # end there.
    if (Test-Path -LiteralPath $InstallerOpen) {
        try { Invoke-Msi "/a `"$MsiA`" TARGETDIR=`"$Lab\image`"" "$($script:Number)-undone.log" } catch { Write-Host "  $_" }
    }
    for ($try = 1; @(Get-Products).Count -gt 0; $try++) {
        try { Invoke-Msi "/x $(@(Get-Products)[0].PSChildName)" "$($script:Number)-reset-$try.log" } catch { if ($try -eq 3) { throw } }
    }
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
    # Off until then: that turn's own run would be the update.
    Wait-Until "the updater's task is far from its next turn" 300 { Test-FarFromTurn $TaskName }
    Enable-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName | Out-Null
    Start-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName
    Wait-Until "the updater runs" 60 { @(Get-Runs $OwnRun).Count -eq 1 }
    $ended = [Cut]::At($moment, @(Get-Runs $OwnRun)[0].ProcessId, (Join-Path $State "journal"), (Join-Path $State "msi-$B.log"),
        $ServicePath, "$UninstallPath\$CodeA", "$UninstallPath\$CodeB", $Folder, 900)
    $script:CutAt = Get-Date
    Set-Control @{}
    Stop-BothTasks
    if ($null -eq $ended) { throw "the updater ended before the moment came" }
    Assert-Ended $ended ($moment -ne "after")
    if ($moment -eq "placed") {
        & sc.exe start $Service
        if ($LASTEXITCODE -notin 0, 1056) { throw "the next release's service does not start: $LASTEXITCODE" }
        $fault = Get-AgentFault -StartedAfter $script:CutAt.AddMinutes(-15) -Since $script:CutAt
        if ($fault) { throw "the next release's agent does not run: $fault" }
    }
}
function Assert-Ended([string[]]$ended, [bool]$installing) {
    Write-Host ("  cut at {0:HH:mm:ss.fff}: {1}" -f $script:CutAt, ($ended -join ", "))
    if (@($ended | Where-Object { $_ -like "updater*" }).Count -eq 0) { throw "the updater was not running" }
    if ($installing -and @($ended | Where-Object { $_ -like "msiexec*" }).Count -eq 0) { throw "no msiexec was running" }
}

# The recovery task's run that installs A again, cut when A has just been
# listed. The runs before it end without a change. None is started here when
# the task's own turn is near: that turn starts one.
function Invoke-CutRecovery {
    if (-not (Get-Task $RecoveryName)) { throw "there is no recovery task" }
    Enable-ScheduledTask -TaskPath $TaskPath -TaskName $RecoveryName | Out-Null
    $ended = $null
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    while ($null -eq $ended) {
        if ($watch.Elapsed.TotalSeconds -gt 1200) { throw "the recovery task did not install $A" }
        $runs = @(Get-Runs $RecoveryRun)
        if ($runs.Count -eq 0) {
            if ([int](Get-Task $RecoveryName).State -ne 4) { try { if (Test-FarFromTurn $RecoveryName) { Start-ScheduledTask -TaskPath $TaskPath -TaskName $RecoveryName } } catch { } }
            Start-Sleep -Milliseconds 500
            continue
        }
        $ended = [Cut]::At("commit", $runs[0].ProcessId, (Join-Path $State "journal"), (Join-Path $State "msi-$A.log"), $ServicePath, "$UninstallPath\$CodeB", "$UninstallPath\$CodeA", $Folder, 900)
    }
    $script:CutAt = Get-Date
    Stop-BothTasks
    Assert-Ended $ended $true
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
    Wait-Until "the recovery task's last run has ended" 60 { @(Get-Runs $RecoveryRun).Count -eq 0 }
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
# $outcomes: what the updater's status can say in the end, "result reason
# high_water".
function Test-Cut([string]$moment, [hashtable]$held, [string]$version, [string[]]$outcomes) {
    for ($try = 1; ; $try++) {
        $script:Number++
        if ($script:First) { Install-First }
        if (@(Get-Products)[0].DisplayVersion -ne $A) { Install-First }
        Write-Step "an update to $B, cut: $moment"
        Invoke-CutUpdate $(if ($moment -eq "undone") { "middle" } elseif ($moment -eq "twice") { "placed" } else { $moment })
        $now = Show-Held "after the cut"
        # A comes back with the recovery's own install alone.
        if ($moment -eq "twice" -and $now.operation -and -not $now.listed) {
            Write-Step "the recovery task, cut in its turn"
            Invoke-CutRecovery
            $now = Show-Held "after the second cut"
        }
        $other = @($held.Keys | Where-Object { "$($now[$_])" -cne "$($held[$_])" } | ForEach-Object { "$_ is '$($now[$_])', not '$($held[$_])'" }) -join ", "
        if (-not $other) { break }
        if ($try -eq 3) { throw "the cut came at another moment: $other" }
        Write-Host "  the cut came at another moment, made again: $other"
        $script:First = $true
    }
    if (-not $now.recovery -or -not $now.copy) { throw "the update left no recovery task" }
    if ($moment -eq "before") { Assert-RecoveryTask }
    if ($moment -eq "between") {
        Write-Step "the control: the updater's own task, without the recovery task"
        Enable-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName | Out-Null
        Start-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName
        Wait-Until "the updater's task has run" 600 {
            (Get-ScheduledTaskInfo -TaskPath $TaskPath -TaskName $TaskName).LastRunTime -ge $script:CutAt.AddSeconds(-1) -and
                [int](Get-Task $TaskName).State -ne 4 -and @(Get-Runs $OwnRun).Count -eq 0
        }
        Write-Host ("  it ended with {0}" -f (Get-ScheduledTaskInfo -TaskPath $TaskPath -TaskName $TaskName).LastTaskResult)
        Disable-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName | Out-Null
        $fault = Get-Fault $version $script:CutAt
        Show-Held "after the control" | Out-Null
        if (-not $fault) { throw "the control found the agent back without the recovery task: this trial proves nothing" }
        if ($fault -cne "0 agents are listed as installed") { throw "the control is red for another reason: $fault" }
        Write-Host "  the control is red, as it must be: $fault"
    }
    if ($moment -eq "undone") {
        Write-Step "another package: an administrative install of B, which installs nothing"
        $other = Start-Process msiexec -ArgumentList "/a `"$MsiB`" TARGETDIR=`"$Lab\image`" /qn /norestart /l*v `"$Logs\undone-other.log`"" -Wait -PassThru
        $undone = Show-Held "after the other package, which exited $($other.ExitCode)"
        & sc.exe start $Service
        $started = $LASTEXITCODE
        Write-Host "  sc.exe start: $started"
        if ($undone.listed -ne $A -or $undone.operation) { throw "the other package did not undo what was cut" }
        # A service made again without its password does not start: A is then
        # put back. One that starts is A as it was.
        $outcomes = if ($started -in 0, 1056) { "failed interrupted " } else { "rolled_back interrupted " }
    }
    Write-Step "the recovery task"
    Invoke-Recovery
    $now = Show-Held "after the recovery"
    # Before, the agent never had to stop; B's started with its install.
    $started = if ($moment -eq "before") { [datetime]::MinValue } elseif ($version -eq $B) { $script:CutAt.AddMinutes(-15) } else { $script:CutAt }
    $fault = Get-Fault $version $started
    if ($fault) { throw "the agent is not back: $fault" }
    if ($now.phase) { throw "the update is still open: $($now.phase)" }
    if ($now.operation) { throw "Windows Installer's operation is still open" }
    # A file of the agent that Windows would delete at the next restart.
    $later = @(Get-ChildItem -LiteralPath $State -Filter "msi-*.log" | ForEach-Object { Select-String -LiteralPath $_.FullName -Pattern "Info 1903\..*$([regex]::Escape($Folder))" } | ForEach-Object { $_.Line })
    if ($later.Count -gt 0) { throw "left for the next restart: $($later[0])" }
    $status = Get-Text (Join-Path $State "status")
    $said = @("last_result", "last_reason", "high_water" | ForEach-Object { if ($status -match "(?m)^$_=([^\r\n]*)") { $Matches[1] } }) -join " "
    if ($said -cnotin $outcomes) { throw "the updater's status says '$said', not '$($outcomes -join "' nor '")'" }
    $left = @(Get-ChildItem -LiteralPath $State -Filter "recovery*" -Force | ForEach-Object { $_.Name })
    if ($now.recovery -or $left.Count -gt 0) { throw "the recovery left: $($left -join ', ')" }
    if (-not (Get-Task $TaskName)) { throw "the updater's own task is gone" }
    Write-Host "  ok: the agent $version is back ($moment): $said"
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
        @("before", @{ listed = $A; service = $true; agent = $true; updater = $true; phase = "installing"; operation = $false }, $A, "failed interrupted "),
        @("middle", @{ listed = ""; service = $false; folder = $true; phase = "installing"; operation = $true }, $A, "rolled_back interrupted "),
        @("undone", @{ listed = ""; service = $false; folder = $true; phase = "installing"; operation = $true }, $A, "rolled_back interrupted "),
        @("between", @{ listed = ""; service = $false; folder = $false; phase = "installing" }, $A, "rolled_back interrupted "),
        @("placed", @{ listed = ""; service = $true; agent = $true; updater = $true; phase = "installing"; operation = $true }, $A, "rolled_back interrupted "),
        @("commit", @{ listed = $B; service = $true; phase = "installing"; operation = $true }, $A, "rolled_back interrupted "),
        @("twice", @{ listed = $A; service = $true; phase = "rolling_back"; operation = $true }, $A, "rolled_back interrupted "),
        # Last: B stays.
        @("after", @{ listed = $B; service = $true; agent = $true; updater = $true; phase = "installed"; operation = $false }, $B, "installed  $B")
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
