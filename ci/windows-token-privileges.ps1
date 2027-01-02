# The privileges in the tokens of the running fivenines-agent service's
# processes (WinSW and the agent), as JSON:
# [{name, pid, parent, started, privileges: ["SeChangeNotifyPrivilege (enabled)",
# ...], error}].
# Run without -Out (windows.yml), it runs itself as SYSTEM through a
# scheduled task and prints that JSON: another account's process token is
# opened for querying, which an administrator's own token is not always
# allowed to do. Run with -Out (the task), it writes the JSON there.
param([string]$Out)

$ErrorActionPreference = "Stop"
if (-not $Out) {
    $file = Join-Path $env:RUNNER_TEMP ("privileges-" + [guid]::NewGuid() + ".json")
    $task = "fn-ci-privileges"
    $action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument ("-NoProfile -ExecutionPolicy Bypass -File `"{0}`" -Out `"{1}`"" -f $PSCommandPath, $file)
    $principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName $task -Action $action -Principal $principal -Force | Out-Null
    try {
        Start-ScheduledTask -TaskName $task
        for ($i = 0; $i -lt 90 -and -not (Test-Path -LiteralPath $file); $i++) { Start-Sleep -Seconds 1 }
        Start-Sleep -Seconds 1
        if (-not (Test-Path -LiteralPath $file)) {
            throw ("the privileges dump did not run as SYSTEM (last result {0})" -f (Get-ScheduledTaskInfo -TaskName $task).LastTaskResult)
        }
    } finally {
        Unregister-ScheduledTask -TaskName $task -Confirm:$false
    }
    Get-Content -LiteralPath $file -Raw
    Remove-Item -LiteralPath $file -Force
    exit 0
}
Add-Type -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

public static class FnCiTokenPrivileges {
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool GetTokenInformation(IntPtr token, int infoClass, IntPtr buffer, int length, out int returned);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool LookupPrivilegeNameW(string system, ref long luid, StringBuilder name, ref int length);
    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr handle);

    public static string[] Of(int pid) {
        // PROCESS_QUERY_LIMITED_INFORMATION, TOKEN_QUERY
        IntPtr process = OpenProcess(0x1000, false, pid);
        if (process == IntPtr.Zero) { throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenProcess " + pid); }
        IntPtr token;
        try {
            if (!OpenProcessToken(process, 0x8, out token)) { throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenProcessToken " + pid); }
        } finally {
            CloseHandle(process);
        }
        try {
            int length;
            GetTokenInformation(token, 3, IntPtr.Zero, 0, out length);  // TokenPrivileges
            IntPtr buffer = Marshal.AllocHGlobal(length);
            try {
                if (!GetTokenInformation(token, 3, buffer, length, out length)) { throw new Win32Exception(Marshal.GetLastWin32Error(), "GetTokenInformation"); }
                int count = Marshal.ReadInt32(buffer);
                List<string> names = new List<string>();
                for (int i = 0; i < count; i++) {
                    // TOKEN_PRIVILEGES: a count, then LUID_AND_ATTRIBUTES (12 bytes each).
                    IntPtr entry = new IntPtr(buffer.ToInt64() + 4 + i * 12);
                    long luid = Marshal.ReadInt64(entry);
                    int attributes = Marshal.ReadInt32(entry, 8);
                    StringBuilder name = new StringBuilder(128);
                    int size = name.Capacity;
                    if (!LookupPrivilegeNameW(null, ref luid, name, ref size)) { name.Append("LUID " + luid); }
                    names.Add(name.ToString() + ((attributes & 2) != 0 ? " (enabled)" : ""));
                }
                names.Sort(StringComparer.Ordinal);
                return names.ToArray();
            } finally {
                Marshal.FreeHGlobal(buffer);
            }
        } finally {
            CloseHandle(token);
        }
    }
}
"@

# That process and the ones it started. Windows gives the number of a process
# that has ended to a new one: a process older than this one, whose parent had
# the same number, is another's child.
function Select-Family($Processes, $Id) {
    $own = $Processes | Where-Object { $_.ProcessId -eq $Id }
    if (-not $own) { return }
    $own
    $Processes | Where-Object { $_.ParentProcessId -eq $Id -and $_.ProcessId -ne $Id -and $_.CreationDate -ge $own.CreationDate }
}

$service = Get-CimInstance Win32_Service -Filter "Name='fivenines-agent'"
$result = @()
foreach ($p in @(Select-Family @(Get-CimInstance Win32_Process) $service.ProcessId)) {
    $started = if ($p.CreationDate) { $p.CreationDate.ToString("yyyy-MM-dd HH:mm:ss.fff") } else { $null }
    $entry = [ordered]@{ name = $p.Name; pid = [int]$p.ProcessId; parent = [int]$p.ParentProcessId; started = $started; privileges = $null; error = $null }
    try {
        $entry.privileges = @([FnCiTokenPrivileges]::Of([int]$p.ProcessId))
    } catch {
        $entry.error = $_.Exception.Message
    }
    $result += [pscustomobject]$entry
}
ConvertTo-Json -InputObject @($result) -Depth 4 | Set-Content -LiteralPath $Out -Encoding ASCII
