# Fivenines Monitoring Agent - Windows uninstall bootstrap
#
# Removes the agent: uninstalls the MSI and deletes the local fivenines-agent
# service account. The configuration directory stays, with its logs
# (%ProgramData%\fivenines_agent: the agent's TOKEN and MACHINE_ID): to remove
# it too, run
#   cmd /c "cd /d %ProgramData% && rmdir /s /q fivenines_agent"
#
# Usage (run as Administrator):
#   .\fivenines_uninstall.ps1                 # full cleanup
#   .\fivenines_uninstall.ps1 -KeepAccount    # leave the local account behind
#                                              # (use if you pre-staged the
#                                              # account in config management)
#
# What this script does:
#   1. Verifies it's running elevated.
#   2. Finds the installed product via the ARP registry.
#   3. Runs msiexec /x to uninstall (which also unregisters the service and
#      removes %ProgramFiles%\fivenines-agent).
#   4. Unless -KeepAccount, removes the local fivenines-agent user.
#   5. Removes the SeServiceLogonRight grant for that SID (it lingers in the
#      LSA after the user is deleted - removed by SID through the LSA policy API)
#      and its read access to the WMI Storage namespace (an ACE naming a
#      deleted account broke the next install's WMI delegation).
#
# On a domain controller the account is a DOMAIN account (a DC has no local
# ones), which other DCs may run the agent as. It is deleted only when this
# DC's installer created it with a random password nobody else knows; an
# account whose password the operator set is kept, and only this DC's
# SeServiceLogonRight grant is removed.

#Requires -RunAsAdministrator

[CmdletBinding()]
param(
    [switch]$KeepAccount,

    # Defaults to a new private directory under %SystemRoot%\Temp
    # (New-PrivateWorkDirectory below). A path given here is used as is: pick
    # a directory only administrators can write to.
    [string]$LogFile = ""
)

# The rest is one block, which PowerShell reads whole before it runs any of it:
# a file cut short runs nothing. Its last line closes it.
. {
$ErrorActionPreference = "Stop"

# The 64-bit Windows PowerShell 5.1, reached from a 32-bit process too, whose
# System32 is SysWOW64. Kept identical in fivenines_setup.ps1 and
# fivenines_uninstall.ps1.
function Get-WindowsPowerShell {
    $system = if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { "Sysnative" } else { "System32" }
    return "$env:SystemRoot\$system\WindowsPowerShell\v1.0\powershell.exe"
}

# A 32-bit PowerShell is shown neither the installed product nor the agent's
# registry keys, and PowerShell 7 has no Get-WmiObject, which takes back the
# account's read access to WMI: the whole uninstall runs in the 64-bit Windows
# PowerShell 5.1 instead.
if ($PSVersionTable.PSEdition -eq "Core" -or ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess)) {
    $powershell = Get-WindowsPowerShell
    if (-not $PSCommandPath -or -not (Test-Path -LiteralPath $powershell -PathType Leaf)) {
        Write-Error "Run this script, saved as a file, from the 64-bit Windows PowerShell. Nothing was changed." -ErrorAction Continue
        exit 1
    }
    $arguments = @()
    if ($KeepAccount) { $arguments += "-KeepAccount" }
    if ($LogFile) { $arguments += "-LogFile", $LogFile }
    # Continue: under "Stop" a line on its error output could end this script.
    $ErrorActionPreference = "Continue"
    # 1 stays when that PowerShell cannot be started.
    $global:LASTEXITCODE = 1
    & $powershell -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath @arguments
    exit $LASTEXITCODE
}

# A new directory for the downloaded MSI, its extracted copy and the install
# log, always under %SystemRoot%\Temp, whatever the session. No user may
# rename or delete there what someone else created: an administrator's own
# %TEMP% would let their unelevated processes replace the directory through
# its parent, and run as SYSTEM (an RMM tool, Intune, a scheduled task)
# %TEMP% is that directory anyway. Owned by Administrators, open to SYSTEM
# and Administrators, read-only to the user running the script (who reads a
# failed run's log unelevated, where the Administrators group does not
# apply). The ACL is set in the call that creates the directory, so it never
# exists with the inherited one (Windows PowerShell 5.1's .NET Framework has
# a Directory.CreateDirectory overload taking it; PowerShell 7's .NET moved
# it to FileSystemAclExtensions), and checked after: a file system without
# ACLs drops it silently. It is recorded for Remove-EarlierWorkDirectories
# before it exists, with the process running this script (its ID and start
# time: no other run touches a directory whose run is still alive) and a
# random marker, also written in a file inside it that only SYSTEM and
# Administrators can read: the marker proves a directory is this one, so not
# even the user's own unelevated processes may learn it.
function New-PrivateWorkDirectory {
    param([string]$Prefix)

    $admins = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")
    $security = New-Object System.Security.AccessControl.DirectorySecurity
    $security.SetOwner($admins)
    $security.SetAccessRuleProtection($true, $false)
    $expected = @("S-1-5-18", "S-1-5-32-544")
    foreach ($sid in $expected) {  # SYSTEM, Administrators
        $security.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            (New-Object System.Security.Principal.SecurityIdentifier($sid)),
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            [System.Security.AccessControl.InheritanceFlags]"ContainerInherit, ObjectInherit",
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow)))
    }
    $user = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    if ($user.Value -ne "S-1-5-18") {
        $expected += $user.Value
        $security.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            $user,
            [System.Security.AccessControl.FileSystemRights]::ReadAndExecute,
            [System.Security.AccessControl.InheritanceFlags]"ContainerInherit, ObjectInherit",
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow)))
    }
    $path = Join-Path (Join-Path $env:SystemRoot "Temp") ("{0}-{1}" -f $Prefix, [guid]::NewGuid())
    if (Test-Path -LiteralPath $path) { throw "$path already exists" }
    $marker = [guid]::NewGuid().ToString()
    $run = "{0}|{1}|{2}" -f $marker, $PID, (Get-Process -Id $PID).StartTime.ToFileTimeUtc()
    New-ItemProperty -LiteralPath (Get-WorkDirectoryKey) -Name (Split-Path -Leaf $path) -Value $run -PropertyType String -Force | Out-Null
    if ($PSVersionTable.PSEdition -eq "Core") {
        [System.IO.FileSystemAclExtensions]::CreateDirectory($security, $path) | Out-Null
    } else {
        [System.IO.Directory]::CreateDirectory($path, $security) | Out-Null
    }
    $acl = Get-Acl -LiteralPath $path
    $granted = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) |
        ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
    if (-not $acl.AreAccessRulesProtected -or
        $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -ne $admins.Value -or
        ($granted -join ",") -ne ((@($expected) | Sort-Object -Unique) -join ",")) {
        throw "$path did not keep its access control list (does its file system support ACLs?)"
    }
    # The marker file gets its own ACL while still empty, then the marker.
    $markerFile = Join-Path $path ".fivenines-work-directory"
    $markerSecurity = New-Object System.Security.AccessControl.FileSecurity
    $markerSecurity.SetOwner($admins)
    $markerSecurity.SetAccessRuleProtection($true, $false)
    foreach ($sid in @("S-1-5-18", "S-1-5-32-544")) {
        $markerSecurity.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            (New-Object System.Security.Principal.SecurityIdentifier($sid)),
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            [System.Security.AccessControl.AccessControlType]::Allow)))
    }
    New-Item -ItemType File -Path $markerFile | Out-Null
    Set-Acl -LiteralPath $markerFile -AclObject $markerSecurity
    Set-Content -LiteralPath $markerFile -Value $marker
    return $path
}

# The registry key recording the work directories New-PrivateWorkDirectory
# created, each by name with "marker|process ID|process start time". Open
# to SYSTEM and Administrators only, reading included: a marker is what
# tells one of these directories from anything else at its path. Its ACL is
# read and set by -Path: Windows PowerShell 5.1's Get-Acl and Set-Acl find no
# registry key by -LiteralPath (the path holds no wildcard character).
function Get-WorkDirectoryKey {
    $key = "HKLM:\SOFTWARE\Five-Nines.io\fivenines-bootstrap"
    if (-not (Test-Path -LiteralPath $key)) { New-Item -Path $key -Force | Out-Null }
    $expected = @("S-1-5-18", "S-1-5-32-544")  # SYSTEM, Administrators
    $acl = Get-Acl -Path $key
    $granted = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) |
        ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
    if (-not $acl.AreAccessRulesProtected -or ($granted -join ",") -ne ($expected -join ",")) {
        $security = New-Object System.Security.AccessControl.RegistrySecurity
        $security.SetAccessRuleProtection($true, $false)
        foreach ($sid in $expected) {
            $security.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule(
                (New-Object System.Security.Principal.SecurityIdentifier($sid)),
                [System.Security.AccessControl.RegistryRights]::FullControl,
                [System.Security.AccessControl.InheritanceFlags]::ContainerInherit,
                [System.Security.AccessControl.PropagationFlags]::None,
                [System.Security.AccessControl.AccessControlType]::Allow)))
        }
        Set-Acl -Path $key -AclObject $security
    }
    return $key
}

# Removes one of these work directories, its marker last: a file in use
# stops the removal, and a directory left without its marker would never be
# removed again. Called only on a directory known to be one of these.
function Remove-WorkDirectory {
    param([string]$Path)

    Get-ChildItem -LiteralPath $Path -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -ne ".fivenines-work-directory" } |
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    $left = @(Get-ChildItem -LiteralPath $Path -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -ne ".fivenines-work-directory" })
    if ($left.Count -eq 0) { Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction SilentlyContinue }
}

# The installed product as Apps & Features lists it (ProductCode, DisplayName,
# DisplayVersion, InstallSource), or $null. Read in the 64-bit registry: the
# MSI is a 64-bit one, and a 32-bit PowerShell is shown another list, without
# it. Kept identical in the three bootstraps.
function Get-InstalledProduct {
    $machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    try {
        $list = $machine.OpenSubKey("SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall")
        if (-not $list) { return $null }
        foreach ($name in $list.GetSubKeyNames()) {
            try { $entry = $list.OpenSubKey($name) } catch { $script:productUnread = $true; continue }
            if (-not $entry) { continue }
            try {
                $displayName = [string]$entry.GetValue("DisplayName")
                if ($displayName -notmatch "Fivenines Monitoring Agent") { continue }
                return [pscustomobject]@{
                    ProductCode    = $name
                    DisplayName    = $displayName
                    DisplayVersion = [string]$entry.GetValue("DisplayVersion")
                    InstallSource  = [string]$entry.GetValue("InstallSource")
                }
            } finally {
                $entry.Dispose()
            }
        }
        return $null
    } finally {
        $machine.Dispose()
    }
}

# Removes the work directories earlier runs of these scripts left, so a
# scheduled run does not leave one MSI copy per run: only those the key
# records, never a directory found by its name. Any local user can create a
# directory of any name under %SystemRoot%\Temp and turn it into a link to
# another directory at any moment, so no check of a path proves what a
# removal through it will reach. A recorded path is first refused unless it
# is a plain directory owned by Administrators with a protected ACL (no
# other user can own one so, nor turn it into a link), so the script reads
# no file of another user's; then removed only when the file inside it holds
# its recorded marker: only that directory holds it, and while it stands at
# its path no other user can rename, replace or write in it, so the removal
# reaches it and nothing else. Anything else at a recorded path (the
# directory gone, a temp cleaner removed it) loses its record and is left
# alone. Kept with its record, whatever its age: what a run still alive
# recorded (its record names a process still running, same ID and start
# time), since once removed its directory could be recreated by another user
# before that run reads its MSI or plan script back. Also kept: $Keep (this
# run's), a directory younger than $MinAgeMinutes, and the installed
# product's recorded install source, from which Windows Installer reads the
# MSI to repair it (its cached copy keeps no embedded cabinet).
function Remove-EarlierWorkDirectories {
    param([string]$Keep, [int]$MinAgeMinutes = 60, [string]$Key = (Get-WorkDirectoryKey))

    $keepPaths = @($Keep.TrimEnd('\'))
    $product = Get-InstalledProduct
    if ($product -and $product.InstallSource) { $keepPaths += ([string]$product.InstallSource).TrimEnd('\') }
    $cutoff = (Get-Date).ToUniversalTime().AddMinutes(-$MinAgeMinutes)
    $parent = Join-Path $env:SystemRoot "Temp"
    $record = Get-Item -LiteralPath $key
    $names = @($record.GetValueNames() |
        Where-Object { $_ -match '^fivenines-(setup|update|uninstall)-[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' })
    foreach ($name in $names) {
        $path = Join-Path $parent $name
        if ($keepPaths -contains $path) { continue }
        try {
            $marker, $ownerId, $ownerStart = ([string]$record.GetValue($name)).Split('|')
            if ($ownerId -and [int]$ownerId -ne $PID) {
                $owner = Get-Process -Id ([int]$ownerId) -ErrorAction SilentlyContinue
                if ($owner -and [string]$owner.StartTime.ToFileTimeUtc() -eq $ownerStart) { continue }  # its run is still alive
            }
            $found = $null
            $dir = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
            if ($dir -and $dir.PSIsContainer -and ([int]$dir.Attributes -band 0x400) -eq 0) {
                $acl = Get-Acl -LiteralPath $path
                if ($acl.AreAccessRulesProtected -and
                    $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -eq "S-1-5-32-544") {
                    $found = Get-Content -LiteralPath (Join-Path $path ".fivenines-work-directory") -TotalCount 1 -ErrorAction SilentlyContinue
                }
            }
            if ($marker -and $found -eq $marker) {
                if ($dir.CreationTimeUtc -gt $cutoff) { continue }
                Remove-WorkDirectory $path
                if (Test-Path -LiteralPath $path) { continue }  # a file in use: the next run retries
            }
            Remove-ItemProperty -LiteralPath $key -Name $name -ErrorAction SilentlyContinue
        } catch {
            continue
        }
    }
}

# After a successful uninstall the product is gone, so no work directory
# backs a repair any more: every one these scripts recorded goes, whatever
# its age, this run's too (the log, unless -LogFile named another path), and
# the key once it records none. A failed run exits before and keeps its own,
# for the log.
function Remove-AllWorkDirectories {
    Remove-WorkDirectory $WorkDir
    # The second one is where a setup or an update run from a 32-bit
    # PowerShell recorded its own.
    foreach ($key in (Get-WorkDirectoryKey), "HKLM:\SOFTWARE\WOW6432Node\Five-Nines.io\fivenines-bootstrap") {
        if (-not (Test-Path -LiteralPath $key)) { continue }
        Remove-EarlierWorkDirectories -Keep $WorkDir -MinAgeMinutes 0 -Key $key
        if (-not (Test-Path -LiteralPath $WorkDir)) {
            Remove-ItemProperty -LiteralPath $key -Name (Split-Path -Leaf $WorkDir) -ErrorAction SilentlyContinue
        }
        if ((Get-Item -LiteralPath $key).ValueCount -eq 0) {
            Remove-Item -LiteralPath $key -ErrorAction SilentlyContinue
            $vendor = Get-Item -LiteralPath (Split-Path -Parent $key) -ErrorAction SilentlyContinue
            if ($vendor -and $vendor.SubKeyCount -eq 0 -and $vendor.ValueCount -eq 0) {
                Remove-Item -LiteralPath $vendor.PSPath -ErrorAction SilentlyContinue
            }
        }
    }
}

$WorkDir = New-PrivateWorkDirectory "fivenines-uninstall"
# Every run removes the work directories earlier runs left once they are an
# hour old, so a run that keeps failing does not leave one directory per run.
Remove-EarlierWorkDirectories -Keep $WorkDir
if (-not $LogFile) { $LogFile = Join-Path $WorkDir "fivenines-uninstall.log" }

function Test-IsAdmin {
    $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    return ([Security.Principal.WindowsPrincipal]$id).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

# Runs msiexec with $Arguments, waits for it and returns its exit code.
#   * 1601 (the Windows Installer service could not be accessed) and 1618
#     (another installation is already in progress) are the service still
#     finishing an earlier operation, not a result: retried three times,
#     $RetrySeconds apart.
#   * /passive (a progress bar) only where someone can see it, /qn (no
#     window) in session 0 or a non-interactive window station (an RMM
#     agent, Intune, a scheduled task as SYSTEM). Neither shows a modal box
#     (an error, 1618's "another installation is in progress"): one would
#     hold the script until a click, and no one may be there even in a
#     visible session (a scheduled task run as the logged-on user). The log
#     says what failed. -Quiet forces /qn.
#   * /norestart always: under /qn, a package that needs a restart would
#     otherwise restart the server by itself. 3010 then reports it.
# -FilePath and -RetrySeconds are there for windows.yml's test.
function Invoke-Msiexec {
    param([string[]]$Arguments, [switch]$Quiet, [string]$FilePath = "msiexec.exe", [int]$RetrySeconds = 20)

    $visible = [Environment]::UserInteractive -and
        ([System.Diagnostics.Process]::GetCurrentProcess().SessionId -ne 0)
    $ui = if ($visible -and -not $Quiet) { "/passive" } else { "/qn" }
    $attempt = 0
    while ($true) {
        $attempt++
        $proc = Start-Process $FilePath -ArgumentList (@($Arguments) + @($ui, "/norestart")) -Wait -PassThru
        $code = $proc.ExitCode
        if (($code -ne 1601 -and $code -ne 1618) -or $attempt -gt 3) { return $code }
        Write-Host ("msiexec exit {0}: the Windows Installer service is still busy; retrying in {1} s." -f $code, $RetrySeconds)
        Start-Sleep -Seconds $RetrySeconds
    }
}

if (-not (Test-IsAdmin)) {
    Write-Error "This script must be run from an elevated PowerShell session (Run as administrator)."
    exit 1
}

$installed = Get-InstalledProduct
if (-not $installed -and $script:productUnread -and (Get-Service -Name "fivenines-agent" -ErrorAction SilentlyContinue)) {
    Write-Error "The fivenines-agent service is there, but not every installed program could be read in the registry. Nothing was changed." -ErrorAction Continue
    exit 1
}

$restartPending = $false
if (-not $installed) {
    Write-Host "Fivenines agent is not installed. Nothing to uninstall."
} else {
    $productCode = $installed.ProductCode
    Write-Host ("Uninstalling {0} ({1})..." -f $installed.DisplayName, $productCode)
    $exitCode = Invoke-Msiexec -Arguments @("/x", $productCode, "/l*v", "`"$LogFile`"")
    if ($exitCode -eq 3010) {
        $restartPending = $true
        Write-Warning "Uninstalled; Windows needs a restart to finish removing files in use (msiexec 3010)."
    } elseif ($exitCode -ne 0) {
        # Continue: under "Stop" Write-Error would end the script with 1.
        Write-Error "msiexec /x failed with exit code $exitCode. See $LogFile." -ErrorAction Continue
        exit $exitCode
    }
}

# The C# of FiveninesDirectory: a directory opened once, without following a
# link at its name and never shared for deletion, so that the name keeps
# naming that very directory until it is disposed (shared for writing: its
# files still come and go). What it is, who owns it and who may change it are
# read on that opening, never by the name again. The "using" lines are those
# of the updater's own type too, compiled with it. Kept identical in
# fivenines_updater.ps1 and fivenines_uninstall.ps1.
function Get-DirectoryTypeSource {
    return @"
        using System;
        using System.ComponentModel;
        using System.IO;
        using System.Runtime.InteropServices;
        using System.Text;
        using Microsoft.Win32.SafeHandles;

        public sealed class FiveninesDirectory : IDisposable {
            const uint FILE_LIST_DIRECTORY = 0x1, FILE_READ_ATTRIBUTES = 0x80, READ_CONTROL = 0x20000;
            const uint FILE_SHARE_READ = 1, FILE_SHARE_WRITE = 2, OPEN_EXISTING = 3;
            const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000, FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
            const uint FILE_ATTRIBUTE_DIRECTORY = 0x10, FILE_ATTRIBUTE_REPARSE_POINT = 0x400;
            const uint OWNER_SECURITY_INFORMATION = 1, DACL_SECURITY_INFORMATION = 4;

            [StructLayout(LayoutKind.Sequential)]
            struct FileInformation {
                public uint Attributes, CreationLow, CreationHigh, AccessLow, AccessHigh, WriteLow, WriteHigh;
                public uint VolumeSerial, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
            }

            [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
            static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
            [DllImport("kernel32.dll", SetLastError = true)]
            static extern bool GetFileInformationByHandle(SafeFileHandle handle, out FileInformation info);
            [DllImport("advapi32.dll", SetLastError = true)]
            static extern bool GetKernelObjectSecurity(SafeFileHandle handle, uint info, byte[] descriptor, uint length, out uint needed);

            readonly SafeFileHandle handle;
            readonly string path;

            FiveninesDirectory(SafeFileHandle opened, string name) { handle = opened; path = name; }

            static Win32Exception Failure(string what, int code) {
                return new Win32Exception(code, what + ": " + new Win32Exception(code).Message + " (error " + code + ")");
            }

            // Null when nothing has that name.
            public static FiveninesDirectory Open(string path) {
                SafeFileHandle opened = CreateFileW(path, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero,
                    OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
                if (opened.IsInvalid) {
                    int code = Marshal.GetLastWin32Error();
                    opened.Dispose();
                    if (code == 2 || code == 3) { return null; }
                    throw Failure("cannot open " + path, code);
                }
                return new FiveninesDirectory(opened, path);
            }

            // Neither a file, a junction nor a symbolic link.
            public bool IsPlain() {
                FileInformation info;
                if (!GetFileInformationByHandle(handle, out info)) { throw Failure("cannot read " + path, Marshal.GetLastWin32Error()); }
                return (info.Attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == FILE_ATTRIBUTE_DIRECTORY;
            }

            // Its owner and its DACL, as they are now.
            public byte[] Descriptor() {
                uint needed;
                uint info = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
                GetKernelObjectSecurity(handle, info, null, 0, out needed);
                if (needed == 0) { throw Failure("cannot read the security of " + path, Marshal.GetLastWin32Error()); }
                byte[] descriptor = new byte[needed];
                if (!GetKernelObjectSecurity(handle, info, descriptor, needed, out needed)) {
                    throw Failure("cannot read the security of " + path, Marshal.GetLastWin32Error());
                }
                return descriptor;
            }

            public void Dispose() { handle.Dispose(); }
        }
"@
}

# The owner and the rules of an open FiveninesDirectory.
function Get-DirectoryAcl {
    param($Directory)

    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetSecurityDescriptorBinaryForm($Directory.Descriptor(), [System.Security.AccessControl.AccessControlSections]"Access, Owner")
    return $acl
}

# Compiled in this run's private work directory: an administrator's own %TEMP%
# is writable by their unelevated processes.
function Initialize-HandleTypes {
    if ("FiveninesDirectory" -as [type]) { return }
    $savedTemp = $env:TEMP
    $savedTmp = $env:TMP
    try {
        $env:TEMP = $WorkDir
        $env:TMP = $WorkDir
        Add-Type -TypeDefinition (Get-DirectoryTypeSource)
    } finally {
        $env:TEMP = $savedTemp
        $env:TMP = $savedTmp
    }
}

# Removes the updater's state directory only when it is the one the updater
# makes: a plain directory owned by SYSTEM or Administrators that no other
# account may write in, delete or re-permission. Nothing below it is
# followed: a junction or a symbolic link is removed itself, never what it
# names. Returns "removed", "absent", "partial" (something stayed) or
# "refused" (left as it is).
function Remove-UpdaterStateDirectory {
    param([string]$Path)

    Initialize-HandleTypes
    $held = [FiveninesDirectory]::Open($Path)
    if (-not $held) { return "absent" }
    try {
        if (-not $held.IsPlain()) { return "refused" }
        $acl = Get-DirectoryAcl $held
    } finally {
        # Before the removal, which an open directory would stop. One that
        # passes the checks below, no other account can rename or replace.
        $held.Dispose()
    }
    $admins = @("S-1-5-18", "S-1-5-32-544")  # SYSTEM, Administrators
    if ($acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -notin $admins) { return "refused" }
    foreach ($rule in @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) {
        # WriteData, AppendData, WriteExtendedAttributes, DeleteSubdirectoriesAndFiles,
        # WriteAttributes, Delete, ChangePermissions, TakeOwnership, GenericWrite, GenericAll.
        if ($rule.AccessControlType -eq "Allow" -and $rule.IdentityReference.Value -notin $admins -and
            ([int]$rule.FileSystemRights -band 0x500D0156) -ne 0) { return "refused" }
    }
    $directories = New-Object System.Collections.Generic.List[string]
    $pending = New-Object System.Collections.Generic.Stack[string]
    $pending.Push($Path)
    while ($pending.Count -gt 0) {
        $directory = $pending.Pop()
        $directories.Add($directory)
        foreach ($entry in @(Get-ChildItem -LiteralPath $directory -Force -ErrorAction SilentlyContinue)) {
            $link = ([int]$entry.Attributes -band 0x400) -ne 0
            if ($entry.PSIsContainer -and -not $link) {
                $pending.Push($entry.FullName)
                continue
            }
            try {
                if ($entry.PSIsContainer) {
                    # RemoveDirectory on a junction or a directory link removes the link.
                    [System.IO.Directory]::Delete($entry.FullName, $false)
                } else {
                    if (-not $link -and ([int]$entry.Attributes -band 1) -ne 0) { $entry.Attributes = [int]$entry.Attributes -bxor 1 }
                    [System.IO.File]::Delete($entry.FullName)
                }
            } catch { }
        }
    }
    for ($i = $directories.Count - 1; $i -ge 0; $i--) {
        try { [System.IO.Directory]::Delete($directories[$i], $false) } catch { }
    }
    if (Test-Path -LiteralPath $Path) { return "partial" }
    return "removed"
}

# Removes the Windows Update helper's directory the way the MSI's removal
# does (UpdateHelper.ps1's FiveninesUpdateHelperDirectory.Remove, gone with
# the MSI by now): a link at its name goes itself, never what it names; a
# file or a directory another account than SYSTEM or Administrators owns
# stays; in the helper's directory only its own files go (snapshot.json,
# schedule.json and their temporary files), and the directory only once
# that leaves it empty. Returns "removed", "absent", "kept" (other files
# stay in it) or "refused" (left as it is).
function Remove-UpdateHelperDirectory {
    param([string]$Path)

    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if (-not $item) { return "absent" }
    if (([int]$item.Attributes -band 0x400) -ne 0) {
        if ($item.PSIsContainer) { [System.IO.Directory]::Delete($item.FullName, $false) } else { [System.IO.File]::Delete($item.FullName) }
        return "removed"
    }
    $owner = (Get-Acl -LiteralPath $item.FullName).GetOwner([System.Security.Principal.SecurityIdentifier])
    if (-not $owner -or $owner.Value -notin @("S-1-5-18", "S-1-5-32-544")) { return "refused" }
    if (-not $item.PSIsContainer) {
        [System.IO.File]::Delete($item.FullName)
        return "removed"
    }
    foreach ($name in @("snapshot.json", "snapshot.json.tmp", "schedule.json", "schedule.json.tmp")) {
        $entry = Get-Item -LiteralPath (Join-Path $item.FullName $name) -Force -ErrorAction SilentlyContinue
        if (-not $entry) { continue }
        $link = ([int]$entry.Attributes -band 0x400) -ne 0
        try {
            if ($entry.PSIsContainer -and $link) {
                [System.IO.Directory]::Delete($entry.FullName, $false)
            } elseif (-not $entry.PSIsContainer) {
                [System.IO.File]::Delete($entry.FullName)
            }
        } catch { }
    }
    try {
        [System.IO.Directory]::Delete($item.FullName, $false)
    } catch {
        return "kept"
    }
    return "removed"
}

# The lines of a .env but the ones that set API_URL, byte for byte (each
# character is one byte), without a byte order mark, which would hide the
# first of them.
function Get-OtherSettings {
    param([byte[]]$Bytes)

    if (-not $Bytes) { return "" }
    $skip = 0
    if ($Bytes.Length -ge 3 -and $Bytes[0] -eq 0xEF -and $Bytes[1] -eq 0xBB -and $Bytes[2] -eq 0xBF) { $skip = 3 }
    $text = [System.Text.Encoding]::GetEncoding(28591).GetString($Bytes, $skip, $Bytes.Length - $skip)
    if ($text.IndexOf([char]0) -ge 0) { throw "it is not a UTF-8 text file" }
    $kept = foreach ($line in [regex]::Split($text, '(?<=\n)|(?<=\r)(?!\n)')) {
        if ($line -notmatch '^[ \t]*(export[ \t]+)?["'']?API_URL["'']?([ \t\r\n=:]|\z)') { $line }
    }
    return (@($kept) -join "")
}

# An agent installed for a server of your own (fivenines_setup.ps1 -Server):
# its address goes from the .env the config directory keeps, whose other
# lines stay, and then its record, so the next install starts from nothing.
# In this order: while .env names that server, setup must still refuse to
# install for fivenines.io, whose token the agent would send there. The
# service is gone, so nothing runs as its account; a link is never followed.
# The other lines are written beside .env, which they then replace: a write
# cut short leaves it whole. $false when the address could not be removed;
# the record is then kept.
function Remove-ServerRecord {
    param([string]$KeyPath, [string]$ConfigDirectory)

    if ($null -eq (Get-ItemProperty -LiteralPath $KeyPath -Name "Server" -ErrorAction SilentlyContinue)) { return $true }
    $path = Join-Path $ConfigDirectory ".env"
    $new = "$path.fivenines-new"
    try {
        $directory = Get-Item -LiteralPath $ConfigDirectory -Force -ErrorAction SilentlyContinue
        $file = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
        if ($directory -and $file) {
            if (([int]$directory.Attributes -band 0x400) -ne 0 -or ([int]$file.Attributes -band 0x400) -ne 0 -or $file.PSIsContainer) {
                throw "it is a link or not a file"
            }
            $rest = Get-OtherSettings ([System.IO.File]::ReadAllBytes($path))
            [System.IO.File]::Delete($new)
            if (-not $rest.Trim()) {
                [System.IO.File]::Delete($path)
            } else {
                $stream = New-Object System.IO.FileStream($new, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write)
                try {
                    $data = [System.Text.Encoding]::GetEncoding(28591).GetBytes($rest)
                    $stream.Write($data, 0, $data.Length)
                    $stream.Flush($true)
                } finally {
                    $stream.Dispose()
                }
                # .env's own permissions stay.
                [System.IO.File]::Replace($new, $path, [NullString]::Value)
            }
        }
    } catch {
        Write-Warning ("{0} still names the server this agent reported to ({1})." -f $path, $_.Exception.GetBaseException().Message)
        return $false
    }
    Remove-ItemProperty -LiteralPath $KeyPath -Name "Server"
    Write-Host "Removed the address of the server this agent reported to."
    return $true
}

# The Windows updater's leftovers: its scheduled task and its state directory
# (kept MSIs, journal, status), which the MSI's own removal takes too
# (UnregisterUpdaterTask, Return="ignore"), and the local veto, AutoUpdate
# under the agent's registry key. The state directory goes only when it is
# the one the updater makes (Remove-UpdaterStateDirectory).
foreach ($name in "fivenines-agent-updater", "fivenines-agent-updater-recovery") {
    if (Get-ScheduledTask -TaskPath "\Fivenines\" -TaskName $name -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskPath "\Fivenines\" -TaskName $name -Confirm:$false
        Write-Host ("Removed the updater's scheduled task {0}." -f $name)
    }
}
$updaterState = Join-Path $env:ProgramData "fivenines_updater"
try {
    switch (Remove-UpdaterStateDirectory $updaterState) {
        "partial" { Write-Warning ("Could not remove all of {0}." -f $updaterState) }
        "refused" { Write-Warning ("{0} is not the updater's own directory (a link, another owner, or write access for another account): left as it is." -f $updaterState) }
    }
} catch {
    Write-Warning ("The updater's directory {0} was not removed: {1}" -f $updaterState, $_.Exception.GetBaseException().Message)
}
# The Windows Update helper's leftovers (WIN.3), which the MSI's own removal
# takes too (RemoveUpdateHelper, Return="ignore"; a downgrade to a release
# before the helper leaves them to this script): its scheduled task, its
# directory (its own files only, Remove-UpdateHelperDirectory), its event
# source and the recorded choice, UpdateHelper under the agent's registry
# key. A run in progress is stopped and waited for (at most 30 s): it holds
# the directory open.
$helperTask = Get-ScheduledTask -TaskPath "\Fivenines\" -TaskName "fivenines-agent-update-helper" -ErrorAction SilentlyContinue
if ($helperTask) {
    Stop-ScheduledTask -TaskPath "\Fivenines\" -TaskName "fivenines-agent-update-helper" -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskPath "\Fivenines\" -TaskName "fivenines-agent-update-helper" -Confirm:$false
    Write-Host "Removed the Windows Update helper's scheduled task."
}
$helperDeadline = [DateTime]::UtcNow.AddSeconds(30)
while ([DateTime]::UtcNow -lt $helperDeadline -and @(Get-CimInstance Win32_Process -Filter "Name = 'fivenines-agent-windows-amd64.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -like "*--windows-update-snapshot*" }).Count -gt 0) {
    Start-Sleep -Milliseconds 500
}
$helperDirectory = Join-Path $env:ProgramData "fivenines_update_helper"
try {
    switch (Remove-UpdateHelperDirectory $helperDirectory) {
        "kept" { Write-Warning ("{0} holds files the Windows Update helper did not write: its own were removed, the directory and the rest left as they are." -f $helperDirectory) }
        "refused" { Write-Warning ("{0} is not the Windows Update helper's (another owner than SYSTEM or Administrators): left as it is." -f $helperDirectory) }
    }
} catch {
    Write-Warning ("The Windows Update helper's directory {0} was not removed: {1}" -f $helperDirectory, $_.Exception.Message)
}
try {
    if ([System.Diagnostics.EventLog]::SourceExists("fivenines-agent-update-helper")) {
        [System.Diagnostics.EventLog]::DeleteEventSource("fivenines-agent-update-helper")
    }
} catch {
    Write-Warning ("The event source fivenines-agent-update-helper was not removed: {0}" -f $_.Exception.Message)
}
# The task folder, the updater's too, once both tasks are gone.
try {
    $scheduler = New-Object -ComObject Schedule.Service
    $scheduler.Connect()
    $taskRoot = $scheduler.GetFolder("\")
    $taskFolder = $taskRoot.GetFolder("Fivenines")
    if ($taskFolder.GetTasks(1).Count -eq 0 -and $taskFolder.GetFolders(0).Count -eq 0) {
        $taskRoot.DeleteFolder("Fivenines", 0)
    }
} catch { }
$agentKey = "HKLM:\SOFTWARE\Five-Nines.io\fivenines-agent"
$addressLeft = $false
$addressError = "The agent is removed, but not the address of the server it reported to (see above): remove %ProgramData%\fivenines_agent\.env, or its API_URL line, then run this script again."
if (Test-Path -LiteralPath $agentKey) {
    Remove-ItemProperty -LiteralPath $agentKey -Name "AutoUpdate" -ErrorAction SilentlyContinue
    Remove-ItemProperty -LiteralPath $agentKey -Name "UpdateHelper" -ErrorAction SilentlyContinue
    $addressLeft = -not (Remove-ServerRecord -KeyPath $agentKey -ConfigDirectory (Join-Path $env:ProgramData "fivenines_agent"))
    $agentKeyItem = Get-Item -LiteralPath $agentKey
    if ($agentKeyItem.ValueCount -eq 0 -and $agentKeyItem.SubKeyCount -eq 0) {
        Remove-Item -LiteralPath $agentKey -ErrorAction SilentlyContinue
    }
}

if ($KeepAccount) {
    Write-Host "-KeepAccount set; leaving fivenines-agent local account in place."
    if ($addressLeft) {
        Write-Error $addressError -ErrorAction Continue
        exit 1
    }
    Remove-AllWorkDirectories
    if ($restartPending) { exit 3010 }
    exit 0
}

# Same tag as CreateServiceAccount.ps1, which writes it on an account the
# installer created on a domain controller (windows.yml keeps the two equal).
$DC_MANAGED_PREFIX = "Fivenines agent, managed on "
$MSI_MANAGED_DESCRIPTION = "Fivenines monitoring agent service account"

# Whether the uninstall deletes the account. On a member server, always (it
# is local to the machine; -KeepAccount keeps it). On a domain controller,
# where it is a domain account other DCs may run the agent as, only when
# this DC's installer created it (its own tag) or when a release before
# domain-controller support left it (MSI_MANAGED_DESCRIPTION): those
# releases failed on every DC before configuring the service, so no DC runs
# the agent as such an account, and CreateServiceAccount.ps1 adopts it the
# same way. Pure, so CI checks it case by case.
function Test-UninstallDeletesAccount {
    param([bool]$IsDomainController, [string]$Description, [string]$ComputerName)

    if (-not $IsDomainController) { return $true }
    return ($Description -eq ($DC_MANAGED_PREFIX + $ComputerName)) -or ($Description -eq $MSI_MANAGED_DESCRIPTION)
}

# Kept identical in CreateServiceAccount.ps1 (windows.yml checks it).
# The WinNT entry of this machine's user NAME, or $null when there is none.
# [ADSI]::Exists() does not answer that for WinNT: it raises NERR_UserNotFound
# instead of returning false. [ADSI] binds lazily and reading a property does
# not bind it either (a missing user reads as one with no SID), so
# RefreshCache() -- IADs::GetInfo -- is what finds out. .NET members go
# through psbase: PowerShell's ADSI adapter hides them.
function Get-WinNTUser {
    param([string]$Name)

    $entry = [ADSI]("WinNT://{0}/{1},user" -f $env:COMPUTERNAME, $Name)
    try {
        $entry.psbase.RefreshCache()
    } catch {
        # NERR_UserNotFound (2221, 0x800708AD), ERROR_NO_SUCH_USER (1317,
        # 0x80070525), from the COMException that PowerShell's invocation
        # exceptions wrap (the innermost one).
        $hresult = $_.Exception.GetBaseException().HResult
        if ($hresult -eq -2147022675 -or $hresult -eq -2147023579) { return $null }
        throw
    }
    if ($null -eq $entry.psbase.Properties["objectSid"].Value) {
        throw ("WinNT user '{0}' was read but carries no objectSid" -f $Name)
    }
    return $entry
}

# (Kept identical in DelegateWmiStorageNamespace.ps1; windows.yml checks it.)
# Read and write a WMI namespace's security descriptor in binary form
# (__SystemSecurity GetSD/SetSD), with the args-array calling convention of
# Microsoft's own namespace-security sample: the out parameter comes back in
# the array, and SetSD takes the bytes as its one argument.
function Get-WmiNamespaceSD {
    param([string]$Namespace)

    $security = Get-WmiObject -Namespace $Namespace -Class __SystemSecurity
    $out = @($null)
    $rv = $security.PsBase.InvokeMethod("GetSD", $out)
    if ($rv -ne 0) { throw ("GetSD on {0} failed: {1}" -f $Namespace, $rv) }
    return [System.Security.AccessControl.RawSecurityDescriptor]::new([byte[]]$out[0], 0)
}

function Set-WmiNamespaceSD {
    param([string]$Namespace, [System.Security.AccessControl.RawSecurityDescriptor]$Descriptor)

    # Raw .NET arrays: New-Object would hand back a PSObject-wrapped byte[],
    # which InvokeMethod cannot cast to System.Array.
    $bytes = [byte[]]::new($Descriptor.BinaryLength)
    $Descriptor.GetBinaryForm($bytes, 0)
    $arguments = [object[]]::new(1)
    $arguments[0] = $bytes
    $security = Get-WmiObject -Namespace $Namespace -Class __SystemSecurity
    $rv = $security.PsBase.InvokeMethod("SetSD", $arguments)
    if ($rv -ne 0) { throw ("SetSD on {0} failed: {1}" -f $Namespace, $rv) }
}

# Remove every explicit allow ACE naming this SID from the WMI Storage
# namespace, which DelegateWmiStorageNamespace.ps1 granted. A deny ACE stays:
# it was set by someone else, and on a domain controller that keeps the
# account, it may still be meant to hold. Binary GetSD/SetSD, as there:
# GetSecurityDescriptor fails outright once an ACE names a deleted account.
function Remove-WmiStorageGrant {
    param([string]$Sid)

    $namespace = "root\Microsoft\Windows\Storage"
    $sd = Get-WmiNamespaceSD $namespace
    $sidObject = [System.Security.Principal.SecurityIdentifier]$Sid
    $allowed = [System.Security.AccessControl.AceQualifier]::AccessAllowed
    $removed = 0
    for ($i = $sd.DiscretionaryAcl.Count - 1; $i -ge 0; $i--) {
        $ace = $sd.DiscretionaryAcl[$i]
        if ($ace -is [System.Security.AccessControl.QualifiedAce] -and
            $ace.AceQualifier -eq $allowed -and
            $ace.SecurityIdentifier -eq $sidObject -and
            -not $ace.IsInherited) {
            $sd.DiscretionaryAcl.RemoveAce($i)
            $removed++
        }
    }
    if ($removed -eq 0) { return }
    Set-WmiNamespaceSD $namespace $sd
    Write-Host ("Removed {0} WMI Storage namespace grant(s) for {1}." -f $removed, $Sid)
}

# User rights (the account's SeServiceLogonRight) are granted and removed
# through the LSA policy API, compiled once per process like FiveninesLogon:
# by SID, exactly, for that one right of that one account, and through no
# file. The secedit round-trip it replaces wrote an export and a database in
# %TEMP%, rewrote the whole USER_RIGHTS area from an export re-encoded
# in ASCII (a localized principal name read back as '?'), matched the SID as
# a substring and never read secedit's exit code (#261).
# Kept identical in CreateServiceAccount.ps1 and fivenines_uninstall.ps1.
function Initialize-AccountRightsType {
    if ("FiveninesAccountRights" -as [type]) { return }
    Add-Type -TypeDefinition @"
    using System;
    using System.ComponentModel;
    using System.Runtime.InteropServices;
    using System.Security.Principal;

    public static class FiveninesAccountRights {
        [StructLayout(LayoutKind.Sequential)]
        struct ObjectAttributes {
            public int Length;
            public IntPtr RootDirectory, ObjectName;
            public uint Attributes;
            public IntPtr SecurityDescriptor, SecurityQualityOfService;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct UnicodeString {
            public ushort Length, MaximumLength;
            public IntPtr Buffer;
        }

        [DllImport("advapi32.dll")]
        static extern uint LsaOpenPolicy(IntPtr system, ref ObjectAttributes attributes, uint access, out IntPtr policy);
        [DllImport("advapi32.dll")]
        static extern uint LsaEnumerateAccountRights(IntPtr policy, byte[] sid, out IntPtr rights, out uint count);
        [DllImport("advapi32.dll")]
        static extern uint LsaAddAccountRights(IntPtr policy, byte[] sid, UnicodeString[] rights, uint count);
        [DllImport("advapi32.dll")]
        static extern uint LsaRemoveAccountRights(IntPtr policy, byte[] sid, [MarshalAs(UnmanagedType.U1)] bool allRights, UnicodeString[] rights, uint count);
        [DllImport("advapi32.dll")]
        static extern uint LsaFreeMemory(IntPtr buffer);
        [DllImport("advapi32.dll")]
        static extern uint LsaClose(IntPtr policy);
        [DllImport("advapi32.dll")]
        static extern int LsaNtStatusToWinError(uint status);

        const uint POLICY_CREATE_ACCOUNT = 0x10, POLICY_LOOKUP_NAMES = 0x800;
        // The SID has no LSA account object: it holds no right at all.
        const uint STATUS_OBJECT_NAME_NOT_FOUND = 0xC0000034;

        static Win32Exception Failure(string what, uint status) {
            int code = LsaNtStatusToWinError(status);
            return new Win32Exception(code, what + ": " + new Win32Exception(code).Message + " (error " + code + ")");
        }

        static byte[] Binary(string sid) {
            SecurityIdentifier parsed = new SecurityIdentifier(sid);
            byte[] binary = new byte[parsed.BinaryLength];
            parsed.GetBinaryForm(binary, 0);
            return binary;
        }

        static IntPtr Open() {
            ObjectAttributes attributes = new ObjectAttributes();
            attributes.Length = Marshal.SizeOf(typeof(ObjectAttributes));
            IntPtr policy;
            uint status = LsaOpenPolicy(IntPtr.Zero, ref attributes, POLICY_CREATE_ACCOUNT | POLICY_LOOKUP_NAMES, out policy);
            if (status != 0) { throw Failure("cannot open the local security policy", status); }
            return policy;
        }

        static bool Holds(IntPtr policy, byte[] sid, string right) {
            IntPtr rights;
            uint count;
            uint status = LsaEnumerateAccountRights(policy, sid, out rights, out count);
            if (status == STATUS_OBJECT_NAME_NOT_FOUND) { return false; }
            if (status != 0) { throw Failure("cannot read the account's rights", status); }
            try {
                int size = Marshal.SizeOf(typeof(UnicodeString));
                for (int i = 0; i < count; i++) {
                    UnicodeString entry = (UnicodeString)Marshal.PtrToStructure(new IntPtr(rights.ToInt64() + (long)i * size), typeof(UnicodeString));
                    if (string.Equals(Marshal.PtrToStringUni(entry.Buffer, entry.Length / 2), right, StringComparison.Ordinal)) { return true; }
                }
                return false;
            } finally {
                LsaFreeMemory(rights);
            }
        }

        // True when the right was granted now, false when the account held it.
        public static bool Grant(string sid, string right) { return Change(sid, right, true); }
        // True when the right was removed now, false when the account lacked it.
        public static bool Revoke(string sid, string right) { return Change(sid, right, false); }

        static bool Change(string sid, string right, bool grant) {
            byte[] binary = Binary(sid);
            IntPtr policy = Open();
            UnicodeString[] rights = new UnicodeString[1];
            try {
                if (Holds(policy, binary, right) == grant) { return false; }
                rights[0].Buffer = Marshal.StringToHGlobalUni(right);
                rights[0].Length = (ushort)(right.Length * 2);
                rights[0].MaximumLength = (ushort)(right.Length * 2 + 2);
                uint status = grant
                    ? LsaAddAccountRights(policy, binary, rights, 1)
                    : LsaRemoveAccountRights(policy, binary, false, rights, 1);
                if (status != 0) { throw Failure((grant ? "cannot grant " : "cannot remove ") + right, status); }
                if (Holds(policy, binary, right) != grant) { throw new InvalidOperationException(right + " did not change"); }
                return true;
            } finally {
                if (rights[0].Buffer != IntPtr.Zero) { Marshal.FreeHGlobal(rights[0].Buffer); }
                LsaClose(policy);
            }
        }
    }
"@
}


# Capture the SID before deleting the account so we can clean up the
# SeServiceLogonRight grant. The account goes through the
# ADSI WinNT provider, as in CreateServiceAccount.ps1: the LocalAccounts
# cmdlets find no account at all on a domain controller.
$entry = Get-WinNTUser "fivenines-agent"
if ($entry) {
    $sid = ([System.Security.Principal.SecurityIdentifier]::new(
        [byte[]]$entry.psbase.Properties["objectSid"].Value, 0)).Value
    $description = [string]$entry.psbase.Properties["Description"].Value
    # This machine's grant goes whether or not the account does: the agent
    # it was for is gone from here. A failure must not stop the uninstall.
    try {
        Remove-WmiStorageGrant $sid
    } catch {
        Write-Warning ("Could not remove the WMI Storage namespace grant for {0}: {1}" -f $sid, $_)
    }

    # DomainRole 4 = backup DC, 5 = primary DC.
    $isDomainController = (Get-CimInstance -ClassName Win32_ComputerSystem).DomainRole -ge 4
    if (Test-UninstallDeletesAccount -IsDomainController $isDomainController -Description $description -ComputerName $env:COMPUTERNAME) {
        Write-Host "Removing account fivenines-agent (SID $sid)..."
        ([ADSI]("WinNT://{0},computer" -f $env:COMPUTERNAME)).Delete("user", "fivenines-agent")
    } else {
        Write-Host ("Keeping domain account fivenines-agent (Description={0}): other domain controllers may run the agent as it. Delete it in Active Directory once none does." -f $description)
    }

    # Strip the account's SeServiceLogonRight from this machine's security
    # policy (an entry for a deleted account lingers as a bare SID): on a
    # domain controller that keeps the account, the service it was granted
    # for is gone from this DC. By SID, through the LSA policy API
    # (Initialize-AccountRightsType). Windows PowerShell 5.1 compiles the
    # type with csc in %TEMP%, so TEMP points at this run's private work
    # directory meanwhile, as the bootstraps do for the account step: an
    # administrator's own %TEMP% is writable by their unelevated processes.
    # A failure must not stop the uninstall.
    $savedTemp = $env:TEMP
    $savedTmp = $env:TMP
    try {
        $env:TEMP = $WorkDir
        $env:TMP = $WorkDir
        Initialize-AccountRightsType
        if ([FiveninesAccountRights]::Revoke($sid, "SeServiceLogonRight")) {
            Write-Host "Removed the account's SeServiceLogonRight."
        }
    } catch {
        Write-Warning ("Could not remove SeServiceLogonRight from {0}: {1}" -f $sid, $_.Exception.GetBaseException().Message)
    } finally {
        $env:TEMP = $savedTemp
        $env:TMP = $savedTmp
    }
} else {
    Write-Host "fivenines-agent local account already gone; nothing to remove."
}

if ($addressLeft) {
    Write-Error $addressError -ErrorAction Continue
    exit 1
}
# The run succeeded (Remove-AllWorkDirectories); a failed one exits before.
Remove-AllWorkDirectories

Write-Host "Uninstall complete."

# msiexec asked for a restart (3010): the uninstall is done, and this exit
# code lets a deployment tool (Intune, ConfigMgr) schedule the restart.
if ($restartPending) { exit 3010 }
}
