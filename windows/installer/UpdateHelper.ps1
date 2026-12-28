# The Windows Update helper (WIN.3): the opt-in SYSTEM scheduled task that
# runs `fivenines-agent-windows-amd64.exe --windows-update-snapshot` hourly
# and writes the list of pending updates to
# %ProgramData%\fivenines_update_helper\snapshot.json, which the agent's
# unprivileged account reads (it cannot search Windows Update itself).
#
# Installed only when the operator opts in (founder decision F1): the MSI's
# UPDATEHELPER=1, fivenines_setup.ps1 -UpdateHelper, or -Enable here.
#
# Usage (elevated, 64-bit PowerShell):
#   UpdateHelper.ps1 -Install -UpdateHelper <1|0|"">  # the MSI's custom action
#   UpdateHelper.ps1 -Uninstall                     # the MSI's removal
#   UpdateHelper.ps1 -Enable | -Disable             # the operator's choice
#   UpdateHelper.ps1 -Status
#
# The choice is kept as the DWORD UpdateHelper under
# HKLM\SOFTWARE\Five-Nines.io\fivenines-agent (1 on, 0 off): an install or
# an upgrade without UPDATEHELPER keeps it.
#
# The directory is the helper's alone (eng review E1: never under the
# agent's config directory, which the agent's account can change), owned by
# Administrators with a protected DACL (ship review S-A2):
#   O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OI;0x1200a9;;;<agent>)
# SYSTEM and Administrators full control, the agent's account read and
# execute on the directory and the files in it. It is opened through
# handles only (FiveninesUpdateHelperDirectory below): a directory that is
# already there is used only when it passes the checks the reader makes
# (no reparse point, owned by SYSTEM or Administrators, no write right for
# any other account, no null DACL, no ACE the check does not know: a
# directory another account created first is refused, never taken over),
# and it then gets the DACL above, written through the checked handle.

[CmdletBinding(DefaultParameterSetName = "Status")]
param(
    [Parameter(ParameterSetName = "Install")][switch]$Install,
    [Parameter(ParameterSetName = "Install")][string]$UpdateHelper = "",
    [Parameter(ParameterSetName = "Uninstall")][switch]$Uninstall,
    [Parameter(ParameterSetName = "Enable")][switch]$Enable,
    [Parameter(ParameterSetName = "Disable")][switch]$Disable,
    [Parameter(ParameterSetName = "Status")][switch]$Status
)

$ErrorActionPreference = "Stop"

$ServiceName = "fivenines-agent"
$AgentExeName = "fivenines-agent-windows-amd64.exe"
$ChoiceKey = "HKLM:\SOFTWARE\Five-Nines.io\fivenines-agent"
$ChoiceValue = "UpdateHelper"
$TaskFolder = "\Fivenines\"
$TaskName = "fivenines-agent-update-helper"
$EventSource = "fivenines-agent-update-helper"
$HelperDirName = "fivenines_update_helper"
# This script's own folder. The agent may be in another one (INSTALLFOLDER):
# Get-AgentInstallDir.
$AgentInstallDir = $PSScriptRoot

# ---------------------------------------------------------------------------
# The service's account (identical to fivenines_updater.ps1's).

function Resolve-ServiceAccountSid {
    param([Parameter(Mandatory=$true)][string]$Account)

    $name = $Account
    if ($name.Contains('\')) {
        $parts = $name.Split('\', 2)
        if ($parts[0] -eq '.' -or $parts[0] -eq $env:COMPUTERNAME) {
            $name = $parts[1]
        }
    }
    $ntAccount = New-Object System.Security.Principal.NTAccount($name)
    return $ntAccount.Translate([System.Security.Principal.SecurityIdentifier])
}

# The SID the agent's service logs on as, or $null (no service, an account
# that does not resolve, or one of the built-in service accounts).
function Get-AgentServiceSid {
    try {
        $objectName = [string](Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName" -Name ObjectName -ErrorAction Stop).ObjectName
        if (-not $objectName) { return $null }
        $sid = (Resolve-ServiceAccountSid $objectName).Value
        if ($sid -in @("S-1-5-18", "S-1-5-19", "S-1-5-20")) { return $null }
        return $sid
    } catch {
        return $null
    }
}

# ---------------------------------------------------------------------------
# The script the task runs as SYSTEM (identical to fivenines_updater.ps1's).

# The first of the script and the directories above it that an account other
# than SYSTEM, Administrators or TrustedInstaller owns or may change (a right
# not limited to what a directory's children inherit), else $null:
# the default %ProgramFiles% passes, a custom INSTALLFOLDER under a
# directory users may write does not.
function Get-UnsafeScriptPath {
    param([string]$ScriptPath)

    $trusted = @("S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")
    $path = $ScriptPath
    # The script itself: any write (WriteData, AppendData, WriteExtendedAttributes,
    # DeleteSubdirectoriesAndFiles, WriteAttributes, Delete, ChangePermissions,
    # TakeOwnership, GenericWrite, GenericAll).
    $mask = 0x500D0156
    while ($path) {
        try {
            $acl = Get-Acl -LiteralPath $path
        } catch {
            return $path
        }
        if ($acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -notin $trusted) { return $path }
        foreach ($rule in @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) {
            if ($rule.AccessControlType -ne "Allow" -or $rule.IdentityReference.Value -in $trusted) { continue }
            if (([int]$rule.PropagationFlags -band 2) -ne 0) { continue }
            if (([int]$rule.FileSystemRights -band $mask) -ne 0) { return $path }
        }
        # Above the script, what replaces it: deleting or renaming an entry
        # (DeleteSubdirectoriesAndFiles, Delete) or rewriting the DACL or the
        # owner (ChangePermissions, TakeOwnership, GenericAll). Creating a
        # new entry does not (the Users' AppendData on C:\).
        $mask = 0x100D0040
        $parent = Split-Path -Parent $path
        if (-not $parent -or $parent -eq $path) { break }
        $path = $parent
    }
    return $null
}

# The first entry of the install folder (the folder itself and everything
# below it, a link never followed) that is a junction or a symbolic link,
# that an account other than SYSTEM, Administrators or TrustedInstaller
# owns, or that grants another account a write right (creating a file or a
# subdirectory included, and an inherit-only ACE too: it is what a file
# created there gets), else $null. The task runs the onedir build as SYSTEM,
# which loads its runtime from this tree (_internal), not the executable
# alone; Get-UnsafeScriptPath still checks the directories above it.
function Get-UnsafeInstallTreePath {
    param([string]$Root)

    # The first entry of the install tree another account could change, with
    # why ("<path> (<reason>)"), or $null.
    $trusted = @("S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464")
    # CREATOR OWNER and CREATOR GROUP grant only to whoever creates a child,
    # which needs a create right this walk refuses to anyone else. Every
    # other inherit-only ACE counts (OWNER RIGHTS included).
    $creators = @("S-1-3-0", "S-1-3-1")
    # The reader's WRITE_MASK (windows_update_common.WRITE_MASK).
    $mask = 0x520D0156
    $sections = [System.Security.AccessControl.AccessControlSections]"Owner, Access"
    $pending = New-Object System.Collections.Stack
    try {
        $pending.Push((Get-Item -LiteralPath $Root -Force -ErrorAction Stop))
    } catch {
        return ("{0} (cannot be read)" -f $Root)
    }
    while ($pending.Count -gt 0) {
        $item = $pending.Pop()
        if (([int]$item.Attributes -band 0x400) -ne 0) { return ("{0} (a link)" -f $item.FullName) }
        try {
            $acl = $item.GetAccessControl($sections)
            $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier])
            $rules = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
        } catch {
            return ("{0} (cannot be read)" -f $item.FullName)
        }
        if (-not $owner) { return ("{0} (no owner)" -f $item.FullName) }
        if ($owner.Value -notin $trusted) { return ("{0} (owner {1})" -f $item.FullName, $owner.Value) }
        foreach ($rule in $rules) {
            $sid = $rule.IdentityReference.Value
            if ($rule.AccessControlType -ne "Allow" -or $sid -in $trusted -or $sid -in $creators) { continue }
            $rights = [int]$rule.FileSystemRights
            if (($rights -band $mask) -ne 0) { return ("{0} ({1} may write: 0x{2:X8})" -f $item.FullName, $sid, $rights) }
        }
        if ($item -is [System.IO.DirectoryInfo]) {
            try {
                $children = $item.GetFileSystemInfos()
            } catch {
                return ("{0} (cannot be listed)" -f $item.FullName)
            }
            foreach ($child in $children) { $pending.Push($child) }
        }
    }
    return $null
}

# ---------------------------------------------------------------------------
# The helper's directory, through handles.

# A new directory under %SystemRoot%\Temp that only SYSTEM and
# Administrators can change, for Add-Type: it writes the C# source and the
# assembly it then loads in %TEMP%, and an administrator's own %TEMP% is
# writable by their unelevated processes (CreateServiceAccount.ps1's rule).
# Read back: a name already taken keeps its own ACL. A file still loaded
# may stay behind.
function New-HelperCompileDirectory {
    $security = New-Object System.Security.AccessControl.DirectorySecurity
    $administrators = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")
    $security.SetOwner($administrators)
    $security.SetAccessRuleProtection($true, $false)
    foreach ($sid in @("S-1-5-18", "S-1-5-32-544")) {
        $security.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            (New-Object System.Security.Principal.SecurityIdentifier($sid)),
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            [System.Security.AccessControl.InheritanceFlags]"ContainerInherit, ObjectInherit",
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow)))
    }
    $path = Join-Path (Join-Path $env:SystemRoot "Temp") ("fivenines-helper-" + [Guid]::NewGuid().ToString("N"))
    [System.IO.Directory]::CreateDirectory($path, $security) | Out-Null
    $item = Get-Item -LiteralPath $path -Force
    $acl = Get-Acl -LiteralPath $path
    $foreign = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) |
        Where-Object { $_.IdentityReference.Value -notin @("S-1-5-18", "S-1-5-32-544") })
    if (([int]$item.Attributes -band 0x400) -ne 0 -or
            $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -ne "S-1-5-32-544" -or
            -not $acl.AreAccessRulesProtected -or $foreign.Count -ne 0) {
        throw "$path is not a directory only administrators can change: the helper's checks are not compiled."
    }
    return $path
}

function Initialize-HelperDirectoryType {
    if ("FiveninesUpdateHelperDirectory" -as [type]) { return }
    $compileDir = New-HelperCompileDirectory
    $savedTemp = $env:TEMP
    $savedTmp = $env:TMP
    $env:TEMP = $compileDir
    $env:TMP = $compileDir
    try {
        Add-HelperDirectoryType
    } finally {
        $env:TEMP = $savedTemp
        $env:TMP = $savedTmp
        Remove-Item -LiteralPath $compileDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Add-HelperDirectoryType {
    Add-Type -TypeDefinition @"
    using System;
    using System.ComponentModel;
    using System.Runtime.InteropServices;
    using System.Security.AccessControl;
    using System.Security.Principal;
    using System.Text;
    using Microsoft.Win32.SafeHandles;

    public static class FiveninesUpdateHelperDirectory {
        public const string Name = "$HelperDirName";
        // The files the helper writes, the only ones a removal deletes.
        static readonly string[] Files = { "snapshot.json", "snapshot.json.tmp", "schedule.json", "schedule.json.tmp" };

        const uint FILE_LIST_DIRECTORY = 0x1, FILE_TRAVERSE = 0x20, FILE_READ_ATTRIBUTES = 0x80;
        const uint DELETE = 0x10000, READ_CONTROL = 0x20000, WRITE_DAC = 0x40000, WRITE_OWNER = 0x80000, SYNCHRONIZE = 0x100000;
        const uint FILE_SHARE_READ = 1, FILE_SHARE_WRITE = 2, FILE_SHARE_ALL = 7, OPEN_EXISTING = 3, FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
        const uint FILE_OPEN = 1, FILE_OPEN_IF = 3;
        const uint FILE_DIRECTORY_FILE = 0x1, FILE_SYNCHRONOUS_IO_NONALERT = 0x20, FILE_NON_DIRECTORY_FILE = 0x40;
        const uint FILE_OPEN_FOR_BACKUP_INTENT = 0x4000, FILE_OPEN_REPARSE_POINT = 0x00200000;
        const uint OBJ_CASE_INSENSITIVE = 0x40;
        const uint FILE_ATTRIBUTE_DIRECTORY = 0x10, FILE_ATTRIBUTE_NORMAL = 0x80, FILE_ATTRIBUTE_REPARSE_POINT = 0x400;
        const uint OWNER_SECURITY_INFORMATION = 1, DACL_SECURITY_INFORMATION = 4;
        const int FILE_DISPOSITION_INFORMATION = 13;
        const int STATUS_OBJECT_NAME_NOT_FOUND = unchecked((int)0xC0000034), STATUS_NOT_A_DIRECTORY = unchecked((int)0xC0000103);
        const int STATUS_SHARING_VIOLATION = unchecked((int)0xC0000043), STATUS_DIRECTORY_NOT_EMPTY = unchecked((int)0xC0000101);
        const long FILE_CREATED = 2;
        // The reader's (windows_update_common.WRITE_MASK): any right that
        // writes, deletes, renames or re-permissions.
        const int WRITE_MASK = 0x520D0156;
        const int FULL_CONTROL = 0x1F01FF, READ_AND_EXECUTE = 0x1200A9;

        static readonly SecurityIdentifier Administrators = new SecurityIdentifier("S-1-5-32-544");
        static readonly SecurityIdentifier LocalSystem = new SecurityIdentifier("S-1-5-18");

        [StructLayout(LayoutKind.Sequential)]
        struct FileInformation {
            public uint Attributes, CreationLow, CreationHigh, AccessLow, AccessHigh, WriteLow, WriteHigh;
            public uint VolumeSerial, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
        }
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
        [StructLayout(LayoutKind.Sequential)]
        struct IoStatusBlock {
            public IntPtr Status, Information;
        }

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetFileInformationByHandle(SafeFileHandle handle, out FileInformation info);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle, StringBuilder path, uint size, uint flags);
        [DllImport("ntdll.dll")]
        static extern int NtCreateFile(out SafeFileHandle handle, uint access, ref ObjectAttributes attributes, out IoStatusBlock status,
            IntPtr allocationSize, uint fileAttributes, uint share, uint disposition, uint options, IntPtr eaBuffer, uint eaLength);
        [DllImport("ntdll.dll")]
        static extern int NtSetInformationFile(SafeFileHandle handle, out IoStatusBlock status, byte[] info, uint length, int infoClass);
        [DllImport("ntdll.dll")]
        static extern int RtlNtStatusToDosError(int status);
        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool GetKernelObjectSecurity(SafeHandle handle, uint info, byte[] descriptor, uint length, out uint needed);
        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool SetKernelObjectSecurity(SafeHandle handle, uint info, byte[] descriptor);

        static Win32Exception Failure(string what) {
            int code = Marshal.GetLastWin32Error();
            return new Win32Exception(code, what + ": " + new Win32Exception(code).Message + " (error " + code + ")");
        }

        static Win32Exception NtFailure(string what, int status) {
            int code = RtlNtStatusToDosError(status);
            return new Win32Exception(code, what + ": " + new Win32Exception(code).Message + " (error " + code + ")");
        }

        static string FinalPath(SafeFileHandle handle, string what) {
            StringBuilder path = new StringBuilder(512);
            uint length = GetFinalPathNameByHandleW(handle, path, (uint)path.Capacity, 0);
            if (length >= path.Capacity) {
                path = new StringBuilder((int)length + 1);
                length = GetFinalPathNameByHandleW(handle, path, (uint)path.Capacity, 0);
            }
            if (length == 0 || length >= path.Capacity) { throw Failure("cannot resolve " + what); }
            return path.ToString(0, (int)length).TrimEnd('\\');
        }

        // Opens name RELATIVE to the directory handle root, never following
        // a link at name (FILE_OPEN_REPARSE_POINT). Returns the NTSTATUS.
        static int Open(SafeFileHandle root, string name, uint access, uint share, uint disposition, uint options,
                byte[] descriptor, out SafeFileHandle handle, out bool created) {
            IntPtr buffer = Marshal.StringToHGlobalUni(name);
            IntPtr unicode = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(UnicodeString)));
            GCHandle pinned = descriptor == null ? new GCHandle() : GCHandle.Alloc(descriptor, GCHandleType.Pinned);
            bool added = false;
            try {
                UnicodeString text = new UnicodeString();
                text.Length = (ushort)(name.Length * 2);
                text.MaximumLength = (ushort)(name.Length * 2 + 2);
                text.Buffer = buffer;
                Marshal.StructureToPtr(text, unicode, false);
                root.DangerousAddRef(ref added);
                ObjectAttributes attributes = new ObjectAttributes();
                attributes.Length = Marshal.SizeOf(typeof(ObjectAttributes));
                attributes.RootDirectory = root.DangerousGetHandle();
                attributes.ObjectName = unicode;
                attributes.Attributes = OBJ_CASE_INSENSITIVE;
                attributes.SecurityDescriptor = descriptor == null ? IntPtr.Zero : pinned.AddrOfPinnedObject();
                IoStatusBlock io;
                int status = NtCreateFile(out handle, access | SYNCHRONIZE, ref attributes, out io, IntPtr.Zero, FILE_ATTRIBUTE_NORMAL,
                    share, disposition, options | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT | FILE_OPEN_FOR_BACKUP_INTENT,
                    IntPtr.Zero, 0);
                created = status >= 0 && io.Information.ToInt64() == FILE_CREATED;
                return status;
            } finally {
                if (added) { root.DangerousRelease(); }
                if (pinned.IsAllocated) { pinned.Free(); }
                Marshal.FreeHGlobal(unicode);
                Marshal.FreeHGlobal(buffer);
            }
        }

        static SafeFileHandle OpenRoot(string programData) {
            SafeFileHandle root = CreateFileW(programData, FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES,
                FILE_SHARE_ALL, IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero);
            if (root.IsInvalid) { throw Failure("cannot open " + programData); }
            return root;
        }

        static RawSecurityDescriptor Read(SafeHandle handle, string what) {
            uint needed;
            uint info = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
            GetKernelObjectSecurity(handle, info, null, 0, out needed);
            if (needed == 0) { throw Failure("cannot read the security of " + what); }
            byte[] descriptor = new byte[needed];
            if (!GetKernelObjectSecurity(handle, info, descriptor, needed, out needed)) {
                throw Failure("cannot read the security of " + what);
            }
            return new RawSecurityDescriptor(descriptor, 0);
        }

        // The DACL S-A2 names: SYSTEM and Administrators full control, files
        // and subdirectories inheriting; the agent's account read and
        // execute on the directory and its files.
        static RawAcl Canonical(SecurityIdentifier agent) {
            AceFlags both = AceFlags.ObjectInherit | AceFlags.ContainerInherit;
            RawAcl acl = new RawAcl(GenericAcl.AclRevision, 3);
            acl.InsertAce(acl.Count, new CommonAce(both, AceQualifier.AccessAllowed, FULL_CONTROL, LocalSystem, false, null));
            acl.InsertAce(acl.Count, new CommonAce(both, AceQualifier.AccessAllowed, FULL_CONTROL, Administrators, false, null));
            acl.InsertAce(acl.Count, new CommonAce(AceFlags.ObjectInherit, AceQualifier.AccessAllowed, READ_AND_EXECUTE, agent, false, null));
            return acl;
        }

        static byte[] Binary(RawSecurityDescriptor descriptor) {
            byte[] binary = new byte[descriptor.BinaryLength];
            descriptor.GetBinaryForm(binary, 0);
            return binary;
        }

        static byte[] Binary(RawAcl acl) {
            byte[] binary = new byte[acl.BinaryLength];
            acl.GetBinaryForm(binary, 0);
            return binary;
        }

        // Owner Administrators, the canonical DACL, protected, written with
        // SE_DACL_AUTO_INHERIT_REQ (what the Win32 ACL functions do: without
        // it, what is created in the directory later gets its ACEs as
        // explicit ones).
        static RawSecurityDescriptor Descriptor(SecurityIdentifier agent) {
            return new RawSecurityDescriptor(ControlFlags.SelfRelative | ControlFlags.DiscretionaryAclPresent |
                ControlFlags.DiscretionaryAclProtected | ControlFlags.DiscretionaryAclAutoInherited |
                ControlFlags.DiscretionaryAclAutoInheritRequired, Administrators, null, null, Canonical(agent));
        }

        static bool Trusted(SecurityIdentifier sid) {
            return sid == LocalSystem || sid == Administrators;
        }

        // The reader's check (windows_update_common.trust_refusal) on what
        // is already there: null, or why it is refused.
        public static string TrustRefusal(RawSecurityDescriptor descriptor) {
            if (descriptor.Owner == null || !Trusted(descriptor.Owner)) { return "owner"; }
            if (descriptor.DiscretionaryAcl == null || (descriptor.ControlFlags & ControlFlags.DiscretionaryAclPresent) == 0) {
                return "null_dacl";
            }
            foreach (GenericAce ace in descriptor.DiscretionaryAcl) {
                CommonAce common = ace as CommonAce;
                if (common == null || common.IsCallback) { return "unknown_ace"; }
                if (common.AceQualifier == AceQualifier.AccessDenied) { continue; }
                if (common.AceQualifier != AceQualifier.AccessAllowed) { return "unknown_ace"; }
                if (!Trusted(common.SecurityIdentifier) && (common.AccessMask & WRITE_MASK) != 0) { return "write_grant"; }
            }
            return null;
        }

        // Creates the directory with its descriptor in the call, or secures
        // the one there when it passes the reader's checks. Returns null, or
        // what refused it (nothing is changed then).
        public static string Ensure(string programData, string agentSid) {
            SecurityIdentifier agent = new SecurityIdentifier(agentSid);
            string path = programData.TrimEnd('\\') + "\\" + Name;
            using (SafeFileHandle root = OpenRoot(programData)) {
                string expected = FinalPath(root, programData) + "\\" + Name;
                byte[] descriptor = Binary(Descriptor(agent));
                SafeFileHandle handle = null;
                bool created = false;
                uint access = FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC | WRITE_OWNER;
                int status = 0;
                // Shared for reading only: no other handle may add a file
                // while the directory is checked and secured. The helper's
                // run holds it for the whole run (sharing reading and
                // writing), so Install-Helper stops the task's run first;
                // another handle held for a moment is tried again for up to
                // two seconds.
                for (int attempt = 0; attempt < 10; attempt++) {
                    if (attempt > 0) { System.Threading.Thread.Sleep(200); }
                    status = Open(root, Name, access, FILE_SHARE_READ, FILE_OPEN_IF, FILE_DIRECTORY_FILE, descriptor, out handle, out created);
                    if (status != STATUS_SHARING_VIOLATION) { break; }
                }
                if (status == STATUS_NOT_A_DIRECTORY) { return path + " is not a directory"; }
                if (status < 0) { throw NtFailure("cannot open " + path, status); }
                using (handle) {
                    FileInformation info;
                    if (!GetFileInformationByHandle(handle, out info)) { throw Failure("cannot read " + path); }
                    if ((info.Attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                        return path + " is a junction or a symbolic link (reparse_point)";
                    }
                    if ((info.Attributes & FILE_ATTRIBUTE_DIRECTORY) == 0) { return path + " is not a directory"; }
                    if (!created) {
                        RawSecurityDescriptor found = Read(handle, path);
                        string refusal = TrustRefusal(found);
                        if (refusal != null) {
                            string owner = found.Owner == null ? "none" : found.Owner.Value;
                            return path + " already exists and is not the helper's (" + refusal + ", owner " + owner +
                                "): remove it, then install the helper again";
                        }
                    }
                    // Written again on a directory just created too: the
                    // descriptor given to the create keeps its ACEs but not
                    // SE_DACL_AUTO_INHERITED (measured: D:P, not D:PAI), which
                    // only a write with SE_DACL_AUTO_INHERIT_REQ sets.
                    if (!SetKernelObjectSecurity(handle, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, descriptor)) {
                        throw Failure("cannot write the security of " + path);
                    }
                    // Read back: a file system without ACLs drops them silently.
                    RawSecurityDescriptor written = Read(handle, path);
                    if (written.Owner != Administrators || written.DiscretionaryAcl == null ||
                            (written.ControlFlags & ControlFlags.DiscretionaryAclProtected) == 0 ||
                            Convert.ToBase64String(Binary(written.DiscretionaryAcl)) != Convert.ToBase64String(Binary(Canonical(agent)))) {
                        return path + " does not keep its permissions (a file system without ACLs?)";
                    }
                    if (!string.Equals(FinalPath(handle, path), expected, StringComparison.OrdinalIgnoreCase)) {
                        return path + " is not at its own path (path)";
                    }
                    return null;
                }
            }
        }

        static void Dispose(SafeFileHandle handle) {
            byte[] yes = { 1 };
            IoStatusBlock io;
            int status = NtSetInformationFile(handle, out io, yes, 1, FILE_DISPOSITION_INFORMATION);
            if (status < 0) { throw NtFailure("cannot delete", status); }
        }

        // Removes the helper's files and the directory, through handles.
        // A link at its name is removed (never what it names); a plain file
        // or a directory another account owns is left, and so is a
        // directory still holding other files. Returns what was done, for
        // the log.
        public static string Remove(string programData) {
            string path = programData.TrimEnd('\\') + "\\" + Name;
            using (SafeFileHandle root = OpenRoot(programData)) {
                SafeFileHandle handle;
                bool created;
                int status = Open(root, Name, FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | READ_CONTROL | DELETE,
                    FILE_SHARE_ALL, FILE_OPEN, 0, null, out handle, out created);
                if (status == STATUS_OBJECT_NAME_NOT_FOUND) { return path + " does not exist"; }
                if (status < 0) { throw NtFailure("cannot open " + path, status); }
                using (handle) {
                    FileInformation info;
                    if (!GetFileInformationByHandle(handle, out info)) { throw Failure("cannot read " + path); }
                    if ((info.Attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                        Dispose(handle);
                        return "removed " + path + " (a link, not what it names)";
                    }
                    RawSecurityDescriptor found = Read(handle, path);
                    if (found.Owner == null || !Trusted(found.Owner)) {
                        return "left " + path + ": owned by " + (found.Owner == null ? "none" : found.Owner.Value);
                    }
                    if ((info.Attributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
                        Dispose(handle);
                        return "removed " + path + " (a file, not the helper's directory)";
                    }
                    foreach (string file in Files) {
                        SafeFileHandle child;
                        int opened = Open(handle, file, DELETE | FILE_READ_ATTRIBUTES, FILE_SHARE_ALL, FILE_OPEN, FILE_NON_DIRECTORY_FILE,
                            null, out child, out created);
                        if (opened == STATUS_OBJECT_NAME_NOT_FOUND) { continue; }
                        if (opened < 0) { throw NtFailure("cannot open " + path + "\\" + file, opened); }
                        using (child) { Dispose(child); }
                    }
                    byte[] yes = { 1 };
                    IoStatusBlock io;
                    status = NtSetInformationFile(handle, out io, yes, 1, FILE_DISPOSITION_INFORMATION);
                    if (status == STATUS_DIRECTORY_NOT_EMPTY) {
                        return "left " + path + ": it holds files the helper did not write";
                    }
                    if (status < 0) { throw NtFailure("cannot delete " + path, status); }
                    return "removed " + path;
                }
            }
        }
    }
"@
}

# The installed agent's folder: the one of the service's executable (the MSI
# installs it beside the agent's), else this script's own (identical to
# fivenines_updater.ps1's).
function Get-AgentInstallDir {
    try {
        $image = [string](Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName" -Name ImagePath -ErrorAction Stop).ImagePath
        $match = [regex]::Match($image, '^\s*(?:"([^"]+)"|(\S+))')
        $exe = if ($match.Groups[1].Success) { $match.Groups[1].Value } else { $match.Groups[2].Value }
        $dir = [System.IO.Path]::GetDirectoryName([Environment]::ExpandEnvironmentVariables($exe))
        if ($dir) { return $dir }
    } catch { }
    return $AgentInstallDir
}

function Get-ProgramData {
    # The shell's path, never an environment variable a launcher could set.
    return [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
}

# ---------------------------------------------------------------------------
# The choice (HKLM, which only administrators can change).

function Get-HelperChoice {
    $value = (Get-ItemProperty -LiteralPath $ChoiceKey -Name $ChoiceValue -ErrorAction SilentlyContinue).$ChoiceValue
    if ($null -eq $value) { return $null }
    return "$value" -eq "1"
}

function Set-HelperChoice {
    param([bool]$On)

    if (-not (Test-Path -LiteralPath $ChoiceKey)) { New-Item -Path $ChoiceKey -Force | Out-Null }
    New-ItemProperty -LiteralPath $ChoiceKey -Name $ChoiceValue -Value ([int]$On) -PropertyType DWord -Force | Out-Null
}

# ---------------------------------------------------------------------------
# The scheduled task.

# Hourly at a minute drawn at registration (hosts do not all search at the
# top of the hour), SYSTEM, one run at a time, 30 minutes at most (the
# helper's own watchdog ends a stuck search well before), run late when the
# host was off, in the install folder (never a directory others can write).
function Get-HelperTaskXml {
    param([string]$ExePath, [int]$Minute)

    $start = [DateTime]::Now.Date.AddMinutes($Minute).ToString("yyyy-MM-ddTHH:mm:ss")
    $escape = { param([string]$s) [System.Security.SecurityElement]::Escape($s) }
    $directory = Split-Path -Parent $ExePath
    return @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>Five-Nines.io</Author>
    <Description>Lists the Windows updates pending on this host for the fivenines agent (fivenines-agent --windows-update-snapshot).</Description>
  </RegistrationInfo>
  <Triggers>
    <TimeTrigger>
      <Enabled>true</Enabled>
      <StartBoundary>$start</StartBoundary>
      <Repetition>
        <Interval>PT1H</Interval>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
    </TimeTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT30M</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>$(& $escape $ExePath)</Command>
      <Arguments>--windows-update-snapshot</Arguments>
      <WorkingDirectory>$(& $escape $directory)</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"@
}

# The helper's task, or $null when there is none. A Task Scheduler that
# cannot answer is an error, never "no task": the choice would then be
# recorded off with the task still registered.
function Get-HelperTask {
    try {
        return Get-ScheduledTask -TaskPath $TaskFolder -TaskName $TaskName -ErrorAction Stop
    } catch {
        if ($_.CategoryInfo.Category -eq [System.Management.Automation.ErrorCategory]::ObjectNotFound) { return $null }
        throw
    }
}

# How long Stop-HelperTask waits for a run to end.
$StopWaitSeconds = 30

# Stops the helper's run in progress, if any, and waits for it to end, at
# most $StopWaitSeconds: a run holds the helper's directory open (Ensure and
# Remove could not change it meanwhile) and runs the agent's executable.
# Returns whether no run is left (a run an administrator started by hand is
# waited for too, never stopped).
function Stop-HelperTask {
    param($Task)

    if ($Task) { Stop-ScheduledTask -TaskPath $TaskFolder -TaskName $TaskName -ErrorAction SilentlyContinue }
    $deadline = [DateTime]::UtcNow.AddSeconds($StopWaitSeconds)
    while ($true) {
        $runs = @(Get-CimInstance Win32_Process -Filter ("Name = '{0}'" -f $AgentExeName) -ErrorAction SilentlyContinue |
            Where-Object { $_.CommandLine -like "*--windows-update-snapshot*" })
        if ($runs.Count -eq 0) { return $true }
        if ([DateTime]::UtcNow -ge $deadline) {
            Write-Warning ("The update helper still runs after {0} s (process {1})." -f $StopWaitSeconds, (($runs | ForEach-Object { $_.ProcessId }) -join ", "))
            return $false
        }
        Start-Sleep -Milliseconds 500
    }
}

# Removes the helper's task, its run in progress stopped first. Throws when
# Task Scheduler cannot tell or the removal fails.
function Unregister-HelperTask {
    $existing = Get-HelperTask
    if ($existing) {
        Stop-HelperTask $existing | Out-Null
        Unregister-ScheduledTask -TaskPath $TaskFolder -TaskName $TaskName -Confirm:$false
        Write-Host ("Removed the scheduled task {0}{1}." -f $TaskFolder, $TaskName)
    }
    # The folder is the updater's too: removed only once empty.
    try {
        $scheduler = New-Object -ComObject Schedule.Service
        $scheduler.Connect()
        $root = $scheduler.GetFolder("\")
        $folder = $root.GetFolder($TaskFolder.Trim('\'))
        if ($folder.GetTasks(1).Count -eq 0 -and $folder.GetFolders(0).Count -eq 0) {
            $root.DeleteFolder($TaskFolder.Trim('\'), 0)
        }
    } catch { }
}

# ---------------------------------------------------------------------------
# Install and remove.

# Installs the helper, or says why not (a string; $null once installed).
# Whatever stopped it, a refusal or an error, no task is left: one an earlier
# install registered would go on running as SYSTEM what this run did not
# check. The recorded choice is the caller's.
function Install-Helper {
    try {
        $refusal = Register-Helper
    } catch {
        $refusal = $_.Exception.Message.TrimEnd().TrimEnd(".")
        # Never empty: an empty reason reads as installed.
        if (-not $refusal) { $refusal = $_.Exception.GetType().FullName }
    }
    if (-not $refusal) { return $null }
    try {
        Unregister-HelperTask
    } catch {
        return ("{0}; its scheduled task {1}{2} was not removed: {3}" -f $refusal, $TaskFolder, $TaskName, $_.Exception.Message.TrimEnd().TrimEnd("."))
    }
    return $refusal
}

# Install-Helper's steps: the checks, the directory, the event source, then
# the task. Returns why it stopped, or throws; the caller removes the task.
function Register-Helper {
    $agentDir = Get-AgentInstallDir
    $exe = Join-Path $agentDir $AgentExeName
    if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { return ("{0} is not installed" -f $exe) }
    $unsafe = Get-UnsafeScriptPath $exe
    if (-not $unsafe) { $unsafe = Get-UnsafeInstallTreePath $agentDir }
    if ($unsafe) {
        return ("{0} can be changed by another account than SYSTEM and Administrators, and the task would run it as SYSTEM: install the agent in a directory only administrators can change" -f $unsafe)
    }
    $agentSid = Get-AgentServiceSid
    if (-not $agentSid) { return "the agent's service account is not known (the service is missing or runs as a built-in account)" }
    $existing = Get-HelperTask
    # A run in progress holds the directory: stopped first (the next hourly
    # run writes a snapshot again).
    Stop-HelperTask $existing | Out-Null
    Initialize-HelperDirectoryType
    $refusal = [FiveninesUpdateHelperDirectory]::Ensure((Get-ProgramData), $agentSid)
    if ($refusal) { return $refusal }
    if (-not [System.Diagnostics.EventLog]::SourceExists($EventSource)) {
        [System.Diagnostics.EventLog]::CreateEventSource($EventSource, "Application")
    }
    # @() outside the if: an if statement used as a value unrolls a
    # one-element array into the bare CIM object.
    $actions = @(if ($existing) { $existing.Actions })
    $action = if ($actions.Count -eq 1) { $actions[0] } else { $null }
    # Kept only as registered: enabled, one hourly trigger (its minute kept
    # when the task is registered again).
    $triggers = @(if ($existing) { $existing.Triggers })
    $minute = $null
    $hourly = $false
    if ($triggers.Count -eq 1) {
        try {
            $minute = ([DateTime]$triggers[0].StartBoundary).Minute
        } catch {
            $minute = $null
        }
        $hourly = $triggers[0].Enabled -and $triggers[0].Repetition -and $triggers[0].Repetition.Interval -eq "PT1H"
    }
    $enabled = $existing -and $existing.Settings.Enabled -and $existing.State -ne "Disabled"
    # The principal compared by SID (its name is the OS language's).
    $principalSid = $null
    if ($existing) {
        try {
            $principalSid = if ($existing.Principal.UserId -like "S-1-*") { $existing.Principal.UserId } else {
                (New-Object System.Security.Principal.NTAccount($existing.Principal.UserId)).Translate(
                    [System.Security.Principal.SecurityIdentifier]).Value
            }
        } catch {
            $principalSid = $null
        }
    }
    # What differs from the task this script registers (none: kept).
    $differs = @()
    if ($existing) {
        if ($actions.Count -ne 1) { $differs += ("{0} actions" -f $actions.Count) }
        elseif ($action.Execute -ne $exe -or $action.Arguments -ne "--windows-update-snapshot" -or
                $action.WorkingDirectory -ne $agentDir) { $differs += "its action" }
        if ($principalSid -ne "S-1-5-18") { $differs += ("principal {0}" -f $principalSid) }
        if (-not $enabled) { $differs += "disabled" }
        if ($triggers.Count -ne 1) { $differs += ("{0} triggers" -f $triggers.Count) }
        elseif (-not $hourly) { $differs += "not hourly" }
        if ($null -eq $minute -and $triggers.Count -eq 1) { $differs += ("start {0}" -f $triggers[0].StartBoundary) }
    }
    if ($existing -and $differs.Count -eq 0) {
        Write-Host ("The update helper task is registered, hourly at minute {0}." -f $minute)
    } else {
        if ($existing) { Write-Host ("The update helper task is registered again: {0}." -f ($differs -join ", ")) }
        if ($null -eq $minute) { $minute = Get-Random -Minimum 0 -Maximum 60 }
        Register-ScheduledTask -TaskPath $TaskFolder -TaskName $TaskName -Xml (Get-HelperTaskXml $exe $minute) -Force | Out-Null
        Write-Host ("Registered the scheduled task {0}{1}, hourly at minute {2}." -f $TaskFolder, $TaskName, $minute)
    }
    return $null
}

function Remove-Helper {
    Unregister-HelperTask
    try {
        Initialize-HelperDirectoryType
        Write-Host ([FiveninesUpdateHelperDirectory]::Remove((Get-ProgramData)))
    } catch {
        Write-Warning ("The update helper's directory was not removed: {0}" -f $_.Exception.Message)
    }
    try {
        if ([System.Diagnostics.EventLog]::SourceExists($EventSource)) {
            [System.Diagnostics.EventLog]::DeleteEventSource($EventSource)
        }
    } catch {
        Write-Warning ("The event source {0} was not removed: {1}" -f $EventSource, $_.Exception.Message)
    }
}

# ---------------------------------------------------------------------------
# Main.

function Test-Elevated {
    $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    return ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or $id.User.Value -eq "S-1-5-18"
}

# Dot-sourced (the CI's tests of these functions), the script defines its
# constants and functions and runs nothing.
if ($MyInvocation.InvocationName -eq ".") { return }

if (-not (Test-Elevated)) {
    Write-Error "Run UpdateHelper.ps1 from an elevated PowerShell session (or as SYSTEM)." -ErrorAction Continue
    exit 1
}
if ($PSVersionTable.PSEdition -eq "Core") {
    Write-Error ("Run UpdateHelper.ps1 from Windows PowerShell 5.1: {0} -NoProfile -ExecutionPolicy Bypass -File `"{1}`"" -f
        (Join-Path ([Environment]::SystemDirectory) "WindowsPowerShell\v1.0\powershell.exe"), $PSCommandPath) -ErrorAction Continue
    exit 1
}
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    Write-Error "Run UpdateHelper.ps1 from the 64-bit PowerShell (%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe)." -ErrorAction Continue
    exit 1
}

if ($Install) {
    # The MSI's custom action: UPDATEHELPER=1 installs (a refusal fails the
    # install, the operator asked for it), 0 removes, absent keeps the
    # recorded choice (an upgrade): reinstalled when it was on, a refusal
    # then a warning only.
    $asked = $UpdateHelper.Trim()
    if ($asked -and $asked -notin @("0", "1")) {
        Write-Warning ("UPDATEHELPER={0} is neither 0 nor 1: the update helper setting is left as it is." -f $asked)
        $asked = ""
    }
    if ($asked -eq "0") {
        # Recorded off only once the task is gone.
        try {
            Remove-Helper
        } catch {
            Write-Error ("The Windows Update helper was not removed: {0}" -f $_.Exception.Message) -ErrorAction Continue
            exit 1
        }
        Set-HelperChoice $false
        exit 0
    }
    if ($asked -eq "") {
        $choice = Get-HelperChoice
        if ($null -eq $choice) { exit 0 }
        if (-not $choice) {
            # Off: a task an earlier removal could not take is taken now.
            if (Get-HelperTask) { Remove-Helper }
            exit 0
        }
    }
    $refusal = Install-Helper
    if ($asked -eq "1") {
        if ($refusal) {
            Write-Error ("The Windows Update helper was not installed: {0}." -f $refusal) -ErrorAction Continue
            exit 1
        }
        Set-HelperChoice $true
    } elseif ($refusal) {
        Write-Warning ("The Windows Update helper was not installed again: {0}." -f $refusal)
    }
    exit 0
}

if ($Uninstall) {
    $code = 0
    try {
        Remove-Helper
    } catch {
        Write-Warning ("The Windows Update helper's task was not removed: {0}" -f $_.Exception.Message)
        $code = 1
    }
    Remove-ItemProperty -LiteralPath $ChoiceKey -Name $ChoiceValue -ErrorAction SilentlyContinue
    exit $code
}

if ($Enable) {
    $refusal = Install-Helper
    if ($refusal) {
        Write-Error ("The Windows Update helper was not installed: {0}." -f $refusal) -ErrorAction Continue
        exit 1
    }
    Set-HelperChoice $true
    Write-Output "The Windows Update helper is on: it lists the pending updates hourly, as SYSTEM."
    exit 0
}

if ($Disable) {
    try {
        Remove-Helper
    } catch {
        Write-Error ("The Windows Update helper was not removed: {0}" -f $_.Exception.Message) -ErrorAction Continue
        exit 1
    }
    Set-HelperChoice $false
    Write-Output "The Windows Update helper is off: its task and its directory are removed."
    exit 0
}

$choice = Get-HelperChoice
Write-Output ("choice={0}" -f $(if ($null -eq $choice) { "unset" } elseif ($choice) { "on" } else { "off" }))
$task = Get-HelperTask
if ($task) {
    $info = Get-ScheduledTaskInfo -TaskPath $TaskFolder -TaskName $TaskName
    Write-Output ("task={0} last_run={1} last_result=0x{2:X8}" -f $task.State, $info.LastRunTime, [uint32]$info.LastTaskResult)
} else {
    Write-Output "task=absent"
}
Write-Output ("directory={0}" -f $(if (Test-Path -LiteralPath (Join-Path (Get-ProgramData) $HelperDirName)) { "present" } else { "absent" }))
exit 0
