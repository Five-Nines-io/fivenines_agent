# Provision the agent's dedicated service account and flip the just-registered
# Windows service to run as it.
#
# Invoked by the MSI as a deferred custom action AFTER InstallServices and
# BEFORE WriteTokenAcl/DelegateWmi (which both look up the account's SID).
# When InstallServices runs, the service is registered with LocalSystem as a
# placeholder; this script switches it to the dedicated low-priv account.
#
# Behavior (the decision itself is Get-AccountPlan, below):
#   * If the account does not exist and no Password is supplied, we generate
#     a cryptographically strong random password (32 characters, over 180
#     bits) and create the account with it.
#   * If the account exists AND has the MSI-managed Description tag we set
#     on creation, this is an upgrade / reinstall: generate a fresh random
#     password and set it on the existing account. The old
#     password lived only in the LSA secret of the just-removed service;
#     the new ServiceInstall about to run receives our new password via
#     sc.exe config. Operator workflow: no SERVICEACCOUNTPASSWORD needed.
#   * If the account exists with a DIFFERENT Description (or none), it
#     was created by something outside the MSI - Ansible, Chef, or a
#     hand-rolled provisioning step. Require Password explicitly so we
#     don't silently clobber operator-managed credentials.
#   * On a DOMAIN CONTROLLER there are no local accounts: the account is a
#     DOMAIN account, which every DC of the domain sees and may run the agent
#     as. Rotating its password from one DC would stop the agent on the
#     others, so a DC rotates only an account its own installer created with
#     a random password; see the Description tags below.
#   * Membership in 'Performance Monitor Users' is required for the PDH-based
#     handle-count metric (files.py win32pdh path); 'Users' is required so the
#     account inherits the default Read+Execute ACE on %ProgramFiles% and can
#     load python311.dll out of the install dir. Both are found by their
#     well-known SID, never by name: the names are translated with the OS
#     install language, so a lookup by English name fails on a non-English
#     Windows.
#   * The account and its groups go through the ADSI WinNT provider (the
#     NetUser*/NetLocalGroup* APIs 'net user' uses), NOT the LocalAccounts
#     cmdlets: those enumerate SAM one entry at a time and drop every reply
#     carrying more than one, which is what a domain controller's
#     directory-backed SAM sends, so on a DC Get-LocalUser, Get-LocalGroup,
#     Set-LocalUser and Add-LocalGroupMember find nothing (New-LocalUser,
#     which enumerates nothing, did create the account: an English DC failed
#     with "Group Performance Monitor Users was not found" right after it).
#     WinNT://<ComputerName> is the machine's own account database on every
#     role: the local SAM on a member server, the domain on a DC.
#   * SeServiceLogonRight is required by SCM for any non-built-in account.
#   * A password supplied for an EXISTING account is checked against it
#     before anything uses it: sc.exe accepts any password, so a wrong one
#     used to surface only as a service that never starts (and, on a DC,
#     after the account had been retagged).
#   * -PlanOnly decides and changes nothing: it prints one
#     "FIVENINES_PLAN <json>" line and exits: {action, message, sid (the
#     existing account's, null when there is none), checked (true when
#     LogonUser answered for the supplied password; false when that check
#     could not run or returned an error this script does not name, and for
#     every plan that checks no password)}. It also refuses an agent
#     directory the account step would refuse to grant (a link, or not a
#     directory; see Grant-AgentDirectory). The bootstrap scripts run it from
#     the MSI they are about to install, before msiexec, because a refusal
#     inside the MSI comes too late on an upgrade: Windows Installer has
#     already removed the running agent by then, and a failed install does
#     not put it back.

param(
    [Parameter(Mandatory=$true)][string]$ServiceAccount,
    [string]$Password = "",
    [switch]$PlanOnly
)

$ErrorActionPreference = "Stop"

# Resolve the qualified ServiceAccount to a bare local-account name.
# [ComputerName]\name and .\name both refer to the local machine; anything
# else is a domain account, which this MSI does not try to provision. On a
# domain controller the bare name then names a domain account, since the
# domain is the only account database a DC has: leave SERVICEACCOUNT unset
# (or use .\name) there rather than spelling the domain.
$bareName = $ServiceAccount
if ($bareName.Contains('\')) {
    $parts = $bareName.Split('\', 2)
    $prefix = $parts[0]
    if ($prefix -ne $env:COMPUTERNAME -and $prefix -ne '.') {
        throw ("Account '{0}' is not a local-machine account (prefix '{1}' != COMPUTERNAME '{2}'). The MSI only provisions local accounts; domain accounts must be pre-staged by the deployer." -f $ServiceAccount, $prefix, $env:COMPUTERNAME)
    }
    $bareName = $parts[1]
}

# BUILTIN groups the account joins, by well-known SID (see the header).
$PERFORMANCE_MONITOR_USERS_SID = "S-1-5-32-558"
$USERS_SID = "S-1-5-32-545"

# HRESULT_FROM_WIN32(ERROR_MEMBER_IN_ALIAS, 1378): the account is already in
# the group, which a re-run or an upgrade always finds. Matched by number:
# the message is translated too.
$HRESULT_MEMBER_IN_ALIAS = -2147023518  # 0x80070562

# UserFlags added to the account's: ADS_UF_PASSWD_CANT_CHANGE |
# ADS_UF_DONT_EXPIRE_PASSWD. The account itself never expires: WinNT sets no
# expiry date.
$ACCOUNT_FLAGS = 0x40 -bor 0x10000

# The account's Description records who manages its password, which decides
# whether a later install may rotate it (Get-AccountPlan). 48 characters at
# most, the SAM comment limit.
#   * MSI_MANAGED_DESCRIPTION: created by this installer on a member server or
#     a workgroup machine, where the account is local to the machine. Every
#     release before domain-controller support also wrote it on a DC.
#   * DC_MANAGED_PREFIX + <computer name>: created by the installer on that
#     domain controller with a random password nobody else knows. Only that DC
#     rotates it.
#   * DC_OPERATOR_DESCRIPTION: a domain account whose password the operator
#     supplied (SERVICEACCOUNTPASSWORD), so several DCs can share it. No
#     install ever rotates it.
# DC_MANAGED_PREFIX is repeated in fivenines_uninstall.ps1, which deletes the
# account only when this DC manages it (windows.yml keeps the two equal).
$MSI_MANAGED_DESCRIPTION = "Fivenines monitoring agent service account"
$DC_MANAGED_PREFIX = "Fivenines agent, managed on "
$DC_OPERATOR_DESCRIPTION = "Fivenines agent, operator-managed password"

# Uniform index in [0, Bound) from a CSPRNG. Bound is never above 64 here, so
# one byte is enough; the rejection loop keeps (byte % Bound) from
# over-weighting the first (256 % Bound) values. .NET Framework has no
# RandomNumberGenerator.GetInt32, and this custom action runs under
# powershell.exe (5.1), so the sampling is hand-rolled rather than borrowed.
function Get-RandomIndex {
    param(
        [int]$Bound,
        [System.Security.Cryptography.RandomNumberGenerator]$Rng
    )

    $limit = 256 - (256 % $Bound)
    $buf = New-Object byte[] 1
    do {
        $Rng.GetBytes($buf)
    } while ($buf[0] -ge $limit)
    return [int]($buf[0] % $Bound)
}

function Get-RandomChar {
    param(
        [string]$Alphabet,
        [System.Security.Cryptography.RandomNumberGenerator]$Rng
    )

    return $Alphabet[(Get-RandomIndex $Alphabet.Length $Rng)]
}

function New-RandomPassword {
    # URL-safe alphabet - sc.exe is fine with [A-Za-z0-9_-], but the standard
    # base64 '/' and '+' characters can trip up command-line parsing in tools
    # that see the password later (e.g. log scrapers).
    #
    # Every character class is drawn EXPLICITLY rather than left to chance.
    # Windows' complexity policy wants at least three of {upper, lower, digit,
    # non-alphanumeric}, and a purely random 32-character draw over this
    # 64-symbol alphabet contains neither a digit nor a '-'/'_' about once in
    # 770 tries ((52/64)^32). When that happened New-LocalUser threw
    # InvalidPasswordException, this custom action returned 1603 and the whole
    # MSI rolled back: a rare but real failed install on a customer machine,
    # not merely a flaky CI run. It stayed hidden because the E2E smoke job
    # was gated behind a test job that was itself failing.
    $upper   = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
    $lower   = 'abcdefghijklmnopqrstuvwxyz'
    $digit   = '0123456789'
    $special = '-_'
    $all     = $upper + $lower + $digit + $special

    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        # One guaranteed character per class, then fill to 32. Pinning four
        # positions costs almost nothing against a 64-symbol alphabet: this is
        # still well over 180 bits, against 192 for a wholly free draw.
        $chars = @(
            (Get-RandomChar $upper $rng),
            (Get-RandomChar $lower $rng),
            (Get-RandomChar $digit $rng),
            (Get-RandomChar $special $rng)
        )
        while ($chars.Count -lt 32) {
            $chars += (Get-RandomChar $all $rng)
        }

        # Fisher-Yates with the same CSPRNG, so the four guaranteed characters
        # do not always sit in the first four positions in a fixed class order.
        for ($i = $chars.Count - 1; $i -gt 0; $i--) {
            $j = Get-RandomIndex ($i + 1) $rng
            $tmp = $chars[$i]
            $chars[$i] = $chars[$j]
            $chars[$j] = $tmp
        }

        return (-join $chars)
    } finally {
        $rng.Dispose()
    }
}

# Decide what to do with the service account. Pure (no system calls), so CI
# can exercise the domain-controller rules on a runner that is not one.
# Returns @{ Action; Description; Message }:
#   Action       Create | Rotate | UseProvided | Refuse
#   Description  the tag to write, or $null to leave the account's as it is
#   Message      the error to raise, for Refuse
function Get-AccountPlan {
    param(
        [bool]$IsDomainController,
        [bool]$Exists,
        [string]$Description,
        [bool]$HasPassword,
        [string]$AccountName,
        [string]$ComputerName
    )

    $ownTag = $DC_MANAGED_PREFIX + $ComputerName

    if (-not $Exists) {
        if (-not $IsDomainController) {
            return @{ Action = "Create"; Description = $MSI_MANAGED_DESCRIPTION; Message = $null }
        }
        if ($HasPassword) {
            return @{ Action = "Create"; Description = $DC_OPERATOR_DESCRIPTION; Message = $null }
        }
        return @{ Action = "Create"; Description = $ownTag; Message = $null }
    }

    if (-not $IsDomainController) {
        if ($HasPassword) {
            return @{ Action = "UseProvided"; Description = $null; Message = $null }
        }
        if ($Description -eq $MSI_MANAGED_DESCRIPTION) {
            return @{ Action = "Rotate"; Description = $null; Message = $null }
        }
        return @{ Action = "Refuse"; Description = $null; Message = (
            "Local account '{0}' exists but is not MSI-managed (Description={1}). Re-run with SERVICEACCOUNTPASSWORD=<the account's actual password> so the service can be registered correctly without changing the existing credentials." -f $AccountName, $Description) }
    }

    # Domain controller, existing (domain) account.
    $installerManaged = ($Description -eq $MSI_MANAGED_DESCRIPTION) -or ($Description -like "$DC_MANAGED_PREFIX*")
    if ($HasPassword) {
        # The operator knows the password now, so other DCs may share the
        # account: retag it so that no installer, the one that created it
        # included, rotates it under them.
        $retag = if ($installerManaged) { $DC_OPERATOR_DESCRIPTION } else { $null }
        return @{ Action = "UseProvided"; Description = $retag; Message = $null }
    }
    if ($Description -eq $ownTag) {
        return @{ Action = "Rotate"; Description = $null; Message = $null }
    }
    if ($Description -eq $MSI_MANAGED_DESCRIPTION) {
        # Left by a release before domain-controller support, which rotated
        # it on every install whatever the DC: adopting it here is what that
        # release would have done, and it is what lets an install that
        # failed half-way on a DC (the account was created, nothing else)
        # be retried without a password.
        return @{ Action = "Rotate"; Description = $ownTag; Message = $null }
    }
    if ($Description -like "$DC_MANAGED_PREFIX*") {
        $owner = $Description.Substring($DC_MANAGED_PREFIX.Length)
        return @{ Action = "Refuse"; Description = $null; Message = (
            "Domain account '{0}' was created by the fivenines installer on domain controller {1}, with a random password only that DC knows; changing it from here would stop the agent there. To run the agent on several domain controllers as this account, reset its password in Active Directory to a value you keep, then install on each of them, {1} included, with SERVICEACCOUNTPASSWORD=<that value> (fivenines_setup.ps1 -ServiceAccountPassword)." -f $AccountName, $owner) }
    }
    return @{ Action = "Refuse"; Description = $null; Message = (
        "Domain account '{0}' exists (Description={1}) and this installer will not change its password: on a domain controller it is a domain account, which other domain controllers may run the agent as. Re-run with SERVICEACCOUNTPASSWORD=<the account's current password> (fivenines_setup.ps1 or fivenines_update.ps1 -ServiceAccountPassword)." -f $AccountName, $Description) }
}

# Kept identical in fivenines_uninstall.ps1 (windows.yml checks it).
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

# Add the account to the BUILTIN group with this SID. Returns $true when it
# was added, $false when it already was a member. The group's (translated)
# name comes from its SID: the WinNT provider binds groups by name only.
function Add-AccountToBuiltinGroup {
    param([string]$GroupSid, [string]$AccountName)

    $groupName = ([System.Security.Principal.SecurityIdentifier]$GroupSid).Translate(
        [System.Security.Principal.NTAccount]).Value.Split('\')[-1]
    $group = [ADSI]("WinNT://{0}/{1},group" -f $env:COMPUTERNAME, $groupName)
    try {
        $group.Add(("WinNT://{0}/{1},user" -f $env:COMPUTERNAME, $AccountName))
        return $true
    } catch {
        if ($_.Exception.GetBaseException().HResult -eq $HRESULT_MEMBER_IN_ALIAS) { return $false }
        throw
    }
}

# Whether this password logs the existing account on, through LogonUser
# with a network logon (no SMB session, unlike PrincipalContext's machine
# check): $true, or why not ("wrong password", "locked", ...), or $null when
# the check cannot tell (Add-Type blocked, an error not named below), in
# which case the password is used as given and the bootstraps warn.
# ERROR_LOGON_TYPE_NOT_GRANTED (1385, a host that denies the account network
# logon: CIS-hardened hosts deny it to every local account) counts as $true:
# LSA checks the logon type only once the credentials were accepted, so a
# wrong password still answers 1326 there.
# One failed attempt counts toward the account's lockout threshold.
function Test-AccountPassword {
    param([string]$AccountName, [string]$Domain, [string]$Password)

    $ERROR_LOGON_TYPE_NOT_GRANTED = 1385
    $reasons = @{
        1326 = "wrong password"            # ERROR_LOGON_FAILURE
        1909 = "the account is locked"     # ERROR_ACCOUNT_LOCKED_OUT
        1331 = "the account is disabled"   # ERROR_ACCOUNT_DISABLED
        1330 = "the password has expired"  # ERROR_PASSWORD_EXPIRED
        1907 = "the password must be changed" # ERROR_PASSWORD_MUST_CHANGE
        1793 = "the account has expired"   # ERROR_ACCOUNT_EXPIRED
    }
    try {
        # The error code is read inside the same native call: PowerShell runs
        # interop code of its own between two statements, which can overwrite
        # the thread's last error.
        if (-not ("FiveninesLogon" -as [type])) {
            Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class FiveninesLogon {
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool LogonUser(string user, string domain, string password, int logonType, int provider, out IntPtr token);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr handle);
    // 0 when the password logs the account on (LOGON32_LOGON_NETWORK,
    // LOGON32_PROVIDER_DEFAULT), else the Win32 error.
    public static int Check(string user, string domain, string password) {
        IntPtr token;
        if (LogonUser(user, domain, password, 3, 0, out token)) {
            CloseHandle(token);
            return 0;
        }
        return Marshal.GetLastWin32Error();
    }
}
"@
        }
        $code = [FiveninesLogon]::Check($AccountName, $Domain, $Password)
        if ($code -eq 0 -or $code -eq $ERROR_LOGON_TYPE_NOT_GRANTED) { return $true }
        if ($reasons.ContainsKey($code)) { return $reasons[$code] }
        Write-Host ("Could not check the password of '{0}' (LogonUser error {1}); using it as given." -f $AccountName, $code)
        return $null
    } catch {
        Write-Host ("Could not check the password of '{0}' ({1}); using it as given." -f $AccountName, $_.Exception.GetBaseException().Message)
        return $null
    }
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

# The SID of the account a service's ObjectName names (.\name and
# <ComputerName>\name are the local account name). Kept identical in
# SetTokenFileAcl.ps1, DelegateWmiStorageNamespace.ps1 and the bootstraps.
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

# The agent's two directories, which the account step grants the account
# FullControl on (see Grant-AgentDirectory) and -PlanOnly checks first.
$programData = if ($env:ProgramData) { $env:ProgramData } else { Join-Path $env:SystemDrive "ProgramData" }
$agentDirectories = @(
    (Join-Path $programData "fivenines_agent"),
    (Join-Path $programData "fivenines_agent\logs")
)

# The account step runs as SYSTEM inside directories the account can write
# to, and the account (FullControl there, so DELETE and WRITE_DAC) can
# rename, replace or relink any of them at any moment. No check of a path
# proves what a later call on that same path reaches, so the grant goes
# through handles, compiled once per process like FiveninesLogon:
#   * every directory from the one below $Root down to the agent's is opened
#     without following a link at it, with the right to list it, and shared
#     for reading only, so none of them can be renamed, deleted or replaced
#     while the handles are open (Windows applies a share mode only to a
#     handle holding a data right such as listing: one holding only
#     attribute or ACL rights would pin nothing);
#   * each is refused when its handle shows a link (a junction or a symbolic
#     link) or something that is not a directory (a hard link to a file);
#   * the last handle's final path must be the agent directory's own, under
#     $Root as it resolves: a directory pinned that way can still be emptied
#     and turned into a junction (that takes only the right to write its
#     attributes, which no share mode refuses), and the next directory, opened
#     by its full path, would then be reached through it;
#   * the ACE is added and written through the last handle, so it lands on
#     the directory that was checked and nothing else.
# Windows then propagates the inheritable ACE to the existing children that
# inherit, which every file the agent writes does: no walk of its own (the
# old icacls /T rewrote everything below, following what the account had
# planted there).
function Initialize-AgentDirectoryType {
    if ("FiveninesAgentDirectory" -as [type]) { return }
    Add-Type -TypeDefinition @"
    using System;
    using System.Collections.Generic;
    using System.ComponentModel;
    using System.IO;
    using System.Runtime.InteropServices;
    using System.Security.AccessControl;
    using System.Security.Principal;
    using System.Text;
    using Microsoft.Win32.SafeHandles;

    public static class FiveninesAgentDirectory {
        const uint FILE_LIST_DIRECTORY = 0x1, FILE_READ_ATTRIBUTES = 0x80, READ_CONTROL = 0x20000, WRITE_DAC = 0x40000;
        const uint FILE_SHARE_READ = 1, FILE_SHARE_ALL = 7, OPEN_EXISTING = 3;
        const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000, FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
        const uint FILE_ATTRIBUTE_DIRECTORY = 0x10, FILE_ATTRIBUTE_REPARSE_POINT = 0x400;

        [StructLayout(LayoutKind.Sequential)]
        struct FileInformation {
            public uint Attributes, CreationLow, CreationHigh, AccessLow, AccessHigh, WriteLow, WriteHigh;
            public uint VolumeSerial, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
        }

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetFileInformationByHandle(SafeFileHandle handle, out FileInformation info);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle, StringBuilder path, uint size, uint flags);

        // A directory's DACL, read and written through its handle.
        sealed class HandleSecurity : ObjectSecurity<FileSystemRights> {
            public HandleSecurity(SafeHandle handle) : base(true, ResourceType.FileObject, handle, AccessControlSections.Access) { }
            public void Save(SafeHandle handle) { Persist(handle, AccessControlSections.Access); }
        }

        // The last Win32 error, named: the code alone tells a sharing
        // violation (32) from a denied access (5) in the MSI log.
        static Win32Exception Failure(string what) {
            int code = Marshal.GetLastWin32Error();
            return new Win32Exception(code, what + ": " + new Win32Exception(code).Message + " (error " + code + ")");
        }

        // Where handle's object actually is, normalized (FILE_NAME_NORMALIZED,
        // VOLUME_NAME_DOS).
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

        static void Close(List<SafeFileHandle> handles) {
            foreach (SafeFileHandle handle in handles) { handle.Dispose(); }
        }

        // The handles of every directory from the one below root down to
        // path, the last one opened with leafAccess; null, with the reason in
        // refusal, when one of them is a link or not a directory.
        static List<SafeFileHandle> Open(string path, string root, uint leafAccess, out string refusal) {
            string full = Path.GetFullPath(path).TrimEnd('\\');
            string rootFull = Path.GetFullPath(root).TrimEnd('\\');
            if (!full.StartsWith(rootFull + "\\", StringComparison.OrdinalIgnoreCase)) {
                throw new ArgumentException(full + " is not below " + rootFull);
            }
            string[] parts = full.Substring(rootFull.Length + 1).Split('\\');
            // root itself is not the account's: followed, it may be a junction.
            string expected;
            using (SafeFileHandle rootHandle = CreateFileW(rootFull, FILE_READ_ATTRIBUTES, FILE_SHARE_ALL, IntPtr.Zero,
                    OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero)) {
                if (rootHandle.IsInvalid) { throw Failure("cannot open " + rootFull); }
                expected = FinalPath(rootHandle, rootFull) + full.Substring(rootFull.Length);
            }
            List<SafeFileHandle> handles = new List<SafeFileHandle>();
            string current = rootFull;
            refusal = null;
            try {
                for (int i = 0; i < parts.Length; i++) {
                    current += "\\" + parts[i];
                    uint access = FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | (i == parts.Length - 1 ? leafAccess : 0);
                    SafeFileHandle handle = CreateFileW(current, access, FILE_SHARE_READ, IntPtr.Zero, OPEN_EXISTING,
                        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
                    if (handle.IsInvalid) { throw Failure("cannot open " + current); }
                    handles.Add(handle);
                    FileInformation info;
                    if (!GetFileInformationByHandle(handle, out info)) {
                        throw Failure("cannot read " + current);
                    }
                    if ((info.Attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                        refusal = current + " is a junction or a symbolic link";
                    } else if ((info.Attributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
                        refusal = current + " is not a directory";
                    }
                    if (refusal != null) { Close(handles); return null; }
                }
                if (!string.Equals(FinalPath(handles[handles.Count - 1], full), expected, StringComparison.OrdinalIgnoreCase)) {
                    Close(handles);
                    refusal = full + " sits under a junction or a symbolic link";
                    return null;
                }
                return handles;
            } catch {
                Close(handles);
                throw;
            }
        }

        // Whether path, opened following links (a read: it changes nothing),
        // carries sid's grant: an explicit allow ACE with FullControl,
        // inherited by files and subdirectories, not inherit-only.
        public static bool HasGrant(string path, string sid) {
            SafeFileHandle handle = CreateFileW(path, READ_CONTROL, FILE_SHARE_ALL, IntPtr.Zero, OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero);
            if (handle.IsInvalid) { throw Failure("cannot open " + path); }
            using (handle) {
                InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
                foreach (AccessRule<FileSystemRights> rule in new HandleSecurity(handle).GetAccessRules(true, false, typeof(SecurityIdentifier))) {
                    if (string.Equals(rule.IdentityReference.Value, sid, StringComparison.OrdinalIgnoreCase) &&
                        rule.AccessControlType == AccessControlType.Allow &&
                        (rule.Rights & FileSystemRights.FullControl) == FileSystemRights.FullControl &&
                        (rule.InheritanceFlags & inherit) == inherit &&
                        (rule.PropagationFlags & PropagationFlags.InheritOnly) == 0) {
                        return true;
                    }
                }
            }
            return false;
        }

        // Why the grant on path would be refused, or null.
        public static string Refusal(string path, string root) {
            string refusal;
            List<SafeFileHandle> handles = Open(path, root, READ_CONTROL, out refusal);
            if (handles != null) { Close(handles); }
            return refusal;
        }

        // Adds sid's inheritable FullControl to path's DACL through its
        // handle; returns null, or the reason it was refused.
        public static string Grant(string path, string root, string sid) {
            SecurityIdentifier account = new SecurityIdentifier(sid);
            string refusal;
            List<SafeFileHandle> handles = Open(path, root, READ_CONTROL | WRITE_DAC, out refusal);
            if (handles == null) { return refusal; }
            try {
                SafeFileHandle leaf = handles[handles.Count - 1];
                HandleSecurity security = new HandleSecurity(leaf);
                security.AddAccessRule(new AccessRule<FileSystemRights>(account, FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None,
                    AccessControlType.Allow));
                security.Save(leaf);
                return null;
            } finally {
                Close(handles);
            }
        }
    }
"@
}

# Whether Path already carries the account's grant: an explicit allow ACE with
# FullControl, inherited by files and subdirectories, not inherit-only. A
# read through a handle that follows links (Get-Acl reads a junction's own
# ACL): it changes nothing, and a directory an operator moved behind a
# junction that already has the grant (as icacls /T left it) is left as it is.
# A read that fails (a junction whose target is gone or cannot be opened) is
# no grant: the handle check then refuses the link, or names its own error.
function Test-AgentDirectoryGrant {
    param([string]$Path, [string]$Sid)

    Initialize-AgentDirectoryType
    try {
        return [FiveninesAgentDirectory]::HasGrant($Path, $Sid)
    } catch {
        return $false
    }
}

# The message refusing a grant for the reason FiveninesAgentDirectory gave.
function Format-AgentDirectoryRefusal {
    param([string]$Reason)

    return ("{0}, so the installer will not grant the service account access through it. Replace it with a plain directory and run the installer again." -f $Reason)
}

# Gives the account FullControl on one of the agent's directories, inherited
# by what is created in it (see the comment above Initialize-AgentDirectoryType);
# returns $false when the directory already carries that grant, which is left
# as it is, so an upgrade or a re-run never touches what the account wrote.
function Grant-AgentDirectory {
    param([string]$Path, [string]$Sid, [string]$Root)

    try {
        if (Test-AgentDirectoryGrant -Path $Path -Sid $Sid) { return $false }
        $refusal = [FiveninesAgentDirectory]::Grant($Path, $Root, $Sid)
    } catch {
        throw ("Could not grant the service account access to {0}: {1}" -f $Path, $_.Exception.GetBaseException().Message)
    }
    if ($refusal) { throw (Format-AgentDirectoryRefusal $refusal) }
    return $true
}

# DomainRole 4 = backup DC, 5 = primary DC.
$isDomainController = (Get-CimInstance -ClassName Win32_ComputerSystem).DomainRole -ge 4
$accountKind = if ($isDomainController) { "domain" } else { "local" }

$entry = Get-WinNTUser $bareName
$existingDescription = if ($entry) { [string]$entry.psbase.Properties["Description"].Value } else { "" }
$existingSid = if ($entry) {
    [System.Security.Principal.SecurityIdentifier]::new([byte[]]$entry.psbase.Properties["objectSid"].Value, 0)
} else { $null }
$plan = Get-AccountPlan `
    -IsDomainController $isDomainController `
    -Exists ($null -ne $entry) `
    -Description $existingDescription `
    -HasPassword (-not [string]::IsNullOrEmpty($Password)) `
    -AccountName $bareName `
    -ComputerName $env:COMPUTERNAME

# UseProvided is the one plan for an existing account that takes the
# operator's password: check it before it is used, or retags anything.
$checked = $false
if ($plan.Action -eq "UseProvided") {
    # The account's own domain: the machine on a member server, the domain on
    # a DC (whose account domain is not its computer name).
    $accountDomain = $existingSid.Translate(
        [System.Security.Principal.NTAccount]).Value.Split('\')[0]
    $check = Test-AccountPassword $bareName $accountDomain $Password
    $checked = $null -ne $check
    if ($check -is [string]) {
        $plan = @{ Action = "Refuse"; Description = $null; Message = (
            "The SERVICEACCOUNTPASSWORD given does not log {0} account '{1}' on: {2}." -f $accountKind, $bareName, $check) }
    }
}

if ($PlanOnly) {
    $sidValue = if ($existingSid) { $existingSid.Value } else { $null }
    # A directory the account step would refuse to grant is refused here too,
    # so the bootstraps stop before msiexec. One that already carries the
    # existing account's grant is not checked: the account step leaves it as
    # it is. A check that cannot run (Add-Type blocked) refuses nothing here;
    # the account step fails on it instead.
    if ($plan.Action -ne "Refuse") {
        foreach ($d in $agentDirectories) {
            if (-not (Test-Path -LiteralPath $d)) { continue }
            try {
                Initialize-AgentDirectoryType
                if ($sidValue -and (Test-AgentDirectoryGrant -Path $d -Sid $sidValue)) { continue }
                $refusal = [FiveninesAgentDirectory]::Refusal($d, $programData)
            } catch {
                Write-Host ("Could not check {0} ({1}); the installer checks it again." -f $d, $_.Exception.GetBaseException().Message)
                continue
            }
            if ($refusal) {
                $plan = @{ Action = "Refuse"; Description = $null; Message = (Format-AgentDirectoryRefusal $refusal) }
                break
            }
        }
    }
    Write-Output ("FIVENINES_PLAN " + (ConvertTo-Json -Compress @{
        action = $plan.Action; message = $plan.Message; sid = $sidValue; checked = $checked }))
    exit 0
}

if ($plan.Action -eq "Refuse") {
    throw $plan.Message
} elseif ($plan.Action -eq "Rotate") {
    # The old password is gone with the old service (see the header).
    $Password = New-RandomPassword
    $entry.SetPassword($Password)
    Write-Host ("Rotated password on MSI-managed {0} account '{1}' (upgrade path)." -f $accountKind, $bareName)
} elseif ($plan.Action -eq "UseProvided") {
    Write-Host ("Account '{0}' already exists; using provided password." -f $bareName)
} else {
    if ([string]::IsNullOrEmpty($Password)) {
        $Password = New-RandomPassword
    }
    $computer = [ADSI]("WinNT://{0},computer" -f $env:COMPUTERNAME)
    $entry = $computer.Create("user", $bareName)
    $entry.SetPassword($Password)
    $entry.Put("Description", $plan.Description)
    $entry.SetInfo()
    # Rebind: a just-created entry's property cache holds only what was Put,
    # not the objectSid and flags the system assigned.
    $entry = Get-WinNTUser $bareName
    $entry.Put("UserFlags", ([int]$entry.psbase.Properties["UserFlags"].Value) -bor $ACCOUNT_FLAGS)
    $entry.SetInfo()
    if ($isDomainController) {
        Write-Host ("Created domain account '{0}' (a domain controller has no local accounts)." -f $bareName)
    } else {
        Write-Host ("Created local account '{0}'." -f $bareName)
    }
}
if ($plan.Description -and $plan.Action -ne "Create") {
    $entry.Put("Description", $plan.Description)
    $entry.SetInfo()
    Write-Host ("Tagged account '{0}': {1}." -f $bareName, $plan.Description)
}

$accountSid = [System.Security.Principal.SecurityIdentifier]::new(
    [byte[]]$entry.psbase.Properties["objectSid"].Value, 0)
$sid = $accountSid.Value

# Idempotent group memberships, by SID (see the header).
foreach ($groupSid in @($PERFORMANCE_MONITOR_USERS_SID, $USERS_SID)) {
    if (Add-AccountToBuiltinGroup -GroupSid $groupSid -AccountName $bareName) {
        Write-Host ("Added '{0}' to {1}." -f $bareName, $groupSid)
    } else {
        Write-Host ("'{0}' already in {1} (ok)." -f $bareName, $groupSid)
    }
}

# Grant SeServiceLogonRight. Without this, SCM refuses to start
# any service under a non-built-in account ("Cannot start service ... on
# computer '.'.") and emits no Event Log entry. On a domain controller this
# is the DC's own policy, which the Default Domain Controllers Policy leaves
# undefined; a GPO that does define "Log on as a service" for the DCs
# replaces it at the next refresh and must list the account itself.
# Through the LSA policy API (Initialize-AccountRightsType, above).
Initialize-AccountRightsType
if ([FiveninesAccountRights]::Grant($sid, "SeServiceLogonRight")) {
    Write-Host ("Granted SeServiceLogonRight to '{0}'." -f $bareName)
} else {
    Write-Host ("'{0}' already holds SeServiceLogonRight (ok)." -f $bareName)
}

# Grant the service account FullControl on the config + log dirs. The MSI
# created these dirs with only Administrators + SYSTEM via util:PermissionEx
# (because [SERVICEACCOUNT] couldn't be resolved at InstallFiles time); now
# that the account exists, give it the access it needs to read the config
# and write rolling log files.
foreach ($d in $agentDirectories) {
    if (-not (Test-Path -LiteralPath $d)) {
        Write-Warning ("Expected directory {0} not present; skipping ACL grant." -f $d)
        continue
    }
    if (Grant-AgentDirectory -Path $d -Sid $sid -Root $programData) {
        Write-Host ("Granted FullControl on {0} to '{1}'." -f $d, $bareName)
    } else {
        Write-Host ("'{0}' already has FullControl on {1}." -f $bareName, $d)
    }
}

# Switch the service from the LocalSystem placeholder (set by InstallServices)
# to the dedicated account. sc.exe's argument syntax requires the literal
# tokens 'obj=' and 'password=' as separate args with the equals sign attached.
# The account is named as its SID translates back: <ComputerName>\name on a
# member server, <DOMAIN>\name on a domain controller, whose account domain
# is the domain rather than the DC's own name (the MSI's default
# SERVICEACCOUNT spells the latter).
$qualified = $accountSid.Translate([System.Security.Principal.NTAccount]).Value
$scArgs = @("config", "fivenines-agent", "obj=", $qualified, "password=", $Password)
$scOut = & sc.exe @scArgs 2>&1
if ($LASTEXITCODE -ne 0) {
    throw ("sc.exe config failed (exit {0}): {1}" -f $LASTEXITCODE, ($scOut -join "`n"))
}
# Read back what the SCM stored before succeeding: the service is
# demand-start until ConfigureServiceStart, which runs only once this action
# succeeded, so it never becomes automatic while still the LocalSystem
# placeholder. By SID, as the bootstraps resolve it (Resolve-ServiceAccountSid,
# above): the SCM stores a local account as .\name.
$objectName = (Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\fivenines-agent" -Name ObjectName).ObjectName
try {
    $storedSid = (Resolve-ServiceAccountSid $objectName).Value
} catch {
    $storedSid = $null
}
if ($storedSid -ne $sid) {
    throw ("Service 'fivenines-agent' runs as '{0}' after sc.exe config, not as '{1}' ({2})." -f $objectName, $qualified, $sid)
}
Write-Host ("Configured service 'fivenines-agent' to run as '{0}'." -f $qualified)
