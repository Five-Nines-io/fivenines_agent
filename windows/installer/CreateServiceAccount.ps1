# Provision the agent's dedicated service account and flip the just-registered
# Windows service to run as it.
#
# Invoked by the MSI as a deferred custom action AFTER InstallServices and
# BEFORE ConfigureServicePrivileges/DelegateWmi (DelegateWmi looks up the
# account's SID). When InstallServices runs, the service is registered with
# LocalSystem as a placeholder; this script switches it to the dedicated
# low-priv account. It also creates or secures the agent's two directories
# under %ProgramData% and, given -Token, writes the config directory's TOKEN
# (see Grant-AgentDirectory and Write-AgentToken). Given -Server, it records
# that server for the updater and names it in the directory's .env before it
# writes TOKEN, so no agent ever sends its token anywhere else.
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
#     Set-ServiceAccount. Operator workflow: no SERVICEACCOUNTPASSWORD needed.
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
#     before anything uses it: the SCM accepts any password, so a wrong one
#     used to surface only as a service that never starts (and, on a DC,
#     after the account had been retagged).
#   * -PlanOnly decides and changes nothing: it prints one
#     "FIVENINES_PLAN <json>" line and exits: {action, message, sid (the
#     existing account's, null when there is none), checked (true when
#     LogonUser answered for the supplied password; false when that check
#     could not run or returned an error this script does not name, and for
#     every plan that checks no password)}. It also refuses an agent
#     directory the account step would refuse (a link, not a directory, or
#     owned by another account; see Grant-AgentDirectory). The bootstrap
#     scripts run it from
#     the MSI they are about to install, before msiexec, because a refusal
#     inside the MSI comes too late on an upgrade: Windows Installer has
#     already removed the running agent by then, and a failed install does
#     not put it back.

param(
    [Parameter(Mandatory=$true)][string]$ServiceAccount,
    [string]$Password = "",
    [switch]$PlanOnly,
    # The TOKEN the MSI was given; written into the config directory when
    # the parameter is passed at all (the bootstraps' in-place account step
    # passes none and leaves TOKEN as it is). Passed empty (msiexec without
    # TOKEN: the Windows updater's upgrades and rollbacks, which never hand
    # the agent's token to msiexec), the config directory's TOKEN is kept,
    # and the step refuses before it changes anything when there is none
    # (see $keepToken below).
    [string]$Token,
    # The MSI's SERVER: a Fivenines server of your own, HOST[:PORT]. Empty
    # (every install for fivenines.io, and the updater's upgrades), a host
    # keeps the server it has (Update-KeptEnv).
    [string]$Server = "",
    # The MSI's SECRETSFILE: a file that holds the token on its first line and
    # the password after it, read in place of -Token and -Password.
    [string]$SecretsFile = ""
)

$ErrorActionPreference = "Stop"

if ($SecretsFile) {
    $Token, $Password = [System.IO.File]::ReadAllText($SecretsFile).Split([char[]]"`n", 2)
}

# An install without TOKEN keeps the TOKEN the config directory holds; with
# neither it fails before anything changes, as it always has.
$keepToken = $PSBoundParameters.ContainsKey("Token") -and [string]::IsNullOrEmpty($Token)

# A server of your own (-Server, the MSI's SERVER): its address as
# https://host[:port], or $null when it is not one. The rules of the Linux
# installers' server_url (tests/fixtures/server_addresses.json holds the
# cases both are checked against), a strict part of what the agent reads in
# API_URL: a name, an IPv4 address, an IPv6 one (in brackets before a port),
# a port. Https only: plain http is for a server on the same machine, which
# never runs Windows. An international name goes in its xn-- form.
function ConvertTo-ServerUrl {
    param([string]$Address)

    if ($Address -cnotmatch '^[\x21-\x7e]{1,300}\z') { return $null }
    $m = [regex]::Match($Address.ToLowerInvariant(),
        '^(?:https://)?(?:\[(?<six>[^\[\]/]*)\]|(?<six>[^:\[\]/]*:[^:\[\]/]*:[^\[\]/]*)|(?<name>[^:\[\]/]*))(?::(?<port>[0-9]{1,5}))?/?\z')
    if (-not $m.Success) { return $null }
    if ($m.Groups["six"].Success) {
        $six = $m.Groups["six"].Value
        $groups = {
            param([string]$Part)
            if ($Part -eq "") { return 0 }
            if ($Part -cnotmatch '^[0-9a-f]{1,4}(:[0-9a-f]{1,4})*\z') { return 99 }
            return $Part.Split(':').Count
        }
        $at = $six.IndexOf("::", [System.StringComparison]::Ordinal)
        if ($at -lt 0) {
            if ((& $groups $six) -ne 8) { return $null }
        } elseif ((& $groups $six.Substring(0, $at)) + (& $groups $six.Substring($at + 2)) -gt 7) {
            return $null
        }
        $server = "[$six]"
    } else {
        $server = $m.Groups["name"].Value
        if ($server -cmatch '^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}\z') {
            if (@($server.Split('.') | Where-Object { [int]$_ -gt 255 }).Count -gt 0) { return $null }
        } else {
            $server = $server -creplace '\.\z', ''
            if ($server.Length -gt 253) { return $null }
            foreach ($label in $server.Split('.')) {
                if ($label -cnotmatch '^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\z') { return $null }
            }
            # Read as a number, not a name, by some resolvers (10.1).
            if ($server.Split('.')[-1] -cmatch '^([0-9]+|0x[0-9a-f]*)\z') { return $null }
        }
    }
    if ($m.Groups["port"].Success) {
        $port = [int]$m.Groups["port"].Value
        if ($port -lt 1 -or $port -gt 65535) { return $null }
        if ($port -ne 443) { $server = "{0}:{1}" -f $server, $port }
    }
    return "https://$server"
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

# Refused before anything changes, as a password this step cannot use is.
# An IPv6 address comes with parentheses for its brackets (setup.ps1), which
# Windows Installer would read as the name of a property.
$serverUrl = $null
if ($Server) {
    $serverUrl = ConvertTo-ServerUrl ($Server.Replace("(", "[").Replace(")", "]"))
    if (-not $serverUrl) { throw "SERVER is not the address of a server: HOST or HOST:PORT is expected (an international name in its xn-- form)." }
}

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
    # URL-safe alphabet: the standard base64 '/' and '+' characters can trip
    # up tools that see the password later (e.g. log scrapers).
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

# Sets the account a service runs as, and its password, through the service
# control manager's own call, compiled once per process like FiveninesLogon.
function Set-ServiceAccount {
    param([string]$Service, [string]$Account, [string]$Password)

    if (-not ("FiveninesServiceAccount" -as [type])) {
        Add-Type -TypeDefinition @"
    using System;
    using System.ComponentModel;
    using System.Runtime.InteropServices;

    public static class FiveninesServiceAccount {
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern IntPtr OpenSCManagerW(string machine, string database, uint access);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern IntPtr OpenServiceW(IntPtr manager, string name, uint access);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        static extern bool ChangeServiceConfigW(IntPtr service, uint type, uint start, uint error, string path,
            string group, IntPtr tag, string dependencies, string account, string password, string display);
        [DllImport("advapi32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        static extern bool CloseServiceHandle(IntPtr handle);

        const uint SC_MANAGER_CONNECT = 1, SERVICE_CHANGE_CONFIG = 2, SERVICE_NO_CHANGE = 0xFFFFFFFF;

        static Exception Failure() {
            int code = Marshal.GetLastWin32Error();
            return new Win32Exception(code, new Win32Exception(code).Message + " (error " + code + ")");
        }

        public static void Set(string name, string account, string password) {
            IntPtr manager = OpenSCManagerW(null, null, SC_MANAGER_CONNECT);
            if (manager == IntPtr.Zero) { throw Failure(); }
            try {
                IntPtr service = OpenServiceW(manager, name, SERVICE_CHANGE_CONFIG);
                if (service == IntPtr.Zero) { throw Failure(); }
                try {
                    if (!ChangeServiceConfigW(service, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, null,
                            null, IntPtr.Zero, null, account, password, null)) { throw Failure(); }
                } finally {
                    CloseServiceHandle(service);
                }
            } finally {
                CloseServiceHandle(manager);
            }
        }
    }
"@
    }
    [FiveninesServiceAccount]::Set($Service, $Account, $Password)
}

# The SID of the account a service's ObjectName names (.\name and
# <ComputerName>\name are the local account name). Kept identical in
# DelegateWmiStorageNamespace.ps1 and the bootstraps (windows.yml checks it).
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

# The agent's two directories, which the account step creates or secures for
# the account (see Grant-AgentDirectory) and -PlanOnly checks first, and the
# config directory's TOKEN.
$programData = if ($env:ProgramData) { $env:ProgramData } else { Join-Path $env:SystemDrive "ProgramData" }
$configDirectory = Join-Path $programData "fivenines_agent"
$logsDirectory = Join-Path $programData "fivenines_agent\logs"
$agentDirectories = @($configDirectory, $logsDirectory)

# The account step runs as SYSTEM inside directories the account can write
# to, and the account (FullControl there, so DELETE and WRITE_DAC) can
# rename, replace or relink anything in them at any moment, and any local
# user can create a directory under %ProgramData% before the installer
# does. No check of a path proves what a later call on that same path
# reaches, so everything goes through handles, compiled once per process
# like FiveninesLogon:
#   * every directory from the one below $Root down to the agent's is opened
#     RELATIVE to the handle of its parent (NtCreateFile with a root
#     directory), without following a link at it, with the right to list
#     it, and never shared for deletion, so none of them can be renamed,
#     deleted or replaced while the handles are open (Windows applies a
#     share mode only to a handle holding a data right such as listing: one
#     holding only attribute or ACL rights would pin nothing), and no name
#     is ever resolved again through a directory that was replaced. While
#     they are secured they are shared for reading only: one another process
#     holds open for writing (adding a file) is refused, once it is still so
#     after two seconds (the running service holds the config directory so
#     for a moment while it replaces a state file, during the bootstraps'
#     in-place account step), and none can be opened so meanwhile; the
#     checks that run beside the service, and the TOKEN write, whose rename
#     opens the directory for writing, share writing too;
#   * each is refused when its handle shows a link (a junction or a symbolic
#     link) or something that is not a directory (a hard link to a file),
#     except a log directory that is a link whose target, as it resolves,
#     already grants the account FullControl (a directory an operator moved
#     elsewhere and granted, as icacls /T did): it is left as it is, and
#     nothing is written through it;
#   * the last handle's final path must be the agent directory's own, under
#     $Root as it resolves;
#   * an agent directory that does not exist is created by that same open,
#     with its owner (Administrators) and its protected DACL in the call
#     (Administrators, SYSTEM and the account, FullControl, inherited by
#     files and subdirectories): it never exists with %ProgramData%'s
#     inherited permissions, which let any local user create files in it.
#     The MSI itself creates neither directory (no CreateFolder);
#   * an existing one must be owned by SYSTEM, Administrators or
#     TrustedInstaller, or by the account itself, whose ownership is taken
#     back (owner Administrators, the protected DACL above). Any other owner
#     is refused: a local user who created the directory first keeps the
#     owner's implicit right to rewrite its DACL, through a handle opened
#     before the installer ran if need be, which taking the directory back
#     cannot revoke. So is a directory whose DACL still inherits
#     %ProgramData%'s (any local user may create files in it) holding a
#     .env such an owner owns, or that is a link or has more than one name:
#     the service loads it into its environment. It is asked again once the
#     DACL is protected, and a .env created in between puts the DACL back
#     and refuses the directory;
#   * a DACL that still inherits %ProgramData%'s permissions is protected
#     (its inherited ACEs dropped, Administrators and SYSTEM kept), and the
#     account's grant is added when it is missing; both through the checked
#     handle with SetKernelObjectSecurity, which writes that one object and
#     propagates nothing. The automatic propagation of SetSecurityInfo and
#     SetNamedSecurityInfo (and icacls) rewrites every existing child that
#     inherits, and a hard link shares its security descriptor with the file
#     it names, wherever that file is;
#   * the existing files get the directory's inheritable ACEs here
#     instead, on every run (one cut short is finished by the next), one by
#     one, each opened relative to the
#     directory's handle without following a link: a link, a subdirectory, a
#     file with a DACL of its own (protected) or a file with more than one
#     name (a hard link) is left as it is, except that a file whose owner
#     would be refused (another account, or the account an uninstall
#     deleted, whose files a reinstall finds) is given to Administrators
#     with the directory's ACEs alone, protected or not. Each file left so
#     is named in the MSI's log;
#   * an install without SERVER writes a .env again for the account when it
#     is as this installer wrote it for another one (ReadOfAnotherAccount):
#     Administrators own it, so the rule above leaves it, and the agent
#     could not read it;
#   * TOKEN is written into a new file of a random name created relative to
#     the config directory's handle, with its protected DACL in the call,
#     then renamed over TOKEN relative to that same handle: a rename
#     replaces whatever stood at TOKEN (a hard link, a symbolic link),
#     never writing through it. It runs last, once the service runs as the
#     account, and is tried again for up to ten seconds while a reader
#     holds the old TOKEN open.
# The privileges the opens need on a directory or file whose DACL leaves
# SYSTEM out (restore, take ownership, backup) are enabled for each call and
# put back after it.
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

    // What securing one agent directory found and did.
    public sealed class FiveninesDirectoryOutcome {
        public string Refusal;
        public bool Created, TookOwnership, Protected, Granted, LeftLinked;
        public int FilesUpdated;
        public List<string> FilesSkipped = new List<string>();
        public List<string> FilesTakenBack = new List<string>();
    }

    public static class FiveninesAgentDirectory {
        const uint FILE_LIST_DIRECTORY = 0x1, FILE_READ_DATA = 0x1, FILE_ADD_FILE = 0x2, FILE_TRAVERSE = 0x20, FILE_READ_ATTRIBUTES = 0x80;
        const uint DELETE = 0x10000, READ_CONTROL = 0x20000, WRITE_DAC = 0x40000, WRITE_OWNER = 0x80000, SYNCHRONIZE = 0x100000;
        const uint GENERIC_WRITE = 0x40000000;
        const uint FILE_SHARE_READ = 1, FILE_SHARE_WRITE = 2, FILE_SHARE_ALL = 7, OPEN_EXISTING = 3, FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
        const uint FILE_OPEN = 1, FILE_CREATE = 2, FILE_OPEN_IF = 3;
        const uint FILE_DIRECTORY_FILE = 0x1, FILE_SYNCHRONOUS_IO_NONALERT = 0x20, FILE_NON_DIRECTORY_FILE = 0x40;
        const uint FILE_OPEN_FOR_BACKUP_INTENT = 0x4000, FILE_OPEN_REPARSE_POINT = 0x00200000;
        const uint OBJ_CASE_INSENSITIVE = 0x40;
        const uint FILE_ATTRIBUTE_DIRECTORY = 0x10, FILE_ATTRIBUTE_NORMAL = 0x80, FILE_ATTRIBUTE_REPARSE_POINT = 0x400;
        const uint OWNER_SECURITY_INFORMATION = 1, GROUP_SECURITY_INFORMATION = 2, DACL_SECURITY_INFORMATION = 4;
        const int FILE_RENAME_INFORMATION = 10, FILE_DISPOSITION_INFORMATION = 13;
        const int FILE_FULL_DIRECTORY_INFO = 14, FILE_FULL_DIRECTORY_RESTART_INFO = 15, ERROR_NO_MORE_FILES = 18;
        const int STATUS_OBJECT_NAME_NOT_FOUND = unchecked((int)0xC0000034), STATUS_NOT_A_DIRECTORY = unchecked((int)0xC0000103);
        const int STATUS_ACCESS_DENIED = unchecked((int)0xC0000022), STATUS_SHARING_VIOLATION = unchecked((int)0xC0000043);
        const int FILE_ATTRIBUTE_TAG_INFO = 9;
        const uint IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003, IO_REPARSE_TAG_SYMLINK = 0xA000000C;
        const long FILE_CREATED = 2;
        const int FULL_CONTROL = 0x1F01FF, GENERIC_ALL = 0x10000000;

        static readonly SecurityIdentifier Administrators = new SecurityIdentifier("S-1-5-32-544");
        static readonly SecurityIdentifier LocalSystem = new SecurityIdentifier("S-1-5-18");
        static readonly SecurityIdentifier TrustedInstaller = new SecurityIdentifier("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");
        static readonly SecurityIdentifier CreatorOwner = new SecurityIdentifier("S-1-3-0");
        static readonly SecurityIdentifier CreatorGroup = new SecurityIdentifier("S-1-3-1");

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
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int infoClass, byte[] buffer, uint size);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle, StringBuilder path, uint size, uint flags);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool WriteFile(SafeFileHandle handle, byte[] buffer, uint count, out uint written, IntPtr overlapped);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool FlushFileBuffers(SafeFileHandle handle);
        [DllImport("ntdll.dll")]
        static extern int NtCreateFile(out SafeFileHandle handle, uint access, ref ObjectAttributes attributes, out IoStatusBlock status,
            IntPtr allocationSize, uint fileAttributes, uint share, uint disposition, uint options, IntPtr eaBuffer, uint eaLength);
        [DllImport("ntdll.dll")]
        static extern int NtSetInformationFile(SafeFileHandle handle, out IoStatusBlock status, IntPtr info, uint length, int infoClass);
        [DllImport("ntdll.dll")]
        static extern int RtlNtStatusToDosError(int status);
        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool GetKernelObjectSecurity(SafeHandle handle, uint info, byte[] descriptor, uint length, out uint needed);
        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool SetKernelObjectSecurity(SafeHandle handle, uint info, byte[] descriptor);
        [DllImport("kernel32.dll")]
        static extern IntPtr GetCurrentProcess();
        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool LookupPrivilegeValueW(string system, string name, out long luid);
        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, byte[] newState, int previousLength, byte[] previous, out int returned);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool CloseHandle(IntPtr handle);

        // The last Win32 error, named: the code alone tells a sharing
        // violation (32) from a denied access (5) in the MSI log.
        static Win32Exception Failure(string what) {
            int code = Marshal.GetLastWin32Error();
            return new Win32Exception(code, what + ": " + new Win32Exception(code).Message + " (error " + code + ")");
        }

        static Win32Exception NtFailure(string what, int status) {
            int code = RtlNtStatusToDosError(status);
            return new Win32Exception(code, what + ": " + new Win32Exception(code).Message + " (error " + code + ")");
        }

        // Enables the named privileges the process token holds (one it lacks
        // is skipped: the open that would need it is refused and says so),
        // returning the state Restore puts back.
        static byte[] Enable(params string[] names) {
            IntPtr token;
            // TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY
            if (!OpenProcessToken(GetCurrentProcess(), 0x28, out token)) { throw Failure("cannot open the process token"); }
            try {
                byte[] state = new byte[4 + 12 * names.Length];
                int count = 0;
                foreach (string name in names) {
                    long luid;
                    if (!LookupPrivilegeValueW(null, name, out luid)) { continue; }
                    BitConverter.GetBytes(luid).CopyTo(state, 4 + 12 * count);
                    BitConverter.GetBytes(2).CopyTo(state, 12 + 12 * count);  // SE_PRIVILEGE_ENABLED
                    count++;
                }
                BitConverter.GetBytes(count).CopyTo(state, 0);
                byte[] previous = new byte[4 + 12 * names.Length];
                int returned;
                if (!AdjustTokenPrivileges(token, false, state, previous.Length, previous, out returned)) {
                    throw Failure("cannot enable " + string.Join(", ", names));
                }
                return previous;
            } finally {
                CloseHandle(token);
            }
        }

        static void Restore(byte[] previous) {
            IntPtr token;
            if (!OpenProcessToken(GetCurrentProcess(), 0x28, out token)) { return; }
            try {
                int returned;
                AdjustTokenPrivileges(token, false, previous, 0, null, out returned);
            } finally {
                CloseHandle(token);
            }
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

        static FileInformation Information(SafeFileHandle handle, string what) {
            FileInformation info;
            if (!GetFileInformationByHandle(handle, out info)) { throw Failure("cannot read " + what); }
            return info;
        }

        // Opens name RELATIVE to the directory handle root, never following
        // a link at name (FILE_OPEN_REPARSE_POINT), for synchronous I/O and
        // with backup intent (the privileges Enable turned on, if any, then
        // apply). Returns the NTSTATUS; created tells a FILE_OPEN_IF or
        // FILE_CREATE that made the object.
        static int Open(SafeFileHandle root, string name, uint access, uint share, uint disposition, uint options,
                byte[] descriptor, out SafeFileHandle handle, out bool created) {
            if (name.Length == 0 || name.IndexOf('\\') >= 0 || name.IndexOf('/') >= 0) {
                throw new ArgumentException("not a single name: " + name);
            }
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

        // The handles of root and of every directory below it down to path,
        // each opened relative to the one before.
        sealed class Chain : IDisposable {
            public readonly List<SafeFileHandle> Handles = new List<SafeFileHandle>();
            public string Refusal;
            public bool Missing, Created, LinkedLeaf;
            public SafeFileHandle Leaf { get { return Handles[Handles.Count - 1]; } }
            public void Dispose() {
                foreach (SafeFileHandle handle in Handles) { handle.Dispose(); }
            }
        }

        // Opens the chain down to path, the last directory with leafAccess
        // added, each shared as share (never for deletion, so none can be
        // renamed or replaced while the chain is open), the last created
        // with createWith when it does not exist (null: a missing one, or a
        // missing directory above it, is Missing). Shared for reading only,
        // the open also fails while another handle can write in one of them
        // (adding a file is a write), and none can be opened for that
        // meanwhile; shared for writing too, a process replacing a file in
        // one (a rename opens the directory for writing) is not refused.
        // Refusal names a link or a non-directory met on the way, or a final
        // path that is not path's own; with allowLinkedLeaf, a link at path
        // itself is LinkedLeaf instead (the leaf's handle is then the link's
        // own).
        static Chain OpenChain(string path, string root, uint leafAccess, uint share, byte[] createWith, bool allowLinkedLeaf) {
            string full = Path.GetFullPath(path).TrimEnd('\\');
            string rootFull = Path.GetFullPath(root).TrimEnd('\\');
            if (!full.StartsWith(rootFull + "\\", StringComparison.OrdinalIgnoreCase)) {
                throw new ArgumentException(full + " is not below " + rootFull);
            }
            string[] parts = full.Substring(rootFull.Length + 1).Split('\\');
            Chain chain = new Chain();
            try {
                // root itself is not the account's: followed, it may be a junction.
                SafeFileHandle rootHandle = CreateFileW(rootFull, FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES,
                    FILE_SHARE_ALL, IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero);
                if (rootHandle.IsInvalid) { throw Failure("cannot open " + rootFull); }
                chain.Handles.Add(rootHandle);
                string expected = FinalPath(rootHandle, rootFull) + full.Substring(rootFull.Length);
                string current = rootFull;
                for (int i = 0; i < parts.Length; i++) {
                    bool leaf = i == parts.Length - 1;
                    current += "\\" + parts[i];
                    bool create = leaf && createWith != null;
                    SafeFileHandle handle;
                    bool created;
                    uint access = FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | (leaf ? leafAccess : 0);
                    int status = Open(chain.Leaf, parts[i], access, share, create ? FILE_OPEN_IF : FILE_OPEN, FILE_DIRECTORY_FILE,
                        create ? createWith : null, out handle, out created);
                    // A process replacing a file there holds the directory
                    // open for writing for a moment (the running service's
                    // state files during an in-place account step): tried
                    // again for up to two seconds.
                    for (int attempt = 1; attempt < 10 && status == STATUS_SHARING_VIOLATION; attempt++) {
                        System.Threading.Thread.Sleep(200);
                        status = Open(chain.Leaf, parts[i], access, share, create ? FILE_OPEN_IF : FILE_OPEN, FILE_DIRECTORY_FILE,
                            create ? createWith : null, out handle, out created);
                    }
                    if (status == STATUS_NOT_A_DIRECTORY) {
                        chain.Refusal = current + " is not a directory";
                        return chain;
                    }
                    if (status == STATUS_OBJECT_NAME_NOT_FOUND && (leaf || createWith == null)) {
                        chain.Missing = true;
                        return chain;
                    }
                    if (status < 0) { throw NtFailure("cannot open " + current, status); }
                    chain.Handles.Add(handle);
                    chain.Created = created;
                    FileInformation info = Information(handle, current);
                    if ((info.Attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                        if (leaf && allowLinkedLeaf && !created && JunctionOrSymbolicLink(handle, current)) {
                            chain.LinkedLeaf = true;
                            return chain;
                        }
                        chain.Refusal = current + " is a junction or a symbolic link";
                        return chain;
                    }
                    if ((info.Attributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
                        chain.Refusal = current + " is not a directory";
                        return chain;
                    }
                }
                if (!string.Equals(FinalPath(chain.Leaf, full), expected, StringComparison.OrdinalIgnoreCase)) {
                    chain.Refusal = full + " sits under a junction or a symbolic link";
                }
                return chain;
            } catch {
                chain.Dispose();
                throw;
            }
        }

        static RawSecurityDescriptor Read(SafeHandle handle, uint info, string what) {
            uint needed;
            GetKernelObjectSecurity(handle, info, null, 0, out needed);
            if (needed == 0) { throw Failure("cannot read the security of " + what); }
            byte[] descriptor = new byte[needed];
            if (!GetKernelObjectSecurity(handle, info, descriptor, needed, out needed)) {
                throw Failure("cannot read the security of " + what);
            }
            return new RawSecurityDescriptor(descriptor, 0);
        }

        // Writes owner (when given) and dacl through the handle: this object
        // only, nothing propagated. A protected DACL is written with
        // SE_DACL_AUTO_INHERIT_REQ, as the Win32 ACL functions do: without it the
        // object loses SE_DACL_AUTO_INHERITED, and what is created in it
        // later gets its ACEs as explicit ones (measured). On an unprotected
        // DACL that bit would keep the object's previous inherited ACEs
        // instead of dacl's, so it is left out there.
        static void Write(SafeHandle handle, SecurityIdentifier owner, RawAcl dacl, bool protect, string what) {
            ControlFlags flags = ControlFlags.SelfRelative | ControlFlags.DiscretionaryAclPresent | ControlFlags.DiscretionaryAclAutoInherited;
            if (protect) { flags |= ControlFlags.DiscretionaryAclProtected | ControlFlags.DiscretionaryAclAutoInheritRequired; }
            RawSecurityDescriptor descriptor = new RawSecurityDescriptor(flags, owner, null, null, dacl);
            byte[] binary = new byte[descriptor.BinaryLength];
            descriptor.GetBinaryForm(binary, 0);
            uint info = DACL_SECURITY_INFORMATION | (owner != null ? OWNER_SECURITY_INFORMATION : 0);
            if (!SetKernelObjectSecurity(handle, info, binary)) { throw Failure("cannot write the security of " + what); }
        }

        static byte[] Binary(RawSecurityDescriptor descriptor) {
            byte[] binary = new byte[descriptor.BinaryLength];
            descriptor.GetBinaryForm(binary, 0);
            return binary;
        }

        static byte[] Binary(RawAcl acl) {
            if (acl == null) { return new byte[0]; }
            byte[] binary = new byte[acl.BinaryLength];
            acl.GetBinaryForm(binary, 0);
            return binary;
        }

        static CommonAce Full(SecurityIdentifier sid, bool inheritable) {
            return new CommonAce(inheritable ? AceFlags.ObjectInherit | AceFlags.ContainerInherit : AceFlags.None,
                AceQualifier.AccessAllowed, FULL_CONTROL, sid, false, null);
        }

        // The protected DACL an agent directory gets when the installer
        // creates it or takes it back: Administrators, SYSTEM and the
        // account (when known), FullControl, inherited by files and
        // subdirectories.
        static RawAcl Canonical(SecurityIdentifier account) {
            RawAcl acl = new RawAcl(GenericAcl.AclRevision, 3);
            acl.InsertAce(acl.Count, Full(Administrators, true));
            acl.InsertAce(acl.Count, Full(LocalSystem, true));
            if (account != null) { acl.InsertAce(acl.Count, Full(account, true)); }
            return acl;
        }

        static byte[] DirectoryDescriptor(SecurityIdentifier account) {
            return Binary(new RawSecurityDescriptor(ControlFlags.SelfRelative | ControlFlags.DiscretionaryAclPresent |
                ControlFlags.DiscretionaryAclProtected | ControlFlags.DiscretionaryAclAutoInherited,
                Administrators, null, null, Canonical(account)));
        }

        static bool Grants(GenericAce ace, SecurityIdentifier sid, bool inheritable) {
            CommonAce common = ace as CommonAce;
            if (common == null || common.IsCallback || common.AceQualifier != AceQualifier.AccessAllowed) { return false; }
            if (common.SecurityIdentifier != sid || (common.AceFlags & AceFlags.Inherited) != 0) { return false; }
            if ((common.AccessMask & FULL_CONTROL) != FULL_CONTROL && (common.AccessMask & GENERIC_ALL) == 0) { return false; }
            if ((common.AceFlags & AceFlags.InheritOnly) != 0) { return false; }
            AceFlags both = AceFlags.ObjectInherit | AceFlags.ContainerInherit;
            return !inheritable || (common.AceFlags & both) == both;
        }

        // Whether dacl carries sid's grant: an explicit allow ACE with
        // FullControl, inherited by files and subdirectories, not
        // inherit-only.
        static bool HasGrant(RawAcl dacl, SecurityIdentifier sid) {
            if (dacl == null) { return false; }
            foreach (GenericAce ace in dacl) {
                if (Grants(ace, sid, true)) { return true; }
            }
            return false;
        }

        // dacl's explicit ACEs: what protecting it keeps.
        static RawAcl ExplicitOnly(RawAcl dacl) {
            RawAcl acl = new RawAcl(GenericAcl.AclRevision, 4);
            if (dacl != null) {
                foreach (GenericAce ace in dacl) {
                    if ((ace.AceFlags & AceFlags.Inherited) == 0) { acl.InsertAce(acl.Count, ace); }
                }
            }
            return acl;
        }

        // dacl with sid's grant added after its explicit ACEs.
        static RawAcl WithGrant(RawAcl dacl, SecurityIdentifier sid) {
            RawAcl acl = new RawAcl(dacl.Revision, dacl.Count + 1);
            int at = 0;
            foreach (GenericAce ace in dacl) {
                acl.InsertAce(acl.Count, ace);
                if ((ace.AceFlags & AceFlags.Inherited) == 0) { at = acl.Count; }
            }
            acl.InsertAce(at, Full(sid, true));
            return acl;
        }

        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
        static extern int NetLocalGroupGetMembers(string server, string group, int level, out IntPtr buffer, int maxLength,
            out int read, out int total, IntPtr resume);
        [DllImport("netapi32.dll")]
        static extern int NetApiBufferFree(IntPtr buffer);

        static bool Trusted(SecurityIdentifier owner) {
            return owner == Administrators || owner == LocalSystem || owner == TrustedInstaller;
        }

        // Whether sid is a direct member of the Administrators group (whose
        // name is looked up from its SID: it is translated).
        static bool AdministratorsMember(SecurityIdentifier sid) {
            string name = ((NTAccount)Administrators.Translate(typeof(NTAccount))).Value;
            name = name.Substring(name.IndexOf('\\') + 1);
            IntPtr buffer;
            int read, total;
            // Level 0: an array of LOCALGROUP_MEMBERS_INFO_0, one SID pointer each.
            if (NetLocalGroupGetMembers(null, name, 0, out buffer, -1, out read, out total, IntPtr.Zero) != 0) { return false; }
            try {
                for (int i = 0; i < read; i++) {
                    if (new SecurityIdentifier(Marshal.ReadIntPtr(buffer, i * IntPtr.Size)) == sid) { return true; }
                }
                return false;
            } finally {
                NetApiBufferFree(buffer);
            }
        }

        // Why the owner of an agent directory makes the installer stop, or
        // null: SYSTEM, Administrators or one of its members (an
        // administrator who created the directory by hand), TrustedInstaller,
        // or the account (whose ownership the installer takes back).
        static string OwnerRefusal(string path, SecurityIdentifier owner, SecurityIdentifier account) {
            if (owner != null && (Trusted(owner) || owner == account || AdministratorsMember(owner))) { return null; }
            return path + " is owned by " + (owner == null ? "no one" : owner.Value) +
                ", not by SYSTEM, Administrators, TrustedInstaller or the service account: another account created it before the installer did";
        }

        // Why the .env in the directory makes the installer stop, or null:
        // the service loads it into its environment, so one OwnerRefusal
        // refuses (another account chose what it holds, and keeps the right
        // to rewrite its DACL) is not used, whatever it links to. Asked only
        // while the directory's DACL still inherits %ProgramData%'s, which
        // lets any local user create files in it: a protected one (this
        // installer's, or an earlier release's) let none but its grants do
        // so, and an administrator whose rights come through a nested group
        // (who owns what they create on a client edition) is not refused on
        // an upgrade. A .env that is a link, or has more than one name, is
        // refused there too: its owner says nothing of what it reaches. The
        // other files such an owner left are taken back by UpdateFiles.
        static string EnvRefusal(SafeFileHandle directory, RawSecurityDescriptor descriptor, string path, SecurityIdentifier account) {
            if (descriptor.DiscretionaryAcl != null && (descriptor.ControlFlags & ControlFlags.DiscretionaryAclProtected) != 0) { return null; }
            SafeFileHandle file;
            bool created;
            int status = Open(directory, ".env", READ_CONTROL | FILE_READ_ATTRIBUTES, FILE_SHARE_ALL, FILE_OPEN, 0, null, out file, out created);
            if (status == STATUS_OBJECT_NAME_NOT_FOUND) { return null; }
            if (status < 0) { throw NtFailure("cannot open " + path + "\\.env", status); }
            using (file) {
                FileInformation info = Information(file, ".env");
                if ((info.Attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) { return path + "\\.env is a junction or a symbolic link"; }
                if (info.Links != 1) { return path + "\\.env has " + info.Links + " names (a hard link)"; }
                return OwnerRefusal(path + "\\.env", Read(file, OWNER_SECURITY_INFORMATION, ".env").Owner, account);
            }
        }

        // The names in the directory handle lists (not "." and "..").
        static List<string> Names(SafeFileHandle directory, string what) {
            List<string> names = new List<string>();
            byte[] buffer = new byte[64 * 1024];
            int infoClass = FILE_FULL_DIRECTORY_RESTART_INFO;
            while (true) {
                if (!GetFileInformationByHandleEx(directory, infoClass, buffer, (uint)buffer.Length)) {
                    if (Marshal.GetLastWin32Error() == ERROR_NO_MORE_FILES) { break; }
                    throw Failure("cannot list " + what);
                }
                infoClass = FILE_FULL_DIRECTORY_INFO;
                int offset = 0;
                while (true) {
                    // FILE_FULL_DIR_INFO: NextEntryOffset at 0, FileNameLength
                    // (bytes) at 60, FileName at 68.
                    int next = BitConverter.ToInt32(buffer, offset);
                    int length = BitConverter.ToInt32(buffer, offset + 60);
                    string name = Encoding.Unicode.GetString(buffer, offset + 68, length);
                    if (name != "." && name != "..") { names.Add(name); }
                    if (next == 0) { break; }
                    offset += next;
                }
            }
            return names;
        }

        // A file access mask with its generic rights mapped as NTFS maps
        // them for a file.
        static int MapGeneric(int mask) {
            int mapped = mask & 0x0FFFFFFF;
            if ((mask & unchecked((int)0x80000000)) != 0) { mapped |= 0x120089; }  // GENERIC_READ
            if ((mask & 0x40000000) != 0) { mapped |= 0x120116; }                // GENERIC_WRITE
            if ((mask & 0x20000000) != 0) { mapped |= 0x1200A0; }                // GENERIC_EXECUTE
            if ((mask & GENERIC_ALL) != 0) { mapped |= FULL_CONTROL; }
            return mapped;
        }

        // A file's DACL as Windows would compute it under the directory's:
        // its explicit ACEs (unless explicit is false), then the directory's
        // ACEs that files inherit, marked inherited (CREATOR OWNER and
        // CREATOR GROUP replaced by owner and the file's group).
        static RawAcl Inherit(RawSecurityDescriptor file, RawAcl directory, SecurityIdentifier owner, bool explicitAces) {
            RawAcl acl = new RawAcl(GenericAcl.AclRevision, 4);
            if (explicitAces && file.DiscretionaryAcl != null) {
                foreach (GenericAce ace in file.DiscretionaryAcl) {
                    if ((ace.AceFlags & AceFlags.Inherited) == 0) { acl.InsertAce(acl.Count, ace); }
                }
            }
            foreach (GenericAce ace in directory) {
                CommonAce common = ace as CommonAce;
                if (common == null || common.IsCallback || (common.AceFlags & AceFlags.ObjectInherit) == 0) { continue; }
                SecurityIdentifier who = common.SecurityIdentifier;
                if (who == CreatorOwner) { who = owner; } else if (who == CreatorGroup) { who = file.Group; }
                if (who == null) { continue; }
                acl.InsertAce(acl.Count, new CommonAce(AceFlags.Inherited, common.AceQualifier, MapGeneric(common.AccessMask), who, false, null));
            }
            return acl;
        }

        // An ACL's ACEs by kind, flags and trustee, their (mapped) rights
        // joined: Windows stores a written ACL normalized (two ACEs of one
        // trustee merged, the inherited ones reordered: measured on
        // CREATOR OWNER mapped to an owner that also has its own ACE), so
        // what was written cannot be compared byte for byte with what is
        // read back. An ACE of another kind is kept whole.
        static Dictionary<string, int> Effect(RawAcl acl) {
            Dictionary<string, int> effect = new Dictionary<string, int>();
            if (acl == null) { return effect; }
            foreach (GenericAce ace in acl) {
                CommonAce common = ace as CommonAce;
                string key;
                int mask = 0;
                if (common == null || common.IsCallback) {
                    byte[] raw = new byte[ace.BinaryLength];
                    ace.GetBinaryForm(raw, 0);
                    key = "ace|" + Convert.ToBase64String(raw);
                } else {
                    key = (int)common.AceQualifier + "|" + (int)common.AceFlags + "|" + common.SecurityIdentifier.Value;
                    mask = MapGeneric(common.AccessMask);
                }
                int before;
                effect[key] = effect.TryGetValue(key, out before) ? before | mask : mask;
            }
            return effect;
        }

        // Unordered only for ACLs of plain allow ACEs, where order changes
        // nothing; any other ACL is compared ACE by ACE, in order.
        static bool SameEffect(RawAcl a, RawAcl b) {
            if (a == null || b == null) { return a == null && b == null; }
            if (!AllowOnly(a) || !AllowOnly(b)) { return Convert.ToBase64String(Binary(a)) == Convert.ToBase64String(Binary(b)); }
            Dictionary<string, int> left = Effect(a), right = Effect(b);
            if (left.Count != right.Count) { return false; }
            foreach (KeyValuePair<string, int> entry in left) {
                int other;
                if (!right.TryGetValue(entry.Key, out other) || other != entry.Value) { return false; }
            }
            return true;
        }

        static bool AllowOnly(RawAcl acl) {
            foreach (GenericAce ace in acl) {
                CommonAce common = ace as CommonAce;
                if (common == null || common.IsCallback || common.AceQualifier != AceQualifier.AccessAllowed) { return false; }
            }
            return true;
        }

        // Gives the files directly in the directory its inheritable ACEs,
        // each through a handle opened relative to it without following a
        // link; a link, a subdirectory or a file with more than one name is
        // left as it is, and so is a protected file unless OwnerRefusal
        // refuses its owner (an account deleted since, or another one): that
        // file is given to Administrators, with the directory's ACEs alone.
        static void UpdateFiles(SafeFileHandle directory, RawAcl dacl, string what, SecurityIdentifier account,
                FiveninesDirectoryOutcome outcome) {
            foreach (string name in Names(directory, what)) {
                SafeFileHandle file;
                bool created;
                int status = Open(directory, name, READ_CONTROL | WRITE_DAC | WRITE_OWNER | FILE_READ_ATTRIBUTES, FILE_SHARE_ALL, FILE_OPEN, 0, null,
                    out file, out created);
                if (status == STATUS_OBJECT_NAME_NOT_FOUND) { continue; }
                if (status < 0) {
                    outcome.FilesSkipped.Add(name + " (" + NtFailure("cannot open it", status).Message + ")");
                    continue;
                }
                using (file) {
                    FileInformation info = Information(file, name);
                    if ((info.Attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                        outcome.FilesSkipped.Add(name + " (a link)");
                        continue;
                    }
                    if ((info.Attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) { continue; }
                    if (info.Links != 1) {
                        outcome.FilesSkipped.Add(name + " (" + info.Links + " names: a hard link)");
                        continue;
                    }
                    RawSecurityDescriptor descriptor = Read(file, OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, name);
                    if (OwnerRefusal(name, descriptor.Owner, account) != null) {
                        Write(file, Administrators, Inherit(descriptor, dacl, Administrators, false), false, name);
                        RawSecurityDescriptor written = Read(file, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, name);
                        if (written.Owner != Administrators || (written.ControlFlags & ControlFlags.DiscretionaryAclProtected) != 0) {
                            throw new InvalidOperationException("the security written on " + name + " did not hold: " + written.GetSddlForm(AccessControlSections.All));
                        }
                        outcome.FilesTakenBack.Add(name + " (" + (descriptor.Owner == null ? "no owner" : descriptor.Owner.Value) + ")");
                        outcome.FilesUpdated++;
                        continue;
                    }
                    if ((descriptor.ControlFlags & ControlFlags.DiscretionaryAclProtected) != 0) {
                        outcome.FilesSkipped.Add(name + " (permissions of its own)");
                        continue;
                    }
                    RawAcl updated = Inherit(descriptor, dacl, descriptor.Owner, true);
                    if (SameEffect(updated, descriptor.DiscretionaryAcl)) { continue; }
                    Write(file, null, updated, false, name);
                    outcome.FilesUpdated++;
                }
            }
        }

        // Whether path, opened by name and so following links (a read: it
        // changes nothing), carries account's grant (HasGrant). A target
        // that cannot be opened has none.
        static bool TargetHasGrant(string path, SecurityIdentifier account) {
            if (account == null) { return false; }
            SafeFileHandle handle = CreateFileW(path, READ_CONTROL | FILE_READ_ATTRIBUTES, FILE_SHARE_ALL, IntPtr.Zero, OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero);
            if (handle.IsInvalid) { return false; }
            using (handle) {
                if ((Information(handle, path).Attributes & FILE_ATTRIBUTE_DIRECTORY) == 0) { return false; }
                return HasGrant(Read(handle, DACL_SECURITY_INFORMATION, path).DiscretionaryAcl, account);
            }
        }

        // Whether the reparse point the handle (opened without following
        // it) is open on is a junction or a symbolic link, not another kind
        // (FILE_ATTRIBUTE_TAG_INFO: FileAttributes, ReparseTag).
        static bool JunctionOrSymbolicLink(SafeFileHandle handle, string what) {
            byte[] buffer = new byte[8];
            if (!GetFileInformationByHandleEx(handle, FILE_ATTRIBUTE_TAG_INFO, buffer, (uint)buffer.Length)) { throw Failure("cannot read the link " + what); }
            uint tag = BitConverter.ToUInt32(buffer, 4);
            return tag == IO_REPARSE_TAG_MOUNT_POINT || tag == IO_REPARSE_TAG_SYMLINK;
        }

        // Writes back the security the directory had before Secure
        // protected it, and checks it took.
        static void PutBack(SafeFileHandle leaf, RawSecurityDescriptor before, bool ownerChanged, string path) {
            bool wasProtected = (before.ControlFlags & ControlFlags.DiscretionaryAclProtected) != 0;
            Write(leaf, ownerChanged ? before.Owner : null, before.DiscretionaryAcl, wasProtected, path);
            RawSecurityDescriptor now = Read(leaf, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, path);
            if (((now.ControlFlags & ControlFlags.DiscretionaryAclProtected) != 0) != wasProtected || now.Owner != before.Owner ||
                (now.DiscretionaryAcl == null) != (before.DiscretionaryAcl == null) || !SameEffect(now.DiscretionaryAcl, before.DiscretionaryAcl)) {
                throw new InvalidOperationException("the security of " + path + " could not be put back: " + now.GetSddlForm(AccessControlSections.All));
            }
        }

        public static FiveninesDirectoryOutcome Secure(string path, string root, string sid) { return Secure(path, root, sid, false); }

        // Creates path (Administrators the owner, the protected DACL with
        // sid's grant) or secures the existing directory: its owner, its
        // protection from %ProgramData%'s permissions and sid's grant, then
        // the files in it. Refusal names why it was left as it is. With
        // allowLinkedLeaf, path itself may be a junction or a symbolic link
        // whose target already carries sid's grant (a directory an operator
        // moved elsewhere and granted, as an earlier release's recursive
        // grant left it): it is left as it is
        // (LeftLinked), nothing written through it; any other link is
        // refused. The chain is shared for reading only: a directory
        // another process still holds open for writing after the open's
        // retries is refused rather than secured under it.
        public static FiveninesDirectoryOutcome Secure(string path, string root, string sid, bool allowLinkedLeaf) {
            SecurityIdentifier account = new SecurityIdentifier(sid);
            FiveninesDirectoryOutcome outcome = new FiveninesDirectoryOutcome();
            byte[] previous = Enable("SeRestorePrivilege", "SeTakeOwnershipPrivilege", "SeBackupPrivilege");
            try {
                using (Chain chain = OpenChain(path, root, READ_CONTROL | WRITE_DAC | WRITE_OWNER, FILE_SHARE_READ, DirectoryDescriptor(account),
                        allowLinkedLeaf)) {
                    if (chain.Refusal != null) {
                        outcome.Refusal = chain.Refusal;
                        return outcome;
                    }
                    if (chain.LinkedLeaf) {
                        if (TargetHasGrant(path, account)) {
                            outcome.LeftLinked = true;
                        } else {
                            outcome.Refusal = path + " is a junction or a symbolic link whose target does not grant the service account FullControl";
                        }
                        return outcome;
                    }
                    outcome.Created = chain.Created;
                    SafeFileHandle leaf = chain.Leaf;
                    RawSecurityDescriptor descriptor = Read(leaf, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, path);
                    outcome.Refusal = OwnerRefusal(path, descriptor.Owner, account) ?? EnvRefusal(leaf, descriptor, path, account);
                    if (outcome.Refusal != null) { return outcome; }
                    RawAcl dacl = descriptor.DiscretionaryAcl;
                    SecurityIdentifier owner = null;
                    // A DACL without SE_DACL_AUTO_INHERITED (the directory
                    // just created, or one an earlier tool wrote that way)
                    // is written again, unchanged, to set it.
                    bool autoInherit = (descriptor.ControlFlags & ControlFlags.DiscretionaryAclAutoInherited) == 0;
                    bool inheriting = dacl == null || (descriptor.ControlFlags & ControlFlags.DiscretionaryAclProtected) == 0;
                    if (descriptor.Owner == account && !Trusted(account)) {
                        owner = Administrators;
                        dacl = Canonical(account);
                        outcome.TookOwnership = true;
                    } else {
                        if (dacl == null || (descriptor.ControlFlags & ControlFlags.DiscretionaryAclProtected) == 0) {
                            dacl = ExplicitOnly(dacl);
                            outcome.Protected = true;
                        }
                        foreach (SecurityIdentifier who in new SecurityIdentifier[] { Administrators, LocalSystem, account }) {
                            if (!HasGrant(dacl, who)) {
                                dacl = WithGrant(dacl, who);
                                outcome.Granted = true;
                            }
                        }
                    }
                    RawSecurityDescriptor written = descriptor;
                    if (outcome.TookOwnership || outcome.Protected || outcome.Granted || autoInherit) {
                        Write(leaf, owner, dacl, true, path);
                        // From here on, a directory that was inheriting goes
                        // back to the security it had when anything fails, or
                        // when a .env another account created between the
                        // check above and the write (or one the check cannot
                        // read now) is refused: a later run then checks it
                        // again.
                        string late = null;
                        try {
                            written = Read(leaf, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, path);
                            if ((written.ControlFlags & ControlFlags.DiscretionaryAclProtected) == 0 ||
                                (written.ControlFlags & ControlFlags.DiscretionaryAclAutoInherited) == 0 || !HasGrant(written.DiscretionaryAcl, account) ||
                                OwnerRefusal(path, written.Owner, account) != null || (outcome.TookOwnership && written.Owner != Administrators)) {
                                throw new InvalidOperationException("the security written on " + path + " did not hold: " + written.GetSddlForm(AccessControlSections.All));
                            }
                            if (inheriting) { late = EnvRefusal(leaf, descriptor, path, account); }
                        } catch {
                            if (inheriting) { PutBack(leaf, descriptor, owner != null, path); }
                            throw;
                        }
                        if (late != null) {
                            PutBack(leaf, descriptor, owner != null, path);
                            outcome.Refusal = late;
                            return outcome;
                        }
                    }
                    // Every run, so one cut short before its files were
                    // updated is finished by the next.
                    UpdateFiles(leaf, written.DiscretionaryAcl, path, account, outcome);
                    return outcome;
                }
            } finally {
                Restore(previous);
            }
        }

        public static string Refusal(string path, string root, string sid) { return Refusal(path, root, sid, false); }

        // Why Secure would refuse path, or null; changes nothing, and a
        // missing directory is no refusal. sid is the existing account's,
        // or null when there is none yet. Shared for writing too: it runs
        // while the service may run, which replaces files in the directory.
        public static string Refusal(string path, string root, string sid, bool allowLinkedLeaf) {
            SecurityIdentifier account = string.IsNullOrEmpty(sid) ? null : new SecurityIdentifier(sid);
            byte[] previous = Enable("SeBackupPrivilege");
            try {
                using (Chain chain = OpenChain(path, root, READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE, null, allowLinkedLeaf)) {
                    if (chain.Refusal != null || chain.Missing) { return chain.Refusal; }
                    if (chain.LinkedLeaf) {
                        return TargetHasGrant(path, account) ? null :
                            path + " is a junction or a symbolic link whose target does not grant the service account FullControl";
                    }
                    RawSecurityDescriptor descriptor = Read(chain.Leaf, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, path);
                    return OwnerRefusal(path, descriptor.Owner, account) ?? EnvRefusal(chain.Leaf, descriptor, path, account);
                }
            } finally {
                Restore(previous);
            }
        }

        static int TrySetInformation(SafeFileHandle handle, int infoClass, IntPtr buffer, int length) {
            IoStatusBlock io;
            return NtSetInformationFile(handle, out io, buffer, (uint)length, infoClass);
        }

        static void SetInformation(SafeFileHandle handle, int infoClass, IntPtr buffer, int length, string what) {
            int status = TrySetInformation(handle, infoClass, buffer, length);
            if (status < 0) { throw NtFailure(what, status); }
        }

        // Renames the open file to name in directory, replacing what stands
        // there (FILE_RENAME_INFORMATION: ReplaceIfExists, RootDirectory,
        // FileNameLength, FileName, laid out for the process's pointer size).
        // A file open there without sharing deletion (a reader of the old
        // TOKEN) cannot be replaced until it is closed: the rename is tried
        // again for up to ten seconds.
        static void Rename(SafeFileHandle file, SafeFileHandle directory, string name) {
            int rootAt = IntPtr.Size, lengthAt = 2 * IntPtr.Size, nameAt = lengthAt + 4;
            int size = nameAt + name.Length * 2 + 2;
            IntPtr buffer = Marshal.AllocHGlobal(size);
            bool added = false;
            try {
                Marshal.Copy(new byte[size], 0, buffer, size);
                Marshal.WriteByte(buffer, 0, 1);
                directory.DangerousAddRef(ref added);
                Marshal.WriteIntPtr(buffer, rootAt, directory.DangerousGetHandle());
                Marshal.WriteInt32(buffer, lengthAt, name.Length * 2);
                Marshal.Copy(name.ToCharArray(), 0, new IntPtr(buffer.ToInt64() + nameAt), name.Length);
                int status = TrySetInformation(file, FILE_RENAME_INFORMATION, buffer, size);
                for (int attempt = 1; attempt < 20 && (status == STATUS_SHARING_VIOLATION || status == STATUS_ACCESS_DENIED); attempt++) {
                    System.Threading.Thread.Sleep(500);
                    status = TrySetInformation(file, FILE_RENAME_INFORMATION, buffer, size);
                }
                if (status < 0) { throw NtFailure("cannot rename the new file to " + name, status); }
            } finally {
                if (added) { directory.DangerousRelease(); }
                Marshal.FreeHGlobal(buffer);
            }
        }

        static void DeleteOnClose(SafeFileHandle file) {
            IntPtr buffer = Marshal.AllocHGlobal(4);
            try {
                Marshal.WriteInt32(buffer, 0, 1);
                SetInformation(file, FILE_DISPOSITION_INFORMATION, buffer, 4, "cannot delete the new file");
            } finally {
                Marshal.FreeHGlobal(buffer);
            }
        }

        // The TOKEN the directory path holds, as ASCII (ReadNamed).
        public static string ReadToken(string path, string root) {
            byte[] data = ReadNamed(path, root, "TOKEN", 4096, false);
            return data == null ? null : System.Text.Encoding.ASCII.GetString(data);
        }

        // What the file name of the directory path holds: a plain file with
        // one name, of 1 to most bytes (or none, with empty), opened
        // relative to the directory's checked handle without following a
        // link at it. Null when the directory or the file does not exist;
        // throws on a refusal (a link, a directory, a hard link, an empty or
        // oversized file). Changes nothing.
        public static byte[] ReadNamed(string path, string root, string name, int most, bool empty) {
            byte[] previous = Enable("SeBackupPrivilege");
            try {
                using (Chain chain = OpenChain(path, root, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, null, false)) {
                    if (chain.Refusal != null) { throw new InvalidOperationException(chain.Refusal); }
                    if (chain.Missing) { return null; }
                    SafeFileHandle file;
                    bool created;
                    int status = Open(chain.Leaf, name, FILE_READ_DATA | FILE_READ_ATTRIBUTES, FILE_SHARE_ALL, FILE_OPEN, FILE_NON_DIRECTORY_FILE, null, out file, out created);
                    if (status == STATUS_OBJECT_NAME_NOT_FOUND) { return null; }
                    if (status < 0) { throw NtFailure("cannot open " + name + " in " + path, status); }
                    using (file) {
                        FileInformation info = Information(file, name);
                        if ((info.Attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) { throw new InvalidOperationException(name + " in " + path + " is a junction or a symbolic link"); }
                        if ((info.Attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) { throw new InvalidOperationException(name + " in " + path + " is not a file"); }
                        if (info.Links != 1) { throw new InvalidOperationException(name + " in " + path + " has " + info.Links + " names (a hard link)"); }
                        if (info.SizeHigh != 0 || (info.SizeLow == 0 && !empty) || info.SizeLow > most) {
                            throw new InvalidOperationException(name + " in " + path + " is empty or larger than " + most + " bytes");
                        }
                        return Contents(file, info);
                    }
                }
            } finally {
                Restore(previous);
            }
        }

        // The bytes of the open file, whose size the caller has checked.
        static byte[] Contents(SafeFileHandle file, FileInformation info) {
            byte[] data = new byte[info.SizeLow];
            int read = 0;
            using (System.IO.FileStream stream = new System.IO.FileStream(file, System.IO.FileAccess.Read)) {
                while (read < data.Length) {
                    int n = stream.Read(data, read, data.Length - read);
                    if (n <= 0) { break; }
                    read += n;
                }
            }
            Array.Resize(ref data, read);
            return data;
        }

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool LookupAccountSidW(string system, byte[] sid, StringBuilder name, ref uint nameSize, StringBuilder domain, ref uint domainSize, out int use);

        // Whether sid is a user's, or nobody's any more (SidTypeUser,
        // SidTypeDeletedAccount, ERROR_NONE_MAPPED). One that cannot be
        // looked up now, such as a domain group while the domain does not
        // answer, counts as nobody's.
        static bool UserOrDeleted(SecurityIdentifier sid) {
            byte[] bytes = new byte[sid.BinaryLength];
            sid.GetBinaryForm(bytes, 0);
            StringBuilder name = new StringBuilder(1024), domain = new StringBuilder(1024);
            uint nameSize = 1024, domainSize = 1024;
            int use;
            if (LookupAccountSidW(null, bytes, name, ref nameSize, domain, ref domainSize, out use)) { return use == 1 || use == 6; }
            return Marshal.GetLastWin32Error() == 1332;
        }

        // What the file name of the directory path holds when it is as
        // WriteNamed wrote it for another account than sid (the account an
        // uninstall deleted, or the one the service ran as before): one
        // name, of at most most bytes, its protected DACL granting
        // Administrators, SYSTEM and that one account FullControl and
        // nothing else (an account, not a group: sid may be in one, and
        // read the file already). sid cannot read it, and UpdateFiles leaves it, its
        // owner being Administrators: the caller writes it again for sid.
        // Null for any other file; unnamed then says that its permissions
        // are its own and give sid nothing, which is the administrator's
        // choice. The rights and the bytes come from one handle, which
        // follows no link. Changes nothing.
        public static byte[] ReadOfAnotherAccount(string path, string root, string sid, string name, int most, out bool unnamed) {
            unnamed = false;
            SecurityIdentifier account = new SecurityIdentifier(sid);
            byte[] previous = Enable("SeBackupPrivilege");
            try {
                using (Chain chain = OpenChain(path, root, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, null, false)) {
                    if (chain.Refusal != null) { throw new InvalidOperationException(chain.Refusal); }
                    if (chain.Missing) { return null; }
                    SafeFileHandle file;
                    bool created;
                    int status = Open(chain.Leaf, name, FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL, FILE_SHARE_ALL, FILE_OPEN, 0, null, out file, out created);
                    if (status == STATUS_OBJECT_NAME_NOT_FOUND) { return null; }
                    if (status < 0) { throw NtFailure("cannot open " + name + " in " + path, status); }
                    using (file) {
                        FileInformation info = Information(file, name);
                        if ((info.Attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0 || info.Links != 1) { return null; }
                        RawSecurityDescriptor descriptor = Read(file, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, name);
                        RawAcl dacl = descriptor.DiscretionaryAcl;
                        if (dacl == null || (descriptor.ControlFlags & ControlFlags.DiscretionaryAclProtected) == 0) { return null; }
                        bool ours = AllowOnly(dacl);
                        bool administrators = false, system = false;
                        SecurityIdentifier other = null;
                        foreach (GenericAce ace in dacl) {
                            CommonAce common = ace as CommonAce;
                            if (common == null) { continue; }
                            SecurityIdentifier who = common.SecurityIdentifier;
                            if (who == account) { return null; }
                            if ((common.AccessMask & FULL_CONTROL) != FULL_CONTROL || (common.AceFlags & AceFlags.InheritOnly) != 0) { ours = false; }
                            if (who == Administrators) { administrators = true; }
                            else if (who == LocalSystem) { system = true; }
                            else if (other == null) { other = who; }
                            else if (other != who) { ours = false; }
                        }
                        if (!ours || !administrators || !system || other == null || !UserOrDeleted(other) || OwnerRefusal(name, descriptor.Owner, account) != null ||
                            info.SizeHigh != 0 || info.SizeLow > most) {
                            unnamed = true;
                            return null;
                        }
                        return Contents(file, info);
                    }
                }
            } finally {
                Restore(previous);
            }
        }

        // Writes token as the file TOKEN of the directory path (WriteNamed),
        // UTF-8, no BOM, no newline: what the agent reads.
        public static void WriteToken(string path, string root, string sid, string token) {
            WriteNamed(path, root, sid, "TOKEN", new UTF8Encoding(false).GetBytes(token));
        }

        // Writes data as the file name of the directory path: a new file
        // of a random name, created relative to the directory's checked
        // handle with its protected DACL (sid, Administrators and SYSTEM,
        // FullControl) in the call, written, then renamed over name relative
        // to that same handle, which replaces whatever stood there without
        // writing through it. Throws on a refusal.
        public static void WriteNamed(string path, string root, string sid, string name, byte[] data) {
            SecurityIdentifier account = new SecurityIdentifier(sid);
            byte[] previous = Enable("SeRestorePrivilege", "SeBackupPrivilege");
            try {
                // Shared for writing too: the rename below opens the
                // directory for writing, which a handle shared for reading
                // only would refuse.
                using (Chain chain = OpenChain(path, root, FILE_ADD_FILE, FILE_SHARE_READ | FILE_SHARE_WRITE, null, false)) {
                    if (chain.Refusal != null) { throw new InvalidOperationException(chain.Refusal + ", so the installer will not write " + name + " in it"); }
                    if (chain.Missing) { throw new DirectoryNotFoundException(path + " does not exist"); }
                    RawAcl acl = new RawAcl(GenericAcl.AclRevision, 3);
                    acl.InsertAce(acl.Count, Full(account, false));
                    acl.InsertAce(acl.Count, Full(Administrators, false));
                    acl.InsertAce(acl.Count, Full(LocalSystem, false));
                    byte[] descriptor = Binary(new RawSecurityDescriptor(ControlFlags.SelfRelative | ControlFlags.DiscretionaryAclPresent |
                        ControlFlags.DiscretionaryAclProtected | ControlFlags.DiscretionaryAclAutoInherited, Administrators, null, null, acl));
                    string temporary = "." + name + ".fivenines-tmp." + Guid.NewGuid().ToString("N").Substring(0, 8);
                    SafeFileHandle file;
                    bool created;
                    int status = Open(chain.Leaf, temporary, GENERIC_WRITE | DELETE | READ_CONTROL | FILE_READ_ATTRIBUTES, 0, FILE_CREATE,
                        FILE_NON_DIRECTORY_FILE, descriptor, out file, out created);
                    if (status < 0) { throw NtFailure("cannot create " + temporary + " in " + path, status); }
                    using (file) {
                        bool renamed = false;
                        try {
                            uint written;
                            if (!WriteFile(file, data, (uint)data.Length, out written, IntPtr.Zero) || written != data.Length) {
                                throw Failure("cannot write " + temporary);
                            }
                            if (!FlushFileBuffers(file)) { throw Failure("cannot flush " + temporary); }
                            Rename(file, chain.Leaf, name);
                            renamed = true;
                            FileInformation mine = Information(file, name);
                            SafeFileHandle check;
                            status = Open(chain.Leaf, name, FILE_READ_ATTRIBUTES, FILE_SHARE_ALL, FILE_OPEN, 0, null, out check, out created);
                            if (status < 0) { throw NtFailure("cannot open " + name + " again", status); }
                            using (check) {
                                FileInformation there = Information(check, name);
                                if (there.VolumeSerial != mine.VolumeSerial || there.IndexHigh != mine.IndexHigh || there.IndexLow != mine.IndexLow ||
                                    there.Links != 1 || (there.Attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                                    throw new InvalidOperationException(name + " in " + path + " is not the file just written");
                                }
                            }
                        } catch {
                            if (!renamed) {
                                try { DeleteOnClose(file); } catch (Win32Exception) { }
                            }
                            throw;
                        }
                    }
                }
            } finally {
                Restore(previous);
            }
        }
    }
"@
}

# The message refusing an agent directory for the reason
# FiveninesAgentDirectory gave.
function Format-AgentDirectoryRefusal {
    param([string]$Reason)

    return ("{0}, so the installer will not use it. Remove it and run the installer again (the installer creates its directories itself)." -f $Reason)
}

# Creates or secures one of the agent's directories for the account, through
# handles (see the comment above Initialize-AgentDirectoryType), and returns
# what it did (a FiveninesDirectoryOutcome); an upgrade or a re-run finding
# the directory as the installer left it changes nothing.
function Grant-AgentDirectory {
    param([string]$Path, [string]$Sid, [string]$Root, [switch]$AllowLinked)

    try {
        Initialize-AgentDirectoryType
        $outcome = [FiveninesAgentDirectory]::Secure($Path, $Root, $Sid, [bool]$AllowLinked)
    } catch {
        throw ("Could not grant the service account access to {0}: {1}" -f $Path, $_.Exception.GetBaseException().Message)
    }
    if ($outcome.Refusal) { throw (Format-AgentDirectoryRefusal $outcome.Refusal) }
    return $outcome
}

# Writes TOKEN in the config directory through its handle (see
# FiveninesAgentDirectory.WriteToken).
function Write-AgentToken {
    param([string]$Directory, [string]$Sid, [string]$Root, [string]$Token)

    try {
        Initialize-AgentDirectoryType
        [FiveninesAgentDirectory]::WriteToken($Directory, $Root, $Sid, $Token)
    } catch {
        throw ("Could not write TOKEN in {0}: {1}" -f $Directory, $_.Exception.GetBaseException().Message)
    }
}

# The .env an install without SERVER finds. One the installer wrote for an
# account the service no longer runs as (fivenines_uninstall.ps1 leaves the
# file and deletes its account; msiexec /x leaves both) is written again for
# this one, with the same bytes. The agent ends at each start on a .env it
# may not read, so the install fails when that one cannot be written, as it
# does for TOKEN. One an administrator gave permissions of its own is left as
# it is, and said when they do not name the account; that, and a .env this
# step cannot read, never fail the install.
function Update-KeptEnv {
    param([string]$Directory, [string]$Root, [string]$Sid, [string]$AccountName)

    try {
        $unnamed = $false
        $data = [FiveninesAgentDirectory]::ReadOfAnotherAccount($Directory, $Root, $Sid, ".env", 65536, [ref]$unnamed)
    } catch {
        Write-Host ("Warning: the .env in {0} could not be checked: {1}" -f $Directory, $_.Exception.GetBaseException().Message)
        return
    }
    if ($null -ne $data) {
        try {
            [FiveninesAgentDirectory]::WriteNamed($Directory, $Root, $Sid, ".env", $data)
        } catch {
            throw ("The .env in {0} can be read by another account only, and could not be written again for '{1}': {2}. Close what holds it open, or remove it, and install again." -f
                $Directory, $AccountName, $_.Exception.GetBaseException().Message)
        }
    }
    try {
        if ($null -ne $data) {
            Write-Host ("Kept the .env in {0}, written again for '{1}': only the account before it could read it." -f $Directory, $AccountName)
        } elseif ($unnamed) {
            Write-Host ("Warning: the .env in {0} has permissions of its own, which do not name '{1}'. The agent does not start when it cannot read that file." -f $Directory, $AccountName)
        }
        $kept = [FiveninesAgentDirectory]::ReadNamed($Directory, $Root, ".env", 65536, $true)
        # More than a byte order mark is missing: the line that sets API_URL.
        if ($null -ne $kept -and (Get-OtherSettings $kept).Length -lt $kept.Length - 3) {
            Write-Host ("SERVER was not given, and the .env in {0} sets API_URL: the agent reports to the server it names." -f $Directory)
        }
    } catch {
        Write-Host ("Warning: the .env in {0} could not be checked: {1}" -f $Directory, $_.Exception.GetBaseException().Message)
    }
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
# A refusal of the account itself is one a password the operator supplies
# lifts (-PlanOnly's needs_password, which the Windows updater reads: no
# unattended run has that password); a directory refusal, below, is not.
$needsPassword = $plan.Action -eq "Refuse"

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

# A directory the account step would refuse is refused before anything
# changes: here by -PlanOnly, so the bootstraps stop before msiexec, and in
# the account step before the account is created or its password rotated.
# A check that cannot be compiled (Add-Type blocked) refuses nothing here;
# securing the directory fails on it instead. A directory the check cannot
# read is refused: securing it would most likely fail the same way, after
# the earlier release was removed.
$sidValue = if ($existingSid) { $existingSid.Value } else { $null }
$directoryCheck = $true
try {
    Initialize-AgentDirectoryType
} catch {
    Write-Host ("Could not compile the directory check ({0}); the installer checks the directories again." -f $_.Exception.GetBaseException().Message)
    $directoryCheck = $false
}
if ($plan.Action -ne "Refuse" -and $directoryCheck) {
    foreach ($d in $agentDirectories) {
        try {
            $refusal = [FiveninesAgentDirectory]::Refusal($d, $programData, $sidValue, ($d -eq $logsDirectory))
            $message = if ($refusal) { Format-AgentDirectoryRefusal $refusal } else { $null }
        } catch {
            $message = ("The installer could not check {0}: {1}. Make it readable by SYSTEM, or remove it, and run the installer again." -f
                $d, $_.Exception.GetBaseException().Message)
        }
        if ($message) {
            $plan = @{ Action = "Refuse"; Description = $null; Message = $message }
            break
        }
    }
}

if ($PlanOnly) {
    Write-Output ("FIVENINES_PLAN " + (ConvertTo-Json -Compress @{
        action = $plan.Action; message = $plan.Message; sid = $sidValue; checked = $checked
        needs_password = $needsPassword }))
    exit 0
}

# No TOKEN given: the config directory must already hold one, read through
# its handle (FiveninesAgentDirectory.ReadToken), before the account is
# created or its password rotated. It is written again at the end, as a
# given TOKEN is, so the account the service runs as can read it.
if ($keepToken) {
    try {
        Initialize-AgentDirectoryType
        $keptToken = [FiveninesAgentDirectory]::ReadToken($configDirectory, $programData)
    } catch {
        throw ("TOKEN is empty and the TOKEN in {0} cannot be checked: {1}" -f $configDirectory, $_.Exception.GetBaseException().Message)
    }
    if ($null -eq $keptToken) {
        throw "TOKEN is empty: pass the agent token to msiexec as TOKEN=<value>."
    }
    $keptToken = $keptToken.Trim()
    if ($keptToken -cnotmatch '^[A-Za-z0-9._-]{1,256}\z') {
        throw ("TOKEN is empty and the TOKEN in {0} is not a token: pass the agent token to msiexec as TOKEN=<value>." -f $configDirectory)
    }
}

# A server of your own: the .env there is, whose other lines are kept, read
# through the same handles before anything changes.
if ($serverUrl) {
    try {
        Initialize-AgentDirectoryType
        $otherSettings = Get-OtherSettings ([FiveninesAgentDirectory]::ReadNamed($configDirectory, $programData, ".env", 65536, $true))
    } catch {
        throw ("The .env in {0} cannot be read: {1}" -f $configDirectory, $_.Exception.GetBaseException().Message)
    }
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

# Create or secure the config and log directories for the account, through
# handles (see the comment above Initialize-AgentDirectoryType): the MSI
# creates neither, since the account it grants does not exist before this
# step. Parent first, so the log directory is created inside a config
# directory already secured.
foreach ($d in $agentDirectories) {
    $outcome = Grant-AgentDirectory -Path $d -Sid $sid -Root $programData -AllowLinked:($d -eq $logsDirectory)
    if ($outcome.LeftLinked) {
        Write-Host ("{0} is a link whose target already grants '{1}' FullControl; left as it is." -f $d, $bareName)
    } elseif ($outcome.Created) {
        Write-Host ("Created {0} for '{1}'." -f $d, $bareName)
    } else {
        if ($outcome.TookOwnership) { Write-Host ("Took ownership of {0} back from '{1}'." -f $d, $bareName) }
        if ($outcome.Protected) { Write-Host ("Stopped {0} from inheriting the permissions of {1}." -f $d, $programData) }
        if ($outcome.Granted) { Write-Host ("Granted FullControl on {0} to '{1}'." -f $d, $bareName) }
        if (-not ($outcome.TookOwnership -or $outcome.Protected -or $outcome.Granted)) {
            Write-Host ("{0} is already set up for '{1}'." -f $d, $bareName)
        }
    }
    if ($outcome.FilesUpdated) { Write-Host ("Updated the permissions of {0} file(s) in {1}." -f $outcome.FilesUpdated, $d) }
    foreach ($taken in $outcome.FilesTakenBack) {
        Write-Host ("Took ownership of {0} in {1} back from another account: {2}" -f ($taken -replace ' \(.*$', ''), $d, $taken)
    }
    foreach ($skipped in $outcome.FilesSkipped) {
        Write-Host ("Left the permissions of {0} in {1} as they are: {2}" -f ($skipped -replace ' \(.*$', ''), $d, $skipped)
    }
}

# Switch the service from the LocalSystem placeholder (set by InstallServices)
# to the dedicated account, named as its SID translates back:
# <ComputerName>\name on a member server, <DOMAIN>\name on a domain
# controller, whose account domain is the domain rather than the DC's own name
# (the MSI's default SERVICEACCOUNT spells the latter).
$qualified = $accountSid.Translate([System.Security.Principal.NTAccount]).Value
try {
    Set-ServiceAccount -Service "fivenines-agent" -Account $qualified -Password $Password
} catch {
    throw ("Could not set service 'fivenines-agent' to run as '{0}': {1}" -f $qualified, $_.Exception.GetBaseException().Message)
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
    throw ("Service 'fivenines-agent' runs as '{0}' after it was set, not as '{1}' ({2})." -f $objectName, $qualified, $sid)
}
Write-Host ("Configured service 'fivenines-agent' to run as '{0}'." -f $qualified)

# The server of your own: for the updater first, then in the agent's .env,
# whose first line it is, where no quote left open further down hides it.
if ($serverUrl) {
    $machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    try {
        $agentKey = $machine.CreateSubKey("SOFTWARE\Five-Nines.io\fivenines-agent")
        try {
            $agentKey.SetValue("Server", $serverUrl, [Microsoft.Win32.RegistryValueKind]::String)
        } finally {
            $agentKey.Dispose()
        }
    } finally {
        $machine.Dispose()
    }
    try {
        [FiveninesAgentDirectory]::WriteNamed($configDirectory, $programData, $sid, ".env",
            [System.Text.Encoding]::GetEncoding(28591).GetBytes("API_URL=$serverUrl`n$otherSettings"))
    } catch {
        throw ("Could not write .env in {0}: {1}" -f $configDirectory, $_.Exception.GetBaseException().Message)
    }
    Write-Host ("The agent reports to {0}, and its updates come from there." -f $serverUrl)
} else {
    Update-KeptEnv -Directory $configDirectory -Root $programData -Sid $sid -AccountName $bareName
}

# TOKEN last, once the service runs as the account: a step that fails
# before leaves the TOKEN it found.
if ($keepToken) {
    # Written again so the service's account can read it; a TOKEN that
    # cannot be replaced (a read-only file) is kept as it was, which the
    # same account still reads: the install never fails here.
    try {
        Write-AgentToken -Directory $configDirectory -Sid $sid -Root $programData -Token $keptToken
        Write-Host ("Kept the TOKEN in {0}, written again for '{1}'." -f $configDirectory, $bareName)
    } catch {
        Write-Host ("Warning: kept the TOKEN in {0} as it was (it could not be written again for '{1}': {2})." -f $configDirectory, $bareName, $_.Exception.GetBaseException().Message)
    }
} elseif ($PSBoundParameters.ContainsKey("Token")) {
    Write-AgentToken -Directory $configDirectory -Sid $sid -Root $programData -Token $Token
    Write-Host ("Wrote TOKEN in {0} for '{1}'." -f $configDirectory, $bareName)
}
