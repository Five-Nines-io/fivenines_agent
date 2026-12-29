# Fivenines Monitoring Agent - Windows installer bootstrap
#
# Downloads the latest MSI and installs the agent under a dedicated low-priv
# local service account. Parallels fivenines_setup.sh for Linux.
#
# Usage:
#   .\fivenines_setup.ps1 -Token <enrollment-token>
#
# One-liner (run as Administrator):
#   iwr https://releases.fivenines.io/latest/fivenines_setup.ps1 -OutFile setup.ps1
#   .\setup.ps1 -Token <enrollment-token>
#
# For a Fivenines server of your own, from that server:
#   iwr -UseBasicParsing https://<server>/agent/latest/fivenines_setup.ps1 -OutFile setup.ps1
#   .\setup.ps1 -Token <enrollment-token> -Server <server>
#
# What this script does (each step is idempotent enough to re-run on failure):
#   1. Verifies it's running elevated.
#   2. Downloads fivenines-agent-windows-amd64.msi from the configured URL
#      (defaults to https://releases.fivenines.io/latest/...).
#   3. Strips Mark-of-the-Web so SmartScreen does not block the silent install.
#   4. Runs msiexec with the token and a verbose log file. The MSI itself handles
#      service-account creation, password generation, group membership, the
#      SeServiceLogonRight grant, WMI Storage namespace delegation, and
#      writing TOKEN under a restrictive ACL.
#   5. Starts the service, once it runs as its own account, and reports its
#      status.
#
# Domain controllers: a DC has no local accounts, so the MSI creates the
# service account in the DOMAIN, where every DC sees it. The first DC creates
# it with a random password only that DC knows. To run the agent on several
# DCs as one account, set its password in Active Directory and pass it on
# each of them, the first one included (the MSI then never rotates it):
#   .\fivenines_setup.ps1 -Token <token> -ServiceAccountPassword (Read-Host -AsSecureString "fivenines-agent password")

#Requires -RunAsAdministrator

[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [string]$Token,

    [string]$MsiUrl = "https://releases.fivenines.io/latest/fivenines-agent-windows-amd64.msi",

    # Both default to a new private directory under %SystemRoot%\Temp
    # (New-PrivateWorkDirectory below). A path given here is used as is: pick
    # a directory only administrators can write to.
    [string]$MsiPath = "",

    [string]$LogFile = "",

    # The service account's password, when the account already exists and
    # is not one the MSI may rotate (see the domain controller note above).
    [System.Security.SecureString]$ServiceAccountPassword,

    # Turns the Windows updater off on this host (the local veto: AutoUpdate=0
    # under HKLM\SOFTWARE\Five-Nines.io\fivenines-agent, which the MSI's
    # AUTOUPDATE=0 writes too); fivenines_updater.ps1 -Enable turns it on
    # again.
    [switch]$NoAutoUpdate,

    # Installs the Windows Update helper (UPDATEHELPER=1): a scheduled task
    # that runs as SYSTEM hourly and lists the updates pending on this host
    # for the agent, which cannot search Windows Update itself. Off unless
    # asked; -NoUpdateHelper removes it (UPDATEHELPER=0). Neither keeps the
    # choice an earlier install recorded.
    [switch]$UpdateHelper,
    [switch]$NoUpdateHelper,

    # A Fivenines server of your own, HOST[:PORT]: the agent reports to it,
    # and the MSI and every later update come from it alone, checked
    # against the release key as ever. An authority of your own goes in the
    # machine's trusted root certificates first.
    [string]$Server = ""
)

# A block has its own: what this script was given.
$givenParameters = $PSBoundParameters

# The rest is one block, which PowerShell reads whole before it runs any of it:
# a file cut short runs nothing. Its last line closes it.
. {
$ErrorActionPreference = "Stop"

if ($UpdateHelper -and $NoUpdateHelper) {
    Write-Error "-UpdateHelper and -NoUpdateHelper cannot be given together." -ErrorAction Continue
    exit 1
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

$WorkDir = New-PrivateWorkDirectory "fivenines-setup"
# Every run removes the work directories earlier runs left once they are an
# hour old, so a run that keeps failing does not leave one MSI copy per run.
Remove-EarlierWorkDirectories -Keep $WorkDir
if (-not $MsiPath) { $MsiPath = Join-Path $WorkDir "fivenines-agent-windows-amd64.msi" }
if (-not $LogFile) { $LogFile = Join-Path $WorkDir "fivenines-setup.log" }

# A relative -MsiPath, resolved once against PowerShell's current location:
# the ProductCode read (COM) resolves one against the process's working
# directory instead, usually System32, where it found no MSI (or another
# one), so the password went unapplied.
$MsiPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($MsiPath)

# The 64-bit Windows PowerShell 5.1, reached from a 32-bit process too, whose
# System32 is SysWOW64. Kept identical in fivenines_setup.ps1 and
# fivenines_uninstall.ps1.
function Get-WindowsPowerShell {
    $system = if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { "Sysnative" } else { "System32" }
    return "$env:SystemRoot\$system\WindowsPowerShell\v1.0\powershell.exe"
}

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

# msiexec /a fails with 1603 (Error 1805: "The folder
# ...\AppData\Roaming\Microsoft\ does not exist") when the running account's
# roaming application data has no Microsoft folder: SYSTEM's own profile on
# a fresh Windows where Windows Update never ran (#484). Creates that one
# folder when it is missing, only inside the running account's own profile
# (the known folders of this process's token, which Windows Installer
# resolves the same way; a 32-bit PowerShell on a 64-bit Windows reaches
# SYSTEM's through Sysnative, or the redirector would create SysWOW64's).
# Never anything else: a roaming folder redirected out of the profile,
# reached through a link, or missing itself, is left as it is. Returns $null
# when there was nothing to do, else @{ Warning; Message } for the caller to
# log; a folder it could not create is named there, and msiexec then fails
# as it did before.
# The parameters are there for the tests. Identical in the bootstraps and
# the updater.
function Initialize-MsiexecAppData {
    param(
        [string]$AppData = [Environment]::GetFolderPath([Environment+SpecialFolder]::ApplicationData, [Environment+SpecialFolderOption]::DoNotVerify),
        [string]$UserProfile = [Environment]::GetFolderPath([Environment+SpecialFolder]::UserProfile, [Environment+SpecialFolderOption]::DoNotVerify),
        [string]$SystemRoot = $env:SystemRoot,
        [bool]$Wow64 = ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess)
    )

    $why = "msiexec /a may fail with 1603 (Error 1805)"
    if (-not $AppData -or -not $UserProfile) {
        return @{ Warning = $true; Message = ("this account's application data folder is not known; {0}" -f $why) }
    }
    try {
        $AppData = [System.IO.Path]::GetFullPath($AppData).TrimEnd('\')
        $UserProfile = [System.IO.Path]::GetFullPath($UserProfile).TrimEnd('\')
    } catch {
        return @{ Warning = $true; Message = ("this account's application data folder ({0}) is not a path; {1}" -f $AppData, $why) }
    }
    if (-not $AppData.StartsWith($UserProfile + '\', [StringComparison]::OrdinalIgnoreCase)) {
        # Redirected (a network share): not this account's profile to change.
        return $null
    }
    # Strings only from here on: Join-Path and Split-Path resolve the drive, and
    # throw for one this session does not have.
    $folder = [System.IO.Path]::Combine($AppData, "Microsoft")
    $reach = $folder
    if ($Wow64 -and $SystemRoot) {
        $system32 = $SystemRoot.TrimEnd('\') + '\System32\'
        if ($folder.StartsWith($system32, [StringComparison]::OrdinalIgnoreCase)) {
            $reach = $SystemRoot.TrimEnd('\') + '\Sysnative\' + $folder.Substring($system32.Length)
        }
    }
    if (Test-Path -LiteralPath $reach) { return $null }
    $parent = [System.IO.Path]::GetDirectoryName($reach)
    if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
        return @{ Warning = $true; Message = ("{0} does not exist, so {1} was not created; {2}" -f $AppData, $folder, $why) }
    }
    # Nor through a link between the profile and the folder (a junction at
    # AppData\Roaming would take the folder out of the profile).
    $dir = $parent
    foreach ($level in $folder.Substring($UserProfile.Length + 1).Split('\') | Select-Object -Skip 1) {
        try { $attributes = [System.IO.File]::GetAttributes($dir) } catch { $attributes = [System.IO.FileAttributes]::ReparsePoint }
        if ($attributes -band [System.IO.FileAttributes]::ReparsePoint) {
            return @{ Warning = $true; Message = ("{0} is a link or cannot be read, so {1} was not created; {2}" -f $dir, $folder, $why) }
        }
        $dir = [System.IO.Path]::GetDirectoryName($dir)
    }
    try {
        [void][System.IO.Directory]::CreateDirectory($reach)
    } catch {
        return @{ Warning = $true; Message = ("could not create {0} ({1}); {2}" -f $folder, $_.Exception.Message, $why) }
    }
    return @{ Warning = $false; Message = ("created {0}, which msiexec /a needs" -f $folder) }
}

if (-not (Test-IsAdmin)) {
    Write-Error "This script must be run from an elevated PowerShell session (Run as administrator)."
    exit 1
}

# SERVICEACCOUNTPASSWORD as msiexec takes it. An MSI given it embeds the value in
# the custom action's command line between double quotes, so a '"' in it, or
# a trailing '\' (which escapes the closing quote), would split the command
# line, and powershell.exe -File reads a value starting with '-' as a
# parameter name: refused here rather than failing the install with 1603.
function ConvertTo-MsiPasswordArgument {
    param([Parameter(Mandatory=$true)][System.Security.SecureString]$Password)

    $plain = (New-Object System.Management.Automation.PSCredential("x", $Password)).GetNetworkCredential().Password
    if ([string]::IsNullOrEmpty($plain)) {
        throw "-ServiceAccountPassword is empty."
    }
    # PowerShell takes an en, em or horizontal-bar dash (U+2013..U+2015) for
    # '-' too.
    if ($plain.Contains('"') -or $plain.EndsWith('\') -or ($plain[0] -in @([char]'-', [char]0x2013, [char]0x2014, [char]0x2015))) {
        throw "-ServiceAccountPassword cannot contain a double quote, end with a backslash or start with a dash (an MSI from before SECRETSFILE passes it on a quoted powershell.exe -File command line, which reads a leading dash as a parameter name). Set a password without them on the account first."
    }
    return "SERVICEACCOUNTPASSWORD=`"$plain`""
}

# How msiexec learns the token and the account's password: from a file only
# SYSTEM and Administrators can read, which SECRETSFILE names (the token on its
# first line, the password after it), so that neither is on a command line. Its
# access control list is set in the call that creates it. An MSI from before
# SECRETSFILE takes both as properties. One that is not given is not handed
# over: an empty first line, or no property.
function Get-SecretArguments {
    param([string]$MsiPath, [string]$Path, [string]$Token, [System.Security.SecureString]$Password)

    if ((Get-MsiProperty -MsiPath $MsiPath -Name "SECRETSPROPERTY") -cne "SECRETSFILE") {
        if ($Token) { "TOKEN=$Token" }
        if ($Password) { ConvertTo-MsiPasswordArgument $Password }
        return
    }
    if (-not $Token -and -not $Password) { return }
    $plain = if ($Password) { (New-Object System.Management.Automation.PSCredential("x", $Password)).GetNetworkCredential().Password } else { "" }
    $security = New-Object System.Security.AccessControl.FileSecurity
    $security.SetSecurityDescriptorSddlForm("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)")
    $new = [System.IO.FileMode]::CreateNew
    $write = [System.Security.AccessControl.FileSystemRights]::Write
    $alone = [System.IO.FileShare]::None
    $none = [System.IO.FileOptions]::None
    $stream = if ($PSVersionTable.PSEdition -eq "Core") {
        [System.IO.FileSystemAclExtensions]::Create((New-Object System.IO.FileInfo($Path)), $new, $write, $alone, 4096, $none, $security)
    } else {
        New-Object System.IO.FileStream($Path, $new, $write, $alone, 4096, $none, $security)
    }
    try {
        $data = (New-Object System.Text.UTF8Encoding($false)).GetBytes("$Token`n$plain")
        $stream.Write($data, 0, $data.Length)
    } finally {
        $stream.Dispose()
    }
    "SECRETSFILE=`"$Path`""
}

# The file Get-SecretArguments wrote goes once msiexec has ended. Another
# program (an antivirus) can hold it open for a moment: tried for some
# seconds, then said, never left without a word.
function Remove-SecretsFile {
    param([string]$Path)

    for ($attempt = 1; $attempt -le 10; $attempt++) {
        if ($attempt -gt 1) { Start-Sleep -Milliseconds 500 }
        # Nothing here ends the script: what follows may have to start the
        # agent again.
        try {
            Remove-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
            if (-not (Test-Path -LiteralPath $Path -ErrorAction Stop)) { return }
        } catch {
            continue
        }
    }
    Write-Warning -WarningAction Continue ("{0}, which only SYSTEM and administrators can read, still holds what msiexec was handed (the token, the account's password): another program has it open. Delete it once that program is done." -f $Path)
}


# Whether the service is registered to log on as an account other than
# LocalSystem, LocalService or NetworkService (its ObjectName, resolved by
# Resolve-ServiceAccountSid's rule): none of the three is the agent's own
# account. A failed upgrade can leave a service an earlier release's rollback
# recreated before its account step ran, i.e. as LocalSystem, and a
# same-version run never reaches the account step: such a service is never
# started by this script (Confirm-AgentServiceAccount,
# Restore-AgentServiceAfterFailure). Unreadable or unresolvable reads as no.
function Test-ServiceRunsAsAgentAccount {
    try {
        $objectName = [string](Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\fivenines-agent" -Name ObjectName -ErrorAction Stop).ObjectName
        if (-not $objectName) { return $false }
        return (Resolve-ServiceAccountSid $objectName).Value -notin @("S-1-5-18", "S-1-5-19", "S-1-5-20")
    } catch {
        return $false
    }
}

# Makes the fivenines-agent service demand-start (manual), so that no boot
# starts it. For a service not registered to run as its own account
# (Test-ServiceRunsAsAgentAccount): an earlier release's own ServiceInstall
# registers it automatic and LocalSystem, and a failed upgrade from such a
# release can leave that registration behind. Returns whether sc.exe did it.
function Set-AgentServiceDemandStart {
    & sc.exe config fivenines-agent start= demand | Out-Null
    return ($LASTEXITCODE -eq 0)
}

# Before any start of the service this script makes (the final start, the
# restart after an in-place password step): a service that is not registered
# to run as its own account is made demand-start and never started, and this
# throws with what to do. A run over the version already installed is a
# maintenance pass that never reaches the MSI's account step, so it finds the
# service as an earlier install left it.
function Confirm-AgentServiceAccount {
    if (Test-ServiceRunsAsAgentAccount) { return }
    $done = if (Set-AgentServiceDemandStart) {
        "It was set to manual start, so that no boot starts it either, and this script did not start it."
    } else {
        "This script did not start it, and setting it to manual start failed: run 'sc.exe config fivenines-agent start= demand' so that no boot starts it."
    }
    throw ("The fivenines-agent service is not registered to run as its own account (it is set to LocalSystem, LocalService or NetworkService, or its account cannot be read). {0} To install the agent again under its account, run fivenines_uninstall.ps1 -KeepAccount, then fivenines_setup.ps1 -Token <token>." -f $done)
}

# What a failed msiexec leaves to do, before the script exits with its code.
#   * A service that is not registered to run as its own account is made
#     demand-start and not started, whatever ran before msiexec: a failed
#     upgrade from a release up to 1.24.6 can leave that release's own
#     registration, automatic and LocalSystem, which the next boot would
#     start as SYSTEM. Running the setup again (an upgrade, which reaches
#     the account step) puts it right.
#   * Otherwise: an upgrade stops the installed agent before it removes the
#     earlier release (StopAgentServiceForUpgrade in Product.wxs, #293),
#     outside any rollback, so when that removal fails, the earlier release
#     is still installed, its agent stopped. It is started again only when
#     it ran before this msiexec ($WasRunning) and this run's own log
#     ($LogFile) shows that action stopped it: never an agent the operator
#     had stopped, nor a service another installer is setting up (a 1618
#     never ran this package). sc.exe start returns once the SCM accepts it,
#     so it cannot hang here.
function Restore-AgentServiceAfterFailure {
    param([bool]$WasRunning, [string]$LogFile)

    if (-not (Get-Service -Name "fivenines-agent" -ErrorAction SilentlyContinue)) { return }
    if (-not (Test-ServiceRunsAsAgentAccount)) {
        if (Set-AgentServiceDemandStart) {
            Write-Warning "The fivenines-agent service is not registered to run as its own account (LocalSystem, LocalService or NetworkService, or its account cannot be read): it was set to manual start, so that no boot starts it, and this script did not start it. Run fivenines_setup.ps1 (or fivenines_update.ps1) again: the install switches it to its account."
        } else {
            Write-Warning "The fivenines-agent service is not registered to run as its own account (LocalSystem, LocalService or NetworkService, or its account cannot be read), and setting it to manual start failed: run 'sc.exe config fivenines-agent start= demand' so that no boot starts it, then fivenines_setup.ps1 (or fivenines_update.ps1) again."
        }
        return
    }
    if ($WasRunning -and (Select-String -LiteralPath $LogFile -SimpleMatch "fivenines-agent: Stopped" -Quiet -ErrorAction SilentlyContinue)) {
        & sc.exe start fivenines-agent | Out-Null
    }
}

# Why the agent does not keep running, "" when one of its processes has lived
# $HoldSeconds. A service that reads Running says little: Windows starts an
# agent that ended again after 10, 30, then 60 seconds, so one that ends at
# every start reads Running for a moment each time. An agent that ended once
# and then stays is no fault. The seconds count from the process's own start
# (an agent already running costs no wait), or from the first look at it,
# should the clock have been set back meanwhile. A WMI that does not answer
# within 30 seconds throws, and never holds the script.
function Get-AgentRunFault {
    param([int]$HoldSeconds = 10, [int]$WaitSeconds = 60)

    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $seen = ""
    $seenAt = 0
    $processes = 0
    while ($true) {
        # Before the look: a process seen after this moment was alive at it.
        $now = Get-Date
        $elapsed = $watch.Elapsed.TotalSeconds
        $agent = $null
        $new = $false
        $service = Get-CimInstance Win32_Service -Filter "Name = 'fivenines-agent'" -OperationTimeoutSec 30 -ErrorAction Stop
        if ($service -and $service.State -eq "Running" -and $service.ProcessId) {
            # The service runs WinSW, whose child the agent is.
            $agent = Get-CimInstance Win32_Process -Filter ("ParentProcessId = {0} AND Name = 'fivenines-agent-windows-amd64.exe'" -f $service.ProcessId) -OperationTimeoutSec 30 -ErrorAction Stop | Select-Object -First 1
        }
        if ($agent) {
            # Its start too: Windows gives a process ID again.
            $id = "{0} {1}" -f $agent.ProcessId, $agent.CreationDate.Ticks
            if ($id -cne $seen) {
                $seen = $id
                $new = $true
                # After the queries, which can be slow: it lived from here on.
                $seenAt = $watch.Elapsed.TotalSeconds
                $processes++
            }
            if (($now - $agent.CreationDate).TotalSeconds -ge $HoldSeconds -or $elapsed - $seenAt -ge $HoldSeconds) { return "" }
        }
        # One started right before the end still gets its seconds.
        if (($elapsed -ge $WaitSeconds + $HoldSeconds -and $new) -or ($elapsed -ge $WaitSeconds -and -not $agent)) {
            if ($processes -eq 0) { return "The service started, but no agent process was seen in $WaitSeconds seconds." }
            return "The agent does not keep running: it ended within $HoldSeconds seconds of each start ($processes seen in $([int]$elapsed) seconds)."
        }
        Start-Sleep -Milliseconds 500
    }
}

# The ProductCode of an MSI file, read from its Property table (read-only).
# Equal to the installed agent's, msiexec /i only runs the MSI in maintenance
# mode, which never reaches the account step.
function Get-MsiProductCode {
    param([string]$MsiPath)

    return Get-MsiProperty -MsiPath $MsiPath -Name "ProductCode"
}

# One value of an MSI file's Property table (read-only), or $null. $Name is
# one of this script's constants, never input.
function Get-MsiProperty {
    param([string]$MsiPath, [string]$Name)

    $installer = New-Object -ComObject WindowsInstaller.Installer
    $database = $installer.GetType().InvokeMember("OpenDatabase", "InvokeMethod", $null, $installer, @($MsiPath, 0))
    $view = $database.GetType().InvokeMember("OpenView", "InvokeMethod", $null, $database, @("SELECT Value FROM Property WHERE Property = '$Name'"))
    try {
        [void]$view.GetType().InvokeMember("Execute", "InvokeMethod", $null, $view, $null)
        $record = $view.GetType().InvokeMember("Fetch", "InvokeMethod", $null, $view, $null)
        if (-not $record) { return $null }
        return $record.GetType().InvokeMember("StringData", "GetProperty", $null, $record, 1)
    } finally {
        [void]$view.GetType().InvokeMember("Close", "InvokeMethod", $null, $view, $null)
        foreach ($com in @($view, $database, $installer)) {
            [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($com)
        }
    }
}

# A token as the server hands them out: a host's per-host token is a UUID,
# an enrollment token 64 hex digits. An MSI from before SECRETSFILE takes it as
# TOKEN=<value>, and msiexec has no escape for a quote inside a property value,
# so anything but one word of this alphabet is refused before msiexec runs (the
# agent refuses to write such a token to the TOKEN file, too).
function Test-AgentToken {
    param([string]$Token)

    return [bool]($Token -cmatch '^[A-Za-z0-9._-]{1,256}\z')
}

# The release signing public key: release_signing_pubkey in
# fivenines_common.sh embeds the same one (tests/test_windows_installer.py
# keeps them equal). ECDSA P-256, SHA-256.
function Get-ReleaseSigningKey {
    return @'
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEYEeNw0yIcXeLpQifrLGT7iU02K9R
36O9k+TrWYiVYF2xyCrykF3qFkwOOAl+gbFmi6c/9oFsMFcuinr8p9UJtw==
-----END PUBLIC KEY-----
'@
}

# openssl writes an ECDSA signature in DER, SEQUENCE { INTEGER r, INTEGER s };
# .NET verifies the IEEE P1363 form, r and s as 32 bytes each. Anything that
# is not exactly that DER is refused.
function ConvertFrom-DerEcdsaSignature {
    param([byte[]]$Der)

    if (-not $Der -or $Der.Length -lt 8 -or $Der.Length -gt 72 -or $Der[0] -ne 0x30 -or $Der[1] -ne ($Der.Length - 2)) {
        throw "SHA256SUMS.sig is not an ECDSA P-256 signature."
    }
    $p1363 = New-Object byte[] 64
    $pos = 2
    foreach ($half in @(0, 1)) {
        if ($pos + 2 -gt $Der.Length -or $Der[$pos] -ne 0x02) {
            throw "SHA256SUMS.sig is not an ECDSA P-256 signature."
        }
        $length = [int]$Der[$pos + 1]
        $start = $pos + 2
        if ($length -lt 1 -or $length -gt 33 -or $start + $length -gt $Der.Length) {
            throw "SHA256SUMS.sig is not an ECDSA P-256 signature."
        }
        $skip = 0
        while ($skip -lt $length - 1 -and $Der[$start + $skip] -eq 0) { $skip++ }
        $count = $length - $skip
        if ($count -gt 32) {
            throw "SHA256SUMS.sig is not an ECDSA P-256 signature."
        }
        [Array]::Copy($Der, $start + $skip, $p1363, $half * 32 + 32 - $count, $count)
        $pos = $start + $length
    }
    if ($pos -ne $Der.Length) {
        throw "SHA256SUMS.sig is not an ECDSA P-256 signature."
    }
    return ,$p1363
}

# Whether $Signature (openssl's DER) is the release key's signature over
# $Manifest. The key is imported from its 65-byte uncompressed point, after
# the fixed P-256 SubjectPublicKeyInfo header: ECDsa.Create(ECParameters)
# is in .NET Framework 4.7 and later (Windows 10 1709, Server 2019), which
# has no ImportSubjectPublicKeyInfo.
function Test-ReleaseManifestSignature {
    param([byte[]]$Manifest, [byte[]]$Signature, [string]$PublicKey = (Get-ReleaseSigningKey))

    $base64 = (($PublicKey -split "`r?`n") | Where-Object { $_ -and $_ -notlike "-----*" }) -join ""
    $spki = [Convert]::FromBase64String($base64)
    $header = [byte[]](0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
        0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04)
    if ($spki.Length -ne 91) { throw "The embedded release key is not an ECDSA P-256 key." }
    for ($i = 0; $i -lt $header.Length; $i++) {
        if ($spki[$i] -ne $header[$i]) { throw "The embedded release key is not an ECDSA P-256 key." }
    }
    $point = New-Object System.Security.Cryptography.ECPoint
    $point.X = [byte[]]$spki[27..58]
    $point.Y = [byte[]]$spki[59..90]
    $parameters = New-Object System.Security.Cryptography.ECParameters
    $parameters.Curve = [System.Security.Cryptography.ECCurve+NamedCurves]::nistP256
    $parameters.Q = $point
    $ecdsa = [System.Security.Cryptography.ECDsa]::Create($parameters)
    try {
        $p1363 = ConvertFrom-DerEcdsaSignature $Signature
        return $ecdsa.VerifyData($Manifest, $p1363, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
    } finally {
        $ecdsa.Dispose()
    }
}

# The digest a sha256sum-format manifest lists for $Name, lowercase, or
# $null. The name is matched exactly and whole (case included), "*name"
# being the binary-mode spelling of the same entry: sha256_from_sums in the
# Linux installers reads it the same way.
function Get-ManifestDigest {
    param([string]$Manifest, [string]$Name)

    foreach ($line in ($Manifest -split "`n")) {
        $m = [regex]::Match($line.TrimEnd("`r"), '^([0-9a-fA-F]{64}) [ *](.+)$')
        if ($m.Success -and $m.Groups[2].Value -ceq $Name) {
            return $m.Groups[1].Value.ToLowerInvariant()
        }
    }
    return $null
}

# A URL of the server of your own ($ServerUrl), into $OutFile when one is
# given: straight from it, through no proxy (the agent uses none) and
# following no redirect, so nothing is asked of another host. The
# certificate is checked as for every download. HttpWebRequest, as the
# updater does: Windows PowerShell 5.1's Invoke-WebRequest cannot leave the
# proxy out.
function Save-ServerFile {
    param([string]$Uri, [string]$OutFile)

    [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
    $request = [System.Net.HttpWebRequest]::Create($Uri)
    $request.Timeout = 30000
    $request.ReadWriteTimeout = 30000
    $request.AllowAutoRedirect = $false
    $request.Proxy = $null
    $request.UserAgent = "fivenines-agent-installer"
    $response = $request.GetResponse()
    try {
        if ([int]$response.StatusCode -ne 200) { throw ("{0} answers {1}, not 200" -f $Uri, [int]$response.StatusCode) }
        if ($OutFile) {
            $in = $response.GetResponseStream()
            $out = [System.IO.File]::Create($OutFile)
            try {
                $in.CopyTo($out)
            } finally {
                $out.Dispose()
                $in.Dispose()
            }
        }
    } finally {
        $response.Close()
    }
}

# Downloads one file of the release. Without the progress display, in here
# alone: Windows PowerShell 5.1 redraws it for every block it writes, which
# took 35 s for the 21 MB MSI where the download itself takes under one.
function Save-ReleaseFile {
    param([string]$Uri, [string]$OutFile)
    if ($ServerUrl -and $Uri.StartsWith("$ServerUrl/", [System.StringComparison]::Ordinal)) {
        Save-ServerFile -Uri $Uri -OutFile $OutFile
        return
    }
    $ProgressPreference = "SilentlyContinue"
    Invoke-WebRequest -Uri $Uri -OutFile $OutFile -UseBasicParsing
}

# Checks the downloaded MSI before anything reads it with msiexec, and
# returns its ProductVersion. Throws, with nothing changed, when:
#   * the release's SHA256SUMS, fetched ONCE from the directory the MSI was
#     downloaded from into $WorkDir, does not carry the release key's
#     signature (SHA256SUMS.sig), or does not list the MSI's SHA-256: the
#     Linux installers check every artifact the same way, and the signing
#     key lives in the release pipeline, never on a mirror;
#   * that manifest lists no VERSION, the VERSION file fetched beside it
#     does not match the digest it lists or does not read MAJOR.MINOR.PATCH
#     (digits only), or the MSI's ProductVersion is not that version: every
#     earlier release's manifest is genuinely signed too, so without it a
#     mirror could serve any earlier release, and its MSI, as the current
#     one (load_release_manifest in the Linux installers reads VERSION the
#     same way);
#   * the MSI carries an Authenticode signature that is not Valid (an
#     unsigned MSI is installed on the manifest's word: releases are not
#     Authenticode-signed yet);
#   * its ProductVersion cannot be read or is not a version number, whatever
#     the overrides below say;
#   * an agent is installed ($Installed) and the MSI is older than its
#     DisplayVersion ($InstalledVersion): a downgrade, unless
#     FIVENINES_ALLOW_DOWNGRADE=1 (the Linux installers' override), and even
#     then when the MSI cannot replace a newer release: only an MSI that
#     names DOWNGRADEPROPERTY (ALLOWDOWNGRADE, which the script then passes
#     to msiexec) does, while an earlier one refuses, so its msiexec would
#     only fail;
#   * an agent is installed and its DisplayVersion is not a version number,
#     so whether the MSI would downgrade it is not known, unless
#     FIVENINES_ALLOW_DOWNGRADE=1.
# Versions are compared as Windows Installer reads them, a missing component
# as 0: VERSION's 1.24.7 is ProductVersion 1.24.7 (what the build writes)
# and 1.24.7.0 alike.
# FIVENINES_AGENT_SHA256=<digest> checks the MSI against that digest instead
# of the manifest (a build no stable release lists: no VERSION is read
# then), and FIVENINES_SKIP_VERIFY=1 skips the digest, VERSION and
# Authenticode checks, loudly: the same two overrides the Linux installers
# read.
function Confirm-ReleaseMsi {
    param([string]$MsiPath, [string]$MsiUrl, [string]$WorkDir, [bool]$Installed, [string]$InstalledVersion)

    # A version spelled with digits only, two to four components, as a
    # four-component [version] (a missing one is 0), or $null.
    $parse = {
        param([string]$Text)
        $parsed = $null
        if ($Text -cnotmatch '^[0-9]+(\.[0-9]+){1,3}\z' -or -not [version]::TryParse($Text, [ref]$parsed)) { return $null }
        return New-Object System.Version -ArgumentList @($parsed.Major, $parsed.Minor, [Math]::Max($parsed.Build, 0), [Math]::Max($parsed.Revision, 0))
    }
    $name = [System.IO.Path]::GetFileName(([Uri]$MsiUrl).AbsolutePath)
    $actual = (Get-FileHash -LiteralPath $MsiPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $releaseVersion = $null
    if ($env:FIVENINES_SKIP_VERIFY -eq "1") {
        Write-Warning "FIVENINES_SKIP_VERIFY=1 - installing an UNVERIFIED MSI."
    } else {
        if ($env:FIVENINES_AGENT_SHA256) {
            $expected = $env:FIVENINES_AGENT_SHA256.Trim().ToLowerInvariant()
            $source = "FIVENINES_AGENT_SHA256"
        } else {
            $base = $MsiUrl.Substring(0, $MsiUrl.LastIndexOf("/") + 1)
            $sumsPath = Join-Path $WorkDir "SHA256SUMS"
            $sigPath = Join-Path $WorkDir "SHA256SUMS.sig"
            try {
                Save-ReleaseFile -Uri ($base + "SHA256SUMS") -OutFile $sumsPath
                Save-ReleaseFile -Uri ($base + "SHA256SUMS.sig") -OutFile $sigPath
            } catch {
                throw ("Could not download the release's SHA256SUMS and SHA256SUMS.sig from {0}: {1}" -f $base, $_)
            }
            $manifest = [System.IO.File]::ReadAllBytes($sumsPath)
            $signature = [System.IO.File]::ReadAllBytes($sigPath)
            if (-not (Test-ReleaseManifestSignature -Manifest $manifest -Signature $signature)) {
                throw "The release signature (SHA256SUMS.sig) does NOT verify against the embedded public key: someone may be serving files fivenines.io did not publish."
            }
            Write-Host "Release signature verified against the embedded public key."
            $text = [System.Text.Encoding]::ASCII.GetString($manifest)
            $expected = Get-ManifestDigest -Manifest $text -Name $name
            if (-not $expected) { throw "$name is not listed in the release's signed SHA256SUMS." }
            # The release's version, under the same signature.
            $versionDigest = Get-ManifestDigest -Manifest $text -Name "VERSION"
            if (-not $versionDigest) {
                throw "The release's signed SHA256SUMS lists no VERSION: it is not a release this script can check."
            }
            $versionPath = Join-Path $WorkDir "VERSION"
            try {
                Save-ReleaseFile -Uri ($base + "VERSION") -OutFile $versionPath
            } catch {
                throw ("Could not download the release's VERSION from {0}: {1}" -f $base, $_)
            }
            $versionActual = (Get-FileHash -LiteralPath $versionPath -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($versionActual -ne $versionDigest) {
                throw ("Checksum mismatch for VERSION: expected {0} (the signed SHA256SUMS), got {1}." -f $versionDigest, $versionActual)
            }
            $releaseVersion = ([System.Text.Encoding]::ASCII.GetString([System.IO.File]::ReadAllBytes($versionPath)) -split "`n")[0].TrimEnd("`r")
            if ($releaseVersion -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+\z' -or -not (& $parse $releaseVersion)) {
                throw "The release's VERSION is not a version number (MAJOR.MINOR.PATCH)."
            }
            $source = "the signed SHA256SUMS"
        }
        if ($actual -ne $expected) {
            throw ("Checksum mismatch for {0}: expected {1} ({2}), got {3}." -f $name, $expected, $source, $actual)
        }
        Write-Host ("Verified {0} (sha256 {1}) against {2}." -f $name, $actual, $source)
    }
    # Read before the Authenticode check, which has nothing to say about a
    # file that is no MSI.
    try {
        $version = Get-MsiProperty -MsiPath $MsiPath -Name "ProductVersion"
    } catch {
        throw ("Windows Installer cannot read the MSI's ProductVersion: {0}" -f $_)
    }
    $msiVersion = & $parse ([string]$version)
    if (-not $msiVersion) {
        throw ("The MSI's ProductVersion ('{0}') is missing or is not a version number." -f $version)
    }
    if ($releaseVersion) {
        if ($msiVersion -ne (& $parse $releaseVersion)) {
            throw ("The MSI is version {0}, but the release's signed VERSION is {1}: someone may be serving another release's MSI as this one." -f $version, $releaseVersion)
        }
        Write-Host ("Release {0}: the MSI's ProductVersion matches the signed VERSION." -f $releaseVersion)
    }
    if ($env:FIVENINES_SKIP_VERIFY -ne "1") {
        $authenticode = Get-AuthenticodeSignature -LiteralPath $MsiPath
        if ($authenticode.Status -eq [System.Management.Automation.SignatureStatus]::NotSigned) {
            Write-Host "The MSI carries no Authenticode signature; its SHA-256 is what was checked."
        } elseif ($authenticode.Status -ne [System.Management.Automation.SignatureStatus]::Valid) {
            throw ("The MSI's Authenticode signature is {0} ({1})." -f $authenticode.Status, $authenticode.StatusMessage)
        } else {
            Write-Host ("Authenticode signature valid: {0}" -f $authenticode.SignerCertificate.Subject)
        }
    }
    if ($Installed) {
        $old = & $parse $InstalledVersion
        if (-not $old) {
            if ($env:FIVENINES_ALLOW_DOWNGRADE -ne "1") {
                throw ("The installed agent's version ('{0}') is not a version number, so whether the MSI's {1} would downgrade it is not known. To install it anyway, run this script again with FIVENINES_ALLOW_DOWNGRADE=1." -f $InstalledVersion, $version)
            }
            Write-Warning ("FIVENINES_ALLOW_DOWNGRADE=1 - installing {0} over an agent whose version ('{1}') is not a version number." -f $version, $InstalledVersion)
        } elseif ($msiVersion -lt $old) {
            if ($env:FIVENINES_ALLOW_DOWNGRADE -ne "1") {
                throw ("The downloaded MSI is version {0}, older than the installed {1}: refusing to downgrade the agent. To go back to an earlier release, run this script again with FIVENINES_ALLOW_DOWNGRADE=1." -f $version, $InstalledVersion)
            }
            if ((Get-MsiProperty -MsiPath $MsiPath -Name "DOWNGRADEPROPERTY") -cne "ALLOWDOWNGRADE") {
                throw ("The downloaded MSI ({0}) is from a release that cannot replace a newer one (the installed {1}): uninstall the agent first, fivenines_uninstall.ps1 -KeepAccount, then run fivenines_setup.ps1 -Token <token> with that release's MSI." -f $version, $InstalledVersion)
            }
            Write-Warning ("FIVENINES_ALLOW_DOWNGRADE=1 - downgrading the agent from {0} to {1}." -f $InstalledVersion, $version)
        }
    }
    return $version
}

# An MSI older than the oldest version automatic updates accept on this host
# (min_version, which the updater records): said, never refused. The install
# is the administrator's choice, and that limit stays.
function Write-MinVersionWarning {
    param([string]$MsiVersion)

    $path = Join-Path $env:ProgramData "fivenines_updater\min_version"
    $floor = $null
    try {
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            $match = [regex]::Match([System.IO.File]::ReadAllText($path), '^version=([0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4})\r?\n\z')
            if ($match.Success) { $floor = [version]$match.Groups[1].Value }
        }
    } catch {
        $floor = $null
    }
    $version = $null
    if (-not $floor -or -not [version]::TryParse($MsiVersion, [ref]$version)) { return }
    if ((New-Object System.Version -ArgumentList @($version.Major, $version.Minor, [Math]::Max($version.Build, 0))) -lt $floor) {
        Write-Warning ("Release {0} is older than {1}, the oldest version automatic updates accept on this host: installed as asked, and that limit stays." -f $MsiVersion, $floor)
    }
}

# Resolve an account name, as the installed service's StartName spells it, to
# its SID. A "." or <ComputerName> prefix is dropped and the bare name looked
# up instead: on a domain controller the account the MSI created is a DOMAIN
# account (a DC has no local ones), and the MSI's default "<DCNAME>\name" is
# not how the domain names it, while a bare name is looked up in the
# machine's own account database on every role (the local SAM on a member
# server, the domain on a DC).
# Kept identical in CreateServiceAccount.ps1, DelegateWmiStorageNamespace.ps1,
# fivenines_setup.ps1 and fivenines_update.ps1 (windows.yml checks it).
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

# What the preflight makes of the plan the MSI's account step printed
# ({action, message, sid, checked}). Pure (no system calls), so CI checks it
# case by case. $Installed is what msiexec would find: "none" (or not looked
# for: only a password needs it), "same" (this very version: msiexec would
# only run a maintenance pass, which never reaches the account) or "other"
# (an upgrade, which removes the installed agent before the installer uses
# the account). $ServiceSid is the SID the installed service's StartName
# ($ServiceAccount) resolves to, empty when it does not. Returns
# @{ Action; Message }:
#   Action   Refuse | Install (run msiexec) | InPlace (run the step here)
#   Message  the refusal, or a warning to print for Install and InPlace
function Get-PreflightVerdict {
    param(
        $Plan,
        [bool]$HasPassword,
        [string]$Installed,
        [string]$AccountName,
        [string]$ServiceAccount,
        [string]$ServiceSid
    )

    if ($Plan.action -eq "Refuse") {
        return @{ Action = "Refuse"; Message = ("Nothing was changed: {0}" -f $Plan.message) }
    }

    # A password for an existing account that LogonUser could not answer for
    # (Add-Type blocked, an error the account step does not name, or an MSI
    # too old to say) is used as given, on an upgrade too: the account step
    # applies it (sc.exe takes any password) and the install completes, so a
    # wrong one leaves a service that does not start, which running the
    # script again with the right password repairs in place. Refusing it
    # would only block the update.
    $warning = $null
    if ($HasPassword -and $Plan.action -eq "UseProvided" -and $Plan.checked -ne $true) {
        $warning = "The -ServiceAccountPassword given could not be checked against account '{0}': it is used as given, and if it is wrong the service does not start; run this script again with the right password to fix that." -f $AccountName
    }
    if ($Installed -ne "same") {
        return @{ Action = "Install"; Message = $warning }
    }

    # In place, the step may only update the account the installed service
    # already runs as: run alone, it would move the service to another
    # account, or create one, without the rest of the install (that
    # account's WMI Storage access).
    $why = $null
    if ($Plan.action -notin @("Rotate", "UseProvided")) {
        $why = "the MSI's account step would {0} account '{1}' rather than update it" -f "$($Plan.action)".ToLower(), $AccountName
    } elseif (-not $Plan.sid) {
        $why = "the MSI's account step does not say which account '{0}' is" -f $AccountName
    } elseif (-not $ServiceAccount) {
        $why = "the installed agent has no fivenines-agent service"
    } elseif ($ServiceSid -ne $Plan.sid) {
        $why = "the installed service runs as '{0}', not as account '{1}'" -f $ServiceAccount, $AccountName
    }
    if ($why) {
        return @{ Action = "Refuse"; Message = (
            "Nothing was changed: {0}, so -ServiceAccountPassword cannot be applied to the installed agent in place. To run the agent as '{1}' with that password, reinstall it: fivenines_uninstall.ps1 -KeepAccount, then fivenines_setup.ps1 -Token <token> -ServiceAccountPassword <password>." -f $why, $AccountName) }
    }
    return @{ Action = "InPlace"; Message = $warning }
}

# The account step of the MSI about to be installed, run before msiexec: the
# MSI's own CreateServiceAccount.ps1, extracted by an administrative install
# (which runs no custom action). Its -PlanOnly run reads the account and
# checks a supplied password, changing nothing, and a refusal stops here:
# inside the MSI it comes too late on an upgrade, after Windows Installer has
# removed the running agent. With a password and this very version already
# installed, msiexec would only run in maintenance mode, which never reaches
# the account, so the step itself applies the password (as this elevated
# session) and the service is restarted with it, but only to the account the
# service already runs as; returns $true then, as there is nothing left for
# msiexec to do. Get-PreflightVerdict decides. With a password and an agent
# installed, an MSI whose ProductCode cannot be read is refused (it may be
# this very version). An MSI too old for -PlanOnly, or whose account step
# cannot be run, leaves the decision to the installer, except over this very
# version.
function Invoke-AccountPreflight {
    param([string]$MsiPath, [System.Security.SecureString]$Password, [string]$WorkDir)

    $plain = if ($Password) {
        (New-Object System.Management.Automation.PSCredential("x", $Password)).GetNetworkCredential().Password
    } else { "" }
    $account = "fivenines-agent"
    $installed = "none"
    if ($plain) {
        $agent = Get-InstalledProduct
        if ($agent) {
            # Unread, this could be the installed version, which msiexec
            # would report done without applying the password.
            $productCode = $null
            $why = "it has none"
            try {
                $productCode = Get-MsiProductCode $MsiPath
            } catch {
                $why = "$_"
            }
            if (-not $productCode) {
                throw ("Nothing was changed: could not read the MSI's ProductCode ({0}), so whether it is the version already installed, to which msiexec would not apply -ServiceAccountPassword, is not known." -f $why)
            }
            $installed = if ($agent.ProductCode -eq $productCode) { "same" } else { "other" }
        }
    }
    # $WorkDir is already unique: a short name keeps the extracted payload's
    # deepest path under MAX_PATH, which msiexec /a cannot exceed.
    $image = Join-Path $WorkDir "plan"
    # The MSI's account step, run in this process with TEMP and TMP pointed at
    # $WorkDir: it compiles C# with Add-Type, which writes the source and the
    # assembly it then loads in %TEMP%, and an administrator's own %TEMP% is
    # writable by their unelevated processes.
    $runAccountStep = {
        param([switch]$PlanOnly)
        $savedTemp = $env:TEMP
        $savedTmp = $env:TMP
        $env:TEMP = $WorkDir
        $env:TMP = $WorkDir
        try {
            & $planScript.FullName @arguments -PlanOnly:$PlanOnly
        } finally {
            $env:TEMP = $savedTemp
            $env:TMP = $savedTmp
        }
    }
    try {
        $plan = $null
        $planScript = $null
        try {
            $appData = Initialize-MsiexecAppData
            if ($appData -and $appData.Warning) { Write-Warning $appData.Message } elseif ($appData) { Write-Host $appData.Message }
            $extract = Invoke-Msiexec -Arguments @("/a", "`"$MsiPath`"", "TARGETDIR=`"$image`"") -Quiet
            if ($extract -eq 1601 -or $extract -eq 1618) {
                # Still busy after the retries, as the install would be:
                # stop before anything changes, with msiexec's code.
                $busy = New-Object System.InvalidOperationException ("the Windows Installer service is still busy (msiexec /a exit {0}); nothing was changed, run this script again later" -f $extract)
                $busy.Data["MsiexecExitCode"] = $extract
                throw $busy
            }
            if ($extract -ne 0) {
                throw ("extracting the MSI failed (msiexec /a exit {0})" -f $extract)
            }
            $planScript = Get-ChildItem -LiteralPath $image -Recurse -File -Filter "CreateServiceAccount.ps1" | Select-Object -First 1
            if (-not $planScript) { throw "the MSI carries no CreateServiceAccount.ps1" }
            if (-not (Select-String -LiteralPath $planScript.FullName -SimpleMatch '[switch]$PlanOnly' -Quiet)) {
                throw "the MSI's CreateServiceAccount.ps1 has no -PlanOnly"
            }
            $arguments = @{ ServiceAccount = "$env:COMPUTERNAME\$account" }
            if ($plain) { $arguments.Password = $plain }
            $line = @(& $runAccountStep -PlanOnly) | Where-Object { "$_" -like "FIVENINES_PLAN *" } | Select-Object -Last 1
            if (-not $line) { throw "CreateServiceAccount.ps1 -PlanOnly printed no plan" }
            $plan = "$line".Substring("FIVENINES_PLAN ".Length) | ConvertFrom-Json
        } catch {
            if ($_.Exception.Data.Contains("MsiexecExitCode")) { throw }
            if ($installed -eq "same") {
                throw ("Could not run the MSI's account step ({0}), so -ServiceAccountPassword cannot be applied to the installed agent. Nothing was changed." -f $_)
            }
            Write-Warning ("Could not check the service account before installing ({0}); the installer still checks it." -f $_)
            return $false
        }
        # Who the installed service logs on as, for the in-place step.
        $serviceAccount = ""
        $serviceSid = ""
        if ($installed -eq "same") {
            $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='fivenines-agent'"
            if ($service) {
                $serviceAccount = [string]$service.StartName
                try {
                    $serviceSid = (Resolve-ServiceAccountSid $serviceAccount).Value
                } catch {
                    $serviceSid = ""
                }
            }
        }
        $verdict = Get-PreflightVerdict -Plan $plan -HasPassword ([bool]$plain) -Installed $installed `
            -AccountName $account -ServiceAccount $serviceAccount -ServiceSid $serviceSid
        if ($verdict.Action -eq "Refuse") { throw $verdict.Message }
        if ($verdict.Message) { Write-Warning $verdict.Message }
        if ($verdict.Action -ne "InPlace") { return $false }
        Write-Host "This version is already installed: applying the service account password to it..."
        & $runAccountStep | Out-Host
        Confirm-AgentServiceAccount
        Restart-Service -Name "fivenines-agent" -ErrorAction Stop
        return $true
    } finally {
        Remove-Item -LiteralPath $image -Recurse -Force -ErrorAction SilentlyContinue
    }
}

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

# What the agent's .env gives a setting: its last line that names it, as the
# agent reads it. $null when none does, "" for a line without a value. Only
# read here, and never through a link.
function Get-DotEnvSetting {
    param([string]$Name)

    $directory = Get-Item -LiteralPath (Join-Path $env:ProgramData "fivenines_agent") -Force -ErrorAction SilentlyContinue
    if (-not $directory) { return $null }
    $file = Get-Item -LiteralPath (Join-Path $directory.FullName ".env") -Force -ErrorAction SilentlyContinue
    if (-not $file) { return $null }
    if (([int]$directory.Attributes -band 0x400) -ne 0 -or ([int]$file.Attributes -band 0x400) -ne 0 -or $file.PSIsContainer) {
        throw "$($file.FullName) is a link or not a file"
    }
    $value = $null
    foreach ($line in ([System.IO.File]::ReadAllText($file.FullName) -split '\r\n|\n|\r')) {
        $m = [regex]::Match($line, ('^[ \t]*(?:export[ \t]+)?["'']?{0}["'']?(?:[ \t]*=[ \t]*(?:''(?<v>[^'']*)''|"(?<v>[^"]*)"|(?<v>.*))|[ \t:]|\z)' -f $Name), "IgnoreCase")
        if ($m.Success) { $value = ($m.Groups["v"].Value -replace '[ \t]#.*\z', '').Trim() }
    }
    return $value
}

# Why the installed agent would not report to the server of your own this
# host is for, or $null when its .env names it: a .env lost or edited since
# leaves an agent that reports to fivenines.io under your server's record.
function Get-AddressRefusal {
    param([string]$ServerUrl)

    $what = "does not name $ServerUrl"
    try {
        $named = Get-DotEnvSetting "API_URL"
        if ($named -and (ConvertTo-ServerUrl $named) -ceq $ServerUrl) { return $null }
    } catch {
        $what = "cannot be read ({0})" -f $_.Exception.GetBaseException().Message
    }
    return ("{0} {1}, the server this host was installed for, so the agent would report to another one. Make API_URL={2} its first line, remove every other line that sets API_URL, restart the service fivenines-agent, then run this script again." -f (Join-Path $env:ProgramData "fivenines_agent\.env"), $what, $ServerUrl)
}

# The server of your own this host was installed for (-Server, the MSI's
# SERVER), as https://host[:port]: the Server value of the agent's registry
# key, which only administrators can write (the updater's AutoUpdate is
# beside it). $null when none was recorded: the host uses fivenines.io.
# Throws on a value that cannot be used, never read as "none", which would
# send this host to fivenines.io's mirrors.
function Get-RecordedServer {
    $machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    try {
        $key = $machine.OpenSubKey("SOFTWARE\Five-Nines.io\fivenines-agent")
        if (-not $key) { return $null }
        try {
            $value = $key.GetValue("Server", $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        } finally {
            $key.Dispose()
        }
    } finally {
        $machine.Dispose()
    }
    if ($null -eq $value) { return $null }
    if ($value -isnot [string] -or $value -cnotmatch '^https://[a-z0-9._:\[\]-]{1,300}\z') {
        throw 'the server recorded for this host (the value Server of HKLM\SOFTWARE\Five-Nines.io\fivenines-agent) is not an address'
    }
    return $value
}

# Whether this MACHINE trusts the certificate of the server of your own:
# the agent's service and the updater's task run as other accounts than the
# administrator typing this, whose own store may hold the authority. The
# handshake's chain is built again with the machine's stores alone. Nothing
# is loosened: a certificate is accepted only when the ordinary check and
# this one both pass. Revocation is not asked for, as in every .NET
# download: most private authorities publish no list.
function Initialize-ServerCheckType {
    if (([System.Management.Automation.PSTypeName]"FiveninesServerCheck").Type) { return }
    Add-Type -TypeDefinition @"
using System;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

    public static class FiveninesServerCheck {
        // Null when the machine trusts host's certificate; else "name" (it is
        // another host's) or "chain: <what Windows says>". Throws when the
        // server cannot be reached or does not speak TLS.
        public static string Refusal(string host, int port, int milliseconds) {
            string refusal = null;
            using (Socket socket = Connect(host, port, milliseconds)) {
                socket.ReceiveTimeout = milliseconds;
                socket.SendTimeout = milliseconds;
                RemoteCertificateValidationCallback check = delegate(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors) {
                    refusal = Judge(certificate, chain, errors);
                    return refusal == null;
                };
                using (SslStream stream = new SslStream(new NetworkStream(socket, false), false, check)) {
                    try {
                        stream.AuthenticateAsClient(host, null, SslProtocols.Tls12, false);
                    } catch (AuthenticationException) {
                        if (refusal == null) { throw; }
                    }
                }
            }
            return refusal;
        }

        // The first of host's addresses, IPv4 and IPv6, that takes the connection.
        static Socket Connect(string host, int port, int milliseconds) {
            Exception last = new TimeoutException("no answer from " + host + " on port " + port);
            foreach (IPAddress address in Dns.GetHostAddresses(host)) {
                Socket socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
                try {
                    IAsyncResult connecting = socket.BeginConnect(address, port, null, null);
                    if (!connecting.AsyncWaitHandle.WaitOne(milliseconds)) { throw new TimeoutException("no answer from " + address + " on port " + port); }
                    socket.EndConnect(connecting);
                    return socket;
                } catch (Exception e) {
                    socket.Close();
                    last = e;
                }
            }
            throw last;
        }

        static string Judge(X509Certificate certificate, X509Chain chain, SslPolicyErrors errors) {
            if (certificate == null || (errors & SslPolicyErrors.RemoteCertificateNotAvailable) != 0) { return "chain: it shows no certificate"; }
            if ((errors & SslPolicyErrors.RemoteCertificateNameMismatch) != 0) { return "name"; }
            X509Chain machine = new X509Chain(true);
            machine.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            machine.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
            if (chain != null) {
                machine.ChainPolicy.ExtraStore.AddRange(chain.ChainPolicy.ExtraStore);
                foreach (X509ChainElement element in chain.ChainElements) { machine.ChainPolicy.ExtraStore.Add(element.Certificate); }
            }
            bool trusted = machine.Build(new X509Certificate2(certificate));
            if (trusted && errors == SslPolicyErrors.None) { return null; }
            string said = "";
            foreach (X509ChainStatus status in (trusted && chain != null ? chain : machine).ChainStatus) {
                said += (said == "" ? "" : ", ") + status.Status;
            }
            return "chain: " + said;
        }
    }
"@
}

# One look at the server of your own before anything changes: this machine
# trusts its certificate, and it answers /up as a Fivenines server does.
# Throws what to fix.
function Confirm-OwnServer {
    param([string]$ServerUrl, [string]$WorkDir)

    $address = [Uri]$ServerUrl
    # Add-Type writes and loads its assembly in %TEMP%: the private work
    # directory, not one the administrator's unelevated processes can write.
    $savedTemp = $env:TEMP
    $savedTmp = $env:TMP
    try {
        $env:TEMP = $WorkDir
        $env:TMP = $WorkDir
        Initialize-ServerCheckType
    } finally {
        $env:TEMP = $savedTemp
        $env:TMP = $savedTmp
    }
    try {
        $refusal = [FiveninesServerCheck]::Refusal($address.DnsSafeHost, $address.Port, 15000)
    } catch {
        throw ("{0} does not answer: {1}" -f $ServerUrl, $_.Exception.GetBaseException().Message)
    }
    if ($refusal -eq "name") {
        throw ("The certificate {0} shows is not one for {1}: use the name it was made for." -f $ServerUrl, $address.DnsSafeHost)
    }
    if ($refusal) {
        throw ("This machine does not trust the certificate of {0} ({1}). If it comes from an authority of your own, add that authority to the machine's trusted root certificates, not only to yours, then run this script again: Import-Certificate -FilePath <file> -CertStoreLocation Cert:\LocalMachine\Root" -f
            $ServerUrl, ($refusal -replace '^chain: ', ''))
    }
    try {
        Save-ServerFile -Uri "$ServerUrl/up"
    } catch {
        throw ("{0}/up does not answer as a Fivenines server does: {1}" -f $ServerUrl, $_.Exception.GetBaseException().Message)
    }
    Write-Host "$ServerUrl answers."
}

if ($ServiceAccountPassword) {
    try {
        ConvertTo-MsiPasswordArgument $ServiceAccountPassword | Out-Null
    } catch {
        Write-Error $_
        exit 1
    }
}

# A token pasted with a stray space or line end around it is the same token.
$Token = $Token.Trim()
if (-not (Test-AgentToken $Token)) {
    Write-Error "-Token is not a fivenines token (letters, digits, '.', '_' and '-' only, at most 256): copy it again from the dashboard. Nothing was changed."
    exit 1
}

# An agent already installed: the MSI must not be older (Confirm-ReleaseMsi).
$installedAgent = Get-InstalledProduct
$installedVersion = if ($installedAgent) { [string]$installedAgent.DisplayVersion } else { "" }

# A server of your own. An installation keeps the server it was made for:
# leaving -Server out never sends it to fivenines.io, and a run over the
# version already installed would not reach the MSI's step that writes the
# address.
$ServerUrl = $null
$dashboard = "the fivenines.io dashboard"
$recordedServer = $null
$recordRefusal = $null
try {
    $recordedServer = Get-RecordedServer
} catch {
    $recordRefusal = $_.Exception.GetBaseException().Message
}
if ($givenParameters.ContainsKey("Server")) {
    $ServerUrl = ConvertTo-ServerUrl $Server
    if (-not $ServerUrl) {
        Write-Error "-Server is not the address of a server: HOST or HOST:PORT is expected (an international name in its xn-- form). Nothing was changed." -ErrorAction Continue
        exit 1
    }
    if ($installedAgent -and $recordedServer -cne $ServerUrl) {
        Write-Error ("An agent is already installed here, and not for {0}: remove it with fivenines_uninstall.ps1, then run this script again. Nothing was changed." -f $ServerUrl) -ErrorAction Continue
        exit 1
    }
    # Its releases come from it alone, whoever else has the file.
    if ($givenParameters.ContainsKey("MsiUrl")) {
        Write-Error ("-MsiUrl does not go with a server of your own: the agent is downloaded from {0}. Run this script again without -MsiUrl. Nothing was changed." -f $ServerUrl) -ErrorAction Continue
        exit 1
    }
    # A .env an earlier agent left here is kept but for its address, and the
    # agent does not start on an authority file it cannot find.
    $keptAuthority = $null
    try {
        $keptAuthority = Get-DotEnvSetting "API_CA_FILE"
    } catch {
        Write-Error ("{0}. Nothing was changed." -f $_.Exception.GetBaseException().Message) -ErrorAction Continue
        exit 1
    }
    if ($keptAuthority -and -not [System.IO.File]::Exists($keptAuthority)) {
        Write-Error ("API_CA_FILE in {0} names a file that does not exist, and the agent would not start. Remove that line (an authority in Cert:\LocalMachine\Root needs none), then run this script again. Nothing was changed." -f (Join-Path $env:ProgramData "fivenines_agent\.env")) -ErrorAction Continue
        exit 1
    }
    try {
        Confirm-OwnServer -ServerUrl $ServerUrl -WorkDir $WorkDir
    } catch {
        Write-Error ("{0} Nothing was changed." -f $_) -ErrorAction Continue
        exit 1
    }
    $dashboard = "the dashboard of $ServerUrl"
    $MsiUrl = "$ServerUrl/agent/latest/fivenines-agent-windows-amd64.msi"
} elseif ($recordedServer -or $recordRefusal) {
    $was = if ($recordedServer) { $recordedServer } else { "a server of your own ($recordRefusal)" }
    Write-Error ("This host was installed for {0}, and no -Server was given. To install for that server again, add -Server HOST[:PORT]. To report to fivenines.io instead, first run fivenines_uninstall.ps1. Nothing was changed." -f $was) -ErrorAction Continue
    exit 1
}

Write-Host "Downloading $MsiUrl..."
try {
    Save-ReleaseFile -Uri $MsiUrl -OutFile $MsiPath
} catch {
    Write-Error "Download failed: $_"
    exit 1
}

# Before msiexec reads it at all (the preflight's msiexec /a included).
try {
    $msiVersion = Confirm-ReleaseMsi -MsiPath $MsiPath -MsiUrl $MsiUrl -WorkDir $WorkDir -Installed ([bool]$installedAgent) -InstalledVersion $installedVersion
} catch {
    Write-Error ("Refusing to install {0}: {1} Nothing was changed." -f $MsiPath, $_) -ErrorAction Continue
    exit 1
}
Write-Host ("MSI version: {0}" -f $msiVersion)
# An MSI from before SERVER ignores it: that agent, and its updater, would
# use fivenines.io.
if ($ServerUrl -and (Get-MsiProperty -MsiPath $MsiPath -Name "SERVERPROPERTY") -cne "SERVER") {
    Write-Error ("Refusing to install the release {0} serves ({1}): it is older than the agent's support for a server of your own. Update that server first. Nothing was changed." -f $ServerUrl, $msiVersion) -ErrorAction Continue
    exit 1
}
# Over the version already installed the MSI writes nothing: .env must name
# the server already.
if ($ServerUrl -and $installedAgent -and $installedAgent.ProductCode -eq (Get-MsiProductCode $MsiPath)) {
    $addressRefusal = Get-AddressRefusal $ServerUrl
    if ($addressRefusal) {
        Write-Error "$addressRefusal Nothing was changed." -ErrorAction Continue
        exit 1
    }
}
Write-MinVersionWarning -MsiVersion ([string]$msiVersion)

# Mark-of-the-Web is what makes SmartScreen / Defender silently refuse a
# /qn install of a downloaded MSI. Stripping it is safe here: the file was
# just checked against the release's signed SHA256SUMS.
Unblock-File -Path $MsiPath

$applied = $false
$restartPending = $false
try {
    $applied = Invoke-AccountPreflight -MsiPath $MsiPath -Password $ServiceAccountPassword -WorkDir $WorkDir
} catch {
    Write-Error $_ -ErrorAction Continue
    if ($_.Exception.Data.Contains("MsiexecExitCode")) { exit $_.Exception.Data["MsiexecExitCode"] }
    exit 1
}

# The local veto, written here too: a run over the version already installed
# (or an MSI from before the updater) never reads AUTOUPDATE.
if ($NoAutoUpdate) {
    # In the 64-bit registry, where the updater reads it.
    $machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    $vetoKey = $machine.CreateSubKey("SOFTWARE\Five-Nines.io\fivenines-agent")
    $vetoKey.SetValue("AutoUpdate", 0, [Microsoft.Win32.RegistryValueKind]::DWord)
    $vetoKey.Dispose()
    $machine.Dispose()
    Write-Host "Auto-update is off on this host (fivenines_updater.ps1 -Enable turns it on)."
}

if (-not $applied) {
    Write-Host "Installing (log: $LogFile)..."
    # Read before msiexec: whether an agent ran that an upgrade's stop could
    # leave stopped if msiexec then fails (see the failure branch below).
    $agentWasRunning = @(Get-Service -Name "fivenines-agent" -ErrorAction SilentlyContinue | Where-Object Status -eq "Running").Count -gt 0
    $msiArgs = @(
        "/i", "`"$MsiPath`"",
        "/l*v", "`"$LogFile`""
    )
    if ($UpdateHelper) { $msiArgs += "UPDATEHELPER=1" }
    if ($NoUpdateHelper) { $msiArgs += "UPDATEHELPER=0" }
    # Parentheses for an IPv6 address's brackets, which Windows Installer
    # would read as the name of a property.
    if ($ServerUrl) { $msiArgs += "SERVER=" + $ServerUrl.Replace("[", "(").Replace("]", ")") }
    # The MSI replaces a newer release only when asked (Product.wxs); the
    # script has already decided, in Confirm-ReleaseMsi, that it may.
    if ($env:FIVENINES_ALLOW_DOWNGRADE -eq "1") {
        $msiArgs += "ALLOWDOWNGRADE=1"
    }
    if ($NoAutoUpdate) {
        $msiArgs += "AUTOUPDATE=0"
    }
    $secretsFile = Join-Path $WorkDir "secrets"
    try {
        $msiArgs += Get-SecretArguments -MsiPath $MsiPath -Path $secretsFile -Token $Token -Password $ServiceAccountPassword
        $exitCode = Invoke-Msiexec -Arguments $msiArgs
    } finally {
        Remove-SecretsFile $secretsFile
    }
    if ($exitCode -eq 3010) {
        $restartPending = $true
        Write-Warning "Installed; Windows needs a restart to finish replacing files in use (msiexec 3010). See $LogFile."
    } elseif ($exitCode -ne 0) {
        # A service left on LocalSystem made manual-start, or an agent the
        # upgrade's stop left stopped started again (see the function).
        Restore-AgentServiceAfterFailure -WasRunning $agentWasRunning -LogFile $LogFile
        # Continue: under "Stop" Write-Error would end the script with 1.
        Write-Error "msiexec failed with exit code $exitCode. See $LogFile." -ErrorAction Continue
        exit $exitCode
    }
} else {
    # Only the account step ran: TOKEN is written by the MSI, which did not.
    Write-Warning "-Token was not written: this version was already installed, so only the service account password was applied, and the agent keeps the TOKEN it has. To enroll it with another token, reinstall it: fivenines_uninstall.ps1 -KeepAccount, then fivenines_setup.ps1 -Token <token> -ServiceAccountPassword <password>."
}

Write-Host "Starting service..."
# Brief pause so the MSI's StartAgentService custom action (sc.exe start)
# has fully settled in the SCM before we issue Start-Service here. Without
# it, Start-Service can race the still-completing service reconfiguration
# from CreateServiceAccount.ps1 and throw "service cannot accept control
# messages at this time". Start-Service is idempotent against a service
# already transitioning to Running, so this redundant call is safe.
Start-Sleep -Seconds 2
# Never an agent that would report elsewhere than to your server.
if ($ServerUrl) {
    $addressRefusal = Get-AddressRefusal $ServerUrl
    if ($addressRefusal) {
        Stop-Service -Name "fivenines-agent" -Force -ErrorAction SilentlyContinue
        Write-Error "$addressRefusal The service was stopped." -ErrorAction Continue
        exit 1
    }
}
# Never a service that does not run as its own account: a run over the
# version already installed never reaches the MSI's account step.
try {
    Confirm-AgentServiceAccount
} catch {
    Write-Error $_ -ErrorAction Continue
    exit 1
}
Start-Service -Name "fivenines-agent" -ErrorAction Stop
Start-Sleep -Seconds 3

$svc = Get-Service -Name "fivenines-agent"
Write-Host ("Service status: {0}" -f $svc.Status)
if ($svc.Status -ne "Running") {
    Write-Warning "Service did not reach Running state. Check the WinSW log at C:\ProgramData\fivenines_agent\logs\."
    exit 1
}

# Running, on an agent that stays: see the function. A host whose WMI cannot
# answer keeps the answer of the service alone.
$runFault = ""
try {
    $runFault = Get-AgentRunFault
} catch {
    Write-Warning ("Could not check that the agent keeps running: {0}" -f $_.Exception.Message)
}
if ($runFault) {
    Write-Warning "$runFault Its log, in C:\ProgramData\fivenines_agent\logs\, says why."
    if ($restartPending) {
        # Files in use are replaced at the restart: it may be the cure, and
        # this exit code lets a deployment tool schedule it.
        Write-Warning "Windows needs a restart to finish this install: restart it, then check the agent again."
        exit 3010
    }
    exit 1
}

# The Windows Update helper. A run over the version already installed (or
# the in-place account step) never runs the MSI's helper actions: the
# installed UpdateHelper.ps1 applies the choice then, as it would.
$helperScript = $null
# The 64-bit Program Files, where the MSI puts it, in a 32-bit PowerShell too.
$machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
    [Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
$programFiles = [string]$machine.OpenSubKey("SOFTWARE\Microsoft\Windows\CurrentVersion").GetValue("ProgramFilesDir")
$machine.Dispose()
$helperPath = Join-Path $programFiles "fivenines-agent\UpdateHelper.ps1"
try {
    if (Test-Path -LiteralPath $helperPath -PathType Leaf) {
        $helperScript = $helperPath
    } else {
        # An earlier release put it in the agent's folder (INSTALLFOLDER), the
        # one of the service's executable (WinSW), quoted or not.
        $image = [string](Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\fivenines-agent" -Name ImagePath -ErrorAction Stop).ImagePath
        $match = [regex]::Match($image, '^\s*(?:"([^"]+)"|(\S+))')
        $exe = if ($match.Groups[1].Success) { $match.Groups[1].Value } else { $match.Groups[2].Value }
        $earlier = Join-Path ([System.IO.Path]::GetDirectoryName([Environment]::ExpandEnvironmentVariables($exe))) "UpdateHelper.ps1"
        if (Test-Path -LiteralPath $earlier -PathType Leaf) { $helperScript = $earlier }
    }
} catch {
    $helperScript = $null
}
# No script to apply the choice (a release before the helper, or an install
# folder that cannot be read): never dropped without a word. The agent runs
# either way.
if ($UpdateHelper -and -not $helperScript) {
    Write-Error ("The Windows Update helper was not installed: {0} was not found. The agent is installed and running; a release that has the helper installs that script." -f $helperPath) -ErrorAction Continue
    exit 1
}
if ($NoUpdateHelper -and -not $helperScript) {
    $helperTask = "\Fivenines\fivenines-agent-update-helper"
    $left = $null
    try {
        if (Get-ScheduledTask -TaskPath "\Fivenines\" -TaskName "fivenines-agent-update-helper" -ErrorAction Stop) {
            $left = "its scheduled task {0} is still registered" -f $helperTask
        }
    } catch {
        # Only "not found" is no task: a Task Scheduler that cannot answer is not.
        if ($_.CategoryInfo.Category -ne [System.Management.Automation.ErrorCategory]::ObjectNotFound) {
            $left = "its scheduled task {0} could not be looked up ({1})" -f $helperTask, $_.Exception.Message
        }
    }
    if ($left) {
        Write-Error ("The Windows Update helper was not removed: {0} was not found, and {1}. The agent is installed and running." -f $helperPath, $left) -ErrorAction Continue
        exit 1
    }
    Write-Host "The Windows Update helper is not installed: nothing to turn off."
}
if (($UpdateHelper -or $NoUpdateHelper) -and $helperScript) {
    $mode = if ($UpdateHelper) { "-Enable" } else { "-Disable" }
    & (Get-WindowsPowerShell) -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $helperScript $mode
    if ($LASTEXITCODE -ne 0) {
        Write-Error "The Windows Update helper was not installed (see above)." -ErrorAction Continue
        exit 1
    }
}
$machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
    [Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
$choices = $machine.OpenSubKey("SOFTWARE\Five-Nines.io\fivenines-agent")
$helperOn = $choices -and "$($choices.GetValue('UpdateHelper'))" -eq "1"
if ($choices) { $choices.Dispose() }
$machine.Dispose()
if (-not $helperOn -and $helperScript) {
    Write-Host ""
    Write-Host "Recommended: the Windows Update helper."
    Write-Host "  The agent's account can read when Windows last searched for updates and"
    Write-Host "  whether a restart is pending, but not the list of pending updates: Windows"
    Write-Host "  shows it only to an administrator. The helper is a scheduled task that runs"
    Write-Host "  as SYSTEM once an hour, searches Windows Update's local list (and once a day"
    Write-Host "  the update service the host already uses), and writes what it finds to"
    Write-Host "  $env:ProgramData\fivenines_update_helper, which the agent reads."
    Write-Host "  It is not installed. To install it:"
    Write-Host ("    & '{0}' -NoProfile -ExecutionPolicy Bypass -File '{1}' -Enable" -f (Get-WindowsPowerShell), $helperScript)
    Write-Host "  (or run this script again with -UpdateHelper). -Disable, or -NoUpdateHelper"
    Write-Host "  here, removes it."
}

# The run succeeded: the work directories earlier runs left go again, the
# previous install source included now that msiexec recorded this one. This
# run's stays: when msiexec ran, the MSI in it is the installed product's
# recorded install source, which a repair reads.
Remove-EarlierWorkDirectories -Keep $WorkDir

Write-Host "Done. The agent will appear on $dashboard shortly."

# msiexec asked for a restart (3010): the work is done, and this exit code
# lets a deployment tool (Intune, ConfigMgr) schedule the restart.
if ($restartPending) { exit 3010 }
}
