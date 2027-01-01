# Fivenines Monitoring Agent - Windows updater
#
# Step 5 of the auto-update design (server repo docs/designs/agent-auto-upgrade.md,
# "Windows updater"). Installed by the MSI beside the agent, under Program
# Files (writable by administrators only), and run as SYSTEM by the scheduled
# task \Fivenines\fivenines-agent-updater (every 5 minutes, and at start-up
# after a delay), which the MSI registers (-RegisterTask).
#
# The agent decides, downloads and runs nothing for an update: it writes the
# version the server asked for in %ProgramData%\fivenines_agent\update_request,
# and reports on itself in progress and acked there. This script reads those
# three files without following a link, never writes in that directory, and
# does the rest:
#
#   * the request is checked (version X.Y.Z, retry nonce), against the
#     high-water mark (the highest version committed healthy here) and the
#     failed set (a version that failed here is retried only on a new retry
#     nonce, at most hourly);
#   * the target's ONE signed SHA256SUMS is fetched from the versioned prefix
#     (R2 v<X>/, then GitHub's release), its signature checked with the
#     embedded release key, its VERSION required to be the target, the MSI's
#     digest checked against it, its ProductVersion required to be the
#     target. An Authenticode signature, when the MSI carries one, must be
#     Valid; once the installed release's MSI was signed, an unsigned one is
#     refused over it;
#   * a rollback target is required before anything changes: the installed
#     release's own MSI, kept in %ProgramData%\fivenines_updater\msi with the
#     digest recorded when it was kept (fetched from its versioned prefix and
#     checked the same way, its ProductCode the installed one's, the first
#     time);
#   * pre-flight: msiexec /a of the target into a private work directory, its
#     agent's --version and --check-imports run with a clean environment and
#     an empty CONFIG_DIR (never the agent's .env), and its account step's
#     -PlanOnly: a plan that needs the operator's password stops here
#     (refused / needs_password), a TOKEN missing from the config directory
#     too: no unattended run has either, and the MSI's own refusal comes
#     after Windows Installer removed the running agent;
#   * the install: msiexec /i without TOKEN or any value the agent wrote (the
#     MSI keeps the config directory's TOKEN), ALLOWDOWNGRADE=1 only for a
#     version older than the installed one. 3010 is reboot_pending: the
#     transaction stays open and the run after the reboot judges it;
#   * the service must then run as its own account (its StartName resolved by
#     SID), and the new agent prove itself: progress from a new process on
#     the target for 2 ticks within max(5 minutes, 3 intervals) (at most an
#     hour), then an acked send; answer-class failures or 3 new processes
#     roll back to the kept MSI, network-only failures (or an agent the
#     server switched off) keep the release unconfirmed;
#   * every step is journalled in %ProgramData%\fivenines_updater\journal
#     before it runs, and every run first reconciles an open journal with
#     what is installed, so a crash or a reboot anywhere resumes or rolls
#     back, never guesses. The status file there is what the agent reports
#     (agent_update.py, updater_status);
#   * the install removes this script with the release it came with. While a
#     transaction is open, a copy of it stands in the state directory and a
#     second task (fivenines-agent-updater-recovery) runs that copy: it does
#     nothing while the updater runs, and finishes the transaction when the
#     machine stopped before the next release, its updater included, was in
#     place. Both go once the journal is closed.
#
# The local veto: AutoUpdate=0 under HKLM\SOFTWARE\Five-Nines.io\fivenines-agent
# (the MSI's AUTOUPDATE=0, the bootstraps' -NoAutoUpdate, or -Disable here)
# stops new updates; an open transaction is still completed or rolled back.
#
# Usage (elevated):
#   fivenines_updater.ps1 -Once                 # what the scheduled task runs
#   fivenines_updater.ps1 -Status               # print the status file
#   fivenines_updater.ps1 -Enable | -Disable    # the local veto
#   fivenines_updater.ps1 -UpdateNow [-Version X.Y.Z]
#                                               # now, whatever the backoff
#                                               # (without -Version: the
#                                               # latest release, never older
#                                               # than the installed one)
#   fivenines_updater.ps1 -Features             # what this updater keeps, one
#                                               # name=value per line (no
#                                               # elevation needed)
#   fivenines_updater.ps1 -MinVersionRefresh on | off
#                                               # read the latest release's
#                                               # MIN_VERSION once a day (off
#                                               # by default), whatever the
#                                               # local veto says
#
# A release states the oldest version the updaters still accept
# (MIN_VERSION, under the signed SHA256SUMS). The highest one read here is
# kept in the state directory (min_version) and never goes down: a request
# below it is refused, whatever was committed here; only the rollback of a
# transaction in progress goes below it.

[CmdletBinding(DefaultParameterSetName = "Once")]
param(
    [Parameter(ParameterSetName = "Once")][switch]$Once,
    [Parameter(ParameterSetName = "Status")][switch]$Status,
    [Parameter(ParameterSetName = "Enable")][switch]$Enable,
    [Parameter(ParameterSetName = "Disable")][switch]$Disable,
    [Parameter(ParameterSetName = "UpdateNow")][switch]$UpdateNow,
    [Parameter(ParameterSetName = "UpdateNow")][string]$Version = "",
    [Parameter(ParameterSetName = "Features")][switch]$Features,
    [Parameter(ParameterSetName = "MinVersionRefresh", Mandatory = $true)][ValidateSet("on", "off")][string]$MinVersionRefresh,
    # The MSI's custom actions: register the task (and record AUTOUPDATE when
    # the install was given one, "0" or "1"; empty leaves the veto as it is),
    # and remove the task and the updater's state on a full uninstall.
    [Parameter(ParameterSetName = "RegisterTask")][switch]$RegisterTask,
    [Parameter(ParameterSetName = "RegisterTask")][string]$AutoUpdate = "",
    [Parameter(ParameterSetName = "UnregisterTask")][switch]$UnregisterTask,
    # What the recovery task runs, from the copy of this script it is given.
    [Parameter(ParameterSetName = "Recover")][switch]$Recover
)

$ErrorActionPreference = "Stop"

# ---------------------------------------------------------------------------
# Constants.

$ServiceName = "fivenines-agent"
$ProductName = "Fivenines Monitoring Agent"
$MsiName = "fivenines-agent-windows-amd64.msi"
$AgentExeName = "fivenines-agent-windows-amd64.exe"
# The release mirrors, versioned prefixes only (never latest/): R2, then
# GitHub's release. One manifest per transaction: every file of a
# transaction comes from the mirror that served its SHA256SUMS.
$ReleaseMirrors = @(
    "https://releases.fivenines.io",
    "https://github.com/Five-Nines-io/fivenines_agent/releases/download"
)
# Only for -UpdateNow without -Version: which release is the latest. A hint,
# never trusted: the release it names is fetched from its versioned prefix
# and checked like any other.
$LatestVersionUrl = "https://releases.fivenines.io/latest/VERSION"
$VetoKey = "HKLM:\SOFTWARE\Five-Nines.io\fivenines-agent"
# The boot identity: a volatile key (Windows drops it at every restart)
# under HKLM\SOFTWARE\Five-Nines.io.
$BootKeyName = "fivenines-updater-boot"
# The MSI logs kept in the state directory (msi-<version>.log), newest first.
$KeepMsiLogs = 4
# This script's own folder, MIN_VERSION beside it. The agent may be in another
# one (INSTALLFOLDER): Get-AgentInstallDir.
$AgentInstallDir = $PSScriptRoot
$VetoValue = "AutoUpdate"
$TaskFolder = "\Fivenines\"
$TaskName = "fivenines-agent-updater"
# The recovery task and the copy of this script it runs (in the state
# directory), which exist while a transaction is open only.
$RecoveryTaskName = "fivenines-agent-updater-recovery"
$RecoveryScriptName = "recovery.ps1"
$UpdaterScript = $PSCommandPath
# What it checks the MSI it puts back with: the release's own files.
$RecoveryPrefix = "recovery-"
$RecoveryProof = @("SHA256SUMS", "SHA256SUMS.sig", "VERSION") | ForEach-Object { $RecoveryPrefix + $_ }
$RecoveryTriesMax = 24
# Whatever keeps it from ending the update (a Windows Installer always busy, a
# restart that never comes): 30 days of its runs that act, each at least
# $RecoveryAfter after the one before (some 20 minutes with the task's own 5).
$RecoveryRunsMax = 2160
# The recovery task acts once the machine has been up, and the updater has not
# run, for this long: the updater's own task runs every 5 minutes.
$RecoveryAfter = 900

# The health check (the Linux updater's numbers).
$RequiredTicks = 2
$HealthMin = 300
$HealthMax = 3600
$TickMargin = 120
$HealthPoll = 5
# Two looks further apart than $HealthGap: the machine was suspended or
# restored from a snapshot, or its clock set forward, and the agent may not
# have run meanwhile. The window ends nearly that much later, $HealthGapsMax times
# at most in each wait, a rollback's too. A clock set back, or forward then corrected,
# never leaves more than one whole window to wait.
$HealthGap = 60
$HealthGapsMax = 3
$AnswerFailuresMax = 3
$CrashPidsMax = 3
# How many restarts of the machine open the health window again, whole. The
# next ones, up to the eighth, leave its last two thirds at least: two of the
# agent's intervals. None gives time after that.
$WindowRestartsMax = 3
$WindowRestartsAll = 8
# Two ends of the service's process this close together (the SCM starts it
# again after 10, 30, then 60 seconds) are a crash loop's; a process that
# waits for agent.lock (120 seconds) before it ends is slow, no crash.
$CrashGapMax = 120
# An end this long after a process that reported was last seen alive is that
# process's: three looks ($HealthPoll), one of them slow.
$SeenMargin = 15
# How long a service that is stopping is waited for (WinSW gives the agent 10
# seconds).
$StopWait = 120
# A rollback waits this long for one tick of the version it restored.
$RollbackWait = 300
# A rollback whose msiexec fails is tried again by the next run, then after a
# wait that doubles from 10 minutes, an hour at most: the host may have no
# agent meanwhile.
$RollbackRetryMax = 3600
# How many runs start the service of the release a rollback restored before
# the rollback is closed without it.
$RollbackStartsMax = 3
# The service must reach Running within this after msiexec.
$ServiceWait = 120
# Retries: a new retry nonce at most hourly; a refusal of the release (its
# signature, digest, VERSION) after an hour; a failed download after a
# doubling backoff from 5 minutes, at most 6 hours.
$RetryInterval = 3600
$RefusalBackoff = 3600
$DownloadBackoffMin = 300
$DownloadBackoffMax = 21600
# The daily read of the latest release's MIN_VERSION (-MinVersionRefresh on):
# once a day, a failed one tried again after an hour, all of it within two
# minutes.
$MinVersionPeriod = 86400
$MinVersionRetry = 3600
$MinVersionDeadline = 120
# While that read runs, the time every download must end by.
$script:DownloadsEnd = $null
# Byte caps per download, and the agent files' own caps.
$MsiCap = 314572800
$SmallCap = 65536
$RequestCap = 256
$RecordCap = 1024
# The agent's --version and --check-imports, each.
$SmokeTimeout = 120
# MSIs kept: the installed release and the ones before it, at most this many.
$KeepMsis = 3
# The updater's own log, rotated past this size.
$LogCap = 1048576
# Free space left on every volume a transaction writes to (the Linux
# updater's DOWNLOAD_SPARE_KB): what it writes there, and this, must be
# free before it writes, else failed/disk_space.
$DiskSpare = 52428800

$ProgramDataDir = [Environment]::GetFolderPath("CommonApplicationData")
$AgentConfigDir = Join-Path $ProgramDataDir "fivenines_agent"
$StateDir = Join-Path $ProgramDataDir "fivenines_updater"
$MsiDir = Join-Path $StateDir "msi"
# Where Windows Installer keeps its copy of every package it installs.
$WindowsDir = [Environment]::GetFolderPath("Windows")
$InstallerCacheDir = Join-Path $WindowsDir "Installer"
# What it keeps there while it changes the machine, and leaves when it is
# stopped in the middle: the next msiexec, of any package, undoes that.
$InstallerOpenFile = Join-Path $InstallerCacheDir "inprogressinstallinfo.ipi"
# Where the MSI installs the agent: its INSTALLFOLDER, which the updater
# never sets (an earlier custom folder is not kept by an upgrade).
$MsiInstallDir = Join-Path ([Environment]::GetFolderPath("ProgramFiles")) "fivenines-agent"

$VersionPattern = '^(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\z'
$NoncePattern = '^[A-Za-z0-9:._-]{1,64}\z'
$ModulePattern = '^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*\z'

# ---------------------------------------------------------------------------
# Helpers shared with the bootstraps, kept identical to fivenines_update.ps1's
# (windows.yml checks it).

# Runs msiexec and returns its exit code (1601/1618 retried); identical in the bootstraps.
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

# One value of an MSI's Property table (read-only), or $null.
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

# The release signing public key (release_signing_pubkey embeds the same).
function Get-ReleaseSigningKey {
    return @'
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEYEeNw0yIcXeLpQifrLGT7iU02K9R
36O9k+TrWYiVYF2xyCrykF3qFkwOOAl+gbFmi6c/9oFsMFcuinr8p9UJtw==
-----END PUBLIC KEY-----
'@
}

# openssl's DER ECDSA signature as P1363 (r || s).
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

# Whether $Signature is the release key's signature over $Manifest.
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

# The digest a sha256sum-format manifest lists for $Name, or $null.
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

# An account name as the service's StartName spells it, resolved to its SID.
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

# Whether the service logs on as an account other than the built-in ones.
function Test-ServiceRunsAsAgentAccount {
    try {
        $objectName = [string](Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\fivenines-agent" -Name ObjectName -ErrorAction Stop).ObjectName
        if (-not $objectName) { return $false }
        return (Resolve-ServiceAccountSid $objectName).Value -notin @("S-1-5-18", "S-1-5-19", "S-1-5-20")
    } catch {
        return $false
    }
}

# ---------------------------------------------------------------------------
# Output and the updater's log (in its state directory, which only SYSTEM and
# Administrators can write).

function Write-UpdaterLog {
    param([string]$Message)

    $line = "{0} {1}" -f [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ"), $Message
    Write-Host $line
    if (-not $script:StateReady) { return }
    try {
        $log = Join-Path $StateDir "updater.log"
        $item = Get-Item -LiteralPath $log -Force -ErrorAction SilentlyContinue
        if ($item -and $item.Length -gt $LogCap) {
            Move-Item -LiteralPath $log -Destination (Join-Path $StateDir "updater.log.1") -Force
        }
        [System.IO.File]::AppendAllText($log, $line + "`r`n", [System.Text.Encoding]::ASCII)
    } catch {
        Write-Host ("(the updater log cannot be written: {0})" -f $_.Exception.Message)
    }
}

# A failure of a transaction step: its result (refused, failed) and its
# reason, a word of the closed vocabulary the agent reports and the server
# reads, never free text from a remote answer.
function New-UpdaterFailure {
    param([string]$Result, [string]$Reason, [string]$Message)

    $failure = New-Object System.InvalidOperationException $Message
    $failure.Data["UpdaterResult"] = $Result
    $failure.Data["UpdaterReason"] = $Reason
    return $failure
}

function Get-Epoch {
    return [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
}

# A version as Windows Installer reads it (a missing component as 0), or
# $null when it is not one of digits.
function ConvertTo-UpdaterVersion {
    param([string]$Text)

    $parsed = $null
    if ($Text -cnotmatch '^[0-9]+(\.[0-9]+){1,3}\z' -or -not [version]::TryParse($Text, [ref]$parsed)) { return $null }
    return New-Object System.Version -ArgumentList @($parsed.Major, $parsed.Minor, [Math]::Max($parsed.Build, 0), [Math]::Max($parsed.Revision, 0))
}

function Test-ReleaseVersion {
    param([string]$Text)

    return [bool]($Text -cmatch $VersionPattern)
}

# -1, 0 or 1 as $A is older than, equal to or newer than $B (both X.Y.Z).
function Compare-ReleaseVersion {
    param([string]$A, [string]$B)

    return (ConvertTo-UpdaterVersion $A).CompareTo((ConvertTo-UpdaterVersion $B))
}

# key=value lines into a hashtable, the first value of a key kept; keys are
# lowercase words, values taken as they are (each caller holds them to its
# grammar).
function ConvertFrom-KeyValue {
    param([string]$Text)

    $values = @{}
    if (-not $Text) { return $values }
    foreach ($line in ($Text -split "`n")) {
        $m = [regex]::Match($line.TrimEnd("`r"), '^([a-z_]{1,32})=(.*)$')
        if ($m.Success -and -not $values.ContainsKey($m.Groups[1].Value)) {
            $values[$m.Groups[1].Value] = $m.Groups[2].Value
        }
    }
    return $values
}

function ConvertTo-KeyValue {
    param([System.Collections.IDictionary]$Values, [string[]]$Order)

    $lines = foreach ($key in $Order) { "{0}={1}" -f $key, $Values[$key] }
    return (@($lines) -join "`n") + "`n"
}

# A non-negative integer of at most 12 digits, or $null.
function ConvertTo-Count {
    param([string]$Text)

    if ($Text -cmatch '^[0-9]{1,12}\z') { return [long]$Text }
    return $null
}

# ---------------------------------------------------------------------------
# A directory looked at through one opening.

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

# ---------------------------------------------------------------------------
# The updater's state directory: %ProgramData%\fivenines_updater, owned by
# SYSTEM or Administrators, its DACL protected: SYSTEM and Administrators
# FullControl, the agent's account read (it reports the status file). Any
# local user may create a directory under %ProgramData%: one this script did
# not make so (another owner, a link) is refused, never used, and the
# updater does nothing until an administrator removes it. Files in it are
# then written by name: only SYSTEM and Administrators can change it.

function New-StateDirectorySecurity {
    param([string]$AgentSid)

    $security = New-Object System.Security.AccessControl.DirectorySecurity
    $security.SetOwner((New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")))
    $security.SetAccessRuleProtection($true, $false)
    foreach ($sid in @("S-1-5-18", "S-1-5-32-544")) {
        $security.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            (New-Object System.Security.Principal.SecurityIdentifier($sid)),
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            [System.Security.AccessControl.InheritanceFlags]"ContainerInherit, ObjectInherit",
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow)))
    }
    if ($AgentSid) {
        $security.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            (New-Object System.Security.Principal.SecurityIdentifier($AgentSid)),
            [System.Security.AccessControl.FileSystemRights]::ReadAndExecute,
            [System.Security.AccessControl.InheritanceFlags]::None,
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow)))
    }
    return $security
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

# Kept open until the end of the run (Close-StateDirectory).
function Initialize-StateDirectory {
    $agentSid = Get-AgentServiceSid
    $expected = @("S-1-5-18", "S-1-5-32-544")
    if ($agentSid) { $expected += $agentSid }
    Close-StateDirectory
    Initialize-HandleTypes
    $script:StateHeld = [FiveninesDirectory]::Open($StateDir)
    if (-not $script:StateHeld) {
        [System.IO.Directory]::CreateDirectory($StateDir, (New-StateDirectorySecurity $agentSid)) | Out-Null
        $script:StateHeld = [FiveninesDirectory]::Open($StateDir)
        if (-not $script:StateHeld) { throw "$StateDir went away as it was made." }
    }
    try {
        if (-not (Test-StateDirectoryRights $agentSid $expected)) {
            Set-Acl -LiteralPath $StateDir -AclObject (New-StateDirectorySecurity $agentSid)
            if (-not (Test-StateDirectoryRights $agentSid $expected)) { throw "the rights of $StateDir are not the updater's, and could not be set." }
        }
        foreach ($sub in @($MsiDir)) {
            $subItem = Get-Item -LiteralPath $sub -Force -ErrorAction SilentlyContinue
            if (-not $subItem) {
                New-Item -ItemType Directory -Path $sub | Out-Null
            } elseif (-not $subItem.PSIsContainer -or ([int]$subItem.Attributes -band 0x400) -ne 0) {
                throw "$sub is not a plain directory."
            }
        }
    } catch {
        Close-StateDirectory
        throw
    }
    $script:StateReady = $true
}

# Whether the state directory held open has the rights this script gives it.
# Throws when it is not one this script uses, whatever its rights.
function Test-StateDirectoryRights {
    param([string]$AgentSid, [string[]]$Expected)

    if (-not $script:StateHeld.IsPlain()) {
        throw "$StateDir is not a plain directory (a file, a junction or a symbolic link): remove it, the updater makes its own."
    }
    $acl = Get-DirectoryAcl $script:StateHeld
    $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($owner -notin @("S-1-5-18", "S-1-5-32-544")) {
        throw "$StateDir is owned by $owner, not by SYSTEM or Administrators: remove it, the updater makes its own."
    }
    $rules = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
    $granted = @($rules | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
    $agentWrites = @($rules | Where-Object {
        $_.IdentityReference.Value -eq $AgentSid -and $_.AccessControlType -eq "Allow" -and
        # WriteData, AppendData, WriteExtendedAttributes, DeleteSubdirectoriesAndFiles,
        # WriteAttributes, Delete, ChangePermissions, TakeOwnership, GenericWrite, GenericAll.
        (([int]$_.FileSystemRights -band 0x500D0156) -ne 0 -or [int]$_.InheritanceFlags -ne 0)
    }).Count -gt 0
    return ($acl.AreAccessRulesProtected -and -not $agentWrites -and
        ($granted -join ",") -eq ((@($Expected) | Sort-Object -Unique) -join ","))
}

function Close-StateDirectory {
    if ($script:StateHeld) { $script:StateHeld.Dispose() }
    $script:StateHeld = $null
    $script:StateReady = $false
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

function Read-StateText {
    param([string]$Name)

    $path = Join-Path $StateDir $Name
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return $null }
    return [System.IO.File]::ReadAllText($path, [System.Text.Encoding]::ASCII)
}

function Get-StateValues {
    param([string]$Name)

    return ConvertFrom-KeyValue (Read-StateText $Name)
}

# The file's own ACL read first: Set-Acl writes all of what it is given.
function Set-AdministratorsOwner {
    param([string]$Path)

    $security = Get-Acl -LiteralPath $Path
    $security.SetOwner((New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")))
    Set-Acl -LiteralPath $Path -AclObject $security
}

# Written through a temporary file in the same directory, flushed, then
# moved over the file: a run cut short leaves the previous file whole.
# -AdministratorsOwn gives it to Administrators first, for a file other
# programs read: an administrator's own run could leave it that user's.
function Write-StateText {
    param([string]$Name, [string]$Text, [switch]$AdministratorsOwn)

    $path = Join-Path $StateDir $Name
    $temporary = Join-Path $StateDir (".{0}.tmp" -f $Name)
    $bytes = [System.Text.Encoding]::ASCII.GetBytes($Text)
    $stream = New-Object System.IO.FileStream($temporary, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try {
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush($true)
    } finally {
        $stream.Dispose()
    }
    if ($AdministratorsOwn) {
        Set-AdministratorsOwner $temporary
    }
    if (Test-Path -LiteralPath $path) {
        # No backup file: PowerShell would pass $null as "", an illegal path.
        [System.IO.File]::Replace($temporary, $path, [NullString]::Value)
    } else {
        [System.IO.File]::Move($temporary, $path)
    }
}

function Remove-StateFile {
    param([string]$Name)

    Remove-Item -LiteralPath (Join-Path $StateDir $Name) -Force -ErrorAction SilentlyContinue
}

# ---------------------------------------------------------------------------
# The transaction journal: one key=value file, written before each step.

$JournalKeys = @("phase", "target", "from", "from_code", "account", "account_name", "mode", "started", "window_from", "window", "window_boot", "window_restarts", "boot", "rollback_at", "rollback_failures", "rollback_after", "rollback_starts", "recovery_runs", "pid_before", "reason", "nonce")

function Get-Journal {
    $values = Get-StateValues "journal"
    if (-not $values["phase"]) { return $null }
    return $values
}

function Save-Journal {
    param([hashtable]$Journal)

    Write-StateText "journal" (ConvertTo-KeyValue $Journal $JournalKeys)
}

function Clear-Journal {
    Remove-StateFile "journal"
}

# The current boot, as an identity: a random id kept in a volatile registry
# key, which Windows drops at every restart (the OS's boot time moves
# whenever the clock is set). Throws when it cannot be read or made, so a
# pending reboot is never taken for done.
function Get-BootId {
    $parent = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey("SOFTWARE\Five-Nines.io")
    if (-not $parent) { throw "HKLM\SOFTWARE\Five-Nines.io cannot be opened" }
    try {
        $key = $parent.CreateSubKey($BootKeyName, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [Microsoft.Win32.RegistryOptions]::Volatile)
    } finally {
        $parent.Dispose()
    }
    if (-not $key) { throw "the boot identity key cannot be opened" }
    try {
        $id = [string]$key.GetValue("id")
        if ($id -cnotmatch '^[0-9a-f]{32}\z') {
            $id = [Guid]::NewGuid().ToString("N")
            $key.SetValue("id", $id, [Microsoft.Win32.RegistryValueKind]::String)
        }
        return $id
    } finally {
        $key.Dispose()
    }
}

# ---------------------------------------------------------------------------
# The kept MSIs: msi\<version>.msi, each listed in the file msis with the
# digest recorded when it was kept, its ProductCode, whether it carried a
# valid Authenticode signature and whether it was committed healthy here.
# A kept MSI is installed again only when its digest is still the recorded
# one.

function Get-KeptMsis {
    $kept = @{}
    $text = Read-StateText "msis"
    if (-not $text) { return $kept }
    foreach ($line in ($text -split "`n")) {
        $fields = @{}
        foreach ($pair in ($line.Trim() -split ' ')) {
            $m = [regex]::Match($pair, '^([a-z0-9]+)=(.*)$')
            if ($m.Success) { $fields[$m.Groups[1].Value] = $m.Groups[2].Value }
        }
        if ((Test-ReleaseVersion $fields["version"]) -and $fields["sha256"] -cmatch '^[0-9a-f]{64}\z' -and
            $fields["code"] -cmatch '^\{[0-9A-F-]{36}\}\z') {
            $kept[$fields["version"]] = @{
                Version = $fields["version"]; Sha = $fields["sha256"]; Code = $fields["code"]
                Signed = ($fields["signed"] -eq "1"); Committed = ($fields["committed"] -eq "1")
            }
        }
    }
    return $kept
}

function Save-KeptMsis {
    param([hashtable]$Kept)

    $lines = foreach ($v in ($Kept.Keys | Sort-Object { ConvertTo-UpdaterVersion $_ })) {
        $e = $Kept[$v]
        "version={0} sha256={1} code={2} signed={3} committed={4}" -f $e.Version, $e.Sha, $e.Code, [int][bool]$e.Signed, [int][bool]$e.Committed
    }
    Write-StateText "msis" ((@($lines) -join "`n") + "`n")
}

function Get-KeptMsiPath {
    param([string]$Version)

    return Join-Path $MsiDir ("{0}.msi" -f $Version)
}

# The kept MSI of $Version when it is there with its recorded digest, else
# $null.
function Get-VerifiedKeptMsi {
    param([string]$Version)

    $entry = (Get-KeptMsis)[$Version]
    if (-not $entry) { return $null }
    $path = Get-KeptMsiPath $Version
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return $null }
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -ne $entry.Sha) {
        Write-UpdaterLog ("the kept MSI of {0} no longer has its recorded digest: dropped" -f $Version)
        return $null
    }
    return $entry
}

function Add-KeptMsi {
    param([string]$Version, [string]$Source, [string]$Sha, [string]$Code, [bool]$Signed, [bool]$Committed)

    $path = Get-KeptMsiPath $Version
    if ($Source -ne $path) {
        try {
            Copy-Item -LiteralPath $Source -Destination $path -Force
        } catch {
            # Never a partial copy left behind (a disk that filled up).
            Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
            throw
        }
    }
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -ne $Sha) {
        Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
        throw "the copy of $Version's MSI does not have its digest"
    }
    $kept = Get-KeptMsis
    $kept[$Version] = @{ Version = $Version; Sha = $Sha; Code = $Code; Signed = $Signed; Committed = $Committed }
    try {
        Save-KeptMsis $kept
    } catch {
        # Never a copy its index does not name (a disk that filled up).
        if ($Source -ne $path) { Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue }
        throw
    }
}

function Set-KeptMsiCommitted {
    param([string]$Version)

    $kept = Get-KeptMsis
    if ($kept[$Version]) {
        $kept[$Version].Committed = $true
        Save-KeptMsis $kept
    }
}

function Remove-KeptMsi {
    param([string]$Version)

    # The file first: its room comes back even when the index cannot be
    # written (a full disk), and an entry whose file is gone is no kept MSI.
    Remove-Item -LiteralPath (Get-KeptMsiPath $Version) -Force -ErrorAction SilentlyContinue
    $kept = Get-KeptMsis
    if ($kept.ContainsKey($Version)) {
        $kept.Remove($Version)
        Save-KeptMsis $kept
    }
}

# A release that failed here: its MSI goes unless it was committed healthy
# here before, the only copy a switch back to it below the floor can use
# (the failed set already holds it until a new retry nonce).
function Remove-FailedKeptMsi {
    param([string]$Version)

    $entry = (Get-KeptMsis)[$Version]
    if ($entry -and $entry.Committed) { return }
    Remove-KeptMsi $Version
}

# Keeps the installed release's MSI and the newest committed ones below
# $KeepMsis; every MSI file the list does not name goes.
function Limit-KeptMsis {
    param([string]$Live)

    $kept = Get-KeptMsis
    $order = @($kept.Keys | Where-Object { $_ -ne $Live } | Sort-Object { ConvertTo-UpdaterVersion $_ } -Descending)
    $room = $KeepMsis - 1
    foreach ($v in $order) {
        if ($room -gt 0 -and $kept[$v].Committed) {
            $room--
            continue
        }
        $kept.Remove($v)
    }
    Save-KeptMsis $kept
    foreach ($file in @(Get-ChildItem -LiteralPath $MsiDir -Force -File -ErrorAction SilentlyContinue)) {
        $name = [System.IO.Path]::GetFileNameWithoutExtension($file.Name)
        if (-not $kept.ContainsKey($name) -or $file.Extension -ne ".msi") {
            Remove-Item -LiteralPath $file.FullName -Force -ErrorAction SilentlyContinue
        }
    }
}

# ---------------------------------------------------------------------------
# High-water mark, failed set, backoff, last outcome.

function Get-HighWater {
    $v = (Get-StateValues "high_water")["version"]
    if (Test-ReleaseVersion $v) { return $v }
    return ""
}

function Set-HighWater {
    param([string]$Version)

    $current = Get-HighWater
    if (-not $current -or (Compare-ReleaseVersion $Version $current) -gt 0) {
        Write-StateText "high_water" ("version={0}`n" -f $Version)
    }
}

# The oldest version the updaters still accept, as the releases read here
# stated it: the highest value seen, "" when none was recorded yet. Other
# programs read the file: its path, owner, rights and content are a contract
# (tests/fixtures/min_version_contract.json).
function Get-MinVersion {
    $v = (Get-StateValues "min_version")["version"]
    if (Test-ReleaseVersion $v) { return $v }
    return ""
}

function Set-MinVersion {
    param([string]$Version)

    $current = Get-MinVersion
    if (-not $current -and (Read-StateText "min_version")) {
        Write-UpdaterLog ("the record of the oldest accepted version cannot be read: it starts again at {0}" -f $Version)
    }
    if (-not $current -or (Compare-ReleaseVersion $Version $current) -gt 0) {
        Write-StateText "min_version" ("version={0}`n" -f $Version) -AdministratorsOwn
    }
}

# What is not a version is refused: every caller has checked it already, and
# this holds without them.
function Test-BelowMinVersion {
    param([string]$Version)

    if (-not (Test-ReleaseVersion $Version)) { return $true }
    $floor = Get-MinVersion
    return [bool]($floor -and (Compare-ReleaseVersion $Version $floor) -lt 0)
}

# The version a MIN_VERSION file of at most 64 bytes holds, "" when it holds
# anything else.
function Read-MinVersionFile {
    param([string]$Path)

    if ((Get-Item -LiteralPath $Path -Force).Length -gt 64) { return "" }
    $text = [System.Text.Encoding]::ASCII.GetString([System.IO.File]::ReadAllBytes($Path)) -creplace '\r?\n\z', ''
    if (Test-ReleaseVersion $text) { return $text }
    return ""
}

# Raises the recorded floor to the MIN_VERSION the installed package put
# beside this script: what a manual install, which shows the updater no
# manifest, brings. Writes the file on the first run, 0.0.0 included. One
# that cannot be used (no plain file, one another account could change, no
# version in it) changes nothing, and is said once, not at every run.
function Update-MinVersionFromPackage {
    Set-MinVersion "0.0.0"
    $path = Join-Path $AgentInstallDir "MIN_VERSION"
    $ignored = ""
    if (Test-Path -LiteralPath $path) {
        $value = ""
        $what = "unreadable"
        try {
            $item = Get-Item -LiteralPath $path -Force
            $what = "{0} {1}" -f $item.LastWriteTimeUtc.Ticks, $(if ($item.PSIsContainer) { "directory" } else { $item.Length })
            if (-not $item.PSIsContainer -and ([int]$item.Attributes -band 0x400) -eq 0 -and -not (Get-UnsafeScriptPath $path)) {
                $value = Read-MinVersionFile $path
            }
        } catch {
            $value = ""
        }
        if ($value) { Set-MinVersion $value } else { $ignored = "file={0}`n" -f $what }
    }
    if ($ignored -ceq [string](Read-StateText "min_version_ignored")) { return }
    if (-not $ignored) {
        Remove-StateFile "min_version_ignored"
        return
    }
    Write-UpdaterLog ("{0} is ignored: no MIN_VERSION file only administrators can change" -f $path)
    Write-StateText "min_version_ignored" $ignored
}

# version -> retry nonce it failed under ("" when none).
function Get-FailedSet {
    $failed = @{}
    $text = Read-StateText "failed"
    if (-not $text) { return $failed }
    foreach ($line in ($text -split "`n")) {
        $parts = $line.Trim() -split ' '
        if (Test-ReleaseVersion $parts[0]) {
            $nonce = if ($parts.Count -gt 1 -and $parts[1] -cmatch $NoncePattern) { $parts[1] } else { "" }
            $failed[$parts[0]] = $nonce
        }
    }
    return $failed
}

function Save-FailedSet {
    param([hashtable]$Failed)

    $lines = foreach ($v in $Failed.Keys) { ("{0} {1}" -f $v, $Failed[$v]).Trim() }
    Write-StateText "failed" ((@($lines) -join "`n") + "`n")
}

function Add-Failed {
    param([string]$Version, [string]$Nonce)

    $failed = Get-FailedSet
    $failed[$Version] = $Nonce
    Save-FailedSet $failed
}

function Remove-Failed {
    param([string]$Version)

    $failed = Get-FailedSet
    if ($failed.ContainsKey($Version)) {
        $failed.Remove($Version)
        Save-FailedSet $failed
    }
}

# version -> @{ Until; Count }.
function Get-Backoffs {
    $backoffs = @{}
    $text = Read-StateText "backoff"
    if (-not $text) { return $backoffs }
    foreach ($line in ($text -split "`n")) {
        $parts = $line.Trim() -split ' '
        if ($parts.Count -eq 3 -and (Test-ReleaseVersion $parts[0]) -and (ConvertTo-Count $parts[1]) -ne $null -and (ConvertTo-Count $parts[2]) -ne $null) {
            $backoffs[$parts[0]] = @{ Until = [long]$parts[1]; Count = [long]$parts[2] }
        }
    }
    return $backoffs
}

function Save-Backoffs {
    param([hashtable]$Backoffs)

    $lines = foreach ($v in $Backoffs.Keys) { "{0} {1} {2}" -f $v, $Backoffs[$v].Until, $Backoffs[$v].Count }
    Write-StateText "backoff" ((@($lines) -join "`n") + "`n")
}

function Set-Backoff {
    param([string]$Version, [long]$Seconds, [long]$Count = 0)

    $backoffs = Get-Backoffs
    $backoffs[$Version] = @{ Until = (Get-Epoch) + $Seconds; Count = $Count }
    Save-Backoffs $backoffs
}

# A backoff that doubles from $Base at each failure, at most $DownloadBackoffMax.
function Set-DoublingBackoff {
    param([string]$Version, [long]$Base)

    $previous = (Get-Backoffs)[$Version]
    $count = if ($previous) { $previous.Count + 1 } else { 0 }
    $seconds = $Base
    for ($i = 0; $i -lt $count -and $seconds -lt $DownloadBackoffMax; $i++) { $seconds *= 2 }
    Set-Backoff $Version ([Math]::Min($seconds, $DownloadBackoffMax)) $count
}

function Clear-Backoff {
    param([string]$Version)

    $backoffs = Get-Backoffs
    if ($backoffs.ContainsKey($Version)) {
        $backoffs.Remove($Version)
        Save-Backoffs $backoffs
    }
}

function Set-LastOutcome {
    param([string]$Version, [string]$From, [string]$Result, [string]$Reason)

    $values = @{ version = $Version; from = $From; result = $Result; reason = $Reason; at = (Get-Epoch) }
    Write-StateText "last" (ConvertTo-KeyValue $values @("version", "from", "result", "reason", "at"))
}

# ---------------------------------------------------------------------------
# The local veto and the status file the agent reads (key=value lines,
# agent_update.updater_status).

# AutoUpdate=0 (a DWORD or a string) turns new updates off; absent or
# anything else leaves them on. The key is the MSI's, under HKLM\SOFTWARE,
# which only administrators can change.
function Test-UpdaterEnabled {
    $value = (Get-ItemProperty -LiteralPath $VetoKey -Name $VetoValue -ErrorAction SilentlyContinue).$VetoValue
    return -not ($null -ne $value -and "$value" -eq "0")
}

function Set-UpdaterEnabled {
    param([bool]$Enabled)

    if (-not (Test-Path -LiteralPath $VetoKey)) { New-Item -Path $VetoKey -Force | Out-Null }
    New-ItemProperty -LiteralPath $VetoKey -Name $VetoValue -Value ([int]$Enabled) -PropertyType DWord -Force | Out-Null
}

function Write-UpdaterStatus {
    # Written without the version too: an installed product that cannot be
    # told is the run's error, never a status that stays old.
    $installed = try { Get-InstalledAgent } catch { $null }
    $onDisk = @()
    $kept = Get-KeptMsis
    foreach ($v in $kept.Keys) {
        if ($kept[$v].Committed -and -not (Test-BelowMinVersion $v) -and (Test-Path -LiteralPath (Get-KeptMsiPath $v) -PathType Leaf)) { $onDisk += $v }
    }
    $onDisk = @($onDisk | Sort-Object { ConvertTo-UpdaterVersion $_ })
    $last = Get-StateValues "last"
    $values = [ordered]@{
        updater = "windows"
        updater_version = $(if ($installed) { $installed.Version } else { "" })
        enabled = [int](Test-UpdaterEnabled)
        last_run = (Get-Epoch)
        high_water = (Get-HighWater)
        min_version = (Get-MinVersion)
        on_disk = ($onDisk -join " ")
        last_version = $last["version"]
        last_from = $last["from"]
        last_result = $last["result"]
        last_reason = $last["reason"]
        last_at = $last["at"]
    }
    Write-StateText "status" (ConvertTo-KeyValue $values @($values.Keys))
    # The one file the agent's account reads: the directory grants it no
    # inherited right, so none of the updater's other files (its lock, its
    # journal, the MSIs and their logs) is open to it.
    $security = New-Object System.Security.AccessControl.FileSecurity
    $security.SetOwner((New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")))
    $security.SetAccessRuleProtection($true, $false)
    foreach ($sid in @("S-1-5-18", "S-1-5-32-544")) {
        $security.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            (New-Object System.Security.Principal.SecurityIdentifier($sid)),
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            [System.Security.AccessControl.AccessControlType]::Allow)))
    }
    $agentSid = Get-AgentServiceSid
    if ($agentSid) {
        $security.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            (New-Object System.Security.Principal.SecurityIdentifier($agentSid)),
            [System.Security.AccessControl.FileSystemRights]::Read,
            [System.Security.AccessControl.AccessControlType]::Allow)))
    }
    Set-Acl -LiteralPath (Join-Path $StateDir "status") -AclObject $security
}

# ---------------------------------------------------------------------------
# The installed agent and its service.

# Whether Windows Installer knows $ProductCode as installed
# (INSTALLSTATE_DEFAULT). $false only when it answers that it does not;
# $true too when the question itself fails.
function Test-ProductInstalled {
    param([string]$ProductCode)

    $installer = $null
    try {
        $installer = New-Object -ComObject WindowsInstaller.Installer
        return $installer.GetType().InvokeMember("ProductState", "GetProperty", $null, $installer, @($ProductCode)) -eq 5
    } catch {
        return $true
    } finally {
        if ($installer) { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($installer) }
    }
}

# The installed product as Apps & Features lists it: @{ ProductCode; Version }
# (Version as X.Y.Z), or $null. One that Windows Installer does not know is
# what a removal left there, alone too: an update that removed the agent and
# then failed must not take it for another one. Two real ones throw: no update
# decides between them.
function Get-InstalledAgent {
    $entries = @(Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*" -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -match $ProductName })
    $entries = @($entries | Where-Object { Test-ProductInstalled ([string]$_.PSChildName) })
    if ($entries.Count -eq 0) { return $null }
    if ($entries.Count -gt 1) { throw "more than one $ProductName is installed" }
    $parsed = ConvertTo-UpdaterVersion ([string]$entries[0].DisplayVersion)
    if (-not $parsed -or $parsed.Revision -ne 0) { throw ("the installed agent's version ('{0}') is not X.Y.Z" -f $entries[0].DisplayVersion) }
    return @{ ProductCode = [string]$entries[0].PSChildName; Version = ("{0}.{1}.{2}" -f $parsed.Major, $parsed.Minor, $parsed.Build) }
}

# Whether Windows Installer is running an installation (its _MSIExecute
# mutex is held while one is in progress).
function Test-InstallInProgress {
    $mutex = $null
    try {
        $mutex = [System.Threading.Mutex]::OpenExisting("Global\_MSIExecute")
        return $true
    } catch {
        return $false
    } finally {
        if ($mutex) { $mutex.Dispose() }
    }
}

# Waits up to $Seconds for the service to run, starting it (once) when it is
# stopped and registered to run as its own account. $true when it runs as
# that account. -CrashesSince (epoch): given up as soon as the service ended
# by itself $CrashPidsMax times since (an agent that ends right after its
# start is never seen Running). The looks are counted, not the clock read: a
# machine suspended meanwhile keeps what is left of the wait.
function Wait-AgentService {
    param([int]$Seconds = $ServiceWait, [long]$CrashesSince = 0)

    $started = $false
    for ($left = $Seconds; $left -gt 0; $left -= 2) {
        $service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        if (-not $service -or -not (Test-ServiceRunsAsAgentAccount)) { return $false }
        if ($service.Status -eq "Running") { return $true }
        if ($service.Status -eq "Stopped" -and -not $started) {
            & sc.exe start $ServiceName | Out-Null
            $started = $true
        }
        if ($CrashesSince -gt 0 -and (Get-ServiceCrashCount $CrashesSince) -ge $CrashPidsMax) { return $false }
        Start-Sleep -Seconds 2
    }
    return $false
}

# Did somebody stop the agent's service? An install would start it again.
# One that is stopping is waited for, $StopWait seconds at most: a stop, a
# restart and a crash are told apart by what comes next, and one still
# stopping then counts as stopped.
# One that ended by itself keeps another exit code (1067 for a process that
# died) and is not stopped: the new version may be its cure, unless somebody
# disabled the service since. 1077 is a service nothing has started since the
# boot (its start is delayed, or it is disabled). A state that cannot be read
# counts as not stopped, unless a stop had just been seen under way.
function Test-AgentStoppedByHand {
    for ($left = $StopWait; ; $left -= 2) {
        try {
            $service = Get-CimInstance Win32_Service -Filter ("Name = '{0}'" -f $ServiceName) -OperationTimeoutSec 30 -ErrorAction Stop
        } catch {
            # Less than $StopWait is left only once a stop was seen under way.
            return $left -lt $StopWait
        }
        if (-not $service -or $service.State -ne "Stop Pending") { break }
        if ($left -le 0) { return $true }
        Start-Sleep -Seconds 2
    }
    return [bool]($service -and $service.State -eq "Stopped" -and
        ($service.ExitCode -in 0, 1077 -or $service.StartMode -eq "Disabled"))
}

# ---------------------------------------------------------------------------
# The agent's files: update_request, progress, acked, TOKEN, read through
# handles (Read-AgentFile below), never written.

function Read-AgentRecord {
    param([string]$Name, [int]$Cap = $RecordCap)

    try {
        $text = Read-AgentFile -Name $Name -MaxBytes $Cap
    } catch {
        Write-UpdaterLog ("refusing {0}: {1}" -f $Name, $_.Exception.GetBaseException().Message)
        return $null
    }
    if ($null -eq $text) { return $null }
    return ConvertFrom-KeyValue $text
}

# The request, @{ Version; Retry }, or $null (none, refused, or no valid
# version; an invalid retry nonce alone is dropped).
function Read-UpdateRequest {
    $values = Read-AgentRecord -Name "update_request" -Cap $RequestCap
    if ($null -eq $values) { return $null }
    if (-not (Test-ReleaseVersion $values["version"])) {
        Write-UpdaterLog "refusing update_request: no valid version"
        return $null
    }
    $retry = if ($values["retry"] -cmatch $NoncePattern) { $values["retry"] } else { "" }
    return @{ Version = $values["version"]; Retry = $retry }
}

function Read-Progress {
    $values = Read-AgentRecord -Name "progress"
    if ($null -eq $values) { return $null }
    $interval = ConvertTo-Count $values["interval"]
    if ($null -eq $interval -or $interval -lt 1 -or $interval -gt 86400) { $interval = 60 }
    $ticks = ConvertTo-Count $values["ticks"]
    $idle = ConvertTo-Count $values["idle_ticks"]
    return @{
        Pid = (ConvertTo-Count $values["pid"])
        Version = $(if (Test-ReleaseVersion $values["version"]) { $values["version"] } else { "" })
        Ticks = $(if ($null -ne $ticks) { $ticks } else { 0 })
        Idle = $(if ($null -ne $idle) { $idle } else { 0 })
        Interval = $interval
    }
}

function Read-Acked {
    $values = Read-AgentRecord -Name "acked"
    if ($null -eq $values) { return $null }
    $record = @{
        Pid = (ConvertTo-Count $values["pid"])
        Version = $(if (Test-ReleaseVersion $values["version"]) { $values["version"] } else { "" })
    }
    foreach ($key in @("ok", "network", "answer")) {
        $n = ConvertTo-Count $values[$key]
        $record[$key] = $(if ($null -ne $n) { $n } else { 0 })
    }
    return $record
}

# ---------------------------------------------------------------------------
# The agent's files, read through handles. The agent's account can change
# anything in %ProgramData%\fivenines_agent, so a read by name would follow
# whatever it put there (a junction, a symbolic link, a hard link to a file
# of SYSTEM's, a named pipe that never answers). The directory is opened
# without following a link at it, never shared for deletion (it cannot be
# renamed or replaced meanwhile; shared for writing, so the agent can still
# replace its state files), and must be a plain directory at its own path
# under %ProgramData%; the file is opened without following a link either,
# and must be a disk file with one name, owned by the agent's account, at
# most $MaxBytes, at its own path in it. Nothing is ever written there.

# This type and FiveninesDirectory, one compilation a run, before the state
# directory was looked at: in a directory of its own (New-CompileDirectory),
# or, where .NET gives SYSTEM a temporary directory of its own whatever TEMP
# says, in that one, which other accounts cannot open. Each is made only when
# this session does not have it: an administrator's may have run another
# release's updater.
function Initialize-HandleTypes {
    $source = Get-DirectoryTypeSource
    if ("FiveninesDirectory" -as [type]) {
        if ("FiveninesAgentFile" -as [type]) { return }
        # Its "using" lines alone.
        $source = $source.Substring(0, $source.IndexOf("public sealed class"))
    }
    if (-not ("FiveninesAgentFile" -as [type])) {
        $source += @"

        public static class FiveninesAgentFile {
            const uint GENERIC_READ = 0x80000000, READ_CONTROL = 0x20000, FILE_LIST_DIRECTORY = 0x1, FILE_READ_ATTRIBUTES = 0x80;
            const uint FILE_SHARE_READ = 1, FILE_SHARE_WRITE = 2, FILE_SHARE_DELETE = 4, OPEN_EXISTING = 3;
            const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000, FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
            const uint FILE_ATTRIBUTE_DIRECTORY = 0x10, FILE_ATTRIBUTE_REPARSE_POINT = 0x400;
            const uint FILE_TYPE_DISK = 1, SE_FILE_OBJECT = 1, OWNER_SECURITY_INFORMATION = 1;

            [StructLayout(LayoutKind.Sequential)]
            struct FileInformation {
                public uint Attributes, CreationLow, CreationHigh, AccessLow, AccessHigh, WriteLow, WriteHigh;
                public uint VolumeSerial, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
            }

            [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
            static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
            [DllImport("kernel32.dll", SetLastError = true)]
            static extern bool GetFileInformationByHandle(SafeFileHandle handle, out FileInformation info);
            [DllImport("kernel32.dll", SetLastError = true)]
            static extern uint GetFileType(SafeFileHandle handle);
            [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
            static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle, StringBuilder path, uint size, uint flags);
            [DllImport("kernel32.dll", SetLastError = true)]
            static extern bool ReadFile(SafeFileHandle handle, byte[] buffer, uint count, out uint read, IntPtr overlapped);
            [DllImport("advapi32.dll", SetLastError = true)]
            static extern uint GetSecurityInfo(SafeFileHandle handle, uint type, uint info, out IntPtr owner, IntPtr group, IntPtr dacl, IntPtr sacl, out IntPtr descriptor);
            [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
            static extern bool ConvertSidToStringSidW(IntPtr sid, out IntPtr text);
            [DllImport("kernel32.dll")]
            static extern IntPtr LocalFree(IntPtr memory);

            static Win32Exception Failure(string what, int code) {
                return new Win32Exception(code, what + ": " + new Win32Exception(code).Message + " (error " + code + ")");
            }

            static string FinalPath(SafeFileHandle handle, string what) {
                StringBuilder path = new StringBuilder(1024);
                uint length = GetFinalPathNameByHandleW(handle, path, (uint)path.Capacity, 0);
                if (length == 0 || length >= path.Capacity) { throw Failure("cannot resolve " + what, Marshal.GetLastWin32Error()); }
                return path.ToString(0, (int)length).TrimEnd('\\');
            }

            static FileInformation Information(SafeFileHandle handle, string what) {
                FileInformation info;
                if (!GetFileInformationByHandle(handle, out info)) { throw Failure("cannot read " + what, Marshal.GetLastWin32Error()); }
                return info;
            }

            static string Owner(SafeFileHandle handle, string what) {
                IntPtr owner, descriptor, text;
                uint code = GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, out owner, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out descriptor);
                if (code != 0) { throw Failure("cannot read the owner of " + what, (int)code); }
                try {
                    if (!ConvertSidToStringSidW(owner, out text)) { throw Failure("cannot read the owner of " + what, Marshal.GetLastWin32Error()); }
                    try { return Marshal.PtrToStringUni(text); } finally { LocalFree(text); }
                } finally {
                    LocalFree(descriptor);
                }
            }

            // The file's text, or null when the directory or the file does
            // not exist. Throws InvalidOperationException naming why the
            // file is not read.
            public static string Read(string root, string directory, string name, int maxBytes, string ownerSid) {
                string rootFull = Path.GetFullPath(root).TrimEnd('\\');
                string full = Path.GetFullPath(directory).TrimEnd('\\');
                if (!full.StartsWith(rootFull + "\\", StringComparison.OrdinalIgnoreCase)) {
                    throw new ArgumentException(full + " is not below " + rootFull);
                }
                string expected;
                using (SafeFileHandle top = CreateFileW(rootFull, FILE_READ_ATTRIBUTES, 7, IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero)) {
                    if (top.IsInvalid) { throw Failure("cannot open " + rootFull, Marshal.GetLastWin32Error()); }
                    expected = FinalPath(top, rootFull) + full.Substring(rootFull.Length);
                }
                using (SafeFileHandle dir = CreateFileW(full, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero,
                        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero)) {
                    if (dir.IsInvalid) {
                        int code = Marshal.GetLastWin32Error();
                        if (code == 2 || code == 3) { return null; }
                        throw Failure("cannot open " + full, code);
                    }
                    FileInformation dirInfo = Information(dir, full);
                    if ((dirInfo.Attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) { throw new InvalidOperationException(full + " is a junction or a symbolic link"); }
                    if ((dirInfo.Attributes & FILE_ATTRIBUTE_DIRECTORY) == 0) { throw new InvalidOperationException(full + " is not a directory"); }
                    if (!string.Equals(FinalPath(dir, full), expected, StringComparison.OrdinalIgnoreCase)) {
                        throw new InvalidOperationException(full + " sits under a junction or a symbolic link");
                    }
                    string path = full + "\\" + name;
                    // Shared for deletion, never for writing: the agent
                    // replaces its files by renaming a new one over them,
                    // which this sharing lets through, and this handle
                    // reads the file it checked whatever happens to the
                    // name.
                    using (SafeFileHandle file = CreateFileW(path, GENERIC_READ | READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_DELETE, IntPtr.Zero, OPEN_EXISTING,
                            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero)) {
                        if (file.IsInvalid) {
                            int code = Marshal.GetLastWin32Error();
                            if (code == 2 || code == 3) { return null; }
                            throw Failure("cannot open " + path, code);
                        }
                        if (GetFileType(file) != FILE_TYPE_DISK) { throw new InvalidOperationException(path + " is not a disk file"); }
                        FileInformation info = Information(file, path);
                        if ((info.Attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) { throw new InvalidOperationException(path + " is a reparse point"); }
                        if ((info.Attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) { throw new InvalidOperationException(path + " is not a file"); }
                        if (info.Links != 1) { throw new InvalidOperationException(path + " has " + info.Links + " names (a hard link)"); }
                        if (info.SizeHigh != 0 || info.SizeLow > maxBytes) { throw new InvalidOperationException(path + " is larger than " + maxBytes + " bytes"); }
                        if (!string.Equals(FinalPath(file, path), expected + "\\" + name, StringComparison.OrdinalIgnoreCase)) {
                            throw new InvalidOperationException(path + " is not a file of " + full);
                        }
                        // PowerShell passes a null to a string parameter as "": an
                        // empty SID is "any owner" (TOKEN), never an owner to match.
                        if (!string.IsNullOrEmpty(ownerSid) && !string.Equals(Owner(file, path), ownerSid, StringComparison.OrdinalIgnoreCase)) {
                            throw new InvalidOperationException(path + " is not owned by the agent's account");
                        }
                        byte[] buffer = new byte[maxBytes + 1];
                        int total = 0;
                        byte[] chunk = new byte[buffer.Length];
                        while (total < buffer.Length) {
                            uint read;
                            if (!ReadFile(file, chunk, (uint)(buffer.Length - total), out read, IntPtr.Zero)) {
                                throw Failure("cannot read " + path, Marshal.GetLastWin32Error());
                            }
                            if (read == 0) { break; }
                            Array.Copy(chunk, 0, buffer, total, (int)read);
                            total += (int)read;
                        }
                        if (total > maxBytes) { throw new InvalidOperationException(path + " is larger than " + maxBytes + " bytes"); }
                        for (int i = 0; i < total; i++) {
                            if (buffer[i] > 0x7e || (buffer[i] < 0x20 && buffer[i] != 0x0a && buffer[i] != 0x0d)) {
                                throw new InvalidOperationException(path + " holds a byte that is not printable ASCII");
                            }
                        }
                        return Encoding.ASCII.GetString(buffer, 0, total);
                    }
                }
            }
        }
"@
    }
    $compileDir = New-CompileDirectory
    $savedTemp = $env:TEMP
    $savedTmp = $env:TMP
    $env:TEMP = $compileDir
    $env:TMP = $compileDir
    try {
        Add-Type -TypeDefinition $source
    } finally {
        $env:TEMP = $savedTemp
        $env:TMP = $savedTmp
        Remove-Item -LiteralPath $compileDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# A new directory under %SystemRoot%\Temp that only SYSTEM and
# Administrators can change, for Add-Type: it writes the C# source and the
# assembly it then loads in %TEMP%. Read back: a file system without rights
# drops them silently.
function New-CompileDirectory {
    $path = Join-Path (Join-Path $env:SystemRoot "Temp") ("fivenines-updater-" + [Guid]::NewGuid().ToString("N"))
    [System.IO.Directory]::CreateDirectory($path, (New-StateDirectorySecurity "")) | Out-Null
    try {
        $acl = Get-Acl -LiteralPath $path
        $others = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) |
            Where-Object { $_.IdentityReference.Value -notin @("S-1-5-18", "S-1-5-32-544") })
        if (([int](Get-Item -LiteralPath $path -Force).Attributes -band 0x400) -ne 0 -or -not $acl.AreAccessRulesProtected -or $others.Count -ne 0 -or
            $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -ne "S-1-5-32-544") {
            throw "$path is not a directory only administrators can change: nothing is compiled there."
        }
    } catch {
        $failure = $_
        # Made just above, and empty: with anything in it, it stays.
        try { [System.IO.Directory]::Delete($path, $false) } catch { }
        throw $failure
    }
    return $path
}

# The file's text, $null when it does not exist; throws a refusal. Owned by
# the agent's account (the service's), so a file someone else planted there
# is never taken for the agent's; with no such account, nothing is read.
function Read-AgentFile {
    param([string]$Name, [int]$MaxBytes)

    $owner = Get-AgentServiceSid
    if (-not $owner) { throw "the fivenines-agent service does not run as its own account" }
    Initialize-HandleTypes
    return [FiveninesAgentFile]::Read($ProgramDataDir, $AgentConfigDir, $Name, $MaxBytes, $owner)
}

# Whether the config directory holds a TOKEN the install keeps: the MSI is
# run without one, and its account step keeps the file in place.
function Test-AgentTokenPresent {
    try {
        Initialize-HandleTypes
        $text = [FiveninesAgentFile]::Read($ProgramDataDir, $AgentConfigDir, "TOKEN", 4096, $null)
    } catch {
        Write-UpdaterLog ("the TOKEN cannot be checked: {0}" -f $_.Exception.GetBaseException().Message)
        return $false
    }
    return ($null -ne $text -and $text.Trim() -cmatch '^[A-Za-z0-9._-]{1,256}\z')
}

# ---------------------------------------------------------------------------
# Room on the disk. A transaction writes on up to four volumes: the work
# directory (the download, then msiexec /a's image of the release), the
# state directory (the kept MSI), the agent's folder (the installed files)
# and Windows' own (Windows Installer's copy of the package). Each is
# checked before anything is written there: what the transaction will still
# write on it, and $DiskSpare, must be free, else failed/disk_space, a
# host's failure that is never held against the release. A write that finds
# no room all the same (another process filled the disk meanwhile) ends the
# same way, told by its Win32 code, never by its message (localized).

function Initialize-VolumeType {
    if ("FiveninesVolume" -as [type]) { return }
    $savedTemp = $env:TEMP
    $savedTmp = $env:TMP
    $env:TEMP = $script:CompileDir
    $env:TMP = $script:CompileDir
    try {
        Add-Type -TypeDefinition @"
        using System;
        using System.ComponentModel;
        using System.Runtime.InteropServices;
        using System.Text;
        using Microsoft.Win32.SafeHandles;

        public static class FiveninesVolume {
            const uint FILE_READ_ATTRIBUTES = 0x80, FILE_SHARE_ALL = 7, OPEN_EXISTING = 3;
            const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000, VOLUME_NAME_GUID = 0x1;

            [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
            static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
            [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
            static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle, StringBuilder path, uint size, uint flags);
            [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
            static extern bool GetDiskFreeSpaceExW(string path, out ulong available, out ulong total, out ulong free);

            // The volume holding directory path, links and mounted folders
            // followed, as its \\?\Volume{GUID}\ name, and the bytes free
            // there to this process.
            public static object[] Room(string path) {
                using (SafeFileHandle handle = CreateFileW(path, FILE_READ_ATTRIBUTES, FILE_SHARE_ALL, IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero)) {
                    if (handle.IsInvalid) { throw new Win32Exception(Marshal.GetLastWin32Error(), path + " cannot be opened"); }
                    StringBuilder name = new StringBuilder(1024);
                    uint length = GetFinalPathNameByHandleW(handle, name, (uint)name.Capacity, VOLUME_NAME_GUID);
                    if (length == 0 || length >= name.Capacity) { throw new Win32Exception(Marshal.GetLastWin32Error(), "the volume of " + path + " has no name"); }
                    string full = name.ToString();
                    // \\?\Volume{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}\ is 49 characters.
                    if (full.Length < 49 || !full.StartsWith(@"\\?\Volume{", StringComparison.OrdinalIgnoreCase) || full[48] != '\\') {
                        throw new InvalidOperationException("the volume of " + path + " has no GUID name");
                    }
                    string volume = full.Substring(0, 49);
                    ulong available, total, free;
                    if (!GetDiskFreeSpaceExW(volume, out available, out total, out free)) {
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "the free space of " + path + " cannot be read");
                    }
                    return new object[] { volume.ToLowerInvariant(), (long)Math.Min(available, (ulong)long.MaxValue) };
                }
            }
        }
"@
    } finally {
        $env:TEMP = $savedTemp
        $env:TMP = $savedTmp
    }
}

# The volume of $Path (its nearest directory that exists) and the bytes free
# there: @{ Volume; Free }. Throws when it cannot be read.
function Get-VolumeRoom {
    param([string]$Path)

    $dir = [System.IO.Path]::GetFullPath($Path)
    while ($dir -and -not [System.IO.Directory]::Exists($dir)) { $dir = [System.IO.Path]::GetDirectoryName($dir) }
    if (-not $dir) { throw "no directory of $Path exists" }
    Initialize-VolumeType
    $room = [FiveninesVolume]::Room($dir)
    return @{ Volume = [string]$room[0]; Free = [long]$room[1] }
}

# What a transaction still writes, as needs for Assert-DiskRoom: $Package
# bytes (the MSI), $Files bytes (its files, installed or extracted). -Stage:
# msiexec /a's image in the work directory; -Keep: the MSI kept for a
# rollback; -Install: msiexec /i (the files in the MSI's INSTALLFOLDER,
# Windows Installer's copy of the package in its own folder).
function Get-TransactionNeeds {
    param([long]$Package, [long]$Files, [switch]$Stage, [switch]$Keep, [switch]$Install)

    $needs = @()
    if ($Stage) { $needs += @{ Path = $WorkRoot; Bytes = $Files; What = "the release's image" } }
    if ($Keep) { $needs += @{ Path = $MsiDir; Bytes = $Package; What = "the kept MSI" } }
    if ($Install) {
        $needs += @{ Path = $MsiInstallDir; Bytes = $Files; What = "the installed files" }
        $needs += @{ Path = $InstallerCacheDir; Bytes = $Package; What = "Windows Installer's copy of the MSI" }
    }
    return $needs
}

# Throws failed/disk_space unless every volume of $Needs (@{ Path; Bytes;
# What }, several on one volume added up) has their bytes and $DiskSpare
# free. A volume whose free space cannot be read has none (the Linux
# updater's rule).
function Assert-DiskRoom {
    param([object[]]$Needs)

    $volumes = [ordered]@{}
    foreach ($need in @($Needs)) {
        try {
            $room = Get-VolumeRoom $need.Path
        } catch {
            throw (New-UpdaterFailure "failed" "disk_space" ("the free space of {0} cannot be read: {1}" -f $need.Path, $_.Exception.GetBaseException().Message))
        }
        if (-not $volumes.Contains($room.Volume)) {
            $volumes[$room.Volume] = @{ Free = $room.Free; Bytes = [long]0; What = @() }
        } elseif ($room.Free -lt $volumes[$room.Volume].Free) {
            # The least it was seen to hold (another process writing there).
            $volumes[$room.Volume].Free = $room.Free
        }
        $volumes[$room.Volume].Bytes += [long]$need.Bytes
        $volumes[$room.Volume].What += ("{0} ({1})" -f $need.What, $need.Path)
    }
    foreach ($volume in $volumes.Values) {
        if ($volume.Free -lt $volume.Bytes + $DiskSpare) {
            throw (New-UpdaterFailure "failed" "disk_space" ("{0} bytes free where {1} need {2} bytes and {3} spare" -f $volume.Free, ($volume.What -join ", "), $volume.Bytes, $DiskSpare))
        }
    }
}

# Before a download writes anything: room where it lands for its $Length
# bytes (the response's Content-Length; $Cap when the server sent none),
# and, when $After names them (@{ Stage; Keep; Install }), for what the
# transaction writes after it, its files counted as the MSI's size (no
# more is known before it is read: the exact check comes before staging).
function Assert-DownloadRoom {
    param([string]$Path, [long]$Length, [long]$Cap, [hashtable]$After)

    $bytes = if ($Length -ge 0) { $Length } else { $Cap }
    $download = @{ Path = [System.IO.Path]::GetDirectoryName($Path); Bytes = $bytes; What = "the download" }
    if (-not $After) {
        Assert-DiskRoom @($download)
        return
    }
    # Two peaks, never at once: the download and the pre-flight's image
    # beside the kept copy, then the install beside it (the download and the
    # image are gone by then).
    $keep = [bool]$After.Keep
    Assert-DiskRoom (@($download) + @(Get-TransactionNeeds -Package $bytes -Files $bytes -Stage:([bool]$After.Stage) -Keep:$keep))
    Assert-DiskRoom @(Get-TransactionNeeds -Package $bytes -Files $bytes -Keep:$keep -Install:([bool]$After.Install))
}

# Whether $Exception, or one it carries, is a write that found no room:
# ERROR_DISK_FULL (112) or ERROR_HANDLE_DISK_FULL (39), as a Win32 code or
# its HRESULT (0x80070070, 0x80070027).
function Test-DiskFullError {
    param([System.Exception]$Exception)

    $pending = New-Object System.Collections.Queue
    $pending.Enqueue($Exception)
    $seen = 0
    while ($pending.Count -gt 0 -and $seen -lt 32) {
        $e = $pending.Dequeue()
        if (-not $e) { continue }
        $seen++
        $codes = @($e.HResult)
        if ($e -is [System.ComponentModel.Win32Exception]) { $codes += $e.NativeErrorCode }
        foreach ($code in $codes) {
            if ($code -in @(112, 39, -2147024784, -2147024857)) { return $true }
        }
        $pending.Enqueue($e.InnerException)
        if ($e -is [System.Management.Automation.IContainsErrorRecord] -and $e.ErrorRecord -and $e.ErrorRecord.Exception -ne $e) {
            $pending.Enqueue($e.ErrorRecord.Exception)
        }
    }
    return $false
}

# The bytes the files of the MSI at $MsiPath take once installed or
# extracted (its File table's sizes); 0 for a package without a File table.
function Get-MsiFilesSize {
    param([string]$MsiPath)

    $installer = New-Object -ComObject WindowsInstaller.Installer
    $database = $installer.GetType().InvokeMember("OpenDatabase", "InvokeMethod", $null, $installer, @($MsiPath, 0))
    $views = New-Object System.Collections.ArrayList
    try {
        $tables = $database.GetType().InvokeMember("OpenView", "InvokeMethod", $null, $database, @("SELECT ``Name`` FROM ``_Tables`` WHERE ``Name`` = 'File'"))
        [void]$views.Add($tables)
        [void]$tables.GetType().InvokeMember("Execute", "InvokeMethod", $null, $tables, $null)
        $found = $tables.GetType().InvokeMember("Fetch", "InvokeMethod", $null, $tables, $null)
        if (-not $found) { return [long]0 }
        [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($found)
        $view = $database.GetType().InvokeMember("OpenView", "InvokeMethod", $null, $database, @("SELECT ``FileSize`` FROM ``File``"))
        [void]$views.Add($view)
        [void]$view.GetType().InvokeMember("Execute", "InvokeMethod", $null, $view, $null)
        [long]$total = 0
        while ($record = $view.GetType().InvokeMember("Fetch", "InvokeMethod", $null, $view, $null)) {
            $total += [Math]::Max([long]0, [long]$record.GetType().InvokeMember("IntegerData", "GetProperty", $null, $record, 1))
            [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($record)
        }
        return $total
    } finally {
        foreach ($v in $views) { [void]$v.GetType().InvokeMember("Close", "InvokeMethod", $null, $v, $null) }
        foreach ($com in (@($views.ToArray()) + @($database, $installer))) {
            [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($com)
        }
    }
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

# Where releases come from, for every read there is: the server of your own
# recorded for this host, alone, else fivenines.io's mirrors. A record that
# cannot be used is a failed download, never the mirrors.
function Get-ReleaseSource {
    try {
        $server = Get-RecordedServer
    } catch {
        throw (New-UpdaterFailure "failed" "download" $_.Exception.GetBaseException().Message)
    }
    if ($server) {
        return @{ Server = $server; Mirrors = @("$server/agent"); Latest = "$server/agent/latest/VERSION" }
    }
    return @{ Server = $null; Mirrors = $ReleaseMirrors; Latest = $LatestVersionUrl }
}

# ---------------------------------------------------------------------------
# Downloads: HTTPS only, a byte cap, a timeout, into the run's private work
# directory. A redirect is followed (GitHub serves release files from its
# object store); what was fetched is trusted only once checked against the
# signed manifest. Nothing is written before Assert-DownloadRoom passed
# ($After: what the transaction writes after it), and a write that finds no
# room is failed/disk_space.

function Get-Download {
    param([string]$Url, [string]$Path, [long]$Cap, [int]$TimeoutSeconds = 600, [hashtable]$After)

    if (-not $Url.StartsWith("https://")) { throw "not an https URL: $Url" }
    [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
    $request = [System.Net.HttpWebRequest]::Create($Url)
    $request.Timeout = 30000
    $request.ReadWriteTimeout = 30000
    $request.AllowAutoRedirect = $true
    $request.MaximumAutomaticRedirections = 5
    $request.UserAgent = "fivenines-agent-updater"
    $request.Proxy = [System.Net.WebRequest]::GetSystemWebProxy()
    # A server of your own is asked alone: no proxy, no redirect followed.
    $own = [bool](Get-ReleaseSource).Server
    if ($own) {
        $request.AllowAutoRedirect = $false
        $request.Proxy = $null
    }
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    if ($script:DownloadsEnd) {
        $left = ($script:DownloadsEnd - (Get-Date)).TotalMilliseconds
        if ($left -lt 1) { throw "no time left for $Url" }
        if ($script:DownloadsEnd -lt $deadline) { $deadline = $script:DownloadsEnd }
        $request.Timeout = [int][Math]::Min($request.Timeout, [Math]::Ceiling($left))
        $request.ReadWriteTimeout = $request.Timeout
    }
    $response = $request.GetResponse()
    try {
        if (-not $response.ResponseUri.AbsoluteUri.StartsWith("https://")) { throw "redirected off https: $Url" }
        if ($own -and [int]$response.StatusCode -ne 200) { throw ("{0} answers {1}, not 200" -f $Url, [int]$response.StatusCode) }
        if ($response.ContentLength -gt $Cap) { throw ("{0} is larger than {1} bytes" -f $Url, $Cap) }
        Assert-DownloadRoom -Path $Path -Length $response.ContentLength -Cap $Cap -After $After
        $in = $response.GetResponseStream()
        $out = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        try {
            $buffer = New-Object byte[] 65536
            [long]$total = 0
            while (($read = $in.Read($buffer, 0, $buffer.Length)) -gt 0) {
                $total += $read
                if ($total -gt $Cap) { throw ("{0} is larger than {1} bytes" -f $Url, $Cap) }
                if ((Get-Date) -gt $deadline) { throw ("{0} took more than {1} s" -f $Url, $TimeoutSeconds) }
                $out.Write($buffer, 0, $read)
            }
        } finally {
            $out.Dispose()
            $in.Dispose()
        }
    } catch {
        Remove-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
        if (-not $_.Exception.Data["UpdaterReason"] -and (Test-DiskFullError $_.Exception)) {
            throw (New-UpdaterFailure "failed" "disk_space" ("{0}: no room to write it: {1}" -f $Url, $_.Exception.GetBaseException().Message))
        }
        throw
    } finally {
        $response.Close()
    }
}

# The release's MIN_VERSION, under the manifest Get-VerifiedRelease has just
# checked ($Manifest, its text, from $Base): recorded here, before anything
# else of the release is fetched. A release from before MIN_VERSION lists
# none and leaves the floor as it is.
function Read-SignedMinVersion {
    param([string]$Manifest, [string]$Base, [string]$Directory, [string]$Version)

    $digest = Get-ManifestDigest -Manifest $Manifest -Name "MIN_VERSION"
    if (-not $digest) { return }
    $path = Join-Path $Directory "MIN_VERSION"
    try {
        Get-Download -Url ($Base + "MIN_VERSION") -Path $path -Cap $SmallCap
    } catch {
        if ($_.Exception.Data["UpdaterReason"] -eq "disk_space") { throw }
        throw (New-UpdaterFailure "failed" "download" ("{0}MIN_VERSION: {1}" -f $Base, $_.Exception.Message))
    }
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -ne $digest) {
        throw (New-UpdaterFailure "refused" "hash" ("{0}MIN_VERSION does not match the signed SHA256SUMS" -f $Base))
    }
    $value = Read-MinVersionFile $path
    if (-not $value -or (Compare-ReleaseVersion $value $Version) -gt 0) {
        throw (New-UpdaterFailure "refused" "version_mismatch" ("{0}MIN_VERSION is no version, or is above {1}" -f $Base, $Version))
    }
    Set-MinVersion $value
}

# A release checked against its ONE signed manifest, from the first mirror
# that serves it whole: SHA256SUMS, SHA256SUMS.sig, VERSION and the MSI, all
# from v<Version>/ of that mirror. Returns @{ Path; Sha; Code; Signed;
# Mirror }. Throws an updater failure: refused/signature, refused/hash,
# refused/version_mismatch, refused/authenticode, refused/unsupported_msi
# (a release that cannot be updated unattended: an MSI that does not say it
# installs without TOKEN), failed/download (no mirror served it),
# failed/disk_space (no room for it, or for what follows: its kept copy,
# and with -Install its image and its install). -ManifestOnly stops before
# the MSI and returns nothing: the release's MIN_VERSION is recorded by then.
function Get-VerifiedRelease {
    param([string]$Version, [string]$Directory, [switch]$Install, [switch]$ManifestOnly)

    $errors = @()
    foreach ($mirror in (Get-ReleaseSource).Mirrors) {
        $base = "{0}/v{1}/" -f $mirror, $Version
        $dir = Join-Path $Directory ([Guid]::NewGuid().ToString("N").Substring(0, 8))
        New-Item -ItemType Directory -Path $dir | Out-Null
        try {
            $sums = Join-Path $dir "SHA256SUMS"
            $sig = Join-Path $dir "SHA256SUMS.sig"
            $versionFile = Join-Path $dir "VERSION"
            $msi = Join-Path $dir $MsiName
            Get-Download -Url ($base + "SHA256SUMS") -Path $sums -Cap $SmallCap
            Get-Download -Url ($base + "SHA256SUMS.sig") -Path $sig -Cap 1024
        } catch {
            if ($_.Exception.Data["UpdaterReason"] -eq "disk_space") { throw }
            $errors += ("{0}: {1}" -f $mirror, $_.Exception.Message)
            continue
        }
        # From here on this mirror's manifest decides: a refusal is not a
        # reason to try the other mirror (a second, older manifest is never
        # mixed with this one).
        $manifest = [System.IO.File]::ReadAllBytes($sums)
        if (-not (Test-ReleaseManifestSignature -Manifest $manifest -Signature ([System.IO.File]::ReadAllBytes($sig)))) {
            throw (New-UpdaterFailure "refused" "signature" ("{0}'s SHA256SUMS.sig does not verify against the release key" -f $base))
        }
        $text = [System.Text.Encoding]::ASCII.GetString($manifest)
        $versionDigest = Get-ManifestDigest -Manifest $text -Name "VERSION"
        $msiDigest = Get-ManifestDigest -Manifest $text -Name $MsiName
        if (-not $versionDigest -or -not $msiDigest) {
            throw (New-UpdaterFailure "refused" "hash" ("{0}'s signed SHA256SUMS does not list VERSION and {1}" -f $base, $MsiName))
        }
        try {
            Get-Download -Url ($base + "VERSION") -Path $versionFile -Cap 64
        } catch {
            if ($_.Exception.Data["UpdaterReason"] -eq "disk_space") { throw }
            throw (New-UpdaterFailure "failed" "download" ("{0}VERSION: {1}" -f $base, $_.Exception.Message))
        }
        if ((Get-FileHash -LiteralPath $versionFile -Algorithm SHA256).Hash.ToLowerInvariant() -ne $versionDigest) {
            throw (New-UpdaterFailure "refused" "hash" ("{0}VERSION does not match the signed SHA256SUMS" -f $base))
        }
        $signedVersion = ([System.Text.Encoding]::ASCII.GetString([System.IO.File]::ReadAllBytes($versionFile)) -split "`n")[0].TrimEnd("`r")
        if ($signedVersion -cne $Version) {
            throw (New-UpdaterFailure "refused" "version_mismatch" ("{0} serves release '{1}', not {2}" -f $base, $signedVersion, $Version))
        }
        Read-SignedMinVersion -Manifest $text -Base $base -Directory $dir -Version $Version
        if ($ManifestOnly) { return }
        try {
            Get-Download -Url ($base + $MsiName) -Path $msi -Cap $MsiCap -After @{ Stage = [bool]$Install; Keep = $true; Install = [bool]$Install }
        } catch {
            if ($_.Exception.Data["UpdaterReason"] -eq "disk_space") { throw }
            throw (New-UpdaterFailure "failed" "download" ("{0}{1}: {2}" -f $base, $MsiName, $_.Exception.Message))
        }
        $sha = (Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($sha -ne $msiDigest) {
            throw (New-UpdaterFailure "refused" "hash" ("{0}{1} does not match the signed SHA256SUMS" -f $base, $MsiName))
        }
        try {
            $productVersion = [string](Get-MsiProperty -MsiPath $msi -Name "ProductVersion")
            $code = [string](Get-MsiProperty -MsiPath $msi -Name "ProductCode")
            $unattended = [string](Get-MsiProperty -MsiPath $msi -Name "UNATTENDEDUPGRADE")
        } catch {
            throw (New-UpdaterFailure "refused" "unsupported_msi" ("Windows Installer cannot read {0}: {1}" -f $MsiName, $_.Exception.Message))
        }
        $parsed = ConvertTo-UpdaterVersion $productVersion
        if (-not $parsed -or $parsed -ne (ConvertTo-UpdaterVersion $Version)) {
            throw (New-UpdaterFailure "refused" "version_mismatch" ("the MSI is version '{0}', the signed VERSION {1}" -f $productVersion, $Version))
        }
        if ($code -cnotmatch '^\{[0-9A-F-]{36}\}\z') {
            throw (New-UpdaterFailure "refused" "unsupported_msi" "the MSI has no ProductCode")
        }
        if ($unattended -cne "1") {
            throw (New-UpdaterFailure "refused" "unsupported_msi" ("{0}'s MSI does not install without TOKEN: it cannot be installed unattended" -f $Version))
        }
        # Not Authenticode-signed yet (founder decision D8): an unsigned MSI
        # is installed on the signed manifest's word, a signed one only when
        # its signature is Valid.
        $authenticode = Get-AuthenticodeSignature -LiteralPath $msi
        $signed = $false
        if ($authenticode.Status -eq [System.Management.Automation.SignatureStatus]::Valid) {
            $signed = $true
        } elseif ($authenticode.Status -ne [System.Management.Automation.SignatureStatus]::NotSigned) {
            throw (New-UpdaterFailure "refused" "authenticode" ("the MSI's Authenticode signature is {0}" -f $authenticode.Status))
        }
        return @{ Path = $msi; Sha = $sha; Code = $code; Signed = $signed; Mirror = $mirror }
    }
    throw (New-UpdaterFailure "failed" "download" ("release {0} could not be fetched: {1}" -f $Version, ($errors -join "; ")))
}

# ---------------------------------------------------------------------------
# The pre-flight, before anything changes: the target extracted by an
# administrative install (no custom action runs), its agent run with an empty
# environment and configuration, its account step's -PlanOnly.

# Runs $Exe with $Arguments in a clean environment (the system's own
# directories on PATH, CONFIG_DIR an empty directory: never the agent's
# .env), at most $SmokeTimeout seconds. Returns @{ Code; Output; TimedOut }.
function Invoke-CleanProcess {
    param([string]$Exe, [string[]]$Arguments, [string]$Scratch)

    $config = Join-Path $Scratch "config"
    $temp = Join-Path $Scratch "temp"
    foreach ($d in @($config, $temp)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = $Exe
    $info.Arguments = ($Arguments | ForEach-Object { '"' + $_ + '"' }) -join " "
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    # Its stdin is a pipe closed at once, never the updater's own: a child
    # given a synchronous pipe another process is reading (a PowerShell
    # job's) waits on its first I/O there and never prints its version.
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.WorkingDirectory = $Scratch
    $keep = @{}
    foreach ($name in @("SystemRoot", "SystemDrive", "windir", "ProgramData", "ProgramFiles", "ProgramFiles(x86)", "CommonProgramFiles", "COMPUTERNAME", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "OS", "PATHEXT", "ComSpec")) {
        $value = [Environment]::GetEnvironmentVariable($name)
        if ($value) { $keep[$name] = $value }
    }
    $info.EnvironmentVariables.Clear()
    foreach ($name in $keep.Keys) { $info.EnvironmentVariables[$name] = $keep[$name] }
    $system = [Environment]::SystemDirectory
    $info.EnvironmentVariables["PATH"] = "{0};{1};{2}" -f $system, $env:SystemRoot, (Join-Path $system "WindowsPowerShell\v1.0")
    $info.EnvironmentVariables["TEMP"] = $temp
    $info.EnvironmentVariables["TMP"] = $temp
    $info.EnvironmentVariables["CONFIG_DIR"] = $config
    $process = [System.Diagnostics.Process]::Start($info)
    try {
        $process.StandardInput.Close()
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit($SmokeTimeout * 1000)) {
            try { $process.Kill() } catch { }
            return @{ Code = -1; Output = "timed out"; TimedOut = $true }
        }
        $process.WaitForExit()
        return @{ Code = $process.ExitCode; Output = ($stdout.Result + $stderr.Result); TimedOut = $false }
    } finally {
        $process.Dispose()
    }
}

# The account the installed service logs on as: its bare name (the MSI
# provisions only accounts of this machine's account database, named
# <ComputerName>\name or .\name, the domain's on a domain controller) and its
# SID. Throws refused/service_account when there is none to keep: the
# update would otherwise create the MSI's default one.
function Get-AgentServiceAccount {
    $objectName = ""
    try {
        $objectName = [string](Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName" -Name ObjectName -ErrorAction Stop).ObjectName
    } catch { }
    $sid = Get-AgentServiceSid
    if (-not $sid) {
        throw (New-UpdaterFailure "refused" "service_account" "the fivenines-agent service does not run as its own account")
    }
    $bare = $objectName.Substring($objectName.LastIndexOf('\') + 1)
    # Passed on msiexec's command line and inside the account step's quoted
    # one: a name of other characters is not passed at all.
    if ($bare -cnotmatch '^[A-Za-z0-9._-]{1,64}\z') {
        throw (New-UpdaterFailure "refused" "service_account" "the service account's name cannot be passed to the installer")
    }
    return @{ Bare = $bare; Sid = $sid }
}

# Extracts $MsiPath into $Scratch\image, runs its agent's --version (must
# print the target) and --check-imports (the module list the release
# carries), then its account step's -PlanOnly for $Account. Throws an
# updater failure: refused/check_timeout for a check of the agent that did
# not end in time, a busy host's doing and not the release's.
function Invoke-Preflight {
    param([string]$MsiPath, [string]$Version, [hashtable]$Account, [string]$Scratch)

    $image = Join-Path $Scratch "image"
    $appData = Initialize-MsiexecAppData
    if ($appData) { Write-UpdaterLog $appData.Message }
    $code = Invoke-Msiexec -Arguments @("/a", "`"$MsiPath`"", "TARGETDIR=`"$image`"") -Quiet
    if ($code -eq 1601 -or $code -eq 1618) {
        throw (New-UpdaterFailure "failed" "locked" ("the Windows Installer service is busy (msiexec /a exit {0})" -f $code))
    }
    if ($code -eq 112 -or $code -eq 39) {
        throw (New-UpdaterFailure "failed" "disk_space" ("msiexec /a exit {0}: the disk is full" -f $code))
    }
    if ($code -ne 0) {
        throw (New-UpdaterFailure "failed" "msiexec" ("msiexec /a exit {0}" -f $code))
    }
    $exe = Get-ChildItem -LiteralPath $image -Recurse -File -Filter $AgentExeName | Select-Object -First 1
    $modulesFile = Get-ChildItem -LiteralPath $image -Recurse -File -Filter "CHECK_IMPORTS" | Select-Object -First 1
    $plan = Get-ChildItem -LiteralPath $image -Recurse -File -Filter "CreateServiceAccount.ps1" | Select-Object -First 1
    if (-not $exe -or -not $modulesFile -or -not $plan) {
        throw (New-UpdaterFailure "refused" "unsupported_msi" "the MSI lacks the agent, its CHECK_IMPORTS or its account step")
    }

    $run = Invoke-CleanProcess -Exe $exe.FullName -Arguments @("--version") -Scratch (Join-Path $Scratch "version")
    if ($run.TimedOut) {
        throw (New-UpdaterFailure "refused" "check_timeout" ("the release's agent --version did not end within {0} seconds" -f $SmokeTimeout))
    }
    $printed = [regex]::Match([string]$run.Output, '^fivenines-agent ([0-9.]+)\s*\z')
    if ($run.Code -ne 0 -or -not $printed.Success -or $printed.Groups[1].Value -cne $Version) {
        throw (New-UpdaterFailure "failed" "version_mismatch" ("the release's agent --version (exit {0}) did not print {1}" -f $run.Code, $Version))
    }
    $modules = @(([System.IO.File]::ReadAllText($modulesFile.FullName) -split '\s+') | Where-Object { $_ })
    foreach ($module in $modules) {
        if ($module -cnotmatch $ModulePattern) {
            throw (New-UpdaterFailure "refused" "unsupported_msi" "the release's CHECK_IMPORTS is not a module list")
        }
    }
    $run = Invoke-CleanProcess -Exe $exe.FullName -Arguments (@("--check-imports") + $modules) -Scratch (Join-Path $Scratch "imports")
    if ($run.TimedOut) {
        throw (New-UpdaterFailure "refused" "check_timeout" ("the release's agent --check-imports did not end within {0} seconds" -f $SmokeTimeout))
    }
    if ($run.Code -ne 0) {
        throw (New-UpdaterFailure "failed" "check_imports" ("the release's agent --check-imports exit {0}" -f $run.Code))
    }

    # The account step's -PlanOnly, as the MSI would run it without a
    # password: in this process, with TEMP and TMP in the work directory (it
    # compiles C# with Add-Type).
    $savedTemp = $env:TEMP
    $savedTmp = $env:TMP
    $planTemp = Join-Path $Scratch "plan"
    New-Item -ItemType Directory -Path $planTemp -Force | Out-Null
    $env:TEMP = $planTemp
    $env:TMP = $planTemp
    try {
        $line = @(& $plan.FullName -ServiceAccount ("{0}\{1}" -f $env:COMPUTERNAME, $Account.Bare) -Token "" -PlanOnly 2>&1) |
            Where-Object { "$_" -like "FIVENINES_PLAN *" } | Select-Object -Last 1
    } catch {
        throw (New-UpdaterFailure "refused" "service_account" ("the release's account step refuses: {0}" -f $_.Exception.GetBaseException().Message))
    } finally {
        $env:TEMP = $savedTemp
        $env:TMP = $savedTmp
    }
    if (-not $line) {
        throw (New-UpdaterFailure "refused" "unsupported_msi" "the release's account step printed no plan")
    }
    $decision = "$line".Substring("FIVENINES_PLAN ".Length) | ConvertFrom-Json
    if ($decision.needs_password -eq $true) {
        throw (New-UpdaterFailure "refused" "needs_password" ("the service account needs its password to be installed again: {0}" -f $decision.message))
    }
    if ($decision.action -eq "Refuse") {
        throw (New-UpdaterFailure "refused" "service_account" ("the release's account step refuses: {0}" -f $decision.message))
    }
    if ($decision.action -notin @("Rotate", "UseProvided") -or $decision.sid -ne $Account.Sid) {
        throw (New-UpdaterFailure "refused" "service_account" ("the release's account step would {0} an account other than the service's" -f "$($decision.action)".ToLower()))
    }
}

# ---------------------------------------------------------------------------
# The health of the release just installed.

# The installed agent's directory: the one of the service's executable (the
# MSI installs it beside the agent's), which an upgrade may have moved (a
# custom INSTALLFOLDER is not kept), else this script's own.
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

# The start time (epoch) of process $ProcessId when it runs the installed
# agent's executable, else $null.
function Get-AgentProcessStart {
    param($ProcessId)

    if ($null -eq $ProcessId) { return $null }
    try {
        $process = Get-Process -Id $ProcessId -ErrorAction Stop
        $expected = Join-Path (Get-AgentInstallDir) $AgentExeName
        if (-not [string]::Equals([string]$process.Path, $expected, [StringComparison]::OrdinalIgnoreCase)) { return $null }
        return ([DateTimeOffset]$process.StartTime.ToUniversalTime()).ToUnixTimeSeconds()
    } catch {
        return $null
    }
}

function Get-HealthTimeout {
    param([long]$Interval)

    return [Math]::Min([Math]::Max($Interval * 3, $HealthMin), $HealthMax)
}

function Get-RequiredTicks {
    param([long]$Interval)

    if ($Interval + $TickMargin -gt $HealthMax) { return 1 }
    return $RequiredTicks
}

# When the service's process ended by itself since $Since (epochs, in order):
# the System log's 7031 and 7034 events, which the Service Control Manager
# writes when a service ends without having been stopped (an operator's stop
# or restart, and Windows Installer's, write neither). None when the log
# cannot be read: the health window then runs to its end.
function Get-ServiceEnds {
    param([long]$Since)

    try {
        $names = @($ServiceName, (Get-Service -Name $ServiceName -ErrorAction Stop).DisplayName)
        $filter = @{
            LogName = "System"; ProviderName = "Service Control Manager"; Id = @(7031, 7034)
            StartTime = [DateTimeOffset]::FromUnixTimeSeconds($Since).LocalDateTime
        }
        Get-WinEvent -FilterHashtable $filter -MaxEvents 64 -ErrorAction SilentlyContinue |
            Where-Object { $_.Properties.Count -gt 0 -and [string]$_.Properties[0].Value -in $names } |
            ForEach-Object { ([DateTimeOffset]$_.TimeCreated).ToUnixTimeSeconds() } | Sort-Object
    } catch {
        return
    }
}

# How many of those ends count toward a crash loop. $LastSeen: when each
# process that reported was last seen alive (epochs): the first end within
# $SeenMargin after one of them is that process's, and always counts. The
# events name no process, so any other end is one that never reported: it
# counts unless it came more than $CrashGapMax after the end before it, and
# never with -ReportedOnly.
function Get-ServiceCrashCount {
    param([long]$Since, [long[]]$LastSeen = @(), [switch]$ReportedOnly)

    $count = 0
    $previous = $null
    $alive = @($LastSeen | Sort-Object)
    foreach ($end in @(Get-ServiceEnds $Since)) {
        $own = @($alive | Where-Object { $end -ge $_ - 1 -and $end -le $_ + $SeenMargin })
        # The latest one: a process an operator stopped was seen before it.
        if ($own.Count -gt 0) { $alive = @($alive | Where-Object { $_ -ne $own[-1] }) }
        $close = $null -eq $previous -or $end - $previous -le $CrashGapMax
        if ($own.Count -gt 0 -or ($close -and -not $ReportedOnly)) { $count++ }
        $previous = $end
    }
    return $count
}

# Waits for version $Want to prove itself, from processes started at or
# after $Since (epoch: the agent records carry no boot id on Windows, so a
# process older than the install, or a record it left, never counts), until
# the journal's deadline (widened, never narrowed, to the new version's own
# interval, and moved later by the time nothing ran here: $HealthGap; never
# further than one window from now, whatever the clock did). The records are
# read at least once, even past the deadline: a
# run resuming the transaction late judges what the agent wrote meanwhile.
# Returns healthy, unconfirmed, answer, timeout or crash_loop. -Local: one
# tick or idle pass of progress alone (a rollback's wait: an API outage never
# stalls it). A crash loop is $CrashPidsMax processes that ended by themselves
# (Get-ServiceCrashCount), never an operator's restarts (#517): those that
# had reported, and with -CountCrashes, in the run that installed the
# release, those that never did, since a release that dies before its first
# tick leaves no record. None is counted with -Local, which one report ends.
function Wait-AgentHealth {
    param([hashtable]$Journal, [string]$Want, [long]$Since, [switch]$Local, [switch]$CountCrashes)

    $seen = @{}
    $last = $null
    $look = Get-Epoch
    $gaps = 0
    $localDeadline = $look + $RollbackWait
    while ($true) {
        $progress = Read-Progress
        $start = if ($progress) { Get-AgentProcessStart $progress.Pid } else { $null }
        if ($progress -and $progress.Version -eq $Want -and $null -ne $start -and $start -ge ($Since - 5)) {
            $seen["$($progress.Pid)"] = Get-Epoch
            $last = $progress
            if ($Local) {
                if ($progress.Ticks -ge 1 -or $progress.Idle -ge 1) { return "healthy" }
            } else {
                $timeout = Get-HealthTimeout $progress.Interval
                $window = ConvertTo-Count $Journal["window"]
                if ($null -ne $window -and $timeout -gt $window) {
                    $Journal["window"] = [string]$timeout
                    Save-Journal $Journal
                }
                if ($progress.Ticks -ge (Get-RequiredTicks $progress.Interval)) {
                    $acked = Read-Acked
                    if ($acked -and $acked.Pid -eq $progress.Pid -and $acked.Version -eq $Want) {
                        if ($acked["ok"] -ge 1) { return "healthy" }
                        if ($acked["answer"] -ge $AnswerFailuresMax) { return "answer" }
                    }
                }
            }
        }
        if (-not $Local) {
            $crashes = Get-ServiceCrashCount $Since -LastSeen @($seen.Values) -ReportedOnly:(-not $CountCrashes)
            if ($crashes -ge $CrashPidsMax) {
                Write-UpdaterLog ("the service ended by itself {0} times" -f $crashes)
                return "crash_loop"
            }
        }
        $now = Get-Epoch
        if ($now - $look -gt $HealthGap -and $gaps -lt $HealthGapsMax) {
            $gaps++
            $gap = $now - $look - $HealthPoll
            Write-UpdaterLog ("nothing ran here for {0} seconds: the health window ends that much later" -f $gap)
            $localDeadline += $gap
            if (-not $Local) {
                $Journal["window_from"] = [string]((ConvertTo-Count $Journal["window_from"]) + $gap)
                Save-Journal $Journal
            }
        }
        $look = $now
        # The start of the window, with the time given back, is never ahead of
        # the clock, unless the clock was set back since: it then starts now.
        $localDeadline = [Math]::Min($localDeadline, $now + $RollbackWait)
        if (-not $Local -and (ConvertTo-Count $Journal["window_from"]) -gt $now) {
            $Journal["window_from"] = [string]$now
            Save-Journal $Journal
        }
        $deadline = (ConvertTo-Count $Journal["window_from"]) + (ConvertTo-Count $Journal["window"])
        if ($Local) { $deadline = $localDeadline }
        if ($now -ge $deadline) { break }
        Start-Sleep -Seconds $HealthPoll
    }
    Write-UpdaterLog ("health window over: progress pid={0} ticks={1} idle={2}, agent processes seen {3}" -f
        $(if ($last) { $last.Pid } else { "none" }), $(if ($last) { $last.Ticks } else { 0 }), $(if ($last) { $last.Idle } else { 0 }), $seen.Count)
    if (-not $last -or $null -eq (Get-AgentProcessStart $last.Pid) -or $Local) { return "timeout" }
    if ($last.Ticks -ge (Get-RequiredTicks $last.Interval)) {
        $acked = Read-Acked
        if ($acked -and $acked.Pid -eq $last.Pid -and $acked.Version -eq $Want) {
            if ($acked["ok"] -ge 1) { return "healthy" }
            if ($acked["answer"] -ge 1) { return "answer" }
            # Network-class failures only: the network is the suspect, not
            # the release.
            if ($acked["network"] -ge 1) { return "unconfirmed" }
        }
        # No send outcome at all after its ticks: the sender is broken.
        return "timeout"
    }
    # The server switched this host off: nothing to judge.
    if ($last.Idle -ge $RequiredTicks) { return "unconfirmed" }
    return "timeout"
}

# ---------------------------------------------------------------------------
# The transaction.

# msiexec /i of $MsiPath: the service's own account (so the account step
# keeps it rather than create the MSI's default), never TOKEN nor anything
# the agent wrote, ALLOWDOWNGRADE=1 for an older release. The log goes in
# the state directory (msi-<version>.log), which only SYSTEM and
# Administrators can write.
function Invoke-AgentInstall {
    param([string]$MsiPath, [string]$Version, [hashtable]$Account, [bool]$Older)

    $log = Join-Path $StateDir ("msi-{0}.log" -f $Version)
    $arguments = @("/i", "`"$MsiPath`"")
    # The MSI's default account is <ComputerName>\fivenines-agent: another
    # one the operator chose is named again, or the account step would
    # create the default.
    if ($Account.Bare -ne "fivenines-agent") { $arguments += ("SERVICEACCOUNT=`".\{0}`"" -f $Account.Bare) }
    if ($Older) { $arguments += "ALLOWDOWNGRADE=1" }
    $arguments += @("/l*v", "`"$log`"")
    Write-UpdaterLog ("msiexec /i {0} ({1})" -f $Version, $(if ($Older) { "replacing a newer release" } else { "upgrade" }))
    # One attempt, never Invoke-Msiexec's retries: a busy Windows Installer
    # (1601/1618) may be an operator's install, which a retry would then
    # replace. The transaction ends failed/locked and a later run reads the
    # installed release again.
    $process = Start-Process "msiexec.exe" -ArgumentList (@($arguments) + @("/qn", "/norestart")) -Wait -PassThru
    $code = $process.ExitCode
    Write-UpdaterLog ("msiexec exit {0}" -f $code)
    # The newest MSI logs only.
    @(Get-ChildItem -LiteralPath $StateDir -Filter "msi-*.log" -Force -File -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTimeUtc -Descending | Select-Object -Skip $KeepMsiLogs) |
        ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue }
    return $code
}

# Removes $Version, listed as installed, as an upgrade removes the earlier
# release: the agent's account, configuration and updater state stay.
function Invoke-AgentRemoval {
    param([string]$MsiPath, [string]$Version)

    $log = Join-Path $StateDir ("msi-{0}-removal.log" -f $Version)
    Write-UpdaterLog ("msiexec /x {0}, listed as installed" -f $Version)
    $process = Start-Process "msiexec.exe" -ArgumentList @("/x", "`"$MsiPath`"", "UPGRADINGPRODUCTCODE=1", "/l*v", "`"$log`"", "/qn", "/norestart") -Wait -PassThru
    Write-UpdaterLog ("msiexec exit {0}" -f $process.ExitCode)
    # 1605: undone, it was no longer installed.
    if ($process.ExitCode -eq 1605) { return 0 }
    return $process.ExitCode
}

# The installed release's own MSI, kept with its digest before anything
# changes: what a rollback installs again. Fetched from its versioned prefix
# and checked like any release the first time; its ProductCode must be the
# installed product's. Throws refused/no_rollback_target (a release that
# cannot be rolled back to: no update starts), or failed/download.
function Confirm-RollbackTarget {
    param([hashtable]$Installed, [string]$Scratch)

    $entry = Get-VerifiedKeptMsi $Installed.Version
    if ($entry) {
        if ($entry.Code -ne $Installed.ProductCode) {
            Remove-KeptMsi $Installed.Version
        } else {
            # The release installed here, whoever installed it (a copy this
            # updater staged, then an operator's install of the same one).
            if (-not $entry.Committed) {
                Set-KeptMsiCommitted $Installed.Version
                $entry.Committed = $true
            }
            return $entry
        }
    }
    try {
        $release = Get-VerifiedRelease -Version $Installed.Version -Directory $Scratch
    } catch {
        if ($_.Exception.Data["UpdaterReason"] -in @("download", "disk_space") -or (Test-DiskFullError $_.Exception)) { throw }
        throw (New-UpdaterFailure "refused" "no_rollback_target" ("the installed release {0} cannot be kept for a rollback: {1}" -f $Installed.Version, $_.Exception.Message))
    }
    if ($release.Code -ne $Installed.ProductCode) {
        throw (New-UpdaterFailure "refused" "no_rollback_target" ("release {0}'s MSI is not the installed product" -f $Installed.Version))
    }
    # The release that runs here is the one to come back to: committed.
    Add-KeptMsi -Version $Installed.Version -Source $release.Path -Sha $release.Sha -Code $release.Code -Signed $release.Signed -Committed $true
    return Get-VerifiedKeptMsi $Installed.Version
}

function Complete-Transaction {
    param([hashtable]$Journal, [string]$Result, [string]$Reason)

    $target = $Journal["target"]
    Set-KeptMsiCommitted $target
    Set-HighWater $target
    Remove-Failed $target
    Clear-Backoff $target
    Limit-KeptMsis $target
    Set-LastOutcome $target $Journal["from"] $Result $Reason
    Clear-Journal
    Write-UpdaterLog ("committed {0} ({1})" -f $target, $Result)
}

# An administrative install of $MsiPath. It installs nothing: its files are
# copied into the work directory, then dropped. Windows Installer first undoes
# what a stop cut short, of any package. Returns msiexec's exit code.
function Invoke-UndoingInstall {
    param([string]$MsiPath)

    $image = Join-Path $WorkRoot "undone"
    $log = Join-Path $StateDir "msi-undone.log"
    Write-UpdaterLog "Windows Installer was stopped in the middle of its work: it undoes that first"
    $appData = Initialize-MsiexecAppData
    if ($appData) { Write-UpdaterLog $appData.Message }
    $code = Invoke-Msiexec -Arguments @("/a", "`"$MsiPath`"", "TARGETDIR=`"$image`"", "/l*v", "`"$log`"") -Quiet
    Write-UpdaterLog ("msiexec /a exit {0}" -f $code)
    Remove-Item -LiteralPath $image -Recurse -Force -ErrorAction SilentlyContinue
    return $code
}

# What Windows Installer lists as installed while it holds an operation open
# can go, or come back, with the next msiexec: an open one is undone before
# anything is judged, removed or installed. $false when it is not: the
# transaction is then left open, as a rollback a later run tries again.
function Close-CutInstall {
    param([hashtable]$Journal, [string]$Reason)

    if (-not (Test-Path -LiteralPath $InstallerOpenFile)) { return $true }
    # None: nothing to put back once it is undone (Invoke-Rollback says so).
    if (-not (Get-VerifiedKeptMsi $Journal["from"])) { return $true }
    # First: this script can go with the release that is undone.
    Confirm-RecoveryTask $Journal
    $code = Invoke-UndoingInstall -MsiPath (Get-KeptMsiPath $Journal["from"])
    # Undone, whatever that msiexec then answered; one that ends well has been
    # through it.
    if ($code -eq 0 -or -not (Test-Path -LiteralPath $InstallerOpenFile)) { return $true }
    # A busy Windows Installer changes nothing: the next run looks again.
    if ($code -ne 1601 -and $code -ne 1618) {
        $Journal["phase"] = "rolling_back"
        $Journal["reason"] = $Reason
    }
    Suspend-Rollback $Journal $code
    return $false
}

# A rollback whose msiexec failed is left open: a later run tries again
# (nothing new starts meanwhile). A busy Windows Installer (1601/1618) tried
# nothing: not counted.
function Suspend-Rollback {
    param([hashtable]$Journal, [int]$Code)

    $wait = [long]0
    if ($Code -ne 1601 -and $Code -ne 1618) {
        $failures = [long](ConvertTo-Count $Journal["rollback_failures"]) + 1
        if ($failures -gt 1) { $wait = [long][Math]::Min(300 * [Math]::Pow(2, $failures - 1), $RollbackRetryMax) }
        $Journal["rollback_failures"] = [string]$failures
        $Journal["rollback_after"] = [string]((Get-Epoch) + $wait)
    }
    Save-Journal $Journal
    Write-UpdaterLog ("the rollback's msiexec failed ({0}); {1}" -f $Code, $(if ($wait) { "tried again in $wait seconds" } else { "the next run tries again" }))
    Set-LastOutcome $Journal["target"] $Journal["from"] "failed" "msiexec"
}

# Back to the kept MSI of the version the transaction started from. The
# journal says rolling_back first, so a crash or a reboot redoes it. The
# target goes into the failed set (retried only on a new retry nonce).
function Invoke-Rollback {
    param([hashtable]$Journal, [string]$Reason)

    $target = $Journal["target"]
    $from = $Journal["from"]
    # A full disk: the target's uncommitted copy goes first (the rollback
    # installs the earlier release's), its room for the journal and that
    # install; its file only, the index rewritten once the reason is
    # journalled (an entry whose file is gone is no kept MSI).
    $hostFailure = $Reason -eq "disk_space"
    if ($hostFailure) {
        $entry = (Get-KeptMsis)[$target]
        if (-not ($entry -and $entry.Committed)) {
            Remove-Item -LiteralPath (Get-KeptMsiPath $target) -Force -ErrorAction SilentlyContinue
        }
    }
    $Journal["phase"] = "rolling_back"
    $Journal["reason"] = $Reason
    Save-Journal $Journal
    Write-UpdaterLog ("rolling back from {0} to {1} ({2})" -f $target, $from, $Reason)
    if (-not (Close-CutInstall $Journal $Reason)) { return }
    $installed = Get-InstalledAgent
    $back = $installed -and $installed.Version -eq $from
    if ($back -and (Test-AgentWhole)) {
        # Already back (the target's own install rolled back, or a run
        # interrupted after the rollback's msiexec).
        Finish-Rollback $Journal
        return
    }
    if (-not $back -and $installed -and ($installed.Version -ne $target -or $Journal["rollback_starts"])) {
        # Someone installed another release meanwhile, or the target again
        # after this rollback had put the earlier one back: not this
        # transaction's to undo.
        Write-UpdaterLog ("release {0} was installed meanwhile, by hand: the transaction to {1} is closed without a rollback to {2}" -f $installed.Version, $target, $from)
        if ($hostFailure) {
            Remove-FailedKeptMsi $target
            Set-DoublingBackoff $target $DownloadBackoffMin
        } else {
            Add-Failed $target $Journal["nonce"]
        }
        Set-LastOutcome $target $from "failed" "interrupted"
        Clear-Journal
        return
    }
    $entry = Get-VerifiedKeptMsi $from
    if (-not $entry) {
        Write-UpdaterLog ("no kept MSI of {0} to roll back to: {1} stays installed" -f $from, $target)
        if ($hostFailure) {
            Remove-FailedKeptMsi $target
            Set-DoublingBackoff $target $DownloadBackoffMin
        } else {
            Add-Failed $target $Journal["nonce"]
        }
        Set-LastOutcome $target $from "failed" "no_rollback_target"
        Clear-Journal
        return
    }
    # The account the transaction started under, from the journal: never the
    # service's current one, which the failed release may have changed, or
    # left on a built-in account that no lookup would accept.
    $account = @{ Bare = $Journal["account_name"]; Sid = $Journal["account"] }
    # The boot, read before msiexec: a failure to read it never follows a
    # 3010 that could then go unrecorded.
    $boot = Get-BootId
    Confirm-RecoveryTask $Journal
    $Journal["rollback_at"] = [string](Get-Epoch)
    Save-Journal $Journal
    # Listed but not whole: a package installs nothing over itself. A removal
    # that needs a reboot (3010) waits for it.
    $code = if ($back) { Invoke-AgentRemoval -MsiPath (Get-KeptMsiPath $from) -Version $from } else { 0 }
    if ($code -eq 0) {
        $code = Invoke-AgentInstall -MsiPath (Get-KeptMsiPath $from) -Version $from -Account $account -Older ((Compare-ReleaseVersion $from $target) -lt 0)
    }
    if ($code -eq 3010) {
        $Journal["boot"] = $boot
        Save-Journal $Journal
        Write-UpdaterLog "the rollback needs a reboot: the run after it finishes the rollback"
        Set-LastOutcome $target $from "in_progress" "reboot_pending"
        return
    }
    if ($code -ne 0) {
        Suspend-Rollback $Journal $code
        return
    }
    Finish-Rollback $Journal
}

function Finish-Rollback {
    param([hashtable]$Journal)

    $target = $Journal["target"]
    $from = $Journal["from"]
    $since = ConvertTo-Count $Journal["rollback_at"]
    if ($null -eq $since) { $since = (Get-Epoch) - $ServiceWait }
    if ($Journal["rollback_after"]) {
        # The earlier release is back: that wait was between two installs.
        $Journal.Remove("rollback_after")
        Save-Journal $Journal
    }
    $sid = Get-AgentServiceSid
    if (-not $sid -or $sid -ne $Journal["account"]) {
        # Not started: the service is not on the account it ran as before.
        Write-UpdaterLog ("after the rollback the service does not run as the account it ran as before; {0} is installed" -f $from)
    } elseif (-not (Wait-AgentService)) {
        $starts = [long](ConvertTo-Count $Journal["rollback_starts"]) + 1
        if ($starts -lt $RollbackStartsMax) {
            # Left open: nothing else would start the agent again.
            $Journal["rollback_starts"] = [string]$starts
            Save-Journal $Journal
            Write-UpdaterLog ("after the rollback the service does not run yet; {0} is installed, the next run starts it again" -f $from)
            return
        }
        Write-UpdaterLog ("after the rollback the service does not run; {0} is installed" -f $from)
    } else {
        $verdict = Wait-AgentHealth -Journal $Journal -Want $from -Since $since -Local
        Write-UpdaterLog ("after the rollback {0}: {1}" -f $from, $verdict)
    }
    Remove-FailedKeptMsi $target
    if ($Journal["reason"] -eq "disk_space") {
        # msiexec /i found the disk full after the earlier release was
        # removed: the host's, never held against the release, which never
        # ran (failed/disk_space, as before the switch).
        Set-DoublingBackoff $target $DownloadBackoffMin
        Set-LastOutcome $target $from "failed" "disk_space"
        Clear-Journal
        return
    }
    Add-Failed $target $Journal["nonce"]
    $reason = if ($Journal["reason"] -cmatch '^[a-z][a-z_]{0,31}\z') { $Journal["reason"] } else { "health_timeout" }
    Set-LastOutcome $target $from "rolled_back" $reason
    Clear-Journal
}

# The health window starts now, or, with $Over, where it stood, but never so
# long ago that more than $Over seconds of it are over.
function Open-HealthWindow {
    param([hashtable]$Journal, [long]$Over)

    $from = (Get-Epoch) - $Over
    if ($Over -gt 0) { $from = [Math]::Max($from, [long](ConvertTo-Count $Journal["window_from"])) }
    $Journal["window_from"] = [string]$from
    Save-Journal $Journal
}

# The new release is installed: its service must run as its own account
# (the same SID as before the install), then the release proves itself.
# -Fresh: this run installed it (never one that resumes a transaction).
function Confirm-InstalledRelease {
    param([hashtable]$Journal, [switch]$Fresh)

    $target = $Journal["target"]
    $installed = Get-InstalledAgent
    if (-not $installed -or $installed.Version -ne $target) {
        Invoke-Rollback $Journal "interrupted"
        return
    }
    $opens = $Journal["phase"] -ne "installed"
    # A boot that cannot be read opens nothing again: the window goes on.
    $boot = try { Get-BootId } catch { "" }
    $restarts = [long](ConvertTo-Count $Journal["window_restarts"])
    # How much of the window may count as over once the agent's service runs.
    $over = [long]0
    if ($Journal["phase"] -eq "installed" -and $boot -and $Journal["window_boot"] -and $boot -cne $Journal["window_boot"]) {
        # The machine restarted during the window, and the agent starts late
        # after a boot: it gets its whole length again, as on Linux,
        # $WindowRestartsMax times at most. After that each restart leaves two
        # thirds of it at least, the time to report, which a machine that was
        # off for longer than the window would not have. After the
        # $WindowRestartsAll-th the window goes on where it stood, so that a
        # machine that never stays up long enough judges the release too.
        $opens = $restarts -lt $WindowRestartsAll
        if ($opens) { $Journal["window_restarts"] = [string]($restarts + 1) }
        if ($restarts -lt $WindowRestartsMax) {
            Write-UpdaterLog ("the machine restarted while {0} was judged: its health window is opened again" -f $target)
        } elseif ([long](ConvertTo-Count $Journal["window"]) -lt $HealthMax) {
            # A window cut at $HealthMax can hold less than three intervals:
            # it is left whole.
            $over = [long][Math]::Floor([long](ConvertTo-Count $Journal["window"]) / 3)
        }
    }
    if ($opens) {
        # The window opens now (after a reboot the install asked for, too).
        $Journal["phase"] = "installed"
        $Journal["window_boot"] = $boot
        Open-HealthWindow $Journal $over
    }
    $sid = Get-AgentServiceSid
    $started = ConvertTo-Count $Journal["started"]
    if (-not $sid -or $sid -ne $Journal["account"]) {
        Invoke-Rollback $Journal "service_account"
        return
    }
    $crashesSince = if ($Fresh) { $started } else { 0 }
    if (-not (Wait-AgentService -CrashesSince $crashesSince)) {
        # Never seen running: a process that ends as soon as it starts?
        $crashed = $Fresh -and (Get-ServiceCrashCount $started) -ge $CrashPidsMax
        Invoke-Rollback $Journal $(if ($crashed) { "crash_loop" } else { "service_account" })
        return
    }
    if ($opens) {
        # Its whole length from here: the machine can be suspended during the
        # wait for the service.
        Open-HealthWindow $Journal $over
    }
    # The new agent starts during msiexec (the MSI's StartAgentService).
    $verdict = Wait-AgentHealth -Journal $Journal -Want $target -Since $started -CountCrashes:$Fresh
    Write-UpdaterLog ("health of {0}: {1}" -f $target, $verdict)
    switch ($verdict) {
        "healthy" { Complete-Transaction $Journal "installed" "" }
        "unconfirmed" { Complete-Transaction $Journal "kept_unconfirmed" "" }
        "answer" { Invoke-Rollback $Journal "api_error" }
        "crash_loop" { Invoke-Rollback $Journal "crash_loop" }
        default { Invoke-Rollback $Journal "health_timeout" }
    }
}

# One transaction to $Target. $Kept: a committed kept MSI to install instead
# of a download (a switch back to a release that ran here). Throws an
# updater failure for anything refused or failed before msiexec.
function Invoke-Transaction {
    param([string]$Target, [string]$Nonce, [string]$Mode, [hashtable]$Installed, $Kept)

    $account = Get-AgentServiceAccount
    $scratch = Join-Path $WorkRoot ([Guid]::NewGuid().ToString("N").Substring(0, 8))
    New-Item -ItemType Directory -Path $scratch | Out-Null
    try {
        $rollbackTarget = Confirm-RollbackTarget -Installed $Installed -Scratch $scratch
        # Again: that read the installed release's manifest when its MSI was
        # not kept yet, whose MIN_VERSION may be above an older target.
        if (Test-BelowMinVersion $Target) {
            throw (New-UpdaterFailure "refused" "below_min_version" ("{0} is older than {1}, the oldest version accepted here" -f $Target, (Get-MinVersion)))
        }
        if ($Kept) {
            $release = @{ Path = (Get-KeptMsiPath $Target); Sha = $Kept.Sha; Code = $Kept.Code; Signed = $Kept.Signed }
        } else {
            $release = Get-VerifiedRelease -Version $Target -Directory $scratch -Install
        }
        # Once the installed release's MSI was Authenticode-signed, an
        # unsigned one never replaces it.
        if ($rollbackTarget.Signed -and -not $release.Signed) {
            throw (New-UpdaterFailure "refused" "authenticode" ("release {0}'s MSI is not Authenticode-signed, the installed one's was" -f $Target))
        }
        # The exact room, before staging: the files' size from the MSI's own
        # File table (the download's check could only count the MSI's), at
        # each of the two peaks (the image is gone before msiexec /i).
        $packageBytes = (Get-Item -LiteralPath $release.Path).Length
        $filesBytes = Get-MsiFilesSize $release.Path
        Assert-DiskRoom (Get-TransactionNeeds -Package $packageBytes -Files $filesBytes -Stage -Keep:(-not $Kept))
        $installNeeds = @(Get-TransactionNeeds -Package $packageBytes -Files $filesBytes -Keep:(-not $Kept) -Install)
        if (-not $Kept) {
            # The download, on the disk now, is gone before msiexec /i.
            $installNeeds += @{ Path = $scratch; Bytes = -$packageBytes; What = "the download, removed before the install" }
        }
        Assert-DiskRoom $installNeeds
        Invoke-Preflight -MsiPath $release.Path -Version $Target -Account $account -Scratch $scratch
        if (-not (Test-AgentTokenPresent)) {
            throw (New-UpdaterFailure "refused" "no_token" "the config directory holds no TOKEN the install could keep")
        }
        if (-not $Kept) {
            Add-KeptMsi -Version $Target -Source $release.Path -Sha $release.Sha -Code $release.Code -Signed $release.Signed -Committed $false
        }
    } finally {
        Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction SilentlyContinue
    }
    if (-not (Get-VerifiedKeptMsi $Target)) {
        throw (New-UpdaterFailure "failed" "download" "the kept copy of the release's MSI is gone")
    }
    # Before the last looks: it downloads. A run that stops there takes it away
    # at its end.
    Register-RecoveryTask $Installed.Version
    # The download and the pre-flight take minutes: an agent its operator stopped
    # meanwhile is not started again. First: a service that is stopping is waited
    # for, and its operator may be installing a release themselves.
    if ($Mode -ne "update_now" -and (Test-AgentStoppedByHand)) {
        throw (New-UpdaterFailure "failed" "interrupted" "the agent's service was stopped meanwhile: waiting until it runs again")
    }
    # Nor is an operator's own install replaced, nor rolled back to what was
    # there before.
    $now = Get-InstalledAgent
    if (-not $now -or $now.ProductCode -ne $Installed.ProductCode -or $now.Version -ne $Installed.Version -or (Get-AgentServiceSid) -ne $account.Sid) {
        throw (New-UpdaterFailure "refused" "installed_changed" "the installed agent or its service account changed during the pre-flight")
    }
    # Nor is a release installed that the server no longer asks for, nor one
    # once automatic updates were turned off here.
    if ($Mode -ne "update_now") {
        $request = Read-UpdateRequest
        if (-not $request -or $request.Version -ne $Target) {
            throw (New-UpdaterFailure "failed" "interrupted" "it is no longer asked for: nothing was changed")
        }
        if (-not (Test-UpdaterEnabled)) {
            throw (New-UpdaterFailure "failed" "interrupted" "automatic updates were turned off meanwhile: nothing was changed")
        }
    }
    # The image is gone: the install's own room, once more, before anything
    # changes (the pre-flight took minutes).
    Assert-DiskRoom (Get-TransactionNeeds -Package $packageBytes -Files $filesBytes -Install)

    # Asked for again meanwhile: this try is the one that asks for.
    if ($Mode -ne "update_now" -and $request.Retry) {
        $Nonce = $request.Retry
        Save-TriedNonce $Nonce
    }

    $progress = Read-Progress
    $journal = @{
        phase = "installing"; target = $Target; from = $Installed.Version; from_code = $Installed.ProductCode
        mode = $Mode; started = [string](Get-Epoch); window_from = ""; rollback_at = ""; window = [string](Get-HealthTimeout $(if ($progress) { $progress.Interval } else { 60 }))
        boot = ""; pid_before = $(if ($progress) { [string]$progress.Pid } else { "" }); reason = ""; nonce = $Nonce
        account = $account.Sid; account_name = $account.Bare
    }
    # The boot, read before msiexec (see Invoke-Rollback).
    $boot = Get-BootId
    Save-Journal $journal
    Set-LastOutcome $Target $Installed.Version "in_progress" ""
    $code = Invoke-AgentInstall -MsiPath (Get-KeptMsiPath $Target) -Version $Target -Account $account -Older ((Compare-ReleaseVersion $Target $Installed.Version) -lt 0)
    if ($code -eq 0) {
        Confirm-InstalledRelease $journal -Fresh
        return
    }
    if ($code -eq 3010) {
        $journal["phase"] = "reboot_pending"
        $journal["boot"] = $boot
        Save-Journal $journal
        Write-UpdaterLog "the install needs a reboot: the run after it judges the release"
        Set-LastOutcome $Target $Installed.Version "in_progress" "reboot_pending"
        return
    }
    Resolve-FailedInstall $journal $code
}

# msiexec did not succeed: what is installed decides. The earlier release
# still installed (the package rolled itself back, or never started) closes
# the transaction, its agent started again; anything else is rolled back.
function Resolve-FailedInstall {
    param([hashtable]$Journal, [int]$Code)

    $target = $Journal["target"]
    $from = $Journal["from"]
    $reason = if ($Code -eq 112 -or $Code -eq 39) { "disk_space" } else { "msiexec" }
    # Not beside another install that runs (1618): that one is not cut.
    if ($Code -ne 1618 -and -not (Close-CutInstall $Journal $reason)) { return }
    $installed = Get-InstalledAgent
    $unchanged = $installed -and $installed.Version -eq $from -and $installed.ProductCode -eq $Journal["from_code"]
    # A busy Windows Installer ran nothing of this package: whatever is
    # installed now (an operator's install that held it) is left as it is.
    # 1601 is also what one that died in the middle answers: the earlier
    # release has to be whole.
    if ($Code -eq 1618 -or ($Code -eq 1601 -and $unchanged -and (Test-AgentWhole))) {
        # Nor does 1618 start the service: this run stopped nothing, and an
        # operator's upgrade may have stopped it.
        Clear-Journal
        Set-Backoff $target $DownloadBackoffMin
        Set-LastOutcome $target $from "failed" "locked"
        return
    }
    if ($unchanged -and (Test-AgentWhole)) {
        Wait-AgentService | Out-Null
        Clear-Journal
        Remove-FailedKeptMsi $target
        if ($Code -eq 112 -or $Code -eq 39) {
            # The disk is full (ERROR_DISK_FULL, ERROR_HANDLE_DISK_FULL): the
            # host's, never held against the release.
            Set-DoublingBackoff $target $DownloadBackoffMin
            Set-LastOutcome $target $from "failed" "disk_space"
            return
        }
        Add-Failed $target $Journal["nonce"]
        Set-LastOutcome $target $from "failed" "msiexec"
        return
    }
    Invoke-Rollback $Journal $reason
}

# An open journal, before anything else: a crash, a kill or a reboot in any
# phase resumes or rolls back. Returns $false while it stays open (nothing
# new starts). -AtOnce: an administrator's run waits for no retry.
function Resolve-Journal {
    param([switch]$AtOnce)

    $journal = Get-Journal
    if (-not $journal) { return $true }
    if (-not (Test-ReleaseVersion $journal["target"]) -or -not (Test-ReleaseVersion $journal["from"]) -or
        $journal["account"] -cnotmatch '^S-1-[0-9-]{1,180}\z' -or $journal["account_name"] -cnotmatch '^[A-Za-z0-9._-]{1,64}\z') {
        Write-UpdaterLog "the journal is unreadable: dropped"
        Clear-Journal
        return $true
    }
    Write-UpdaterLog ("resuming the transaction to {0} (phase {1})" -f $journal["target"], $journal["phase"])
    switch ($journal["phase"]) {
        "installing" {
            if (Test-InstallInProgress) { return $false }
            Resolve-InterruptedInstall $journal
        }
        "reboot_pending" {
            if ($journal["boot"] -and $journal["boot"] -eq (Get-BootId)) {
                Write-UpdaterLog "still waiting for the reboot the install asked for"
                return $false
            }
            if (Test-InstallInProgress) { return $false }
            Resolve-InterruptedInstall $journal
        }
        "installed" { Confirm-InstalledRelease $journal }
        "rolling_back" {
            if ($journal["boot"] -and $journal["boot"] -eq (Get-BootId)) {
                Write-UpdaterLog "still waiting for the reboot the rollback asked for"
                return $false
            }
            if (Test-InstallInProgress) { return $false }
            $wait = [long](ConvertTo-Count $journal["rollback_after"]) - (Get-Epoch)
            # One further ahead than any wait: the clock was set back since.
            if (-not $AtOnce -and $wait -gt 0 -and $wait -le $RollbackRetryMax) {
                Write-UpdaterLog ("the rollback is tried again in {0} seconds" -f $wait)
                return $false
            }
            Invoke-Rollback $journal $journal["reason"]
        }
        default {
            Write-UpdaterLog ("unknown journal phase '{0}': dropped" -f $journal["phase"])
            Clear-Journal
        }
    }
    return ($null -eq (Get-Journal))
}

# Whether the release listed as installed is all there and can run. Not after
# a stop, of the machine or of Windows Installer, in the middle of its removal:
# its service goes before its files. Nor once Windows Installer undid that
# removal: the service it made again has no password for its account (1069: the
# logon failed), or no account. One that is stopped is started.
function Test-AgentWhole {
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
    if (-not (Test-Path -LiteralPath $key) -or
        -not (Test-Path -LiteralPath (Join-Path (Get-AgentInstallDir) $AgentExeName) -PathType Leaf) -or
        -not (Test-Path -LiteralPath (Join-Path $MsiInstallDir "fivenines_updater.ps1") -PathType Leaf)) { return $false }
    if ((Get-ItemProperty -LiteralPath $key).ObjectName -eq "LocalSystem") { return $false }
    if (-not (Test-ServiceRunsAsAgentAccount)) { return $true }
    & sc.exe start $ServiceName | Out-Null
    return $LASTEXITCODE -ne 1069
}

function Resolve-InterruptedInstall {
    param([hashtable]$Journal)

    if (-not (Close-CutInstall $Journal "interrupted")) { return }
    $installed = Get-InstalledAgent
    if ($installed -and $installed.Version -eq $Journal["target"]) {
        Confirm-InstalledRelease $Journal
        return
    }
    # Listed but not whole, it is removed, then installed again
    # (Invoke-Rollback).
    if ($installed -and $installed.Version -eq $Journal["from"] -and $installed.ProductCode -eq $Journal["from_code"] -and (Test-AgentWhole)) {
        # Nothing changed (the run died before msiexec, or the package
        # rolled itself back): not held against the release, backed off.
        Wait-AgentService | Out-Null
        Set-DoublingBackoff $Journal["target"] $RefusalBackoff
        Set-LastOutcome $Journal["target"] $Journal["from"] "failed" "interrupted"
        Clear-Journal
        return
    }
    Invoke-Rollback $Journal "interrupted"
}

# ---------------------------------------------------------------------------
# What to do this run.

# The latest release (for -UpdateNow without -Version): a hint, the release
# it names checked like any other.
function Get-LatestReleaseVersion {
    $path = Join-Path $WorkRoot "latest-VERSION"
    Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
    Get-Download -Url (Get-ReleaseSource).Latest -Path $path -Cap 64
    $text = ([System.IO.File]::ReadAllText($path) -split "`n")[0].TrimEnd("`r")
    Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
    if (-not (Test-ReleaseVersion $text)) { throw "the latest release's VERSION is not X.Y.Z" }
    return $text
}

# A try made under a retry nonce is the one it asks for, whether it ended a
# wait or not: noted, so that it does not end the wait of that try too.
function Save-TriedNonce {
    param([string]$Nonce)

    $retry = Get-StateValues "retry_seen"
    if (-not $Nonce -or $Nonce -ceq $retry["nonce"]) { return }
    try {
        Write-StateText "retry_seen" ("nonce={0}`nat={1}`n" -f $Nonce, $retry["at"])
    } catch {
        Write-UpdaterLog ("could not note the retry nonce: {0}" -f $_.Exception.Message)
    }
}

function Invoke-Request {
    param([string]$Target, [string]$Nonce, [string]$Mode)

    $installed = Get-InstalledAgent
    if (-not $installed) {
        Write-UpdaterLog "no agent is installed: nothing to update"
        return
    }
    if ($Target -eq $installed.Version) { return }
    # Said once a version: the task comes back every five minutes.
    if ($Mode -ne "update_now" -and (Test-AgentStoppedByHand)) {
        if ((Get-StateValues "stopped_seen")["version"] -ne $Target) {
            Write-UpdaterLog ("the agent's service is stopped: {0} waits until it runs again" -f $Target)
            Write-StateText "stopped_seen" ("version={0}`n" -f $Target)
        }
        return
    }
    Remove-StateFile "stopped_seen"
    # Below the oldest version the updaters accept: refused before the failed
    # set and the backoffs, committed here or not, asked by the server or by
    # an administrator.
    if (Test-BelowMinVersion $Target) {
        $last = Get-StateValues "last"
        if ($last["version"] -ne $Target -or $last["reason"] -ne "below_min_version" -or $Mode -eq "update_now") {
            Write-UpdaterLog ("{0} is older than {1}, the oldest version accepted here: refused" -f $Target, (Get-MinVersion))
            Set-LastOutcome $Target $installed.Version "refused" "below_min_version"
        }
        return
    }
    $now = Get-Epoch

    # A retry nonce not honoured yet, at most once an hour: it does not wait
    # for a backoff either, whatever failed.
    $retry = Get-StateValues "retry_seen"
    $lastRetry = ConvertTo-Count $retry["at"]
    $hourPassed = $null -eq $lastRetry -or $now - $lastRetry -ge $RetryInterval
    $asked = $Nonce -and $Nonce -cne $retry["nonce"] -and $hourPassed
    $backoff = (Get-Backoffs)[$Target]
    $waits = $Mode -ne "update_now" -and $backoff -and $backoff.Until -gt $now

    $failed = Get-FailedSet
    $held = $failed.ContainsKey($Target) -and $Mode -ne "update_now"
    if ($held) {
        if (-not $Nonce -or $Nonce -eq $failed[$Target] -or -not $hourPassed) {
            # A last record that says how this version failed is kept whole,
            # its time included: the agent may not have reported it yet
            # (#512). Not the host's or a mirror's failure of a later attempt
            # (-UpdateNow, a new nonce), which reads as one tried again; one
            # that was interrupted is kept as it is. Said once: the task comes
            # back every five minutes.
            $last = Get-StateValues "last"
            $said = $last["result"] -eq "rolled_back" -or $last["reason"] -eq "failed_before" -or
                ($last["result"] -eq "failed" -and $last["reason"] -notin "download", "locked", "disk_space")
            if ($last["version"] -ne $Target -or -not $said) {
                Write-UpdaterLog ("{0} failed here before: retried only on a new retry nonce" -f $Target)
                Set-LastOutcome $Target $installed.Version "refused" "failed_before"
            }
            return
        }
    }
    if ($waits -and -not $asked) { return }
    if ($held -or $waits) {
        # Noted before the try, so that a run cut short is not started again
        # by the same nonce (within the hour, for a version of the failed
        # set): one that cannot be noted ends the run here. The backoff's
        # line stays, and the next wait can go on doubling from it.
        Write-StateText "retry_seen" ("nonce={0}`nat={1}`n" -f $Nonce, $now)
        Write-UpdaterLog ("{0} failed here before: retried (new retry nonce)" -f $Target)
    }
    Save-TriedNonce $Nonce

    # Below the highest version committed healthy here, or below the
    # installed one (an operator's own update leaves the mark behind it):
    # only a release committed here before, from its kept MSI. The mark
    # itself, above the installed release, is no older one: its kept MSI
    # when committed, else fetched again like any release.
    $kept = $null
    $highWater = Get-HighWater
    $floor = $installed.Version
    if ($highWater -and (Compare-ReleaseVersion $highWater $floor) -gt 0) { $floor = $highWater }
    $order = Compare-ReleaseVersion $Target $floor
    # A release committed here before is installed from its kept MSI, at or
    # above the floor too (an operator's install the mark never followed):
    # downloaded again, it would be recorded uncommitted.
    $kept = Get-VerifiedKeptMsi $Target
    if ($kept -and -not $kept.Committed) { $kept = $null }
    if ($order -le 0) {
        if (-not $kept -and -not ($order -eq 0 -and (Compare-ReleaseVersion $Target $installed.Version) -gt 0)) {
            $last = Get-StateValues "last"
            if ($last["version"] -ne $Target -or $last["reason"] -ne "below_high_water") {
                Write-UpdaterLog ("{0} is below the high-water mark {1} and was never committed here: refused" -f $Target, $floor)
                Set-LastOutcome $Target $installed.Version "refused" "below_high_water"
            }
            return
        }
    }

    Write-UpdaterLog ("updating {0} -> {1} ({2})" -f $installed.Version, $Target, $Mode)
    try {
        Invoke-Transaction -Target $Target -Nonce $Nonce -Mode $Mode -Installed $installed -Kept $kept
    } catch {
        $result = $_.Exception.Data["UpdaterResult"]
        $reason = $_.Exception.Data["UpdaterReason"]
        if (-not $result) {
            $result = "failed"
            $reason = if (Test-DiskFullError $_.Exception) { "disk_space" } else { "error" }
        }
        Write-UpdaterLog ("{0}/{1}: {2}" -f $result, $reason, $_.Exception.Message)
        if ($null -ne (Get-Journal)) { throw }
        switch ($reason) {
            "download" { Set-DoublingBackoff $Target $DownloadBackoffMin }
            # The host's disk: backed off like a download, never held against
            # the release, its copy not kept (the room it takes).
            "disk_space" {
                # The copy first: the room it frees lets the state files
                # below be written.
                Remove-FailedKeptMsi $Target
                Set-DoublingBackoff $Target $DownloadBackoffMin
            }
            "locked" { Set-Backoff $Target $DownloadBackoffMin }
            # The host was too busy to run the release's agent in time: tried
            # again, less and less often, never held against the release.
            "check_timeout" { Set-DoublingBackoff $Target $RefusalBackoff }
            # Withdrawn, its agent stopped or automatic updates turned off,
            # before anything changed: no wait of its own once that is over
            # (one that an earlier failure left still counts).
            "interrupted" { Remove-FailedKeptMsi $Target }
            # Refused by the next run too, before the failed set and the
            # backoffs.
            "below_min_version" { }
            # The release itself failed here (not a mirror serving
            # another release's files, which is refused/version_mismatch).
            { $result -eq "failed" -and $_ -in @("check_imports", "version_mismatch", "msiexec") } {
                Add-Failed $Target $Nonce
                Remove-FailedKeptMsi $Target
            }
            default { Set-Backoff $Target $RefusalBackoff }
        }
        Set-LastOutcome $Target $installed.Version $result $reason
    }
}

# ---------------------------------------------------------------------------
# The daily read of the latest release's MIN_VERSION: off unless an
# administrator turned it on (-MinVersionRefresh on). Nothing is installed,
# and the local veto does not stop it. Its files in the state directory:
# min_version_refresh (enabled=, written by the option alone),
# min_version_tried (at= the last try, version= the last release read) and
# min_version_checked (at= the last read that succeeded).

function Set-MinVersionRefresh {
    param([bool]$Enabled)

    Write-StateText "min_version_refresh" ("enabled={0}`n" -f [int]$Enabled)
}

# Is $At, a time a state file holds, less than $Seconds ago? (One in the
# future is not: a clock that went back never holds the read off.)
function Test-Within {
    param([string]$At, [long]$Seconds)

    $since = ConvertTo-Count $At
    if ($null -eq $since) { return $false }
    $age = (Get-Epoch) - $since
    return ($age -ge 0 -and $age -lt $Seconds)
}

function Test-MinVersionReadDue {
    if ((Get-StateValues "min_version_refresh")["enabled"] -ne "1") { return $false }
    $checked = Get-StateValues "min_version_checked"
    if (Test-Within -At $checked["at"] -Seconds $MinVersionPeriod) { return $false }
    $tried = Get-StateValues "min_version_tried"
    return -not (Test-Within -At $tried["at"] -Seconds $MinVersionRetry)
}

# One read, when it is due: at the end of a scheduled run, whose request is
# dealt with by then. One small request (latest/VERSION); only a release not
# read yet costs its manifest, signature, VERSION and MIN_VERSION, checked as
# an update checks them. Throws when it could not be read.
function Invoke-MinVersionRead {
    if (-not (Test-MinVersionReadDue)) { return }
    $seen = (Get-StateValues "min_version_tried")["version"]
    if (-not (Test-ReleaseVersion $seen)) { $seen = "" }
    # Before the read: one cut short is a try too.
    Write-StateText "min_version_tried" ("at={0}`nversion={1}`n" -f (Get-Epoch), $seen)
    $script:DownloadsEnd = (Get-Date).AddSeconds($MinVersionDeadline)
    try {
        $latest = Get-LatestReleaseVersion
        if ($seen -and (Compare-ReleaseVersion $latest $seen) -lt 0) { throw ("the latest release reads {0}, after {1}" -f $latest, $seen) }
        if ($latest -ne $seen) {
            Get-VerifiedRelease -Version $latest -Directory $WorkRoot -ManifestOnly
            Write-StateText "min_version_tried" ("at={0}`nversion={1}`n" -f (Get-Epoch), $latest)
        }
    } finally {
        $script:DownloadsEnd = $null
    }
    Write-StateText "min_version_checked" ("at={0}`n" -f (Get-Epoch)) -AdministratorsOwn
}

# ---------------------------------------------------------------------------
# The scheduled task.

function Get-UpdaterTaskXml {
    param([string]$ScriptPath, [string]$Command, [string]$Description = "Applies the fivenines agent updates the fivenines server requests (fivenines_updater.ps1).")

    $powershell = Join-Path ([Environment]::SystemDirectory) "WindowsPowerShell\v1.0\powershell.exe"
    $run = if ($Command) { "-Command `"$Command`"" } else { "-File `"$ScriptPath`" -Once" }
    $arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass $run"
    $start = [DateTime]::Now.Date.AddMinutes(1).ToString("yyyy-MM-ddTHH:mm:ss")
    $escape = { param([string]$s) [System.Security.SecurityElement]::Escape($s) }
    return @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>Five-Nines.io</Author>
    <Description>$(& $escape $Description)</Description>
  </RegistrationInfo>
  <Triggers>
    <BootTrigger>
      <Enabled>true</Enabled>
      <Delay>PT3M</Delay>
    </BootTrigger>
    <TimeTrigger>
      <Enabled>true</Enabled>
      <StartBoundary>$start</StartBoundary>
      <Repetition>
        <Interval>PT5M</Interval>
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
    <ExecutionTimeLimit>PT2H</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>$(& $escape $powershell)</Command>
      <Arguments>$(& $escape $arguments)</Arguments>
    </Exec>
  </Actions>
</Task>
"@
}

# The first of the script and the directories above it that an account other
# than SYSTEM, Administrators or TrustedInstaller owns or may change (a right
# not limited to what a directory's children inherit), else $null:
# %ProgramFiles% passes, a custom INSTALLFOLDER under a directory users may
# write does not.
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

# Registers the task (as SYSTEM, from the MSI's custom action), unless one
# that runs this very script already exists: a re-registration under a
# running instance (the updater installing a release, whose MSI runs this)
# changes nothing it relies on, but is not needed either. The agent's own
# folder is checked too when INSTALLFOLDER put it elsewhere: below a folder
# others can change, automatic updates stay off.
function Register-UpdaterTask {
    param([string]$ScriptPath)

    $unsafe = Get-UnsafeScriptPath $ScriptPath
    $agentDir = Get-AgentInstallDir
    if (-not $unsafe -and $agentDir -ne $AgentInstallDir) {
        $unsafe = Get-UnsafeScriptPath (Join-Path $agentDir $AgentExeName)
    }
    if ($unsafe) {
        Write-Warning ("The updater task is not registered: {0} can be changed by another account than SYSTEM and Administrators. Install the agent in a directory only administrators can change." -f $unsafe)
        # Nor is one an earlier install registered left to run it.
        Unregister-UpdaterTask
        return
    }
    $existing = Get-ScheduledTask -TaskPath $TaskFolder -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($existing) {
        $action = @($existing.Actions)[0]
        $boot = @($existing.Triggers | Where-Object { $_.CimClass.CimClassName -eq "MSFT_TaskBootTrigger" }).Count
        # The principal compared by SID (its name is the OS language's).
        $principalSid = $null
        try {
            $principalSid = if ($existing.Principal.UserId -like "S-1-*") { $existing.Principal.UserId } else {
                (New-Object System.Security.Principal.NTAccount($existing.Principal.UserId)).Translate(
                    [System.Security.Principal.SecurityIdentifier]).Value
            }
        } catch {
            $principalSid = $null
        }
        if ($action -and $action.Arguments -like "*`"$ScriptPath`" -Once" -and $boot -eq 1 -and $principalSid -eq "S-1-5-18") {
            Write-Host "The updater task is registered."
            return
        }
    }
    Register-ScheduledTask -TaskPath $TaskFolder -TaskName $TaskName -Xml (Get-UpdaterTaskXml $ScriptPath) -Force | Out-Null
    Write-Host ("Registered the scheduled task {0}{1}." -f $TaskFolder, $TaskName)
}

# Before the first change of a transaction: the signed manifest of $From, the
# release to come back to, the copy of this script, then the task that runs
# it. An update goes on without them when they cannot be made, as it did
# before they existed.
function Register-RecoveryTask {
    param([string]$From)

    try {
        # An administrator's own run could have made them that user's.
        foreach ($path in @($MsiDir, (Get-KeptMsiPath $From))) { Set-AdministratorsOwner $path }
        Save-ReleaseProof $From
        Write-StateText $RecoveryScriptName ([System.IO.File]::ReadAllText($UpdaterScript, [System.Text.Encoding]::ASCII)) -AdministratorsOwn
        $unsafe = Get-UnsafeRecoveryPath $From
        if ($unsafe) { throw ("{0} can be changed by another account than SYSTEM and Administrators" -f $unsafe) }
        # One of that name that another account made would stay that account's.
        Unregister-RecoveryTask -TaskOnly
        $xml = Get-UpdaterTaskXml -Command (Get-RecoveryCommand (Join-Path $StateDir $RecoveryScriptName)) -Description "Finishes an update of the fivenines agent that the machine stopped in the middle of. Removed when the update ends."
        Register-ScheduledTask -TaskPath $TaskFolder -TaskName $RecoveryTaskName -Xml $xml -Force | Out-Null
    } catch {
        Write-UpdaterLog ("no recovery task for this update: {0}" -f $_.Exception.Message)
        try { Unregister-RecoveryTask } catch { }
    }
}

# Makes it for a transaction that has none before its rollback: opened by an
# updater that knows no recovery task, or by one that could not make it.
function Confirm-RecoveryTask {
    param([hashtable]$Journal)

    # Its own run has it, and it had its tries.
    if ($Recover -or $Journal["rollback_at"] -or [long](ConvertTo-Count $Journal["rollback_failures"]) -ge $RecoveryTriesMax) { return }
    if (-not (Test-RecoveryTask)) { Register-RecoveryTask $Journal["from"] }
}

# Whether it is there, with the copy it runs: a run can end between the two.
function Test-RecoveryTask {
    return (Test-Path -LiteralPath (Join-Path $StateDir $RecoveryScriptName)) -and
        [bool](Get-ScheduledTask -TaskPath $TaskFolder -TaskName $RecoveryTaskName -ErrorAction SilentlyContinue)
}

# What the recovery task runs: the copy at $Path, read once, and what was read
# only when it is what the task was made for. Never the file by its name after
# that check: what stands at that path could be another one by then. Any other
# file there, or none: the task goes.
function Get-RecoveryCommand {
    param([string]$Path)

    $quoted = "'{0}'" -f $Path.Replace("'", "''")
    $digest = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
    return ("`$ErrorActionPreference = 'Stop'; if (Test-Path -LiteralPath $quoted) { " +
        "`$read = [System.IO.File]::ReadAllBytes($quoted); " +
        "if ([BitConverter]::ToString([System.Security.Cryptography.SHA256]::Create().ComputeHash(`$read)).Replace('-', '') -eq '$digest') { " +
        ". ([scriptblock]::Create([System.Text.Encoding]::ASCII.GetString(`$read))) -Recover; exit 1 } }; " +
        "Unregister-ScheduledTask -TaskPath '$TaskFolder' -TaskName '$RecoveryTaskName' -Confirm:`$false; exit 1")
}

# The task first: the copy that stays behind a run cut short here is what
# tells the next one that a task may be left.
function Unregister-RecoveryTask {
    param([switch]$TaskOnly)

    if (Get-ScheduledTask -TaskPath $TaskFolder -TaskName $RecoveryTaskName -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskPath $TaskFolder -TaskName $RecoveryTaskName -Confirm:$false
    }
    if ($TaskOnly) { return }
    foreach ($name in @(".$RecoveryScriptName.tmp") + $RecoveryProof + $RecoveryScriptName) { Remove-StateFile $name }
}

# The first of the copy, its directory, the kept MSI of $From (when given) and
# its directory that another account may change, or that is a link or not
# there, else $null.
function Get-UnsafeRecoveryPath {
    param([string]$From)

    $paths = @((Join-Path $StateDir $RecoveryScriptName), $StateDir, $MsiDir)
    if ($From) { $paths += Get-KeptMsiPath $From }
    foreach ($path in $paths) {
        # A link, which Get-Acl follows.
        $item = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
        if (-not $item -or ([int]$item.Attributes -band 0x400) -ne 0) { return $path }
        $unsafe = Get-UnsafeScriptPath $path
        if ($unsafe) { return $unsafe }
    }
    return $null
}

# The signed manifest of $Version, its signature and its VERSION, kept so that
# the recovery checks the MSI it puts back as an update checks its own,
# without the network.
function Save-ReleaseProof {
    param([string]$Version)

    foreach ($mirror in (Get-ReleaseSource).Mirrors) {
        try {
            foreach ($name in $RecoveryProof) {
                $file = $name.Substring($RecoveryPrefix.Length)
                Get-Download -Url ("{0}/v{1}/{2}" -f $mirror, $Version, $file) -Path (Join-Path $WorkRoot $name) -Cap $SmallCap -TimeoutSeconds 60
                Move-Item -LiteralPath (Join-Path $WorkRoot $name) -Destination (Join-Path $StateDir $name) -Force
            }
            $wrong = Get-ReleaseProofError $Version
            if ($wrong) { throw $wrong }
            return
        } catch {
            $failure = $_.Exception.Message
            foreach ($name in $RecoveryProof) { Remove-Item -LiteralPath (Join-Path $WorkRoot $name) -Force -ErrorAction SilentlyContinue }
        }
    }
    throw ("the signed manifest of {0} was not kept: {1}" -f $Version, $failure)
}

# Why the kept MSI of $Version is not the one the release key signed for that
# very version, else $null. Throws when one of the files cannot be read.
function Get-ReleaseProofError {
    param([string]$Version)

    $sums, $sig, $versionFile = foreach ($name in $RecoveryProof) { Join-Path $StateDir $name }
    $manifest = [System.IO.File]::ReadAllBytes($sums)
    if (-not (Test-ReleaseManifestSignature -Manifest $manifest -Signature ([System.IO.File]::ReadAllBytes($sig)))) { return "its manifest is not signed by the release key" }
    $text = [System.Text.Encoding]::ASCII.GetString($manifest)
    $digest = { param([string]$Path) (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }
    if ((& $digest $versionFile) -cne (Get-ManifestDigest -Manifest $text -Name "VERSION")) { return "its VERSION is not the signed one" }
    $signed = ([System.IO.File]::ReadAllText($versionFile, [System.Text.Encoding]::ASCII) -split "`n")[0].TrimEnd("`r")
    if ($signed -cne $Version) { return "its manifest is release '$signed''s" }
    $msi = Get-KeptMsiPath $Version
    if ((& $digest $msi) -cne (Get-ManifestDigest -Manifest $text -Name $MsiName)) { return "the kept MSI is not the signed one" }
    if ((ConvertTo-UpdaterVersion ([string](Get-MsiProperty -MsiPath $msi -Name "ProductVersion"))) -ne (ConvertTo-UpdaterVersion $Version)) { return "the kept MSI is of another version" }
    return $null
}

# The end of every run: no recovery task without an open journal, nor once
# $RecoveryTriesMax installs of the earlier release have failed, nor after
# $RecoveryRunsMax runs.
function Remove-EndedRecovery {
    # One of its files is enough: a run can end while it makes them.
    if (-not (@($RecoveryProof) + $RecoveryScriptName | Where-Object { Test-Path -LiteralPath (Join-Path $StateDir $_) })) { return }
    $journal = Get-Journal
    if ($journal) {
        $failures = [long](ConvertTo-Count $journal["rollback_failures"])
        $runs = [long](ConvertTo-Count $journal["recovery_runs"])
        if ($failures -lt $RecoveryTriesMax -and $runs -lt $RecoveryRunsMax) { return }
        Write-UpdaterLog ("{0} is not back after {1} tries that failed and {2} runs of the recovery task: that task goes" -f $journal["from"], $failures, $runs)
    }
    Unregister-RecoveryTask
}

function Unregister-UpdaterTask {
    $existing = Get-ScheduledTask -TaskPath $TaskFolder -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($existing) {
        Unregister-ScheduledTask -TaskPath $TaskFolder -TaskName $TaskName -Confirm:$false
        Write-Host ("Removed the scheduled task {0}{1}." -f $TaskFolder, $TaskName)
    }
    $folder = $null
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
# Main.

function Test-Elevated {
    $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    return ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or $id.User.Value -eq "S-1-5-18"
}

# One run: an open transaction first, then -UpdateNow, the veto or the
# agent's request.
function Invoke-UpdaterRun {
    param([bool]$Now, [string]$NowVersion)

    if (-not (Resolve-Journal -AtOnce:$Now)) { return }
    if ($Now) {
        $installed = Get-InstalledAgent
        $target = $NowVersion
        if (-not $target -and $installed) {
            $target = Get-LatestReleaseVersion
            if ((Compare-ReleaseVersion $target $installed.Version) -le 0) {
                Write-UpdaterLog ("the latest release ({0}) is not newer than the installed {1}" -f $target, $installed.Version)
                $target = ""
            }
        }
        if ($target) { Invoke-Request -Target $target -Nonce "" -Mode "update_now" }
    } elseif (-not (Test-UpdaterEnabled)) {
        Write-Host "Auto-update is disabled on this host (AutoUpdate=0)."
    } else {
        $request = Read-UpdateRequest
        if ($request) { Invoke-Request -Target $request.Version -Nonce $request.Retry -Mode "request" }
    }
}

# How long the machine has been up, in seconds.
function Get-SecondsUp {
    return [long]([System.Diagnostics.Stopwatch]::GetTimestamp() / [System.Diagnostics.Stopwatch]::Frequency)
}

# The recovery task's run: only a transaction left open, and only when the
# updater itself no longer runs (its last run and the machine's start both
# $RecoveryAfter ago or more; a last run in the future, a clock set back).
# $script:Ran says whether it acted.
function Invoke-RecoveryRun {
    $journal = Get-Journal
    if (-not $journal) { return }
    $from = $journal["from"]
    if (Test-ReleaseVersion $from) {
        # Again, with the MSI this one names: the lock is held now.
        $unsafe = Get-UnsafeRecoveryPath $from
        if ($unsafe) {
            Unregister-RecoveryTask -TaskOnly
            throw ("{0} can be changed by another account than SYSTEM and Administrators: nothing was done" -f $unsafe)
        }
    }
    if ((Get-SecondsUp) -lt $RecoveryAfter) { return }
    # The agent's account reads that file, and can keep others from it.
    $last = try { ConvertTo-Count (Get-StateValues "status")["last_run"] } catch { $null }
    if ($null -ne $last -and [Math]::Abs((Get-Epoch) - $last) -lt $RecoveryAfter) { return }
    try {
        $wrong = if (Test-ReleaseVersion $from) { Get-ReleaseProofError $from } else { "the journal names no release" }
    } catch {
        # No answer: asked again by the next run, as many times as an install
        # that fails.
        $journal["rollback_failures"] = [string]([long](ConvertTo-Count $journal["rollback_failures"]) + 1)
        Save-Journal $journal
        Write-UpdaterLog ("an update is open and the updater has not run since; the signed files of the release before it cannot be read now: {0}" -f $_.Exception.Message)
        return
    }
    if ($wrong) {
        Write-UpdaterLog ("an update is open and the updater has not run since; the release before it is not put back: {0}" -f $wrong)
        Unregister-RecoveryTask
        return
    }
    Write-UpdaterLog "an update is open and the updater has not run since: finishing it"
    # Said in the status, whatever comes of it.
    $script:Ran = $true
    $journal["recovery_runs"] = [string]([long](ConvertTo-Count $journal["recovery_runs"]) + 1)
    Save-Journal $journal
    Resolve-Journal | Out-Null
}

# Dot-sourced (the CI's tests of these functions), the script defines its
# constants and functions and runs nothing. The recovery task dot-sources what
# it read: $script: is then the scope of all this too.
if ($MyInvocation.InvocationName -eq "." -and -not $Recover) { return }

# What other programs may rely on here. No lock, no state, no download. An
# updater from before this switch ends with an error.
if ($Features) {
    Write-Output "min_version=1"
    exit 0
}

if (-not (Test-Elevated)) {
    Write-Error "Run fivenines_updater.ps1 from an elevated PowerShell session (or as SYSTEM)." -ErrorAction Continue
    exit 1
}

# HKLM\SOFTWARE and Program Files as the 64-bit MSI wrote them: a 32-bit
# PowerShell sees the WOW6432Node view and no installed agent.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    Write-Error "Run fivenines_updater.ps1 from the 64-bit PowerShell (%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe)." -ErrorAction Continue
    exit 1
}

$script:StateReady = $false
$script:StateHeld = $null

if ($RegisterTask) {
    # The MSI's custom action: AUTOUPDATE given to msiexec sets the veto,
    # absent leaves it as it is.
    if ($AutoUpdate -eq "0") { Set-UpdaterEnabled $false }
    elseif ($AutoUpdate -eq "1") { Set-UpdaterEnabled $true }
    elseif ($AutoUpdate) { Write-Warning ("AUTOUPDATE={0} is neither 0 nor 1: the auto-update setting is left as it is." -f $AutoUpdate) }
    Register-UpdaterTask $PSCommandPath
    exit 0
}

if ($UnregisterTask) {
    # Its files go with the state directory, once that one was looked at.
    try { Unregister-RecoveryTask -TaskOnly } catch { Write-Warning ("The recovery task was not removed: {0}" -f $_.Exception.Message) }
    Unregister-UpdaterTask
    # The server of your own recorded beside it stays, as the agent's TOKEN
    # and .env do: fivenines_uninstall.ps1 removes them together.
    Remove-ItemProperty -LiteralPath $VetoKey -Name $VetoValue -ErrorAction SilentlyContinue
    try {
        $removal = Remove-UpdaterStateDirectory $StateDir
        if ($removal -notin @("removed", "absent")) { Write-Warning ("{0} was not removed: {1}" -f $StateDir, $removal) }
    } catch {
        Write-Warning ("{0} was not removed: {1}" -f $StateDir, $_.Exception.GetBaseException().Message)
    }
    try { [Microsoft.Win32.Registry]::LocalMachine.DeleteSubKey("SOFTWARE\Five-Nines.io\$BootKeyName", $false) } catch { }
    exit 0
}

if ($Status) {
    $text = $null
    try { $text = Read-StateText "status" } catch { }
    if ($text) { Write-Output $text.TrimEnd("`n") } else { Write-Output "The updater has not run yet." }
    Write-Output ("enabled (local setting)={0}" -f [int](Test-UpdaterEnabled))
    exit 0
}

if ($Enable -or $Disable) {
    Set-UpdaterEnabled ([bool]$Enable)
    Write-Output ("Auto-update {0}." -f $(if ($Enable) { "enabled" } else { "disabled: no new update starts (an open one is still completed or rolled back)" }))
    try {
        Initialize-StateDirectory
        Write-UpdaterStatus
    } catch {
        Write-Warning ("The status file was not updated: {0}" -f $_.Exception.Message)
    } finally {
        Close-StateDirectory
    }
    exit 0
}

if ($MinVersionRefresh) {
    # No lock: a run never writes this file.
    try {
        Initialize-StateDirectory
        Set-MinVersionRefresh ($MinVersionRefresh -eq "on")
    } catch {
        Write-Error ("The setting was not saved: {0}" -f $_.Exception.Message) -ErrorAction Continue
        exit 1
    } finally {
        Close-StateDirectory
    }
    Write-Output $(if ($MinVersionRefresh -eq "on") { "The latest release's MIN_VERSION is read once a day." } else { "The latest release's MIN_VERSION is no longer read daily." })
    exit 0
}

if ($UpdateNow -and $Version -and -not (Test-ReleaseVersion $Version)) {
    Write-Error "-Version must be X.Y.Z." -ErrorAction Continue
    exit 1
}

# Before anything repairs a directory's rights: what another account could
# have changed is neither used nor written to.
if ($Recover) {
    $unsafe = Get-UnsafeRecoveryPath
    if ($unsafe) {
        Unregister-RecoveryTask -TaskOnly
        Write-Error ("{0} can be changed by another account than SYSTEM and Administrators: nothing was done." -f $unsafe) -ErrorAction Continue
        exit 1
    }
}

try {
    Initialize-StateDirectory
} catch {
    Write-Error ("The updater's state directory cannot be used: {0}" -f $_.Exception.Message) -ErrorAction Continue
    exit 1
}

# One run at a time: a lock file in the state directory, which only SYSTEM
# and Administrators can create files in (a named mutex could be created
# first, and held, by any local user).
$lock = $null
try {
    $lock = New-Object System.IO.FileStream((Join-Path $StateDir "lock"), [System.IO.FileMode]::OpenOrCreate, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
} catch {
    Write-Host "Another run of the updater is in progress."
    Close-StateDirectory
    exit 0
}

$exitCode = 0
# The recovery task's run says it ran only when it acted: the updater's last
# run is what it goes by.
$script:Ran = -not $Recover
# The copy is in the state directory: the release it puts back is not.
if ($Recover) { $AgentInstallDir = $MsiInstallDir }
try {
    $WorkRoot = Join-Path $StateDir "work"
    $script:CompileDir = Join-Path $StateDir "compile"
    foreach ($dir in @($WorkRoot, $script:CompileDir)) {
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    if ($Recover) {
        Invoke-RecoveryRun
    } else {
        try { Update-MinVersionFromPackage } catch { Write-UpdaterLog ("the oldest accepted version cannot be recorded: {0}" -f $_.Exception.Message) }
        Invoke-UpdaterRun -Now ([bool]$UpdateNow) -NowVersion $Version
    }
} catch {
    Write-UpdaterLog ("error: {0}" -f $_.Exception.Message)
    $exitCode = 1
} finally {
    # After the request, whatever became of it, and never the run's outcome.
    if (-not $UpdateNow -and -not $Recover) {
        # The status first: the read may take two minutes.
        try {
            if (Test-MinVersionReadDue) {
                try { Write-UpdaterStatus } catch { Write-UpdaterLog ("the status file cannot be written: {0}" -f $_.Exception.Message) }
                Invoke-MinVersionRead
            }
        } catch { Write-UpdaterLog ("the latest release's MIN_VERSION could not be read, tried again later: {0}" -f $_.Exception.Message) }
    }
    if ($script:Ran) {
        try { Write-UpdaterStatus } catch { Write-UpdaterLog ("the status file cannot be written: {0}" -f $_.Exception.Message) }
    }
    Remove-Item -LiteralPath $WorkRoot -Recurse -Force -ErrorAction SilentlyContinue
    # Last: this may be the recovery task's own run.
    try { Remove-EndedRecovery } catch { Write-UpdaterLog ("the recovery task cannot be removed, tried again by the next run: {0}" -f $_.Exception.Message) }
    $lock.Dispose()
    Close-StateDirectory
}
exit $exitCode
