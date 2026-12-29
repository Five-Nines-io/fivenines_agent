# The pre-flights of an update as SYSTEM on a host whose SYSTEM profile has
# no AppData\Roaming\Microsoft folder (#484), run by windows.yml's smoke-msi
# job once the MSI is installed. Without that folder every msiexec /a run as
# SYSTEM fails with 1603 (Error 1805), so the Windows updater's pre-flight
# failed (failed/msiexec) and the bootstraps' account check was skipped.
#
# Run without -Out (windows.yml), it runs itself as SYSTEM through a
# scheduled task, prints what that run wrote and exits 1 unless it passed.
# Run with -Out (the task), it hides SYSTEM's folder (renamed, put back at
# the end) and runs, each against the MSI this job built:
#   1. msiexec /a with a verbose log, the folder missing: 1603 and Error 1805;
#   2. the updater's real Invoke-Preflight, and the update bootstrap's real
#      Invoke-AccountPreflight, with Initialize-MsiexecAppData made a no-op:
#      failed/msiexec, and "Could not check the service account";
#   3. both again with the helper as shipped: the updater's pre-flight
#      passes (its --version, --check-imports and account plan included),
#      the bootstrap's account check runs, and the folder is there.
# Another program of SYSTEM's makes the folder every few seconds (it opens its
# certificate store, #506): during 1 and 2 SYSTEM may make no folder there, so
# they show what a missing folder does while nothing can make it. In 3, where
# the helper must, nothing tells its folder from somebody else's: its owner is
# printed.
param([string]$Repo, [string]$Msi, [string]$Out)

$ErrorActionPreference = "Stop"
if (-not $Out) {
    $Repo = (Resolve-Path $Repo).Path
    $Msi = (Resolve-Path $Msi).Path
    $file = Join-Path $env:RUNNER_TEMP ("preflight-appdata-" + [guid]::NewGuid() + ".txt")
    $task = "fn-ci-preflight-appdata"
    $action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument ("-NoProfile -ExecutionPolicy Bypass -File `"{0}`" -Repo `"{1}`" -Msi `"{2}`" -Out `"{3}`"" -f $PSCommandPath, $Repo, $Msi, $file)
    $principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName $task -Action $action -Principal $principal -Force | Out-Null
    $verdict = $null
    try {
        Start-ScheduledTask -TaskName $task
        $deadline = (Get-Date).AddMinutes(15)
        while ((Get-Date) -lt $deadline) {
            Start-Sleep -Seconds 3
            if (Test-Path -LiteralPath $file) {
                $verdict = @(Get-Content -LiteralPath $file) | Where-Object { $_ -match '^(PASS|FAIL)' } | Select-Object -Last 1
                if ($verdict) { break }
            }
        }
    } finally {
        Unregister-ScheduledTask -TaskName $task -Confirm:$false
    }
    if (Test-Path -LiteralPath $file) { Get-Content -LiteralPath $file | Write-Host }
    $folder = Join-Path $env:SystemRoot "System32\config\systemprofile\AppData\Roaming\Microsoft"
    if (Test-Path -LiteralPath "$folder.fn-ci-hidden") { Write-Error "SYSTEM's folder was not put back"; exit 1 }
    if ($verdict -ne "PASS") { Write-Error ("the SYSTEM run did not pass: {0}" -f $verdict); exit 1 }
    exit 0
}

$lines = New-Object System.Collections.ArrayList
# Only the verdict may start a line with PASS or FAIL: a message's other lines
# are indented.
function Say([string]$Text) {
    [void]$lines.Add(($Text -replace "\r?\n", "`r`n    "))
    [System.IO.File]::WriteAllLines($Out, [string[]]$lines)
}
function Assert-That($Value, [string]$What) {
    if (-not $Value) { throw $What }
    Say ("ok   {0}" -f $What)
}
# For five seconds: another process may hold or make the folder meanwhile.
function Invoke-Again([scriptblock]$Action) {
    for ($n = 1; ; $n++) {
        try { & $Action; return } catch { if ($n -eq 10) { throw } }
        Start-Sleep -Milliseconds 500
    }
}
# Whether SYSTEM is refused a new folder in its Roaming one (nothing below it
# inherits that).
function Set-NewFolderRefused([bool]$Refused) {
    $system = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-18")
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($system, "CreateDirectories", "None", "None", "Deny")
    $acl = [System.IO.Directory]::GetAccessControl($roaming, "Access")
    if ($Refused) { $acl.AddAccessRule($rule) } else { [void]$acl.RemoveAccessRule($rule) }
    [System.IO.Directory]::SetAccessControl($roaming, $acl)
}
$removeFolder = { if (Test-Path -LiteralPath $folder) { Remove-Item -LiteralPath $folder -Recurse -Force } }
# Who made the folder, as far as it tells. Never a failure of the run.
function Show-Folder {
    try {
        $item = Get-Item -LiteralPath $folder -Force
        Say ("  {0}: owner {1}, created {2:o}" -f $folder, (Get-Acl -LiteralPath $folder).Owner, $item.CreationTimeUtc)
        $content = @(Get-ChildItem -LiteralPath $folder -Recurse -Force)
        $content | Select-Object -First 20 | ForEach-Object { Say ("    {0}, created {1:o}" -f $_.FullName, $_.CreationTimeUtc) }
        Say ("    {0} item(s) in it" -f $content.Count)
    } catch {
        Say ("  could not read the folder: {0}" -f $_)
    }
}

$work = Join-Path $env:SystemRoot ("Temp\fn-ci-appdata-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Path $work | Out-Null
$folder = $null
$hidden = $null
$had = $false
$moved = $false
$refused = $false
$verdict = "FAIL the run ended early"
try {
    Say ("running as {0}" -f [Security.Principal.WindowsIdentity]::GetCurrent().Name)
    Say ("env:APPDATA = {0}" -f $env:APPDATA)
    $roaming = [Environment]::GetFolderPath("ApplicationData")
    Say ("known folder ApplicationData = {0}" -f $roaming)
    Say ("known folder UserProfile = {0}" -f [Environment]::GetFolderPath("UserProfile"))
    $folder = Join-Path $roaming "Microsoft"
    $hidden = "$folder.fn-ci-hidden"
    $had = Test-Path -LiteralPath $folder
    if ($had) {
        if (Test-Path -LiteralPath $hidden) { throw "$hidden is already there: put it back by hand first" }
        Rename-Item -LiteralPath $folder -NewName (Split-Path -Leaf $hidden)
        # Only once the rename went through may the cleanup touch $folder.
        $moved = $true
    }
    Say ("{0}: {1}, hidden for the run" -f $folder, $(if ($had) { "present" } else { "absent" }))

    # The updater, dot-sourced: it defines its functions and runs nothing.
    . (Join-Path $Repo "fivenines_updater.ps1")
    $ErrorActionPreference = "Stop"
    $productVersion = [version](Get-MsiProperty -MsiPath $Msi -Name "ProductVersion")
    $version = "{0}.{1}.{2}" -f $productVersion.Major, $productVersion.Minor, $productVersion.Build
    $account = Get-AgentServiceAccount
    Say ("MSI {0}, service account {1} ({2})" -f $version, $account.Bare, $account.Sid)
    # The bootstrap's functions, for a child scope (some share the updater's names).
    $bootstrap = ([regex]::Matches((Get-Content -LiteralPath (Join-Path $Repo "fivenines_update.ps1") -Raw), "(?ms)^function \S+ \{.*?^\}") | ForEach-Object { $_.Value }) -join "`r`n"

    function Invoke-UpdaterPreflight([string]$Name, [switch]$WithoutHelper) {
        $scratch = Join-Path $work $Name
        New-Item -ItemType Directory -Path $scratch | Out-Null
        try {
            & {
                if ($WithoutHelper) { function Initialize-MsiexecAppData { return $null } }
                Invoke-Preflight -MsiPath $Msi -Version $version -Account $account -Scratch $scratch
            }
            return $null
        } catch {
            return $_.Exception
        }
    }
    # The warnings it wrote (an exception is a failure of the run).
    function Invoke-BootstrapPreflight([string]$Name, [switch]$WithoutHelper) {
        $dir = Join-Path $work $Name
        New-Item -ItemType Directory -Path $dir | Out-Null
        $output = & {
            Invoke-Expression $bootstrap
            if ($WithoutHelper) { function Initialize-MsiexecAppData { return $null } }
            Invoke-AccountPreflight -MsiPath $Msi -Password $null -WorkDir $dir
        } 3>&1
        return @($output | Where-Object { $_ -is [System.Management.Automation.WarningRecord] } | ForEach-Object { $_.Message })
    }

    # From here to the end of 2, no program of SYSTEM's may make the folder: this
    # one tries, as the others do.
    $refused = $true
    Set-NewFolderRefused $true
    Invoke-Again $removeFolder
    try { [void][System.IO.Directory]::CreateDirectory($folder) } catch { Say ("  making the folder: {0}" -f $_.Exception.GetBaseException().Message) }
    Assert-That (-not (Test-Path -LiteralPath $folder)) "SYSTEM is refused the folder"

    # 1. msiexec /a as SYSTEM, the folder missing.
    $log = Join-Path $work "admin.log"
    $p = Start-Process msiexec.exe -ArgumentList @("/a", "`"$Msi`"", "TARGETDIR=`"$work\admin`"", "/qn", "/norestart", "/l*v", "`"$log`"") -Wait -PassThru
    $error1805 = Select-String -LiteralPath $log -SimpleMatch "Error 1805." | Select-Object -First 1
    if ($error1805) { Say ("  log: {0}" -f $error1805.Line.Trim()) }
    Assert-That ($p.ExitCode -eq 1603 -and $error1805) ("without the folder, msiexec /a exits 1603 with Error 1805 (exit {0})" -f $p.ExitCode)

    # 2. The pre-flights without the helper.
    $failure = Invoke-UpdaterPreflight "updater-without" -WithoutHelper
    Say ("  updater: {0}" -f $failure)
    Assert-That $failure "without the helper, the updater's pre-flight fails"
    Assert-That ($failure.Data["UpdaterResult"] -eq "failed" -and $failure.Data["UpdaterReason"] -eq "msiexec") ("without the helper, it fails as failed/msiexec ({0}/{1})" -f $failure.Data["UpdaterResult"], $failure.Data["UpdaterReason"])
    $warnings = Invoke-BootstrapPreflight "bootstrap-without" -WithoutHelper
    $warnings | ForEach-Object { Say ("  bootstrap warning: {0}" -f $_) }
    Assert-That (@($warnings | Where-Object { $_ -like "Could not check the service account*exit 1603*" }).Count -eq 1) "without the helper, the bootstrap skips its account check (msiexec /a exit 1603)"
    Assert-That (-not (Test-Path -LiteralPath $folder)) "nothing made the folder meanwhile"
    Set-NewFolderRefused $false
    $refused = $false

    # 3. As shipped.
    $failure = Invoke-UpdaterPreflight "updater-with"
    if ($failure) { Say ("  updater: {0}" -f $failure) }
    Assert-That (-not $failure) "with the helper, the updater's pre-flight passes"
    Assert-That (Test-Path -LiteralPath $folder -PathType Container) "with the helper, $folder is there"
    Show-Folder
    Invoke-Again $removeFolder
    $warnings = Invoke-BootstrapPreflight "bootstrap-with"
    $warnings | ForEach-Object { Say ("  bootstrap warning: {0}" -f $_) }
    Assert-That (@($warnings | Where-Object { $_ -like "Could not check the service account*" }).Count -eq 0) "with the helper, the bootstrap runs its account check"
    Assert-That (Test-Path -LiteralPath $folder -PathType Container) "with the bootstrap's helper, $folder is there"
    Show-Folder
    $verdict = "PASS"
} catch {
    $verdict = "FAIL {0}" -f $_
    Say $_.ScriptStackTrace
    if ($folder -and (Test-Path -LiteralPath $folder)) { Show-Folder }
} finally {
    try {
        if ($refused) { Invoke-Again { Set-NewFolderRefused $false } }
        if ($moved) {
            Invoke-Again {
                & $removeFolder
                Rename-Item -LiteralPath $hidden -NewName "Microsoft"
            }
        }
    } catch {
        $verdict = "FAIL could not put {0} back: {1}" -f $folder, $_
    }
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    # Last: the caller stops waiting at this line.
    Say $verdict
}
