# The MSI's install folder, on a real Windows (windows.yml's
# smoke-msi-folder job): a folder named in INSTALLFOLDER is writable by
# administrators only before anything is written in it, a folder that cannot
# be the agent's alone is refused with nothing changed, and the default
# folder is left as it was. The installer's own scripts are in the default
# folder wherever the agent is, and run from there. Installs, upgrades and
# removes the real packages with msiexec, one -Part per runner: the parts
# share nothing.
#
# -Package: this build. -Next: the same build, one version higher.
# -Old: the MSI of v1.24.11, a released one.
# Every check runs even after another failed; the failures are listed at the
# end, by name: what was read is not printed. Run it on a machine that can be
# thrown away: it makes and removes folders at the root of C:\ and local
# accounts.
param(
    [Parameter(Mandatory = $true)][string]$Package,
    [Parameter(Mandatory = $true)][string]$Next,
    [Parameter(Mandatory = $true)][string]$Old,
    [Parameter(Mandatory = $true)][string]$Logs,
    [Parameter(Mandatory = $true)][ValidateSet("first", "names", "refused", "default", "upgrades", "refused-upgrades")][string]$Part
)
$ErrorActionPreference = "Stop"

$Expected = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"
$File = "O:SYD:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;0x1200a9;;;BU)"
$Subfolder = "O:SYD:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;0x1200a9;;;BU)"
$Default = Join-Path $env:ProgramFiles "fivenines-agent"
$Scripts = "CreateServiceAccount.ps1", "DelegateWmiStorageNamespace.ps1", "fivenines_updater.ps1", "MIN_VERSION", "UpdateHelper.ps1"
$Service = "HKLM:\SYSTEM\CurrentControlSet\Services\fivenines-agent"
$Refusal = "Nothing was changed."
$Ready = "is writable by administrators only."
$Package, $Next, $Old = $Package, $Next, $Old | ForEach-Object { (Resolve-Path -LiteralPath $_).Path }
New-Item -ItemType Directory -Force -Path $Logs | Out-Null
$Logs = (Resolve-Path -LiteralPath $Logs).Path
. (Join-Path $PSScriptRoot "windows-agent-running.ps1")
$script:Failures = @()
$script:Run = 0
$script:Case = ""
$script:Began = Get-Date

function Start-Case([string]$name) {
    $script:Case = $name
    Write-Host "== $name"
}

function Assert([string]$what, [bool]$held, [string]$exit = "") {
    if ($held) { Write-Host "  ok: $what"; return }
    Write-Host "  FAILED: $what $exit"
    $script:Failures += "$($script:Case): $what $exit"
}

function Get-Sddl([string]$path) {
    if (-not (Test-Path -LiteralPath $path)) { return "(absent)" }
    return (Get-Item -LiteralPath $path -Force).GetAccessControl("Owner,Access").GetSecurityDescriptorSddlForm("Owner,Access")
}

# Runs msiexec and returns its exit code; $script:Log is its log's text and
# $script:Said what the package's actions printed in it (the log also shows
# their scripts, messages included).
function Invoke-Package([string]$mode, [string]$msi, [string]$properties = "") {
    $script:Run++
    $written = Join-Path $Logs ("folder-{0}-{1:D2}.log" -f $Part, $script:Run)
    $script:Began = Get-Date
    $p = Start-Process msiexec -ArgumentList "$mode `"$msi`" $properties /qn /norestart /l*v `"$written`"" -Wait -PassThru
    $script:Log = [System.IO.File]::ReadAllText($written)
    $script:Said = @($script:Log -split "\r?\n" | ForEach-Object { if ($_ -match "^WixQuietExec(64)?:\s+(.*)$") { $Matches[2] } }) -join "`n"
    return $p.ExitCode
}

function Install([string]$msi, [string]$folder, [string]$properties = "") {
    return Invoke-Package "/i" $msi ("TOKEN=ci-folder-token INSTALLFOLDER=`"$folder`" $properties").Trim()
}

function Remove-Package([string]$msi) {
    $code = Invoke-Package "/x" $msi
    Assert "the removal succeeds" ($code -eq 0) "(exit $code)"
    Assert "the removal leaves no task" (-not (Get-Tasks))
    Assert "the removal leaves no service" (-not (Test-Path -LiteralPath $Service))
    if ($msi -ne $Old) { Assert "the removal leaves no default folder" (-not (Test-Path -LiteralPath $Default)) }
}

function Get-Tasks {
    return (@(Get-ScheduledTask -TaskPath "\Fivenines\" -ErrorAction SilentlyContinue | ForEach-Object { $_.TaskName } | Sort-Object) -join ",")
}

# Which of the installer's scripts a folder holds.
function Get-Scripts([string]$folder) {
    return (@($Scripts | Where-Object { Test-Path -LiteralPath (Join-Path $folder $_) -PathType Leaf }) -join ",")
}

function Get-ServiceFolder {
    $image = (Get-ItemProperty -LiteralPath $Service -ErrorAction SilentlyContinue).ImagePath
    if (-not $image) { return "" }
    return Split-Path -Parent $image.Trim('"')
}

# The running agent: its processes, which a stop and a start would change.
function Get-AgentProcesses {
    return (@(Get-Process -Name "fivenines-agent-service", "fivenines-agent-windows-amd64" -ErrorAction SilentlyContinue | ForEach-Object { $_.Id } | Sort-Object) -join ",")
}

# The agent the last msiexec replaced was stopped, and none of its processes is
# left. The count the installer prints right after its own wait is not compared:
# it can still hold a process that is ending (1 instead of 0 in 2 of 396 stops
# read, the program's file removed within half a second).
function Assert-OldAgentStopped {
    $left = @(Get-CimInstance Win32_Process -Filter "Name = 'fivenines-agent-service.exe' OR Name = 'fivenines-agent-windows-amd64.exe'" | Where-Object { $_.CreationDate -lt $script:Began })
    Assert "the old agent was stopped" ($script:Said.Contains("fivenines-agent: Stopped, processes left: ") -and $left.Count -eq 0)
}

# The agent the last msiexec started runs: one process, for 10 seconds
# (windows-agent-running.ps1). What it wrote goes to the logs, not to the output.
function Wait-Agent {
    $fault = Get-AgentFault -StartedAfter $script:Began
    if ($fault) {
        Get-AgentHistory | Set-Content -LiteralPath (Join-Path $Logs "agent-$Part.log") -Encoding UTF8
        throw "the agent does not keep running: $fault"
    }
}

function Assert-Ready([string]$folder) {
    $read = Get-Sddl $folder
    Assert "the folder's permissions are the installer's" ($read -ceq $Expected)
    $others = @(Get-ChildItem -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue | Where-Object {
        $want = if ($_.PSIsContainer) { $Subfolder } else { $File }
        (Get-Sddl $_.FullName) -cne $want
    })
    Assert "and those of everything in it" ((Test-Path -LiteralPath $folder) -and $others.Count -eq 0)
    Assert "the service runs from it" ((Get-ServiceFolder) -eq $folder)
    Assert "it holds none of the installer's scripts" ((Get-Scripts $folder) -eq "")
    Assert "they are in the default folder, alone" ((Get-Scripts $Default) -eq ($Scripts -join ",") -and @(Get-ChildItem -LiteralPath $Default -Force).Count -eq $Scripts.Count)
}

# The names, permissions, sizes and dates of a folder and what it holds.
function Get-Tree([string]$folder) {
    if (-not (Test-Path -LiteralPath $folder)) { return "(absent)" }
    $items = @(Get-Item -LiteralPath $folder -Force) + @(Get-ChildItem -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue)
    return (@($items | ForEach-Object { "{0} {1} {2} {3:o}" -f $_.FullName, (Get-Sddl $_.FullName), $_.Length, $_.CreationTimeUtc } | Sort-Object) -join "`n")
}

function Hold([string]$folder) {
    $p = Start-Process ping.exe -ArgumentList "-n 900 127.0.0.1" -WorkingDirectory $folder -PassThru -WindowStyle Hidden
    Start-Sleep -Seconds 1
    return $p
}

function Release($process) {
    Stop-Process -Id $process.Id -Force
    $process.WaitForExit()
}

function New-Folder([string]$path) { New-Item -ItemType Directory -Path $path -Force | Out-Null }

function Set-Owner([string]$path, [string]$sid) {
    $out = & icacls.exe $path /setowner "*$sid" 2>&1
    if ($LASTEXITCODE -ne 0) { throw "icacls /setowner failed: $out" }
}

$password = ConvertTo-SecureString ("Fi-" + [guid]::NewGuid()) -AsPlainText -Force
$user = New-LocalUser -Name "fn-folder-user" -Password $password -PasswordNeverExpires

try {
    if ($Part -eq "first") {
        Start-Case "a folder that does not exist, nor the one above it"
        $folder = "C:\fn first\a\agent"
        $code = Install $Package $folder "AUTOUPDATE=0"
        Assert "the install succeeds" ($code -eq 0) "(exit $code)"
        if ($code -eq 0) {
            Assert-Ready $folder
            Assert "the installer's steps run from the default folder" ($script:Log.Contains("-File `"$Default\DelegateWmiStorageNamespace.ps1") -and -not $script:Log.Contains("-File `"$folder"))
            foreach ($made in "C:\fn first", "C:\fn first\a") {
                $read = (Get-Sddl $made) -replace "D:P(AI)?", "D:"
                Assert "$made has the same permissions" ($read -ceq $Expected.Replace("D:PAI", "D:"))
            }
            Start-Case "the same folder once the agent has run, up to its removal"
            Wait-Agent
            Assert-Ready $folder
            Remove-Package $Package
            Assert "the removal's steps run from the default folder" ($script:Log.Contains("-File `"$Default\fivenines_updater.ps1") -and -not $script:Log.Contains("-File `"$folder"))
            Assert "the folder stays, empty, with its permissions" ((Get-Sddl $folder) -ceq $Expected -and @(Get-ChildItem -LiteralPath $folder -Force).Count -eq 0)
        }

        Start-Case "an empty folder of another account"
        $folder = "C:\fn-empty"
        New-Folder $folder
        Set-Owner $folder $user.SID.Value
        $code = Install $Package $folder "AUTOUPDATE=0"
        Assert "the install succeeds" ($code -eq 0) "(exit $code)"
        if ($code -eq 0) { Assert-Ready $folder; Remove-Package $Package }

        Start-Case "a folder under %ProgramData%, with the Windows Update helper"
        $folder = Join-Path $env:ProgramData "fn-folder"
        $code = Install $Package $folder "UPDATEHELPER=1"
        Assert "the install succeeds" ($code -eq 0) "(exit $code)"
        if ($code -eq 0) {
            Assert-Ready $folder
            Assert "both tasks are registered" ((Get-Tasks) -eq "fivenines-agent-update-helper,fivenines-agent-updater")
            $updater = @((Get-ScheduledTask -TaskPath "\Fivenines\" -TaskName "fivenines-agent-updater" -ErrorAction SilentlyContinue).Actions)[0]
            Assert "the updater's runs from the default folder" ("$($updater.Arguments)".Contains("-File `"$Default\fivenines_updater.ps1`""))
            $helper = @((Get-ScheduledTask -TaskPath "\Fivenines\" -TaskName "fivenines-agent-update-helper" -ErrorAction SilentlyContinue).Actions)[0]
            Assert "the helper's runs the agent's program" ($helper.Execute -eq "$folder\fivenines-agent-windows-amd64.exe" -and $helper.WorkingDirectory -eq $folder)
            Start-Case "the helper's own check of what the folder holds"
            & icacls.exe "$folder\_internal" /grant "*S-1-5-32-545:(M)" | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "icacls failed: $LASTEXITCODE" }
            $ErrorActionPreference = "Continue"
            $printed = (& powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$Default\UpdateHelper.ps1" -Enable 2>&1 | ForEach-Object { "$_" }) -join "" -replace "\s", ""
            $code = $LASTEXITCODE
            $ErrorActionPreference = "Stop"
            Assert "it refuses, naming the entry" ($code -eq 1 -and $printed.Contains("fn-folder\_internal(S-1-5-32-545maywrite:0x"))
            Assert "and removes the helper's task" ((Get-Tasks) -eq "fivenines-agent-updater")
            Remove-Package $Package
        }

        Start-Case "a folder below one that other accounts can change"
        New-Folder "C:\fn-open"
        & icacls.exe "C:\fn-open" /grant "*S-1-5-32-545:(OI)(CI)F" | Out-Null
        $above = Get-Sddl "C:\fn-open"
        $folder = "C:\fn-open\agent"
        $code = Install $Package $folder
        Assert "the install succeeds" ($code -eq 0) "(exit $code)"
        if ($code -eq 0) {
            $printed = $script:Said -replace "\s", ""
            Assert-Ready $folder
            Assert "the folder above is left as it was" ((Get-Sddl "C:\fn-open") -ceq $above)
            Assert "no task is registered" (-not (Get-Tasks))
            Assert "the log says why, naming the folder above" ($printed.Contains("Theupdatertaskisnotregistered:C:\fn-opencanbechangedbyanotheraccount"))
            Remove-Package $Package
        }
    }

    if ($Part -eq "names") {
        # Each name is a folder's own, used as it is: a statement or a
        # variable in it that ran would leave another name, or fn-made.
        $names = @(
            "it's `$(New-Item fn-made -ItemType File)",
            "a``b;New-Item fn-made -ItemType File;c&d",
            ("{x} " + [char]0xE9 + [char]0x4E2D)
        )
        foreach ($name in $names) {
            Start-Case "the name $name"
            $folder = "C:\fn-names\$name"
            $code = Install $Package $folder "AUTOUPDATE=0"
            Assert "the install succeeds" ($code -eq 0) "(exit $code)"
            if ($code -eq 0) {
                Assert-Ready $folder
                Assert "no other folder is made" (@(Get-ChildItem -LiteralPath "C:\fn-names" -Force | Where-Object { $_.Name -cne $name }).Count -eq 0)
                Remove-Package $Package
            }
            Remove-Item -LiteralPath "C:\fn-names" -Recurse -Force -ErrorAction SilentlyContinue
        }
        foreach ($name in "fn-a[Date]b", "fn-%TEMP%", "fn-star*", "fn-bar|c", "fn-line`nNew-Item fn-made -ItemType File #") {
            Start-Case ("the name " + $name.Replace("`n", "(new line)"))
            $before = @(Get-ChildItem -LiteralPath "C:\" -Force | ForEach-Object { $_.Name })
            $code = Install $Package "C:\$name" "AUTOUPDATE=0"
            Assert "the install is refused" ($code -eq 1603) "(exit $code)"
            Assert "nothing is made" (@(Get-ChildItem -LiteralPath "C:\" -Force | Where-Object { $before -notcontains $_.Name -and $_.Name -ne "Config.Msi" }).Count -eq 0)
            Assert "it stops before anything changes" ($script:Log -notmatch "Action start [^\r\n]*: InstallInitialize\.")
            Assert "nothing is installed" (-not (Get-ServiceFolder))
            if ($code -eq 0) { Remove-Package $Package }
        }
        # Windows Installer itself drops a dot or a space at the end of a name.
        foreach ($name in "fn-end.", "fn-end ", "fn-end.\agent", "fn-end \agent") {
            Start-Case "the name '$name'"
            $code = Install $Package "C:\$name" "AUTOUPDATE=0"
            Assert "the install succeeds" ($code -eq 0) "(exit $code)"
            if ($code -eq 0) {
                Assert-Ready ("C:\" + $name.Replace(".", "").Replace(" ", ""))
                Remove-Package $Package
                Remove-Item -LiteralPath "C:\fn-end" -Recurse -Force
            }
        }
        Start-Case "nothing in a name ran"
        $made = @((Get-Location).Path, $env:TEMP, "$env:SystemRoot\System32", "$env:SystemRoot\SysWOW64", "$env:SystemRoot\Temp", "$env:SystemRoot", "C:\", $env:USERPROFILE |
            Where-Object { Test-Path -LiteralPath (Join-Path $_ "fn-made") })
        Assert "no fn-made" ($made.Count -eq 0)
    }

    if ($Part -eq "refused") {
        function Test-Refused([string]$folder, [string]$reason, [string]$kept = "") {
            $before = if ($kept) { Get-Tree $kept }
            $code = Install $Package $folder "AUTOUPDATE=0"
            Assert "the install is refused" ($code -eq 1603) "(exit $code)"
            Assert "the log says why and what to do" ($script:Said.Contains($reason) -and $script:Said.Contains("$Refusal Name a new or an empty folder"))
            Assert "it stops before anything changes" ($script:Log -match "Action start [^\r\n]*: CheckInstallFolder\." -and $script:Log -notmatch "Action start [^\r\n]*: InstallInitialize\.")
            if ($kept) { Assert "the folder is left as it was" ((Get-Tree $kept) -ceq $before) }
            Assert "nothing is installed" (-not (Get-ServiceFolder))
            if ($code -eq 0) { Remove-Package $Package }
        }

        Start-Case "a folder that holds other files"
        $folder = "C:\fn-files"
        New-Folder $folder
        Set-Content -LiteralPath "$folder\notes.txt" -Value "notes"
        Set-Content -LiteralPath "$folder\readme.txt" -Value "readme"
        Test-Refused $folder "holds other files (notes.txt, readme.txt)" $folder

        Start-Case "a junction"
        New-Folder "C:\fn-target"
        New-Item -ItemType Junction -Path "C:\fn-link" -Target "C:\fn-target" | Out-Null
        Test-Refused "C:\fn-link" "is a junction or a symbolic link" "C:\fn-target"
        Start-Case "a folder below a junction"
        Test-Refused "C:\fn-link\a\agent" "is below a junction, a symbolic link or a mounted volume (C:\fn-link)" "C:\fn-target"

        foreach ($data in "fivenines_agent", "fivenines_updater\work\agent", "FIVENINES_UPDATE_HELPER") {
            Start-Case "%ProgramData%\$data"
            Test-Refused (Join-Path $env:ProgramData $data) "is where the agent keeps its data"
        }

        Start-Case "a file"
        Set-Content -LiteralPath "C:\fn-file" -Value "x"
        Test-Refused "C:\fn-file" "is not a folder" "C:\fn-file"
        Start-Case "a folder below a file"
        Test-Refused "C:\fn-file\a\agent" "is below a file (C:\fn-file)" "C:\fn-file"

        Start-Case "a network share"
        New-Folder "C:\fn-share"
        Test-Refused "\\localhost\C$\fn-share" "is not a folder of a local drive" "C:\fn-share"

        Start-Case "a folder the installing account cannot read"
        New-Folder "C:\fn-unread"
        Set-Owner "C:\fn-unread" "S-1-5-18"
        & icacls.exe "C:\fn-unread" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" | Out-Null
        Test-Refused "C:\fn-unread" "cannot be checked"

        Start-Case "a volume without permissions, by its letter and in a folder, and its root"
        New-Folder "C:\fn-mount"
        $disk = "C:\fn-volume.vhd"
        $commands = "create vdisk file=$disk maximum=64", "attach vdisk", "create partition primary", "format fs=fat32 quick", "assign letter=V", "assign mount=C:\fn-mount"
        [System.IO.File]::WriteAllLines("$Logs\disk.txt", [string[]]$commands)
        & diskpart.exe /s "$Logs\disk.txt" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "diskpart failed: $LASTEXITCODE" }
        Test-Refused "V:\agent" "is on a volume without permissions (FAT32)"
        Test-Refused "V:\\" "is the root of a volume"
        Test-Refused "C:\fn-mount\agent" "is below a junction, a symbolic link or a mounted volume (C:\fn-mount)"
        [System.IO.File]::WriteAllLines("$Logs\disk.txt", [string[]]("select vdisk file=$disk", "detach vdisk"))
        & diskpart.exe /s "$Logs\disk.txt" | Out-Null
        Remove-Item -LiteralPath $disk -Force -ErrorAction SilentlyContinue
    }

    if ($Part -eq "default") {
        # Name -> permissions of everything in the default folder.
        function Get-Permissions {
            $all = @{}
            foreach ($item in @(Get-Item -LiteralPath $Default -Force) + @(Get-ChildItem -LiteralPath $Default -Recurse -Force)) {
                $all[$item.FullName] = Get-Sddl $item.FullName
            }
            return $all
        }
        Start-Case "the default folder, as v1.24.11 installs it"
        $code = Invoke-Package "/i" $Old "TOKEN=ci-folder-token"
        Assert "the install succeeds" ($code -eq 0) "(exit $code)"
        $before = Get-Permissions
        $tasks = Get-Tasks
        Remove-Package $Old
        foreach ($folder in "", "C:\PROGRA~1\fivenines-agent") {
            Start-Case "the default folder, INSTALLFOLDER='$folder'"
            $code = if ($folder) { Install $Package $folder } else { Invoke-Package "/i" $Package "TOKEN=ci-folder-token" }
            Assert "the install succeeds" ($code -eq 0) "(exit $code)"
            if ($code -ne 0) { continue }
            Assert "the folder is not prepared" (-not $script:Said.Contains($Ready))
            $after = Get-Permissions
            $common = @($after.Keys | Where-Object { $before.ContainsKey($_) })
            $changed = @($common | Where-Object { $after[$_] -cne $before[$_] })
            Assert "the same permissions on the folder and all it holds" ($common.Count -gt 50 -and $changed.Count -eq 0)
            Assert "the same tasks" ((Get-Tasks) -eq $tasks)
            Remove-Package $Package
        }
    }

    if ($Part -eq "upgrades") {
        Start-Case "v1.24.11 after it ran, the same folder"
        $folder = "C:\fn same"
        $code = Install $Old $folder
        Assert "v1.24.11 installs" ($code -eq 0) "(exit $code)"
        Wait-Agent
        $code = Install $Next $folder
        Assert "the upgrade succeeds" ($code -eq 0) "(exit $code)"
        if ($code -eq 0) {
            Assert-OldAgentStopped
            Assert-Ready $folder
            Assert "the updater's task is registered" ((Get-Tasks) -eq "fivenines-agent-updater")
            Assert "nothing was left beside it" (@(Get-ChildItem "C:\" -Filter "fn same.previous-*").Count -eq 0)
        }

        Start-Case "the same folder again, open in a process, with one more file inside"
        Set-Content -LiteralPath "$folder\_internal\left.txt" -Value "left"
        $holder = Hold $folder
        $code = Install $Package $folder "ALLOWDOWNGRADE=1"
        Assert "the change of version succeeds" ($code -eq 0) "(exit $code)"
        Release $holder
        if ($code -eq 0) {
            Assert-Ready $folder
            $kept = @(Get-ChildItem "C:\" -Filter "fn same.previous-*")
            Assert "the file is kept beside the folder" ($kept.Count -eq 1 -and (Test-Path -LiteralPath (Join-Path $kept[0].FullName "_internal\left.txt")))
            Assert "and no longer in it" (-not (Test-Path -LiteralPath "$folder\_internal\left.txt"))
            $kept | Remove-Item -Recurse -Force
        }

        Start-Case "the same folder again, nothing holding it, with one more file inside"
        Set-Content -LiteralPath "$folder\_internal\left.txt" -Value "left"
        $code = Install $Next $folder
        Assert "the upgrade succeeds" ($code -eq 0) "(exit $code)"
        if ($code -eq 0) {
            Assert-Ready $folder
            $kept = @(Get-ChildItem "C:\" -Filter "fn same.previous-*")
            Assert "the file is kept beside the folder" ($kept.Count -eq 1 -and (Test-Path -LiteralPath (Join-Path $kept[0].FullName "_internal\left.txt")))
            Assert "and the log says where" ($kept.Count -eq 1 -and $script:Said.Contains("kept in " + $kept[0].FullName))
            Assert "and no longer in it" (-not (Test-Path -LiteralPath "$folder\_internal\left.txt"))
        }

        Start-Case "a change of version that does not name the folder"
        $code = Invoke-Package "/i" $Package "TOKEN=ci-folder-token ALLOWDOWNGRADE=1"
        Assert "the change of version succeeds" ($code -eq 0) "(exit $code)"
        Assert-OldAgentStopped
        Assert "the folder is not prepared" (-not $script:Said.Contains($Ready))
        Assert "the service runs from the default folder" ((Get-ServiceFolder) -eq $Default)
        Assert "the installer's scripts are there" ((Get-Scripts $Default) -eq ($Scripts -join ","))
        Remove-Package $Package
    }

    if ($Part -eq "refused-upgrades") {
        $folder = "C:\fn-agent"
        $code = Install $Old $folder
        if ($code -ne 0) { throw "v1.24.11's install exited $code" }
        Wait-Agent
        New-Folder "C:\fn-other"
        Set-Content -LiteralPath "C:\fn-other\notes.txt" -Value "notes"
        Set-Content -LiteralPath "$folder\notes.txt" -Value "notes"
        foreach ($target in $folder, "C:\fn-other", "C:\fn-other\notes.txt\agent") {
            Start-Case "an upgrade into $target"
            $kept = if ($target -like "*.txt\agent") { "C:\fn-other" } else { $target }
            $reason = if ($target -like "*.txt\agent") { "is below a file (C:\fn-other\notes.txt)" } else { "holds other files (notes.txt)" }
            $processes = Get-AgentProcesses
            $before = Get-Tree $kept
            $code = Install $Next $target
            Assert "the upgrade is refused" ($code -eq 1603) "(exit $code)"
            Assert "the log says why" ($script:Said.Contains("$reason. $Refusal"))
            Assert "the folder is left as it was" ((Get-Tree $kept) -ceq $before)
            Assert "the installed agent goes on running" ($processes -and (Get-AgentProcesses) -eq $processes)
            if ($code -eq 0) { throw "the upgrade went through: the cases below need v1.24.11 installed" }
        }
        Remove-Item -LiteralPath "$folder\notes.txt" -Force

        & icacls.exe $folder /grant "*S-1-5-32-545:(OI)(CI)M" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "icacls failed: $LASTEXITCODE" }
        foreach ($cause in "has other permissions", "has another owner") {
            Start-Case "a folder open in a process that $cause"
            if ($cause -eq "has another owner") { Set-Owner $folder $user.SID.Value }
            $before = Get-Sddl $folder
            $holder = Hold $folder
            $code = Install $Next $folder
            Assert "the install fails" ($code -eq 1603) "(exit $code)"
            Assert "the log says why and what to do" ($script:Said -match "The install folder could not be prepared: .* $cause\. Run the install again without INSTALLFOLDER, or close what holds the folder, empty it and run the install again\.")
            Assert "the folder's permissions are left as they were" ((Get-Sddl $folder) -ceq $before)
            Release $holder
        }
        Start-Case "the same folder once nothing holds it"
        $code = Install $Next $folder
        Assert "the install succeeds" ($code -eq 0) "(exit $code)"
        if ($code -eq 0) { Assert-Ready $folder; Wait-Agent; Remove-Package $Next }
    }
} finally {
    Remove-LocalUser -Name "fn-folder-user" -ErrorAction SilentlyContinue
}

if ($script:Failures.Count) {
    Write-Host "== $($script:Failures.Count) checks failed"
    $script:Failures | ForEach-Object { Write-Host "  $_" }
    exit 1
}
Write-Host "== every check passed"
