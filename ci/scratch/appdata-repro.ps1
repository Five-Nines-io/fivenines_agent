# SCRATCH (removed before the PR): reproduces #484 as SYSTEM.
param([string]$Repo, [string]$Msi, [string]$Out, [switch]$Child)

$ErrorActionPreference = "Stop"
function Get-Fn($path, $fn) {
    $m = [regex]::Match((Get-Content $path -Raw), "(?ms)^function $fn \{.*?^\}")
    if (-not $m.Success) { throw "$fn not found in $path" }
    return $m.Value
}
if ($Child) {
    # 32-bit PowerShell: only the helper.
    Invoke-Expression (Get-Fn (Join-Path $Repo "fivenines_updater.ps1") "Initialize-MsiexecAppData")
    $r = Initialize-MsiexecAppData
    Set-Content -LiteralPath $Out -Value ("is64={0} appdata={1} result={2}" -f [Environment]::Is64BitProcess, [Environment]::GetFolderPath("ApplicationData"), $(if ($r) { $r.Message } else { "null" }))
    exit 0
}
$lines = New-Object System.Collections.ArrayList
function Say($s) { [void]$lines.Add($s); Set-Content -LiteralPath $Out -Value $lines }
try {
    Say ("user={0}" -f [Security.Principal.WindowsIdentity]::GetCurrent().Name)
    Say ("env:APPDATA={0}" -f $env:APPDATA)
    $known = [Environment]::GetFolderPath("ApplicationData")
    Say ("known ApplicationData={0}" -f $known)
    Say ("known UserProfile={0}" -f [Environment]::GetFolderPath("UserProfile"))
    $folder = Join-Path $known "Microsoft"
    $hidden = "$folder.fn-ci-hidden"
    $had = Test-Path -LiteralPath $folder
    Say ("Microsoft exists={0}" -f $had)
    if ($had) {
        Say ("contents: " + ((Get-ChildItem -LiteralPath $folder -Force | ForEach-Object Name) -join ","))
        Rename-Item -LiteralPath $folder -NewName (Split-Path -Leaf $hidden)
    }
    try {
        $work = Join-Path $env:SystemRoot ("Temp\fn-repro-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
        New-Item -ItemType Directory -Path $work | Out-Null
        $log1 = Join-Path $work "a1.log"
        $p = Start-Process msiexec.exe -ArgumentList @("/a", "`"$Msi`"", "TARGETDIR=`"$work\img1`"", "/qn", "/norestart", "/l*v", "`"$log1`"") -Wait -PassThru
        Say ("BEFORE: msiexec /a exit {0}" -f $p.ExitCode)
        Select-String -LiteralPath $log1 -Pattern "Error 1805|Return value 3" | ForEach-Object { Say ("  log: " + $_.Line.Trim()) }

        Invoke-Expression (Get-Fn (Join-Path $Repo "fivenines_updater.ps1") "Initialize-MsiexecAppData")
        $r = Initialize-MsiexecAppData
        Say ("helper: {0}" -f $(if ($r) { "warning={0} {1}" -f $r.Warning, $r.Message } else { "null" }))
        $log2 = Join-Path $work "a2.log"
        $p = Start-Process msiexec.exe -ArgumentList @("/a", "`"$Msi`"", "TARGETDIR=`"$work\img2`"", "/qn", "/norestart", "/l*v", "`"$log2`"") -Wait -PassThru
        Say ("AFTER: msiexec /a exit {0}" -f $p.ExitCode)
        Select-String -LiteralPath $log2 -Pattern "Error 1805|Return value 3" | ForEach-Object { Say ("  log: " + $_.Line.Trim()) }
        Say ("AFTER contents: " + ((Get-ChildItem -LiteralPath $folder -Force -Recurse | ForEach-Object FullName) -join ","))

        # 32-bit PowerShell as SYSTEM.
        Remove-Item -LiteralPath $folder -Recurse -Force
        $childOut = Join-Path $work "child.txt"
        $ps32 = Join-Path $env:SystemRoot "SysWOW64\WindowsPowerShell\v1.0\powershell.exe"
        & $ps32 -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath -Repo $Repo -Out $childOut -Child
        Say ("WOW64: " + (Get-Content -LiteralPath $childOut -Raw).Trim())
        Say ("WOW64: System32 folder exists={0}; SysWOW64 folder exists={1}" -f (Test-Path -LiteralPath $folder), (Test-Path -LiteralPath (Join-Path $env:SystemRoot "SysWOW64\config\systemprofile\AppData\Roaming\Microsoft")))
    } finally {
        if ($had) {
            if (Test-Path -LiteralPath $folder) { Remove-Item -LiteralPath $folder -Recurse -Force }
            Rename-Item -LiteralPath $hidden -NewName "Microsoft"
        }
    }
    Say "DONE"
} catch {
    Say ("ERROR: {0}" -f $_)
}
