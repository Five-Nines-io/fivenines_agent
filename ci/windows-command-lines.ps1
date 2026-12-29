# Records the command line of every process started from here on (event 4688),
# for windows.yml's steps. Dot-source it, then Assert-OnNoCommandLine once an
# install that was handed its token and password in a file has ended.

# Process Creation, by its GUID: the name is translated.
& auditpol.exe /set "/subcategory:{0CCE922B-69AE-11D9-BED3-505054503030}" /success:enable | Out-Null
if ($LASTEXITCODE -ne 0) { throw "auditpol failed: $LASTEXITCODE" }
$auditKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
if (-not (Test-Path -LiteralPath $auditKey)) { New-Item -Path $auditKey -Force | Out-Null }
New-ItemProperty -LiteralPath $auditKey -Name "ProcessCreationIncludeCmdLine_Enabled" -Value 1 -PropertyType DWord -Force | Out-Null
$CommandLinesSince = Get-Date

# None of $Secrets on a command line recorded since. The two that would carry
# them must be there, or nothing was looked at: msiexec's own, and the one of the
# account step it starts.
function Assert-OnNoCommandLine([string]$Label, [string[]]$Secrets) {
    $lines = @(Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = 4688; StartTime = $script:CommandLinesSince } -ErrorAction Stop |
        ForEach-Object { ([xml]$_.ToXml()).Event.EventData.Data | Where-Object { $_.GetAttribute("Name") -eq "CommandLine" } | ForEach-Object { [string]$_.'#text' } })
    foreach ($wanted in "msiexec.* SECRETSFILE=", "CreateServiceAccount\.ps1.* -SecretsFile ") {
        if (@($lines -match $wanted).Count -eq 0) { throw "$Label`: no command line matches '$wanted' among the $($lines.Count) recorded" }
    }
    foreach ($line in $lines) {
        foreach ($secret in $Secrets) {
            if (-not $secret) { throw "$Label`: an empty value to look for" }
            if ($line.Contains($secret)) { throw ("{0}: a secret is on a command line: {1}" -f $Label, $line.Replace($secret, "***")) }
        }
    }
    Write-Host "$Label`: neither the token nor a password is on any of the $($lines.Count) command lines recorded."
}
