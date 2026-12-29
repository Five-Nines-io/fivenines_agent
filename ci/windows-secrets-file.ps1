# What fivenines_setup.ps1 and fivenines_update.ps1 hand msiexec
# (Get-SecretArguments), without running it: windows.yml plays this under Windows
# PowerShell 5.1 and PowerShell 7, whose .NET creates such a file another way.
$ErrorActionPreference = "Stop"
$source = Get-Content (Join-Path $PSScriptRoot "..\fivenines_setup.ps1") -Raw
foreach ($fn in "ConvertTo-MsiPasswordArgument", "Get-SecretArguments", "Remove-SecretsFile") {
    $m = [regex]::Match($source, "(?ms)^function $fn \{.*?^\}")
    if (-not $m.Success) { throw "$fn not found in fivenines_setup.ps1" }
    Invoke-Expression $m.Value
}
$reads = $null
function Get-MsiProperty([string]$MsiPath, [string]$Name) {
    if ($MsiPath -ceq "a.msi" -and $Name -ceq "SECRETSPROPERTY") { return $script:reads }
}
$path = Join-Path ([System.IO.Path]::GetTempPath()) ("secrets-" + [guid]::NewGuid())
$plain = 'Fn9 -p$a;ss\w"rd' + [char]0xe9 + '\'
$password = ConvertTo-SecureString $plain -AsPlainText -Force
$given = @{ MsiPath = "a.msi"; Path = $path; Token = "ci-token" }

# An update that leaves the installed TOKEN to the MSI: only a password, if any.
function Get-Handed($Extra) {
    $handed = @("/i")
    $handed += Get-SecretArguments -MsiPath "a.msi" -Path $path -Token "" @Extra
    return ($handed -join "|")
}
$operator = @{ Password = (ConvertTo-SecureString "pa ss" -AsPlainText -Force) }
foreach ($reads in $null, "SECRETSFILE") {
    $said = Get-Handed @{}
    if ($said -cne "/i" -or (Test-Path -LiteralPath $path)) { throw "without a token and a password, an MSI is handed: $said" }
}
$reads = $null
$said = Get-Handed $operator
if ($said -cne '/i|SERVICEACCOUNTPASSWORD="pa ss"') { throw "without a token, an earlier MSI is handed: $said" }
$reads = "SECRETSFILE"
try {
    $said = Get-Handed $operator
    if ($said -cne "/i|SECRETSFILE=`"$path`"" -or [System.IO.File]::ReadAllText($path) -cne "`npa ss") { throw "without a token, an MSI is handed: $said" }
} finally {
    Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
}
$reads = $null

# An MSI from before SECRETSFILE.
$arguments = @(Get-SecretArguments @given)
if (($arguments -join "|") -cne "TOKEN=ci-token") { throw "an earlier MSI is handed: $($arguments -join '|')" }
$arguments = @(Get-SecretArguments @given -Password (ConvertTo-SecureString "pa ss" -AsPlainText -Force))
if (($arguments -join "|") -cne 'TOKEN=ci-token|SERVICEACCOUNTPASSWORD="pa ss"') { throw "an earlier MSI is handed: $($arguments -join '|')" }
if (Test-Path -LiteralPath $path) { throw "a file was written for an MSI that does not read it" }

$reads = "SECRETSFILE"
foreach ($case in @{ Extra = @{}; Password = "" }, @{ Extra = @{ Password = $password }; Password = $plain }) {
    $extra = $case.Extra
    try {
        $arguments = @(Get-SecretArguments @given @extra)
        if (($arguments -join "|") -cne "SECRETSFILE=`"$path`"") { throw "msiexec is handed: $($arguments -join '|')" }
        # As the account step reads it.
        $token, $read = [System.IO.File]::ReadAllText($path).Split([char[]]"`n", 2)
        if ($token -cne "ci-token" -or $read -cne $case.Password) { throw "the file does not hold what was given" }
        $acl = Get-Acl -LiteralPath $path
        $rules = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
        $sids = @($rules | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique) -join ","
        $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
        if (-not $acl.AreAccessRulesProtected -or $sids -ne "S-1-5-18,S-1-5-32-544" -or $owner -ne "S-1-5-32-544") {
            throw "the file is open to $sids, owned by $owner"
        }
        # Never written over a file that is already there.
        $refused = $false
        try { Get-SecretArguments @given | Out-Null } catch { $refused = $true }
        if (-not $refused) { throw "a file already there was written over" }
    } finally {
        Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
    }
}

# Its removal while another program holds it open: for a moment, then for good.
$warned = @()
function Write-Warning {
    [CmdletBinding()]
    param([string]$Message)

    $script:warned += $Message
    Microsoft.PowerShell.Utility\Write-Warning @PSBoundParameters
}
# As a caller of the bootstraps can ask: it never ends them there.
$WarningPreference = "Stop"
[System.IO.File]::WriteAllText($path, "x")
$held = New-Object System.IO.FileStream($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
$looks = 0
function Start-Sleep([int]$Milliseconds) { if (++$script:looks -eq 3) { $script:held.Dispose() } }
Remove-SecretsFile $path
if ((Test-Path -LiteralPath $path) -or $looks -ne 3 -or $warned.Count) { throw "a file held for a moment: $looks waits, $($warned.Count) warnings, still there: $(Test-Path -LiteralPath $path)" }
[System.IO.File]::WriteAllText($path, "x")
$held = New-Object System.IO.FileStream($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
$looks = 100
try {
    Remove-SecretsFile $path
    if ($warned.Count -ne 1 -or -not $warned[0].Contains($path)) { throw "a file that could not be deleted was not said: $($warned -join '|')" }
} finally {
    $held.Dispose()
    Remove-Item -LiteralPath $path -Force
}
# Held by a program that lets it be deleted.
[System.IO.File]::WriteAllText($path, "x")
$held = New-Object System.IO.FileStream($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]"Read, Delete")
try { Remove-SecretsFile $path } finally { $held.Dispose() }
if ((Test-Path -LiteralPath $path) -or $warned.Count -ne 1) { throw "a file that may be deleted while it is held: $($warned.Count) warnings, still there: $(Test-Path -LiteralPath $path)" }
# None was written: nothing to wait for, nothing to say.
$looks = 0
Remove-SecretsFile $path
if ($looks -ne 0 -or $warned.Count -ne 1) { throw "a file that was never written was waited for" }
Write-Host "PowerShell $($PSVersionTable.PSVersion): the token and the password go in a file only SYSTEM and Administrators can read."
