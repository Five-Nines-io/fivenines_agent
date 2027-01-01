"""Static checks of the Windows updater (fivenines_updater.ps1) and of what
the MSI and the bootstraps give it.

The updater runs under Windows PowerShell 5.1 as SYSTEM; windows.yml runs
it for real (smoke-msi-updater: an update through the scheduled task, a rollback,
the refusals). These checks pin what no run reads: the order of its checks,
what it never passes to msiexec, its vocabulary and the agent's.
"""

import re
from pathlib import Path

import pytest

from fivenines_agent import agent_update

REPO_ROOT = Path(__file__).resolve().parent.parent
UPDATER = "fivenines_updater.ps1"
UPDATE = "fivenines_update.ps1"
SETUP = "fivenines_setup.ps1"
UNINSTALL = "fivenines_uninstall.ps1"
PRODUCT_WXS = "windows/installer/Product.wxs"
LINUX_UPDATER = "fivenines_updater.sh"


def _read(path):
    return (REPO_ROOT / path).read_text(encoding="utf-8")


def _function(path, name):
    match = re.search(r"(?ms)^function %s \{.*?^\}" % re.escape(name), _read(path))
    assert match, f"function {name} not found in {path}"
    return match.group(0)


def _strip_comments(text):
    lines = []
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        lines.append(re.sub(r"\s#\s.*$", "", line))
    return "\n".join(lines)


def _code(path):
    return _strip_comments(_read(path))


def _ps_constant(name):
    match = re.search(r"(?m)^\$%s = (.+)$" % re.escape(name), _read(UPDATER))
    assert match, f"${name} not found in {UPDATER}"
    return match.group(1).strip()


def _sh_constant(name):
    match = re.search(r"(?m)^%s=(\S+)" % re.escape(name), _read(LINUX_UPDATER))
    assert match, f"{name} not found in {LINUX_UPDATER}"
    return match.group(1)


# Value: protects=the helpers the updater shares with the update bootstrap (msiexec's retries and UI level, the profile folder msiexec /a needs, the release signature check, the service account's SID); fails_when=one copy is fixed and the other not; why_new=new copies; seam=none; no_claim=that the helpers work, which windows.yml proves
@pytest.mark.parametrize(
    "name",
    [
        "Invoke-Msiexec",
        "Initialize-MsiexecAppData",
        "Get-MsiProperty",
        "Get-ReleaseSigningKey",
        "ConvertFrom-DerEcdsaSignature",
        "Test-ReleaseManifestSignature",
        "Get-ManifestDigest",
        "Resolve-ServiceAccountSid",
        "Test-ServiceRunsAsAgentAccount",
    ],
)
def test_shared_helpers_are_identical(name):
    assert _function(UPDATER, name) == _function(UPDATE, name)
    workflow = _read(".github/workflows/windows.yml")
    assert f"@('{name}', 'fivenines_update.ps1', 'fivenines_updater.ps1')" in workflow


# Value: protects=the uninstall script removing the updater's state directory under the same rules as the updater's own -UnregisterTask (owner, write grants, links never followed); fails_when=one copy is fixed and the other not; why_new=new copy; seam=none; no_claim=that the removal works, which ci/test-windows-updater.ps1 proves
def test_state_directory_removal_is_shared_with_the_uninstaller():
    workflow = _read(".github/workflows/windows.yml")
    for name in (
        "Remove-UpdaterStateDirectory",
        "Get-DirectoryTypeSource",
        "Get-DirectoryAcl",
    ):
        assert _function(UPDATER, name) == _function(UNINSTALL, name)
        assert (
            f"@('{name}', 'fivenines_updater.ps1', 'fivenines_uninstall.ps1')"
            in workflow
        )
    # One opening: what is there, its owner and its rights, then the removal.
    removal = _strip_comments(_function(UPDATER, "Remove-UpdaterStateDirectory"))
    before = removal[: removal.index("$directories = ")]
    assert before.count("$Path") == 2, before  # its parameter and the opening
    assert before.index("[FiveninesDirectory]::Open($Path)") < before.index(
        "$held.Dispose()"
    )
    for path in (UPDATER, UNINSTALL):
        assert "Remove-Item -LiteralPath $StateDir -Recurse" not in _read(path)
        assert "Remove-Item -LiteralPath $updaterState -Recurse" not in _read(path)


# Value: protects=the agent's token staying out of every msiexec command line and MSI log the updater makes (the design: the updater never passes TOKEN); fails_when=an install or rollback hands msiexec TOKEN= or a value read from the agent's directory; why_new=new script; seam=none; no_claim=that the MSI keeps the TOKEN, which smoke-msi-updater checks
def test_updater_never_passes_token_to_msiexec():
    code = _code(UPDATER)
    assert "TOKEN=" not in code
    assert "SERVICEACCOUNTPASSWORD" not in code
    install = _function(UPDATER, "Invoke-AgentInstall")
    arguments = re.findall(r"\$arguments \+?= (.*)", install)
    assert arguments
    for line in arguments:
        assert "Read-Agent" not in line and "progress" not in line
    # The only msiexec calls: the pre-flight's /a, the one that undoes what a
    # stop cut short, and the install's /i.
    calls = re.findall(r"Invoke-Msiexec -Arguments (\S+)", code)
    assert calls == ['@("/a",', '@("/a",'], calls
    # The install's /i: one attempt (a busy Windows Installer may be an
    # operator's install, never retried over), its 1601/1618 never rolled
    # back.
    assert (
        'Start-Process "msiexec.exe" -ArgumentList (@($arguments) + @("/qn", "/norestart")) -Wait -PassThru'
        in install
    )
    failed = _function(UPDATER, "Resolve-FailedInstall")
    # 1601 also when Windows Installer died: nothing changed only if the
    # earlier release is whole.
    first = "if ($Code -eq 1618 -or ($Code -eq 1601 -and $unchanged -and (Test-AgentWhole))) {"
    locked = failed.split(first, 1)[1].split("return", 1)[0]
    assert "Wait-AgentService" not in locked and "Invoke-Rollback" not in locked
    assert "Invoke-Rollback" not in failed.split(first, 1)[0]
    assert "Set-KeptMsiCommitted $Installed.Version" in _function(
        UPDATER, "Confirm-RollbackTarget"
    )


# Value: protects=the trust chain of an unattended install: one signed manifest, its VERSION equal to the target, the MSI's digest in it, its ProductVersion equal to VERSION, Authenticode valid when present (D8), the unattended marker; fails_when=a check is dropped or the MSI is read by Windows Installer before its digest is checked, or a refusal falls through to the other mirror (two manifests mixed); why_new=new script; seam=none; no_claim=that the checks behave, which the refusals in ci/test-windows-updater.ps1 prove
def test_release_is_checked_against_one_signed_manifest():
    body = _function(UPDATER, "Get-VerifiedRelease")
    order = [
        'Get-Download -Url ($base + "SHA256SUMS")',
        "Test-ReleaseManifestSignature -Manifest $manifest",
        'Get-ManifestDigest -Manifest $text -Name "VERSION"',
        "$signedVersion -cne $Version",
        "Get-Download -Url ($base + $MsiName)",
        "$sha -ne $msiDigest",
        'Get-MsiProperty -MsiPath $msi -Name "ProductVersion"',
        '$unattended -cne "1"',
        "Get-AuthenticodeSignature -LiteralPath $msi",
    ]
    at = [body.index(step) for step in order]
    assert at == sorted(at), order
    # Only the manifest's own fetch moves on to the next mirror; every later
    # failure throws.
    fetches = body.split("# From here on", 1)[0].split("} catch {", 1)[1]
    assert "continue" in fetches
    assert body.count("continue") == 1
    # An unsigned MSI is installed on the manifest's word; a signature that
    # is present must be Valid.
    assert "SignatureStatus]::Valid" in body
    assert "SignatureStatus]::NotSigned" in body
    # Versioned prefixes only.
    assert '"{0}/v{1}/" -f $mirror, $Version' in body
    mirrors = re.search(r"(?ms)^\$ReleaseMirrors = @\((.*?)^\)", _read(UPDATER))
    assert mirrors and "latest" not in mirrors.group(1)
    assert "https://releases.fivenines.io" in mirrors.group(1)


# Value: protects=nothing changes before the rollback target is kept, the release checked, the pre-flight passed and a TOKEN is there to keep; fails_when=msiexec /i comes before one of them, or the ratchet on Authenticode is dropped; why_new=new script; seam=none; no_claim=that each check is right
def test_transaction_order():
    body = _function(UPDATER, "Invoke-Transaction")
    order = [
        "Get-AgentServiceAccount",
        "Confirm-RollbackTarget -Installed $Installed",
        "Get-VerifiedRelease -Version $Target",
        "$rollbackTarget.Signed -and -not $release.Signed",
        "Invoke-Preflight -MsiPath $release.Path",
        "Test-AgentTokenPresent",
        "Add-KeptMsi -Version $Target",
        "Save-Journal $journal",
        "Invoke-AgentInstall -MsiPath (Get-KeptMsiPath $Target)",
    ]
    at = [body.index(step) for step in order]
    assert at == sorted(at), order
    assert '"refused" "no_token"' in body
    assert '"refused" "authenticode"' in body
    # 3010 keeps the journal open (reboot_pending), never a commit.
    pending = body.split("if ($code -eq 3010)", 1)[1]
    assert '$journal["phase"] = "reboot_pending"' in pending
    assert '"in_progress" "reboot_pending"' in pending


# Value: protects=the pre-flight's refusals: --version and --check-imports of the target in a clean environment with an empty CONFIG_DIR, and the account step's plan, needs_password when it needs the operator's password; fails_when=the agent runs with the updater's environment (the agent's .env, a PATH another account can write), or a plan that needs a password goes on to msiexec, which would remove the running agent first; why_new=new script; seam=none; no_claim=that the plan is right, which CreateServiceAccount's own tests and the DC run check
def test_preflight():
    body = _function(UPDATER, "Invoke-Preflight")
    order = [
        "$appData = Initialize-MsiexecAppData",
        "if ($appData) { Write-UpdaterLog $appData.Message }",
        'Invoke-Msiexec -Arguments @("/a"',
        '-Arguments @("--version")',
        '(@("--check-imports") + $modules)',
        "-PlanOnly 2>&1",
        "$decision.needs_password -eq $true",
        '$decision.action -eq "Refuse"',
        "$decision.sid -ne $Account.Sid",
    ]
    at = [body.index(step) for step in order]
    assert at == sorted(at), order
    assert '"refused" "needs_password"' in body
    assert '"failed" "check_imports"' in body
    # A check cut at its limit is the host's, looked at before its exit code.
    timeout = 'if ($run.TimedOut) {\n        throw (New-UpdaterFailure "refused" "check_timeout"'
    assert body.count(timeout) == 2
    first = body.index(timeout)
    assert first < body.index('"failed" "version_mismatch"')
    second = body.index(timeout, first + 1)
    assert body.index('"--check-imports"') < second
    assert second < body.index('"failed" "check_imports"')
    request = _function(UPDATER, "Invoke-Request")
    assert (
        '"check_timeout" { Set-DoublingBackoff $Target $RefusalBackoff }\n' in request
    )
    clean = _function(UPDATER, "Invoke-CleanProcess")
    assert "$info.EnvironmentVariables.Clear()" in clean
    assert '$info.EnvironmentVariables["CONFIG_DIR"] = $config' in clean
    assert "$info.UseShellExecute = $false" in clean
    assert "$info.RedirectStandardInput = $true" in clean
    assert clean.index("$process.StandardInput.Close()") < clean.index(
        "$process.WaitForExit($SmokeTimeout * 1000)"
    )


# Value: protects=the account step's plan contract the updater reads; fails_when=CreateServiceAccount.ps1 stops printing needs_password, or computes it after a directory refusal (a directory refusal is not lifted by a password); why_new=new key; seam=none; no_claim=what the plan decides
def test_plan_says_when_a_password_is_needed():
    script = _read("windows/installer/CreateServiceAccount.ps1")
    computed = script.index('$needsPassword = $plan.Action -eq "Refuse"')
    assert script.index("$plan = Get-AccountPlan") < computed
    assert computed < script.index("[FiveninesAgentDirectory]::Refusal($d")
    assert "needs_password = $needsPassword" in script


# Value: protects=the rollback installs only the MSI kept with its recorded digest, never one fetched or found at the moment, and never undoes a release someone else installed meanwhile; fails_when=the digest check is dropped, the rollback runs whatever version is installed, or the target is not put in the failed set; why_new=new script; seam=none; no_claim=that the rollback succeeds, which smoke-msi-updater's forced rollback proves
def test_rollback_uses_only_the_kept_msi():
    kept = _function(UPDATER, "Get-VerifiedKeptMsi")
    assert "Get-FileHash -LiteralPath $path -Algorithm SHA256" in kept
    assert "-ne $entry.Sha" in kept
    rollback = _function(UPDATER, "Invoke-Rollback")
    order = [
        '$Journal["phase"] = "rolling_back"',
        "Save-Journal $Journal",
        "$installed.Version -ne $target",
        "Get-VerifiedKeptMsi $from",
        "Invoke-AgentInstall -MsiPath (Get-KeptMsiPath $from)",
    ]
    at = [rollback.index(step) for step in order]
    assert at == sorted(at), order
    # What a stop cut short is undone, with that MSI too, before the list of
    # what is installed is read, wherever that list decides.
    close = _function(UPDATER, "Close-CutInstall")
    assert 'Get-VerifiedKeptMsi $Journal["from"]' in close
    assert 'Invoke-UndoingInstall -MsiPath (Get-KeptMsiPath $Journal["from"])' in close
    assert close.index("Confirm-RecoveryTask") < close.index("Invoke-UndoingInstall")
    for name in (
        "Invoke-Rollback",
        "Resolve-InterruptedInstall",
        "Resolve-FailedInstall",
    ):
        body = _function(UPDATER, name)
        assert body.index("Close-CutInstall $Journal") < body.index(
            "Get-InstalledAgent"
        )
    assert "Get-Verified" + "Release" not in rollback + close
    # The account comes from the journal, never the service's current one.
    assert "Get-AgentServiceAccount" not in rollback
    assert '$Journal["account_name"]' in rollback
    assert "account_name = $account.Bare" in _function(UPDATER, "Invoke-Transaction")
    finish = _function(UPDATER, "Finish-Rollback")
    assert '$sid -ne $Journal["account"]' in finish
    assert 'Add-Failed $target $Journal["nonce"]' in finish
    assert '"rolled_back" $reason' in finish
    target = _function(UPDATER, "Confirm-RollbackTarget")
    assert "$release.Code -ne $Installed.ProductCode" in target


# Value: protects=every journal field the updater reads or writes surviving a save (Save-Journal writes only $JournalKeys); fails_when=a field is added to the journal without its key, so a resumed transaction loses it (the rollback's account, dropping every journal); why_new=account_name was lost that way; seam=none; no_claim=that the journal round-trips at runtime, which ci/test-windows-updater.ps1 checks
def test_every_journal_field_is_saved():
    code = _code(UPDATER)
    keys = re.search(r"\$JournalKeys = @\(([^)]*)\)", code)
    assert keys
    saved = set(re.findall(r'"([a-z_]+)"', keys.group(1)))
    used = set(re.findall(r'\$[Jj]ournal\["([a-z_]+)"\]', code))
    transaction = _function(UPDATER, "Invoke-Transaction")
    built = re.search(r"\$journal = @\{(.*?)\n    \}", transaction, re.S)
    assert built
    used |= set(re.findall(r"(?:^|[;{]|\s)([a-z_]+) = ", built.group(1)))
    assert used
    assert used <= saved, sorted(used - saved)


# Value: protects=the request rules the Linux updater follows: the failed set retried only on a new nonce at most hourly, the backoff skipped under -UpdateNow, or on a new nonce at most hourly, nothing below the high-water mark that was not committed here; fails_when=a rule is dropped or reordered after the transaction starts; why_new=new script; seam=none; no_claim=that the rules are applied right at runtime
def test_request_rules():
    body = _function(UPDATER, "Invoke-Request")
    noted = 'Write-StateText "retry_seen" ("nonce={0}`nat={1}`n" -f $Nonce, $now)'
    order = [
        "if ($Target -eq $installed.Version) { return }",
        'if ($Mode -ne "update_now" -and (Test-AgentStoppedByHand)) {',
        "if (Test-BelowMinVersion $Target) {",
        "(Get-Backoffs)[$Target]",
        "$failed.ContainsKey($Target)",
        "if ($waits -and -not $asked) { return }",
        # Noted before the try: a nonce acts once within the hour, whatever
        # cuts the run.
        noted,
        "Get-HighWater",
        "Invoke-Transaction -Target $Target",
    ]
    at = [body.index(step) for step in order]
    assert at == sorted(at), order
    assert "$now - $lastRetry -ge $RetryInterval" in body
    # The nonce of a try that ended no wait is noted too, the hour kept.
    assert body.index("Save-TriedNonce $Nonce") > at[order.index(noted)]
    tried = _function(UPDATER, "Save-TriedNonce")
    assert '$Nonce, $retry["at"])' in tried
    assert _read(UPDATER).count('Write-StateText "retry_seen"') == 2
    assert '"refused" "failed_before"' in body
    # A record of how that version failed is never replaced by it (#512).
    assert '$last["reason"] -notin "download", "locked", "disk_space"' in body
    assert '"refused" "below_high_water"' in body
    assert "$kept.Committed" in body
    # The floor is the higher of the mark and the installed release.
    assert "$floor = $installed.Version" in body
    assert "$order = Compare-ReleaseVersion $Target $floor" in body
    assert "if ($order -le 0) {" in body
    # The mark itself, above the installed release, is fetched again when
    # its kept MSI is gone; a failed release's committed MSI is kept.
    assert (
        "-not ($order -eq 0 -and (Compare-ReleaseVersion $Target"
        " $installed.Version) -gt 0)"
    ) in body
    assert "Remove-KeptMsi $Target" not in body
    assert "Remove-FailedKeptMsi $Target" in body
    # Stopped by its operator (0), not started since the boot (1077) or
    # disabled, never one that ended by itself (1067), nor one that could not
    # be read unless a stop had just been seen under way.
    stopped = _function(UPDATER, "Test-AgentStoppedByHand")
    assert (
        '$service.State -eq "Stopped" -and\n        ($service.ExitCode -in 0, 1077'
        ' -or $service.StartMode -eq "Disabled")'
    ) in stopped
    assert "return $left -lt $StopWait" in stopped
    # One that is stopping is waited for, and is a stop when it still is then.
    assert '$service.State -ne "Stop Pending") { break }' in stopped
    assert "if ($left -le 0) { return $true }" in stopped
    # A suspended machine keeps what is left of the wait for its service.
    assert "Get-Date" not in _function(UPDATER, "Wait-AgentService")


# Value: protects=the health judgement shared with the Linux updater (2 ticks within max(5 min, 3 intervals) capped at an hour, 3 answer failures or 3 new processes roll back); fails_when=one updater's numbers change without the other's; why_new=new script; seam=none; no_claim=that the judgement fits Windows' agents
@pytest.mark.parametrize(
    "ps, sh",
    [
        ("RequiredTicks", "REQUIRED_TICKS"),
        ("HealthMin", "HEALTH_MIN"),
        ("HealthMax", "HEALTH_MAX"),
        ("TickMargin", "TICK_MARGIN"),
        ("HealthPoll", "HEALTH_POLL"),
        ("AnswerFailuresMax", "ANSWER_FAILURES_MAX"),
        ("CrashPidsMax", "CRASH_PIDS_MAX"),
        ("RetryInterval", "RETRY_INTERVAL"),
        ("HealthGap", "HEALTH_GAP"),
        ("HealthGapsMax", "HEALTH_GAPS_MAX"),
        ("StopWait", "STOP_WAIT"),
    ],
)
def test_health_numbers_match_the_linux_updater(ps, sh):
    assert _ps_constant(ps) == _sh_constant(sh)


# Value: protects=an agent that waits for agent.lock before it ends is slow, never a crash, for both updaters (#499); fails_when=the agent's wait or an updater's limit changes without the other; why_new=new limits; seam=none; no_claim=that the limits tell every slow start from a crash
def test_a_wait_for_the_agent_lock_is_never_a_crash():
    assert int(_sh_constant("CRASH_LIFE_MAX")) < agent_update.LOCK_WAIT
    assert int(_ps_constant("CrashGapMax")) <= agent_update.LOCK_WAIT


# Value: protects=the status file the agent reports (agent_update.updater_status) and the closed vocabulary the server reads; fails_when=a key is renamed, the updater kind is not one the agent knows, or a result or reason word is outside the agent's grammar (it would ship null); why_new=new writer; seam=none; no_claim=what the server does with them
def test_status_and_outcomes_are_what_the_agent_reads():
    status = _function(UPDATER, "Write-UpdaterStatus")
    keys = re.findall(r"(?m)^\s+(\w+) = ", status.split("[ordered]@{", 1)[1])
    assert keys == [
        "updater",
        "updater_version",
        "enabled",
        "last_run",
        "high_water",
        "min_version",
        "on_disk",
        "last_version",
        "last_from",
        "last_result",
        "last_reason",
        "last_at",
    ]
    assert 'updater = "windows"' in status
    assert "windows" in agent_update.UPDATER_KINDS
    code = _code(UPDATER)
    results = set(re.findall(r'New-UpdaterFailure "(\w+)" "(\w+)"', code))
    outcomes = set(
        re.findall(
            r'Set-LastOutcome \$\w+ (?:\$[\w.]+|\$Journal\["from"\]) "(\w+)" "(\w*)"',
            code,
        )
    )
    assert results and outcomes
    for result, reason in results | outcomes:
        assert result in agent_update.RESULTS, result
        assert not reason or agent_update.REASON_RE.fullmatch(reason), reason
    for reason in re.findall(r'Invoke-Rollback \$\w+ "(\w+)"', code):
        assert agent_update.REASON_RE.fullmatch(reason), reason
    # The path the agent reads: %ProgramData%\fivenines_updater\status.
    assert _ps_constant("StateDir") == 'Join-Path $ProgramDataDir "fivenines_updater"'
    assert 'os.path.join(program_data, "fivenines_updater", "status")' in _read(
        "fivenines_agent/agent_update.py"
    )
    assert 'Write-StateText "status"' in status


# Value: protects=the agent's files read without following a link, owned by the agent's account, a disk file of one name under its cap, printable ASCII; fails_when=a check is dropped (a junction, a hard link to a file of SYSTEM's, a named pipe that never answers, an oversized request); why_new=new reader; seam=none; no_claim=that the reader behaves, which the refusals in ci/test-windows-updater.ps1 prove
def test_agent_files_are_read_through_handles():
    reader = _function(UPDATER, "Initialize-HandleTypes")
    for check in (
        "FILE_FLAG_OPEN_REPARSE_POINT",
        "GetFileType(file) != FILE_TYPE_DISK",
        "info.Links != 1",
        "info.SizeLow > maxBytes",
        "FinalPath(file, path), expected",
        "Owner(file, path), ownerSid",
        "not printable ASCII",
        "$compileDir = New-CompileDirectory",
        "$env:TEMP = $compileDir",
        "$source = Get-DirectoryTypeSource",
    ):
        assert check in reader, check
    code = _code(UPDATER)
    # Never a read by name in the agent's directory.
    assert not re.search(
        r"(Get-Content|ReadAll\w+|Test-Path)[^\n]*AgentConfigDir", code
    )
    assert _ps_constant("RequestCap") == "256"
    request = _function(UPDATER, "Read-UpdateRequest")
    assert '-Name "update_request" -Cap $RequestCap' in request


# Value: protects=the scheduled task the MSI registers: SYSTEM, every 5 minutes and at start-up after a delay, one instance at a time, the 64-bit PowerShell; fails_when=the principal, a trigger or the instance policy changes; why_new=new task; seam=none; no_claim=that Task Scheduler accepts the XML, which smoke-msi-updater checks
def test_task_definition():
    xml = _function(UPDATER, "Get-UpdaterTaskXml")
    for element in (
        "<UserId>S-1-5-18</UserId>",
        "<Interval>PT5M</Interval>",
        "<Delay>PT3M</Delay>",
        "<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>",
        "<StartWhenAvailable>true</StartWhenAvailable>",
        "<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>",
        "<ExecutionTimeLimit>PT2H</ExecutionTimeLimit>",
    ):
        assert element in xml, element
    assert "[Environment]::SystemDirectory" in xml
    assert '-File `"$ScriptPath`" -Once' in xml
    assert _ps_constant("TaskFolder") == '"\\Fivenines\\"'
    assert _ps_constant("TaskName") == '"fivenines-agent-updater"'


# Value: protects=what the MSI gives the updater: an install without TOKEN refused before an upgrade removes the earlier release unless the config directory holds one, the unattended marker, the script and the module list installed, the task registered on install and upgrade and removed on a full uninstall only; fails_when=one is dropped; why_new=new MSI pieces; seam=none; no_claim=that Windows Installer runs them as written, which smoke-msi and smoke-msi-updater check
def test_msi_gives_the_updater_what_it_needs():
    wxs = _read(PRODUCT_WXS)
    assert re.search(
        r'<Property Id="EXISTINGTOKEN">\s*<DirectorySearch Id="ExistingConfigDir" '
        r'Path="\[CommonAppDataFolder\]fivenines_agent" Depth="0">\s*'
        r'<FileSearch Id="ExistingTokenFile" Name="TOKEN" />',
        wxs,
    )
    assert (
        '<Launch Condition="Installed OR TOKEN OR SECRETSFILE OR EXISTINGTOKEN OR ACTION = &quot;ADMIN&quot;"'
        in wxs
    )
    assert '<Property Id="UNATTENDEDUPGRADE" Value="1" />' in wxs
    assert '<Property Id="AUTOUPDATE" Secure="yes" />' in wxs
    assert 'Source="$(var.UpdaterSource)"' in wxs
    assert '<?define UpdaterSource = "..\\..\\fivenines_updater.ps1" ?>' in wxs
    assert 'Source="$(var.AgentBinarySource)\\CHECK_IMPORTS"' in wxs
    assert (
        '<Custom Action="RegisterUpdaterTask" After="KeepUpdateHelper" Condition="NOT Installed" />'
        in wxs
    )
    assert (
        '<Custom Action="UnregisterUpdaterTask" Before="RemoveFiles" '
        'Condition="REMOVE = &quot;ALL&quot; AND NOT UPGRADINGPRODUCTCODE" />' in wxs
    )
    register = re.search(
        r'<SetProperty Id="RegisterUpdaterTask"\s+Value="([^"]*)"', wxs
    )
    assert (
        register
        and "[#UpdaterPs1]&quot; -RegisterTask -AutoUpdate &quot;[AUTOUPDATE]&quot;"
        in register.group(1)
    )
    for action in ("RegisterUpdaterTask", "UnregisterUpdaterTask"):
        custom = re.search(r'<CustomAction Id="%s"([^>]*)/>' % action, wxs)
        assert custom and 'Execute="deferred"' in custom.group(1)
        assert 'Impersonate="no"' in custom.group(1)
        assert 'BinaryRef="Wix4UtilCA_X64"' in custom.group(1)


# Value: protects=the module list the updater's pre-flight runs a release's agent with; fails_when=the build's --check-imports line and the CHECK_IMPORTS file it writes drift apart; why_new=new file; seam=none; no_claim=that the modules load, which the build checks
def test_check_imports_file_matches_the_build_check():
    build = _read("py2exe_windows.ps1")
    line = re.search(r"(?m)^& \$exePath --check-imports (.+)$", build)
    written = re.search(r'"CHECK_IMPORTS"\), "([^"`]+)`n"', build)
    assert line and written
    assert written.group(1).split() == line.group(1).split()
    assert build.index(
        "Move-Item -Path (Join-Path $buildDir $BINARY_NAME)"
    ) < build.index('"CHECK_IMPORTS"')


# Value: protects=the local veto: -NoAutoUpdate on both bootstraps writes AutoUpdate=0 (also on a run over the installed version, which never reads AUTOUPDATE) and passes AUTOUPDATE=0; the uninstall removes the task, the state directory and the veto; fails_when=one side drops it; why_new=new switch; seam=none; no_claim=that the updater honours it, which smoke-msi-updater checks
@pytest.mark.parametrize("path", [SETUP, UPDATE])
def test_bootstraps_take_no_auto_update(path):
    text = _read(path)
    assert "[switch]$NoAutoUpdate" in text
    assert '$msiArgs += "AUTOUPDATE=0"' in text
    assert '.SetValue("AutoUpdate", 0, ' in text
    assert text.index('.SetValue("AutoUpdate", 0, ') < text.index(
        "if (-not $applied) {"
    )


def test_uninstall_removes_the_updater():
    text = _code(UNINSTALL)
    # The updater's task, and the one an update left open keeps.
    names = '"fivenines-agent-updater", ' + _ps_constant("RecoveryTaskName")
    removal = text[text.index(f"foreach ($name in {names}) {{") :]
    removal = removal[: removal.index("\n}\n")]
    assert (
        'Unregister-ScheduledTask -TaskPath "\\Fivenines\\" -TaskName $name' in removal
    )
    assert 'Join-Path $env:ProgramData "fivenines_updater"' in text
    assert 'Remove-ItemProperty -LiteralPath $agentKey -Name "AutoUpdate"' in text
    updater = _read(UPDATER)
    assert "Remove-ItemProperty -LiteralPath $VetoKey -Name $VetoValue" in updater


# Value: protects=the updater's own state: one run at a time through a lock in its directory (a named mutex any user could squat), and a directory owned by SYSTEM or Administrators that is not a link; fails_when=the lock goes back to a global mutex or the directory checks are dropped; why_new=new script; seam=none; no_claim=that the ACL holds, which ci/test-windows-updater.ps1 reads
def test_state_directory_and_lock():
    code = _code(UPDATER)
    assert "System.Threading.Mutex]::new" not in code
    assert "New-Object System.Threading.Mutex" not in code
    assert '(Join-Path $StateDir "lock"), [System.IO.FileMode]::OpenOrCreate' in code
    assert "Is64BitProcess" in code
    source = _function(UPDATER, "Get-DirectoryTypeSource")
    assert "FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT" in source
    # Never shared for deletion: the name keeps naming that directory.
    assert "FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero," in source
    assert "FILE_SHARE_DELETE" not in source
    state = _function(UPDATER, "Initialize-StateDirectory")
    rights = _function(UPDATER, "Test-StateDirectoryRights")
    assert "$script:StateHeld.IsPlain()" in rights
    assert "Get-DirectoryAcl $script:StateHeld" in rights
    assert '$owner -notin @("S-1-5-18", "S-1-5-32-544")' in rights
    assert "AreAccessRulesProtected" in rights
    # Asked before anything is set, and again after.
    asked = [m.start() for m in re.finditer("Test-StateDirectoryRights", state)]
    assert len(asked) == 2
    assert asked[0] < state.index("Set-Acl -LiteralPath $StateDir") < asked[1]
    # By its name, nothing but its making and its rights, once it is held.
    for text in (state, rights):
        assert "Get-Item -LiteralPath $StateDir" not in text
        assert "Get-Acl" not in text
    # Held to the end of the run, after everything done in it.
    main = code[code.index("if ($RegisterTask) {") :]
    assert main.index("$lock.Dispose()") < main.rindex("Close-StateDirectory")
    # The status, the setting, another run in progress, and the run itself.
    assert main.count("Initialize-StateDirectory") == 3
    assert main.count("Close-StateDirectory") == 4


# Value: protects=the order of the recovery task's checks: the copy it runs pinned by its digest, others' rights read before the state directory is touched, the lock taken before anything is done, the signed manifest checked before the update is finished, the task made before the journal opens and removed once it is closed; fails_when=one is dropped or reordered; why_new=new task; seam=none; no_claim=that they behave, which ci/test-windows-updater.ps1 checks on Windows
def test_recovery_task_checks_before_it_acts():
    command = _function(UPDATER, "Get-RecoveryCommand")
    # Opened once: what was checked is what runs, not the file by its name.
    assert command.count("$quoted") == 3
    assert "if (Test-Path -LiteralPath $quoted) {" in command
    assert "`$read = [System.IO.File]::ReadAllBytes($quoted);" in command
    assert ".ComputeHash(`$read)).Replace('-', '') -eq '$digest') {" in command
    assert (
        ". ([scriptblock]::Create([System.Text.Encoding]::ASCII.GetString(`$read))) -Recover;"
        in command
    )
    code = _code(UPDATER)
    assert (
        'if ($MyInvocation.InvocationName -eq "." -and -not $Recover) { return }'
        in code
    )
    main = code[code.index("if ($Recover) {") :]
    steps = [
        main.index(step)
        for step in (
            "$unsafe = Get-UnsafeRecoveryPath",
            "Initialize-StateDirectory",
            '(Join-Path $StateDir "lock")',
            "Invoke-RecoveryRun\n",
            "Remove-EndedRecovery",
            "$lock.Dispose()",
        )
    ]
    assert steps == sorted(steps)
    run = _function(UPDATER, "Invoke-RecoveryRun")
    assert run.index("Get-ReleaseProofError $from") < run.index("Resolve-Journal")
    begin = _function(UPDATER, "Invoke-Transaction")
    # It downloads: before the last looks at the service, the installed
    # release and the request.
    order = ("Register-RecoveryTask $Installed.Version", "(Test-AgentStoppedByHand)")
    assert begin.index(order[0]) < begin.index(order[1])
    assert begin.index(order[1]) < begin.index("Save-Journal $journal")
    # A full uninstall, through the MSI's custom action.
    uninstall = code[code.index("if ($UnregisterTask) {") :]
    assert uninstall.index("Unregister-RecoveryTask") < uninstall.index(
        "Unregister-UpdaterTask"
    )


# Value: protects=the parts of a transaction that guard its own records: the boot identity read before msiexec (a failure to read it never follows a 3010 left unrecorded) from a volatile key no clock change moves, the installed release, the service's account, the request, the local setting and an operator's stop read again before msiexec, the agent's account granted the status file alone, the MSI logs bounded, and the SYSTEM task refused for a script others can change; fails_when=one is dropped or reordered; why_new=each was found missing in review; seam=none; no_claim=that they behave, which ci/test-windows-updater.ps1 checks
def test_transaction_guards():
    transaction = _function(UPDATER, "Invoke-Transaction")
    assert (
        transaction.index('$Mode -ne "update_now" -and (Test-AgentStoppedByHand)')
        < transaction.index("$now = Get-InstalledAgent")
        < transaction.index('"refused" "installed_changed"')
        < transaction.index('if ($Mode -ne "update_now") {')
        < transaction.index("$request.Version -ne $Target")
        < transaction.index("if (-not (Test-UpdaterEnabled)) {")
        < transaction.index("$Nonce = $request.Retry")
        < transaction.index("nonce = $Nonce")
        < transaction.index("$boot = Get-BootId")
        < transaction.index("Save-Journal $journal")
        < transaction.index("Invoke-AgentInstall")
        < transaction.index('$journal["boot"] = $boot')
    )
    rollback = _function(UPDATER, "Invoke-Rollback")
    assert (
        rollback.index("$boot = Get-BootId")
        < rollback.index("Invoke-AgentInstall")
        < rollback.index('$Journal["boot"] = $boot')
    )
    boot = _function(UPDATER, "Get-BootId")
    assert "[Microsoft.Win32.RegistryOptions]::Volatile" in boot
    assert "LastBootUpTime" not in _code(UPDATER)
    assert "throw" in boot
    status = _function(UPDATER, "Write-UpdaterStatus")
    assert "SetAccessRuleProtection($true, $false)" in status
    assert "[System.Security.AccessControl.FileSystemRights]::Read," in status
    security = _function(UPDATER, "New-StateDirectorySecurity")
    agent = security.split("if ($AgentSid)", 1)[1]
    assert "[System.Security.AccessControl.InheritanceFlags]::None" in agent
    install = _function(UPDATER, "Invoke-AgentInstall")
    assert "Select-Object -Skip $KeepMsiLogs" in install
    assert _ps_constant("KeepMsiLogs") == "4"
    register = _function(UPDATER, "Register-UpdaterTask")
    assert register.index("Get-UnsafeScriptPath $ScriptPath") < register.index(
        "Register-ScheduledTask"
    )
    # The agent's own folder too, when it is another one than the script's.
    assert (
        "    if (-not $unsafe -and $agentDir -ne $AgentInstallDir) {\n"
        "        $unsafe = Get-UnsafeScriptPath (Join-Path $agentDir $AgentExeName)\n"
        "    }\n"
        "    if ($unsafe) {\n" in register
    )
    assert "    $agentDir = Get-AgentInstallDir\n" in register
    unsafe = _function(UPDATER, "Get-UnsafeScriptPath")
    assert "0x500D0156" in unsafe and "0x100D0040" in unsafe
    assert "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" in unsafe
    start = _function(UPDATER, "Get-AgentProcessStart")
    assert "Join-Path (Get-AgentInstallDir) $AgentExeName" in start
    assert "ImagePath" in _function(UPDATER, "Get-AgentInstallDir")
    register = _function(UPDATER, "Register-UpdaterTask")
    assert register.index("Unregister-UpdaterTask") < register.index(
        "Get-ScheduledTask"
    )
    assert _ps_constant("AgentInstallDir") == "$PSScriptRoot"


# Value: protects=failed/disk_space: every volume a transaction writes on checked before it writes there (the download's from its Content-Length, then the files' size from the MSI before staging, then once more before msiexec /i), a write that finds no room told by its Win32 code or HRESULT and never by its localized message, backed off like a download and never held against the release, the same spare as the Linux updater; fails_when=a check moves after what it guards, a catch turns the refusal into download or no_rollback_target, the code test reads a message, or disk_space enters the failed set; why_new=the Windows updater had no disk_space reason; seam=none; no_claim=that the checks behave, which ci/test-windows-updater.ps1 checks on scripted volumes and a real disk image
def test_disk_space():
    assert (
        int(_ps_constant("DiskSpare")) == int(_sh_constant("DOWNLOAD_SPARE_KB")) * 1024
    )
    assert "disk_space" in _read("tests/fixtures/agent_update_contract_payload.json")
    transaction = _function(UPDATER, "Invoke-Transaction")
    staged = transaction.index(
        "Assert-DiskRoom (Get-TransactionNeeds -Package $packageBytes -Files $filesBytes -Stage -Keep:(-not $Kept))"
    )
    # The install's peak, apart from the image's (gone by then).
    assert (
        "$installNeeds = @(Get-TransactionNeeds -Package $packageBytes -Files $filesBytes -Keep:(-not $Kept) -Install)"
        in transaction
        and "Bytes = -$packageBytes" in transaction
    )
    installing = transaction.index(
        "Assert-DiskRoom (Get-TransactionNeeds -Package $packageBytes -Files $filesBytes -Install)"
    )
    assert (
        transaction.index(
            "Get-VerifiedRelease -Version $Target -Directory $scratch -Install"
        )
        < transaction.index("$filesBytes = Get-MsiFilesSize $release.Path")
        < staged
        < transaction.index("Invoke-Preflight -MsiPath")
        < transaction.index('"refused" "installed_changed"')
        < installing
        < transaction.index("Save-Journal $journal")
    )
    download = _function(UPDATER, "Get-Download")
    assert (
        download.index("$response.ContentLength -gt $Cap")
        < download.index(
            "Assert-DownloadRoom -Path $Path -Length $response.ContentLength -Cap $Cap -After $After"
        )
        < download.index("New-Object System.IO.FileStream")
        < download.index("(Test-DiskFullError $_.Exception)")
        < download.index('"failed" "disk_space"')
    )
    release = _function(UPDATER, "Get-VerifiedRelease")
    assert (
        release.count(
            'if ($_.Exception.Data["UpdaterReason"] -eq "disk_space") { throw }'
        )
        == 3
    )
    assert (
        "-After @{ Stage = [bool]$Install; Keep = $true; Install = [bool]$Install }"
        in release
    )
    assert "Get-VerifiedRelease -Version $Installed.Version -Directory $Scratch\n" in (
        _function(UPDATER, "Confirm-RollbackTarget") + "\n"
    )
    rollback = _function(UPDATER, "Confirm-RollbackTarget")
    assert (
        '-in @("download", "disk_space") -or (Test-DiskFullError $_.Exception)'
        in rollback
    )
    preflight = _function(UPDATER, "Invoke-Preflight")
    assert (
        preflight.index("$code -eq 112 -or $code -eq 39")
        < preflight.index('"failed" "disk_space"')
        < preflight.index('"failed" "msiexec"')
    )
    failed = _function(UPDATER, "Resolve-FailedInstall")
    full = failed.split("if ($Code -eq 112 -or $Code -eq 39)", 2)[2].split("return", 1)[
        0
    ]
    assert '"failed" "disk_space"' in full and "Add-Failed" not in full
    # Once the earlier release is gone, the rollback keeps the reason...
    assert (
        '$reason = if ($Code -eq 112 -or $Code -eq 39) { "disk_space" } else { "msiexec" }'
        in failed
    )
    assert "Invoke-Rollback $Journal $reason" in failed
    # ...and is not held against the release.
    finish = _function(UPDATER, "Finish-Rollback")
    host = finish.split('if ($Journal["reason"] -eq "disk_space")', 1)[1].split(
        "return", 1
    )[0]
    assert '"failed" "disk_space"' in host and "Add-Failed" not in host
    assert finish.index("return") < finish.index("Add-Failed")
    rollback_fn = _function(UPDATER, "Invoke-Rollback")
    # The copy's file before the journal, its index only after it.
    assert (
        rollback_fn.index("Remove-Item -LiteralPath (Get-KeptMsiPath $target)")
        < rollback_fn.index("Save-Journal")
        < rollback_fn.index("Remove-FailedKeptMsi $target")
    )
    assert rollback_fn.count("Set-DoublingBackoff $target $DownloadBackoffMin") == 2
    assert rollback_fn.count("Add-Failed") == 2
    assert rollback_fn.count("if ($hostFailure) {") == 3
    # The MSI installs into its own INSTALLFOLDER, whatever the service's.
    needs = _function(UPDATER, "Get-TransactionNeeds")
    assert "$MsiInstallDir" in needs and "Get-AgentInstallDir" not in needs
    full_code = _function(UPDATER, "Test-DiskFullError")
    for code in ("112", "39", "-2147024784", "-2147024857"):
        assert code in full_code
    assert ".Message" not in full_code
    request = _function(UPDATER, "Invoke-Request")
    assert (
        'if (Test-DiskFullError $_.Exception) { "disk_space" } else { "error" }'
        in request
    )
    branch = request.split('"disk_space" {', 1)[1].split("}", 1)[0]
    assert branch.index("Remove-FailedKeptMsi $Target") < branch.index(
        "Set-DoublingBackoff $Target $DownloadBackoffMin"
    )
    assert "Add-Failed" not in branch
    kept = _function(UPDATER, "Add-KeptMsi")
    assert (
        kept.index("Copy-Item")
        < kept.index("Remove-Item -LiteralPath $path")
        < kept.index("throw")
    )
    index = kept.split("Save-KeptMsis $kept", 1)[1]
    assert "Remove-Item -LiteralPath $path" in index and "throw" in index
    removal = _function(UPDATER, "Remove-KeptMsi")
    assert removal.index("Remove-Item") < removal.index("Save-KeptMsis")
    # The harness's local mirrors go through the same room check.
    assert (
        "Assert-DownloadRoom -Path $Path -Length $length -Cap $Cap -After $After"
        in _read("ci/test-windows-updater.ps1")
    )


# Value: protects=Windows PowerShell 5.1 reading the script alike on every install language; fails_when=a non-ASCII byte lands in it; why_new=new script (tests/test_windows_installer.py's check covers it through its glob too); seam=none; no_claim=none
def test_updater_is_ascii():
    data = (REPO_ROOT / UPDATER).read_bytes()
    assert all(b < 0x80 for b in data)


# Value: protects=the proof that the pre-flights work as SYSTEM without AppData\Roaming\Microsoft (#484): smoke-msi runs ci/windows-preflight-appdata.ps1, which must see both pre-flights fail with the helper made a no-op before it accepts them as shipped, and put SYSTEM's folder back; fails_when=the step goes from smoke-msi, the no-op arm goes (a run where the folder was never really missing would pass), SYSTEM may make the folder while it must be missing, or the folder or that right is not put back (the later steps run as SYSTEM too); why_new=new CI script; seam=none; no_claim=what the run finds, which smoke-msi prints
def test_smoke_runs_the_preflights_as_system_without_the_profile_folder():
    script = "ci/windows-preflight-appdata.ps1"
    workflow = _read(".github/workflows/windows.yml")
    smoke = workflow.split("\n  smoke-msi:\n", 1)[1].split(
        "\n  smoke-msi-upgrade:\n", 1
    )[0]
    assert (
        f"-File {script.replace('/', chr(92))} -Repo . -Msi fivenines-agent.msi"
        in smoke
    )
    body = _code(script)
    assert '-UserId "NT AUTHORITY\\SYSTEM"' in body
    without = body.index('Invoke-UpdaterPreflight "updater-without" -WithoutHelper')
    assert (
        body.index('Invoke-BootstrapPreflight "bootstrap-without" -WithoutHelper')
        > without
    )
    assert body.index('Invoke-UpdaterPreflight "updater-with"') > without
    assert (
        "if ($WithoutHelper) { function Initialize-MsiexecAppData { return $null } }"
        in body
    )
    # Parts 1 and 2 (#506): SYSTEM is refused the folder, tries to make it, and
    # may again before part 3, whose helper makes it.
    at = -1
    for step in (
        "    $refused = $true\n    Set-NewFolderRefused $true\n",
        "[System.IO.Directory]::CreateDirectory($folder)",
        '"SYSTEM is refused the folder"',
        "Start-Process msiexec.exe",
        'Invoke-UpdaterPreflight "updater-without" -WithoutHelper',
        'Invoke-BootstrapPreflight "bootstrap-without" -WithoutHelper',
        '"nothing made the folder meanwhile"',
        "    Set-NewFolderRefused $false\n    $refused = $false\n",
        'Invoke-UpdaterPreflight "updater-with"',
        "        if ($refused) { Invoke-Again { Set-NewFolderRefused $false } }\n        if ($moved) {",
    ):
        assert body.count(step) == 1 and body.index(step) > at, step
        at = body.index(step)
    assert 'Rename-Item -LiteralPath $hidden -NewName "Microsoft"' in body
    assert body.index("Say $verdict") > body.index("} finally {")
