"""Static checks on the Windows Update helper's installer side (WIN.3).

UpdateHelper.ps1 registers the SYSTEM task and makes the directory the
agent's reader trusts; the MSI runs it, fivenines_setup.ps1 offers it and
fivenines_uninstall.ps1 removes what it leaves. They only run on Windows
(windows.yml's smoke-msi-helper job), so each check here pins what the
reader and the helper module expect, on any machine: the directory's name,
its DACL and the trust rules match windows_update_common, the task runs the
CLI option cli.py declares, and every script names the same task, event
source and registry value.
"""

import re

import pytest

from fivenines_agent import windows_update_common as common
from tests.test_windows_installer import (
    PRODUCT_WXS,
    SETUP,
    UNINSTALL,
    UPDATE,
    UPDATER,
    _declared_parameters,
    _function,
    _read,
    _xml_without_comments,
)


HELPER = "windows/installer/UpdateHelper.ps1"


def _constant(name):
    match = re.search(r'(?m)^\$%s = "([^"]*)"' % re.escape(name), _read(HELPER))
    assert match, f"${name} not found in {HELPER}"
    return match.group(1)


def _csharp():
    match = re.search(r'(?s)Add-Type -TypeDefinition @"\n(.*?)\n"@', _read(HELPER))
    assert match, "the helper's C# type is not found"
    return match.group(1)


def _hex_constant(source, name):
    match = re.search(r"\b%s = (0x[0-9A-Fa-f]+)\b" % re.escape(name), source)
    assert match, f"{name} not found"
    return int(match.group(1), 16)


@pytest.mark.parametrize(
    "name",
    [
        "Resolve-ServiceAccountSid",
        "Get-AgentServiceSid",
        "Get-UnsafeScriptPath",
        "Test-Elevated",
    ],
)
def test_helpers_are_the_updaters(name):
    # The same account resolution and the same check of what the SYSTEM
    # task runs as the updater's own task.
    assert _function(HELPER, name) == _function(UPDATER, name)


def test_directory_matches_the_reader():
    source = _csharp()
    assert _constant("HelperDirName") == common.HELPER_DIR_NAME
    assert 'public const string Name = "$HelperDirName";' in source
    # E1: a sibling of the agent's config directory, never under it.
    assert "\\" not in common.HELPER_DIR_NAME
    assert common.HELPER_DIR_NAME != "fivenines_agent"
    files = re.search(r"static readonly string\[\] Files = \{([^}]*)\};", source)
    assert files
    assert re.findall(r'"([^"]+)"', files.group(1)) == [
        common.SNAPSHOT_NAME,
        common.SNAPSHOT_TEMP_NAME,
        common.SCHEDULE_NAME,
        common.SCHEDULE_TEMP_NAME,
    ]


def test_trust_check_matches_the_reader():
    source = _csharp()
    assert _hex_constant(source, "WRITE_MASK") == common.WRITE_MASK
    trusted = re.findall(r'new SecurityIdentifier\("(S-1-5-[0-9-]+)"\)', source)
    assert sorted(trusted) == sorted(common.TRUSTED_SIDS)
    refusal = re.search(
        r"(?s)public static string TrustRefusal\(.*?\n        \}\n", source
    ).group(0)
    # The reader's words, in the reader's order: owner, null DACL, then
    # each ACE (deny skipped, anything but an allow unknown, a write
    # right for anyone else refused).
    words = re.findall(r'return "(\w+)";', refusal)
    assert words == ["owner", "null_dacl", "unknown_ace", "unknown_ace", "write_grant"]
    assert "AceQualifier.AccessDenied) { continue; }" in refusal
    assert "IsCallback" in refusal


def test_dacl_is_the_designs():
    # S-A2: O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OI;0x1200a9;;;<agent>)
    source = _csharp()
    assert _hex_constant(source, "FULL_CONTROL") == 0x1F01FF
    assert _hex_constant(source, "READ_AND_EXECUTE") == 0x1200A9
    canonical = re.search(r"(?s)static RawAcl Canonical\(.*?return acl;", source).group(
        0
    )
    aces = re.findall(
        r"new CommonAce\((\w+|AceFlags\.\w+), AceQualifier\.AccessAllowed, (\w+), (\w+),",
        canonical,
    )
    assert aces == [
        ("both", "FULL_CONTROL", "LocalSystem"),
        ("both", "FULL_CONTROL", "Administrators"),
        ("AceFlags.ObjectInherit", "READ_AND_EXECUTE", "agent"),
    ]
    assert (
        "AceFlags both = AceFlags.ObjectInherit | AceFlags.ContainerInherit;"
        in canonical
    )
    descriptor = re.search(
        r"(?s)static RawSecurityDescriptor Descriptor\(.*?\n        \}", source
    ).group(0)
    assert "ControlFlags.DiscretionaryAclProtected" in descriptor
    assert "Administrators, null, null, Canonical(agent)" in descriptor
    # Created with its descriptor in the call, never followed through a
    # link, and read back.
    assert "FILE_OPEN_IF, FILE_DIRECTORY_FILE, descriptor" in source
    assert "FILE_OPEN_REPARSE_POINT" in source
    assert "does not keep its permissions" in source


def test_type_is_compiled_in_a_private_directory():
    initialize = _function(HELPER, "Initialize-HelperDirectoryType")
    assert initialize.index("New-HelperCompileDirectory") < initialize.index(
        "Add-HelperDirectoryType"
    )
    assert "$env:TEMP = $compileDir" in initialize
    assert "$env:TMP = $compileDir" in initialize
    assert "$env:TEMP = $savedTemp" in initialize.split("finally")[1]
    compile_dir = _function(HELPER, "New-HelperCompileDirectory")
    assert '"Temp"' in compile_dir and "$env:SystemRoot" in compile_dir
    assert "SetAccessRuleProtection($true, $false)" in compile_dir
    assert "AreAccessRulesProtected" in compile_dir
    # Add-Type itself runs nowhere else.
    assert len(re.findall(r"(?m)^\s+Add-Type ", _read(HELPER))) == 1


def test_task_runs_the_snapshot_as_system():
    assert "--windows-update-snapshot" in _read("fivenines_agent/cli.py")
    xml = _function(HELPER, "Get-HelperTaskXml")
    assert "<UserId>S-1-5-18</UserId>" in xml
    assert "<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>" in xml
    assert "<ExecutionTimeLimit>PT30M</ExecutionTimeLimit>" in xml
    assert "<StartWhenAvailable>true</StartWhenAvailable>" in xml
    assert "<Interval>PT1H</Interval>" in xml
    assert "<Arguments>--windows-update-snapshot</Arguments>" in xml
    assert "<Command>$(& $escape $ExePath)</Command>" in xml
    assert "<WorkingDirectory>$(& $escape $directory)</WorkingDirectory>" in xml
    assert _constant("AgentExeName") == "fivenines-agent-windows-amd64.exe"
    install = _function(HELPER, "Register-Helper")
    # Never registered for an exe others can change, and an existing task
    # is kept only when it runs the same thing as SYSTEM (by SID).
    assert install.index("Get-UnsafeScriptPath") < install.index(
        "Register-ScheduledTask"
    )
    assert 'if ($principalSid -ne "S-1-5-18") { $differs +=' in install
    assert install.index("::Ensure(") < install.index("Register-ScheduledTask")


def test_choice_semantics():
    script = _read(HELPER)
    assert _constant("ChoiceKey") == "HKLM:\\SOFTWARE\\Five-Nines.io\\fivenines-agent"
    assert _constant("ChoiceValue") == "UpdateHelper"
    assert set(_declared_parameters(HELPER)) == {
        "install",
        "updatehelper",
        "uninstall",
        "enable",
        "disable",
        "status",
    }
    install = script[
        script.index("if ($Install) {") : script.index("if ($Uninstall) {")
    ]
    # 0 records off and removes; absent keeps the recorded choice; 1 fails
    # on a refusal and records on only once installed.
    assert install.index('if ($asked -eq "0")') < install.index("Install-Helper")
    # 0 records off only once the task is gone.
    zero = install[
        install.index('if ($asked -eq "0")') : install.index('if ($asked -eq "")')
    ]
    assert zero.index("Remove-Helper") < zero.index("exit 1")
    assert zero.index("exit 1") < zero.index("Set-HelperChoice $false")
    # Absent: no recorded choice changes nothing; a recorded off takes a
    # task an earlier removal left.
    absent = install[
        install.index('if ($asked -eq "")') : install.index("$refusal = Install-Helper")
    ]
    assert "if ($null -eq $choice) { exit 0 }" in absent
    assert "if (Get-HelperTask) { Remove-Helper }" in absent
    one = install[install.index('if ($asked -eq "1")') :]
    assert one.index("exit 1") < one.index("Set-HelperChoice $true")
    assert '$MyInvocation.InvocationName -eq "."' in script


def test_msi_runs_the_helper_after_the_account_step():
    wxs = _xml_without_comments(PRODUCT_WXS)
    assert '<Property Id="UPDATEHELPER" Secure="yes" />' in wxs
    assert re.search(
        r'<Component Id="UpdateHelperScript">\s*<File Id="UpdateHelperPs1"\s+'
        r'Source="UpdateHelper.ps1"\s+Name="UpdateHelper.ps1"',
        wxs,
    )
    command = (
        "&quot;powershell.exe&quot; -NoProfile -NonInteractive -ExecutionPolicy "
        "Bypass -File &quot;[#UpdateHelperPs1]&quot; -Install -UpdateHelper "
        "&quot;[UPDATEHELPER]&quot;"
    )
    returns = {
        "InstallUpdateHelper": "check",
        "InstallUpdateHelperOnUpgrade": "ignore",
        "KeepUpdateHelper": "ignore",
        "RemoveUpdateHelper": "ignore",
    }
    for action, returned in returns.items():
        custom = re.search(r'<CustomAction Id="%s"([^>]*)/>' % action, wxs)
        assert custom, action
        assert 'Execute="deferred"' in custom.group(1)
        assert 'Impersonate="no"' in custom.group(1)
        assert 'Return="%s"' % returned in custom.group(1)
    for action in (
        "InstallUpdateHelper",
        "InstallUpdateHelperOnUpgrade",
        "KeepUpdateHelper",
    ):
        value = re.search(r'<SetProperty Id="%s"\s+Value="([^"]*)"' % action, wxs)
        assert value and value.group(1) == command
    remove = re.search(r'<SetProperty Id="RemoveUpdateHelper"\s+Value="([^"]*)"', wxs)
    assert remove and remove.group(1).endswith(
        "&quot;[#UpdateHelperPs1]&quot; -Uninstall"
    )
    # A refusal fails a first install (the operator asked for it); on an
    # upgrade the earlier release is already removed, outside this install's
    # rollback, so a refusal there is only logged.
    assert (
        '<Custom Action="InstallUpdateHelper" After="StartAgentService" '
        'Condition="NOT Installed AND UPDATEHELPER = &quot;1&quot; '
        'AND NOT WIX_UPGRADE_DETECTED" />' in wxs
    )
    assert (
        '<Custom Action="InstallUpdateHelperOnUpgrade" After="InstallUpdateHelper" '
        'Condition="NOT Installed AND UPDATEHELPER = &quot;1&quot; '
        'AND WIX_UPGRADE_DETECTED" />' in wxs
    )
    assert (
        '<Custom Action="KeepUpdateHelper" After="InstallUpdateHelperOnUpgrade" '
        'Condition="NOT Installed AND NOT UPDATEHELPER = &quot;1&quot;" />' in wxs
    )
    assert (
        '<Custom Action="RemoveUpdateHelper" Before="RemoveFiles" '
        'Condition="REMOVE = &quot;ALL&quot; AND NOT UPGRADINGPRODUCTCODE" />' in wxs
    )
    sequence = wxs[wxs.index("<InstallExecuteSequence>") :]
    # The directory grants the service's account: after its account step.
    assert sequence.index('Action="CreateServiceAccount"') < sequence.index(
        'Action="InstallUpdateHelper"'
    )
    # A refusal fails the install, whose rollback removes no scheduled task:
    # the updater's is registered after the last of the helper's actions.
    assert (
        '<Custom Action="RegisterUpdaterTask" After="KeepUpdateHelper" '
        'Condition="NOT Installed" />' in sequence
    )


def test_setup_offers_the_helper():
    params = _declared_parameters(SETUP)
    assert {"updatehelper", "noupdatehelper"} <= params
    script = _read(SETUP)
    assert 'if ($UpdateHelper) { $msiArgs += "UPDATEHELPER=1" }' in script
    assert 'if ($NoUpdateHelper) { $msiArgs += "UPDATEHELPER=0" }' in script
    # Both together are refused before anything runs.
    assert script.index("if ($UpdateHelper -and $NoUpdateHelper)") < script.index(
        "Invoke-Msiexec -Arguments"
    )
    assert "Recommended: the Windows Update helper." in script
    assert '$mode = if ($UpdateHelper) { "-Enable" } else { "-Disable" }' in script
    # The command it prints runs the script under Windows PowerShell 5.1.
    assert (
        "-NoProfile -ExecutionPolicy Bypass -File '{1}' -Enable\" -f "
        "(Get-WindowsPowerShell), $helperScript)" in script
    )
    # The update keeps the recorded choice (KeepUpdateHelper): it passes
    # nothing.
    assert "UPDATEHELPER" not in _read(UPDATE)


# Value: protects=setup finds the installed UpdateHelper.ps1 wherever the installed release put it; fails_when=the default folder is not looked at first, or the folder of the service's executable, where earlier releases put it, no longer is; why_new=no job runs setup over an agent in a named folder; seam=none; no_claim=that Windows PowerShell reads both
def test_setup_looks_for_the_script_in_both_folders():
    script = _read(SETUP)
    block = script[
        script.index("$helperScript = $null") : script.index(
            "if ($UpdateHelper -and -not $helperScript) {"
        )
    ]
    default = (
        "LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)\n"
        "$programFiles = [string]$machine.OpenSubKey("
        '"SOFTWARE\\Microsoft\\Windows\\CurrentVersion").GetValue("ProgramFilesDir")\n'
        "$machine.Dispose()\n"
        '$helperPath = Join-Path $programFiles "fivenines-agent\\UpdateHelper.ps1"\n'
    )
    assert block.count("Test-Path") == 2
    assert (
        block.index(default)
        < block.index("Test-Path -LiteralPath $helperPath -PathType Leaf")
        < block.index("$helperScript = $helperPath")
        < block.index("-Name ImagePath")
        < block.index("Test-Path -LiteralPath $earlier -PathType Leaf")
        < block.index("$helperScript = $earlier")
    )


# Value: protects=a choice given to setup is never dropped when the installed release has no UpdateHelper.ps1; fails_when=the block goes on, or a Task Scheduler that cannot answer reads as no task; why_new=the E2E runs the block, not the lookup's failure; seam=none; no_claim=what the block prints, which the E2E reads
def test_setup_without_the_script_says_so():
    script = _read(SETUP)
    block = script[
        script.index("if ($UpdateHelper -and -not $helperScript) {") : script.index(
            "if (($UpdateHelper -or $NoUpdateHelper) -and $helperScript) {"
        )
    ]
    assert block.index("{0} was not found") < block.index("exit 1")
    off = block[block.index("if ($NoUpdateHelper -and -not $helperScript) {") :]
    task = '-TaskPath "%s" -TaskName "%s" -ErrorAction Stop' % (
        _constant("TaskFolder"),
        _constant("TaskName"),
    )
    assert task in off
    assert "Category -ne [System.Management.Automation.ErrorCategory]::Object" in off
    assert off.index("if ($left) {") < off.index("exit 1") < off.index("Write-Host")


# Value: protects=whatever stops an install of the helper, the task an earlier one registered goes and the reason is returned; fails_when=an early return or an exception leaves it, or a failed removal is not said; why_new=Install-Helper kept the task on three of its exits; seam=none; no_claim=the removal itself, which the E2E runs
def test_an_install_that_stops_removes_the_task():
    install = _function(HELPER, "Install-Helper")
    assert re.search(
        r"try \{\s*\$refusal = Register-Helper\s*\} catch \{\s*"
        r"\$refusal = \$_\.Exception\.Message",
        install,
    )
    # An error without a message is still a reason, never "installed".
    named = install.index("if (-not $refusal) { $refusal = $_.Exception.GetType()")
    done = install.index("if (-not $refusal) { return $null }")
    assert named < done
    removal = install.index("Unregister-HelperTask")
    assert done < removal < install.index("was not removed: {3}")
    assert install.rstrip("}").rstrip().endswith("return $refusal")
    assert "Set-HelperChoice" not in install
    script = _read(HELPER)
    assert script.count("Register-Helper\n") == 1  # Install-Helper's call alone
    assert "Unregister-HelperTask" not in _function(HELPER, "Register-Helper")


def test_uninstall_removes_what_the_helper_leaves():
    script = _read(UNINSTALL)
    task_folder = _constant("TaskFolder")
    task = _constant("TaskName")
    assert ('-TaskPath "%s" -TaskName "%s"' % (task_folder, task)) in script
    assert 'Join-Path $env:ProgramData "%s"' % common.HELPER_DIR_NAME in script
    source = _constant("EventSource")
    assert '[System.Diagnostics.EventLog]::DeleteEventSource("%s")' % source in script
    assert 'Remove-ItemProperty -LiteralPath $agentKey -Name "UpdateHelper"' in script
    # The helper module logs under the same event source.
    helper = _read("fivenines_agent/windows_update_helper.py")
    assert '"%s"' % source in helper


# Value: protects=the SYSTEM task never runs a binary or a library another account can change; fails_when=the install tree check is dropped, skips the _internal tree, follows a link, or lets an inherit-only or create-right grant through; why_new=the refusal itself runs only on a Windows runner (smoke-msi-helper); seam=none; no_claim=that the walk reads every ACL right, which the Windows run proves
def test_install_tree_is_checked_before_the_task_is_registered():
    install = _function(HELPER, "Register-Helper")
    # On the agent's own folder, which may not be the script's.
    assert install.splitlines()[1:3] == [
        "    $agentDir = Get-AgentInstallDir",
        "    $exe = Join-Path $agentDir $AgentExeName",
    ]
    assert "$AgentInstallDir" not in install
    assert install.index("Get-UnsafeScriptPath $exe") < install.index(
        "Get-UnsafeInstallTreePath $agentDir"
    )
    assert install.index("Get-UnsafeInstallTreePath") < install.index(
        "Register-ScheduledTask"
    )
    tree = _function(HELPER, "Get-UnsafeInstallTreePath")
    assert "$mask = 0x%X" % common.WRITE_MASK in tree
    # A reparse point anywhere refuses, never followed.
    assert '-band 0x400) -ne 0) { return ("{0} (a link)" -f $item.FullName) }' in tree
    # SYSTEM, Administrators, TrustedInstaller own and write, no one else.
    trusted = re.search(r"\$trusted = @\(([^)]*)\)", tree).group(1)
    assert re.findall(r'"([^"]+)"', trusted)[:2] == ["S-1-5-18", "S-1-5-32-544"]
    assert "S-1-5-80-956008885-" in trusted
    assert (
        '$owner.Value -notin $trusted) { return ("{0} (owner {1})" -f $item.FullName, $owner.Value) }'
        in tree
    )
    # Every allow ACE counts, inherit-only ones included, but CREATOR OWNER
    # and CREATOR GROUP: exactly those two (OWNER RIGHTS, S-1-3-4, counts).
    assert "InheritOnly" not in tree and "PropagationFlags" not in tree
    assert "GetAccessRules($true, $true," in tree
    creators = re.search(r"\$creators = @\(([^)]*)\)", tree).group(1)
    assert re.findall(r'"([^"]+)"', creators) == ["S-1-3-0", "S-1-3-1"]
    assert "S-1-3-4" not in tree
    assert tree.count("$creators") == 2
    assert "$sid -in $trusted -or $sid -in $creators) { continue }" in tree
    # The refusal names the ACE's SID and its rights in hex.
    assert '"{0} ({1} may write: 0x{2:X8})" -f $item.FullName, $sid, $rights' in tree
    # What cannot be read refuses, and says so.
    assert tree.count("(cannot be read)") == 2
    assert "(cannot be listed)" in tree and "(no owner)" in tree


# Value: protects=a run of the helper in progress is stopped before the directory is secured, and a task disabled or changed is registered again; fails_when=Ensure runs beside a run holding the directory, or a disabled task is kept as registered; why_new=the Start-then-Enable case runs only on a Windows runner; seam=none; no_claim=that Stop-ScheduledTask ends the process, which the Windows run proves
def test_install_stops_a_run_and_keeps_only_the_registered_task():
    install = _function(HELPER, "Register-Helper")
    assert install.index("$existing = Get-HelperTask") < install.index(
        "Stop-HelperTask $existing"
    )
    assert install.index("Stop-HelperTask $existing") < install.index("::Ensure(")
    assert "$actions.Count -eq 1" in install
    assert "$triggers.Count -eq 1" in install
    # Arrays whatever their length: an if statement used as a value unrolls
    # a one-element array (the second -Enable then lost the minute).
    assert "$actions = @(if ($existing) { $existing.Actions })" in install
    assert "$triggers = @(if ($existing) { $existing.Triggers })" in install
    assert not re.search(r"= if \([^\n]*\{ @\(", _read(HELPER))
    # A task registered again says what differed.
    assert install.index("$differs") < install.index("Register-ScheduledTask")
    assert "$existing -and $differs.Count -eq 0) {" in install
    assert 'registered again: {0}." -f ($differs -join ", ")' in install
    assert 'Repetition.Interval -eq "PT1H"' in install
    assert (
        '$enabled = $existing -and $existing.Settings.Enabled -and $existing.State -ne "Disabled"'
        in install
    )
    assert 'if (-not $enabled) { $differs += "disabled" }' in install
    assert 'elseif (-not $hourly) { $differs += "not hourly" }' in install
    assert (
        '$action.Execute -ne $exe -or $action.Arguments -ne "--windows-update-snapshot"'
        in install
    )
    assert "$action.WorkingDirectory -ne $agentDir" in install
    stop = _function(HELPER, "Stop-HelperTask")
    assert "$StopWaitSeconds" in stop and "*--windows-update-snapshot*" in stop
    assert _read(HELPER).count("$StopWaitSeconds = 30") == 1
    # A lookup that fails is never read as no task.
    lookup = _function(HELPER, "Get-HelperTask")
    assert "ErrorCategory]::ObjectNotFound) { return $null }" in lookup
    assert lookup.rstrip("}").rstrip().endswith("throw\n    }")
    remove = _function(HELPER, "Unregister-HelperTask")
    assert "Get-HelperTask" in remove and "Stop-HelperTask" in remove


# Value: protects=the script refuses PowerShell 7, where its Add-Type and scheduled-task calls differ, before it changes anything; fails_when=the refusal moves after an action; why_new=no runner runs it under pwsh; seam=none; no_claim=that 5.1 runs it, which the Windows run proves
def test_refuses_powershell_core_first():
    script = _read(HELPER)
    core = script.index('if ($PSVersionTable.PSEdition -eq "Core") {')
    assert core < script.index("if ($Install) {")
    assert "WindowsPowerShell\\v1.0\\powershell.exe" in script[core : core + 400]


# Value: protects=the removal deletes only the helper's own files and never a directory or file another account owns; fails_when=Remove deletes before reading the owner, or the uninstaller goes back to a recursive removal; why_new=the removal runs only on a Windows runner; seam=none; no_claim=that the NT calls behave, which the Windows run proves
def test_removal_keeps_what_the_helper_did_not_write():
    source = _csharp()
    remove = re.search(
        r"(?s)public static string Remove\(.*?\n        \}\n", source
    ).group(0)
    assert remove.index("FILE_ATTRIBUTE_REPARSE_POINT") < remove.index(
        "Trusted(found.Owner)"
    )
    assert remove.index("Trusted(found.Owner)") < remove.index(
        "FILE_ATTRIBUTE_DIRECTORY) == 0"
    )
    assert "foreach (string file in Files)" in remove
    assert "STATUS_DIRECTORY_NOT_EMPTY" in remove
    uninstall = _read(UNINSTALL)
    function = _function(UNINSTALL, "Remove-UpdateHelperDirectory")
    names = re.search(r"foreach \(\$name in @\(([^)]*)\)\)", function).group(1)
    assert re.findall(r'"([^"]+)"', names) == [
        common.SNAPSHOT_NAME,
        common.SNAPSHOT_TEMP_NAME,
        common.SCHEDULE_NAME,
        common.SCHEDULE_TEMP_NAME,
    ]
    assert '@("S-1-5-18", "S-1-5-32-544")) { return "refused" }' in function
    assert "[System.IO.Directory]::Delete($item.FullName, $false)" in function
    assert "Remove-UpdateHelperDirectory $helperDirectory" in uninstall
    assert "Remove-UpdaterStateDirectory $helperDirectory" not in uninstall
    assert "-Recurse" not in function
