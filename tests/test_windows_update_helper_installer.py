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
    install = _function(HELPER, "Install-Helper")
    # Never registered for an exe others can change, and an existing task
    # is kept only when it runs the same thing as SYSTEM (by SID).
    assert install.index("Get-UnsafeScriptPath") < install.index(
        "Register-ScheduledTask"
    )
    assert '$principalSid -eq "S-1-5-18"' in install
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
    assert 'if ($asked -eq "" -and -not (Get-HelperChoice)) { exit 0 }' in install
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
        "KeepUpdateHelper": "ignore",
        "RemoveUpdateHelper": "ignore",
    }
    for action, returned in returns.items():
        custom = re.search(r'<CustomAction Id="%s"([^>]*)/>' % action, wxs)
        assert custom, action
        assert 'Execute="deferred"' in custom.group(1)
        assert 'Impersonate="no"' in custom.group(1)
        assert 'Return="%s"' % returned in custom.group(1)
    for action in ("InstallUpdateHelper", "KeepUpdateHelper"):
        value = re.search(r'<SetProperty Id="%s"\s+Value="([^"]*)"' % action, wxs)
        assert value and value.group(1) == command
    remove = re.search(r'<SetProperty Id="RemoveUpdateHelper"\s+Value="([^"]*)"', wxs)
    assert remove and remove.group(1).endswith(
        "&quot;[#UpdateHelperPs1]&quot; -Uninstall"
    )
    assert (
        '<Custom Action="InstallUpdateHelper" After="RegisterUpdaterTask" '
        'Condition="NOT Installed AND UPDATEHELPER = &quot;1&quot;" />' in wxs
    )
    assert (
        '<Custom Action="KeepUpdateHelper" After="InstallUpdateHelper" '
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
    # The update keeps the recorded choice (KeepUpdateHelper): it passes
    # nothing.
    assert "UPDATEHELPER" not in _read(UPDATE)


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
