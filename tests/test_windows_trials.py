"""The functions of the Windows trials (ci/windows-*.ps1 and a step of
windows.yml) that decide what a trial looks at, played by PowerShell with
stand-ins for Windows' own commands: what it looks at is the work of the
program it started, and of no other."""

import json
import os
import re
import shutil
import subprocess
import textwrap
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CUT = "ci/windows-updater-cut.ps1"
OVER = "ci/windows-over-published.ps1"
PRIVILEGES = "ci/windows-token-privileges.ps1"
POWERSHELL = shutil.which("powershell") or shutil.which("pwsh")

# GitHub's runners all have one: there, a missing one is red, not skipped.
pytestmark = pytest.mark.skipif(
    not POWERSHELL and not os.environ.get("GITHUB_ACTIONS"), reason="PowerShell"
)


def _function(path, name):
    """A function of a script, as it is written there."""
    text = (REPO_ROOT / path).read_text(encoding="utf-8")
    found = re.findall(r"(?ms)^function %s\b.*?^\}\n" % re.escape(name), text)
    assert len(found) == 1, (path, name)
    return found[0]


def _play(tmp_path, *parts):
    """What the script made of these parts prints, as JSON."""
    script = tmp_path / "play.ps1"
    text = '$ErrorActionPreference = "Stop"\n' + "\n".join(
        textwrap.dedent(part) for part in parts
    )
    script.write_text(text, encoding="ascii")
    done = subprocess.run(
        [POWERSHELL, "-NoProfile", "-NonInteractive"]
        + (["-ExecutionPolicy", "Bypass"] if os.name == "nt" else [])
        + ["-File", str(script)],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout)


# Value: protects=the privileges the agent's job measures are those of the service's own processes; fails_when=an older process, whose ended parent had the number the service was then given, counts as its child, or a child of the service does not; why_new=no test played the choice; seam=the processes, made here; no_claim=what Windows lists
def test_an_older_process_of_the_same_parent_number_is_no_child(tmp_path):
    found = _play(
        tmp_path,
        _function(PRIVILEGES, "Select-Family"),
        """
        function New-Entry($Name, $Id, $Parent, $Second) {
            [pscustomobject]@{ Name = $Name; ProcessId = [uint32]$Id; ParentProcessId = [uint32]$Parent; CreationDate = ([datetime]"2027-01-01T19:37:00").AddMilliseconds($Second * 1000) }
        }
        $all = @(
            (New-Entry "services.exe" 700 600 0),
            (New-Entry "csrss.exe" 8092 8076 20.1),
            (New-Entry "winlogon.exe" 8152 8076 20.2),
            (New-Entry "WinSW.exe" 8076 700 24),
            (New-Entry "agent.exe" 8200 8076 24),
            (New-Entry "conhost.exe" 8204 8076 24.5),
            (New-Entry "other.exe" 8300 8200 25)
        )
        $names = @(Select-Family $all ([uint32]8076) | ForEach-Object { $_.Name })
        # The service has ended since its number was read.
        $none = @(Select-Family $all ([uint32]9999)).Count
        ConvertTo-Json -Compress @{ names = $names; none = $none }
        """,
    )
    assert found == {
        "names": ["WinSW.exe", "agent.exe", "conhost.exe"],
        "none": 0,
    }


def test_the_privileges_say_each_process_s_parent_and_start():
    script = (REPO_ROOT / PRIVILEGES).read_text(encoding="utf-8")
    assert "parent = [int]$p.ParentProcessId; started = $started; privileges" in script
    assert "@(Select-Family @(Get-CimInstance Win32_Process) $service.Pro" in script
    workflow = (REPO_ROOT / ".github/workflows/windows.yml").read_text(encoding="utf-8")
    said = re.findall(r'"\[\{0\}\] \{1\} \(PID \{2\}.*', workflow)
    assert len(said) == workflow.count("& ./ci/windows-token-privileges.ps1") == 2
    for line in said:
        assert line.startswith(
            '"[{0}] {1} (PID {2}, started by {3} at {4}): {5}{6}" -f $Label,'
            " $p.name, $p.pid, $p.parent, $p.started, "
        )


_TASK = """
    # As the updater registers both: when the machine starts, and every five
    # minutes from a minute after midnight.
    function Get-Task([string]$name) {
        [pscustomobject]@{ State = 3; Triggers = @(
            [pscustomobject]@{ Repetition = [pscustomobject]@{ Interval = $null }; StartBoundary = $null },
            [pscustomobject]@{ Repetition = [pscustomobject]@{ Interval = "PT5M" }; StartBoundary = "2027-01-01T00:01:00" }
        ) }
    }
"""


# Value: protects=the cut comes before the updater's task starts by itself, and that run is not the one that undoes what was cut; fails_when=an update starts less than two minutes before a turn of the task, or within one; why_new=the wait is new; seam=the task's trigger, as the updater registers it; no_claim=how long a cut takes on a slow machine, which the look after it covers
@pytest.mark.parametrize(
    "now, far",
    [
        ("21:50:20", False),  # 40 s before the turn of 21:51:00
        ("21:50:59.9", False),
        ("21:51:00", False),
        ("21:51:03", False),
        ("21:51:05", True),
        ("21:53:59", True),
        ("21:54:00", True),
        ("21:54:01", False),
        ("22:35:30", False),
        ("00:00:30", False),  # the day's first turn has not come
    ],
)
def test_an_update_to_cut_starts_far_from_the_task_s_turn(tmp_path, now, far):
    found = _play(
        tmp_path,
        _TASK,
        _function(CUT, "Get-SecondsToTurn"),
        _function(CUT, "Test-FarFromTurn"),
        f"""ConvertTo-Json (Test-FarFromTurn "any" ([datetime]"2027-01-01T{now}"))""",
    )
    assert found is far


# Value: protects=what the trial finds after a cut is the cut's own work; fails_when=a run of either task, still alive once both are off, goes unseen, or its message does not name it; why_new=the look is new; seam=the processes, made here; no_claim=that no run starts after the last look
@pytest.mark.parametrize("alive", ["", "own", "recovery", "late"])
def test_a_run_that_goes_on_after_the_cut_is_named(tmp_path, alive):
    found = _play(
        tmp_path,
        """
        $TaskPath = "\\Fivenines\\"; $TaskName = "own"; $RecoveryName = "recovery"
        $OwnRun = "own-run"; $RecoveryRun = "recovery-run"
        $script:Off = @(); $script:Looks = 0; $script:Fault = ""
        function Get-Task($name) { $true }
        function Disable-ScheduledTask($TaskPath, $TaskName) { $script:Off += $TaskName }
        function Start-Sleep($Seconds) { $script:Looks++ }
        """,
        f"""
        function Get-Runs($like) {{
            if ($script:Off.Count -ne 2) {{ throw "looked before both were off" }}
            if ($like -ne "{alive}-run" -and -not ("{alive}" -eq "late" -and $script:Looks -eq 2 -and $like -eq $OwnRun)) {{ return @() }}
            return @([pscustomobject]@{{ ProcessId = 9376; CreationDate = [datetime]"2027-01-01T21:51:00.25"; CommandLine = "the command" }})
        }}
        """,
        _function(CUT, "Stop-BothTasks"),
        """
        try { Stop-BothTasks } catch { $script:Fault = "$_" }
        ConvertTo-Json -Compress @{ off = $script:Off; error = $script:Fault }
        """,
    )
    said = "a run of the updater that is not the one cut goes on: "
    said += "PID 9376 since 21:51:00.250: the command"
    assert found == {"off": ["recovery", "own"], "error": said if alive else ""}


def test_every_cut_waits_for_its_turn_and_looks_after_it():
    update = _function(CUT, "Invoke-CutUpdate")
    wait, start, cut, off = (
        update.index(part)
        for part in (
            "{ Test-FarFromTurn $TaskName }\n    Enable-ScheduledTask ",
            "\n    Start-ScheduledTask ",
            "[Cut]::At($moment, ",
            "\n    Stop-BothTasks\n",
        )
    )
    assert wait < start < cut < off
    # No moment is left out.
    assert "if (" not in update[wait:start]
    assert update.index('if ($moment -eq "placed")') > off
    again = _function(CUT, "Invoke-CutRecovery")
    assert re.findall(r"(.*)Start-ScheduledTask ", again) == [
        "            if ([int](Get-Task $RecoveryName).State -ne 4) { try { "
        "if (Test-FarFromTurn $RecoveryName) { "
    ]
    assert again.index('[Cut]::At("commit", ') < again.index("\n    Stop-BothTasks\n")
    script = (REPO_ROOT / CUT).read_text(encoding="utf-8")
    assert script.count("[Cut]::At(") == 2


# Value: protects=the trial goes on only after a run of the updater that it started, as SYSTEM, that ended with 0 and wrote its status; fails_when=a status written by the run before, in the second this one starts too, or one that names no time, is taken for it, it is started in the seconds after another, a run that still goes on is read as ended, or a run that ended with an error or a task of another account goes on; why_new=the checks are new; seam=the scheduled task, made here; no_claim=that each updater writes it, read in both published ones
@pytest.mark.parametrize(
    "was, wrote, result, account, last, error",
    [
        ("$script:Now - 300", "$script:Now", 0, "SYSTEM", 300, ""),
        ("$script:Now - 300", "$script:Now + 40", 0, "S-1-5-18", 300, ""),
        (
            "$script:Now - 300",
            "$script:Now - 1",
            0,
            "SYSTEM",
            300,
            "a run at 1798761599, ",
        ),
        ("$script:Now - 300", "''", 0, "SYSTEM", 300, "a run at , "),
        ("$script:Now - 300", "$null", 0, "SYSTEM", 300, "a run at (not said), "),
        (
            "$script:Now - 300",
            "$script:Now",
            1,
            "SYSTEM",
            300,
            "the updater's run ended with 1 (a run)",
        ),
        (
            "$script:Now - 300",
            "$script:Now",
            0,
            "other",
            300,
            "the updater's task runs as other (a run)",
        ),
        # Nothing was written before the very first run.
        ("$null", "$script:Now", 0, "SYSTEM", 300, ""),
        # The last run ended in the second this one started, and this one's own
        # status was not written.
        ("$script:Now", "$script:Now", 0, "SYSTEM", 300, "a run at 1798761600, "),
        ("$script:Now", "$script:Now + 1", 0, "SYSTEM", 300, ""),
        # The task's own trigger started a run just before: ours waits.
        (
            "$script:Now - 300",
            "$script:Now",
            0,
            "SYSTEM",
            1,
            "not held: the run in progress has ended",
        ),
        (
            "$script:Now - 300",
            "$script:Now",
            0,
            "SYSTEM",
            3,
            "not held: the run in progress has ended",
        ),
        ("$script:Now - 300", "$script:Now", 0, "SYSTEM", 6, ""),
        # Still running, and queued: not results.
        (
            "$script:Now - 300",
            "$script:Now",
            267009,
            "SYSTEM",
            300,
            "not held: the updater's task has run",
        ),
        (
            "$script:Now - 300",
            "$script:Now",
            267045,
            "SYSTEM",
            300,
            "not held: the updater's task has run",
        ),
    ],
)
def test_a_status_of_the_run_before_is_not_this_one_s(
    tmp_path, was, wrote, result, account, last, error
):
    found = _play(
        tmp_path,
        f"""
        $TaskPath = "\\Fivenines\\"; $TaskName = "own"; $State = "."
        $script:Now = 1798761600; $script:Fault = ""
        $script:Said = {was}; $wrote = {wrote}
        function Get-Now {{ $script:Now + 0.9 }}
        function Get-Text($path) {{ if ($null -eq $script:Said) {{ "updater=windows`n" }} else {{ "updater=windows`nlast_run=$($script:Said)`nhigh_water=`n" }} }}
        function Get-Task {{ [pscustomobject]@{{ State = "Ready"; Principal = [pscustomobject]@{{ UserId = "{account}" }} }} }}
        $script:Ran = (Get-Date).AddSeconds(-{last})
        function Start-ScheduledTask($TaskPath, $TaskName) {{ $script:Ran = Get-Date; $script:Said = $wrote }}
        function Get-ScheduledTaskInfo($TaskPath, $TaskName) {{ [pscustomobject]@{{ LastRunTime = $script:Ran; LastTaskResult = {result} }} }}
        function Wait-Until($what, $seconds, $held) {{ if (-not (& $held)) {{ throw "not held: $what" }} }}
        function Write-Host($text) {{ }}
        """,
        _function(OVER, "Get-StatusValue"),
        _function(OVER, "Invoke-Updater"),
        """
        try { Invoke-Updater "a run" } catch { $script:Fault = "$_" }
        ConvertTo-Json $script:Fault
        """,
    )
    if error.startswith("a run at "):
        error = (
            f"the status is of {error}not of this one, started at 1798761600 (a run)"
        )
    if error.startswith("not held: "):
        error += " (a run)"
    assert found == error


# Value: protects=a version typed wrong ends the trial before anything is installed, not after the wait for its request; fails_when=the script takes a version the agent ignores, or looks at it later; why_new=PowerShell's own [version] takes other forms; seam=the script's own line; no_claim=what follows a right version
@pytest.mark.parametrize(
    "version, taken",
    [
        ("1.26.0", True),
        ("10.0.9999", True),
        ("", True),  # this build's packages, no version to take
        ("1.26", False),
        ("1.26.0.0", False),
        ("1.26.00", False),
        ("1.26.10000", False),
        ("v1.26.0", False),
        ("1.26.0`n", False),
    ],
)
def test_a_version_the_agent_ignores_is_refused_first(tmp_path, version, taken):
    script = (REPO_ROOT / OVER).read_text(encoding="utf-8")
    checks = re.findall(r"(?m)^if \(\$Take -and .*\n", script)
    assert len(checks) == 1
    assert script.index(checks[0]) < script.index("New-Item")
    found = _play(
        tmp_path,
        f"""
        $Take = "{version}"; $script:Fault = ""
        try {{
        """,
        checks[0],
        """
        } catch { $script:Fault = "$_" }
        ConvertTo-Json $script:Fault
        """,
    )
    said = "not a version: " + version.replace("`n", "\n")
    assert found == ("" if taken else said)


# Value: protects=no run of the updater is left when this build is installed over the published one; fails_when=an instance or a process is not counted, or a quiet look before it counts still; why_new=only the other trial's look was played; seam=Task Scheduler and the processes, made here; no_claim=what Windows answers
@pytest.mark.parametrize(
    "instances, processes, looks",
    [
        ("0", "$false", 10),
        ("[int]($script:Looks -le 5)", "$false", 15),
        ("0", "$script:Looks -eq 8", 18),
        ("0", "$true", None),
        ("1", "$false", None),
    ],
)
def test_a_run_of_the_updater_left_is_waited_for(tmp_path, instances, processes, looks):
    found = _play(
        tmp_path,
        f"""
        $TaskPath = "\\Fivenines\\"; $TaskName = "own"
        $script:Looks = 0; $script:Off = $false; $script:Fault = ""
        function Get-Task {{ "own" }}
        function Disable-ScheduledTask {{ $script:Off = $true }}
        function New-Object($ComObject) {{
            $it = [pscustomobject]@{{}}
            $it | Add-Member ScriptMethod Connect {{ }}
            $it | Add-Member ScriptMethod GetFolder {{ $this }}
            $it | Add-Member ScriptMethod GetTask {{ $this }}
            $it | Add-Member ScriptMethod GetInstances {{ $script:Looks++; [pscustomobject]@{{ Count = {instances} }} }}
            $it
        }}
        function Get-CimInstance($Class, $Filter) {{
            [pscustomobject]@{{ CommandLine = "powershell.exe -File other.ps1" }}
            if ({processes}) {{ [pscustomobject]@{{ CommandLine = "powershell.exe -File fivenines_updater.ps1 -Once" }} }}
        }}
        function Wait-Until($what, $seconds, $held) {{
            while (-not (& $held)) {{ if ($script:Looks -ge 40) {{ throw "not held: $what" }} }}
        }}
        """,
        _function(OVER, "Stop-Updater"),
        """
        try { Stop-Updater } catch { $script:Fault = "$_" }
        ConvertTo-Json -Compress @{ off = $script:Off; looks = $script:Looks; error = $script:Fault }
        """,
    )
    error = "" if looks else "not held: no run of the updater is left"
    assert found == {"off": True, "looks": looks or 40, "error": error}


# Value: protects=the trial ends red when the updater's state directory has other rights than it is given; fails_when=another owner, inherited rights, or one right more or less than meant passes; why_new=a good run of the trial shows the good rights alone; seam=the directory's rights, made here; no_claim=what Windows writes
@pytest.mark.parametrize(
    "change, error",
    [
        ("", ""),
        ('$script:Owner = "S-1-5-32-544"', ""),
        ('$script:Owner = "S-1-5-21-7"', "state is owned by S-1-5-21-7 (a look)"),
        ("$script:Protected = $false", "state inherits rights (a look)"),
        ("$script:Attributes = 0x410", "state is not a plain directory (a look)"),
        ("$script:Plain = $false", "state is not a plain directory (a look)"),
        ('$script:Rules += New-Rule "S-1-1-0" $Read 0', "the rights of state are "),
        ("$script:Rules[2] = New-Rule $Sid $Full 0", "the rights of state are "),
        ("$script:Rules = $script:Rules[0..1]", "the rights of state are "),
    ],
)
def test_other_rights_on_the_state_directory_end_the_trial(tmp_path, change, error):
    found = _play(
        tmp_path,
        """
        $State = "state"; $script:Sid = $Sid = "S-1-5-21-9"; $script:Fault = ""
        $Full = [System.Security.AccessControl.FileSystemRights]::FullControl
        $Read = [System.Security.AccessControl.FileSystemRights]"ReadAndExecute, Synchronize"
        function New-Rule($Who, $Rights, $Inherit) {
            [pscustomobject]@{ IdentityReference = [pscustomobject]@{ Value = $Who }; AccessControlType = "Allow"; FileSystemRights = $Rights; InheritanceFlags = $Inherit; PropagationFlags = 0 }
        }
        $script:Owner = "S-1-5-18"; $script:Protected = $true; $script:Plain = $true; $script:Attributes = 0x10
        $script:Rules = @((New-Rule "S-1-5-18" $Full 3), (New-Rule "S-1-5-32-544" $Full 3), (New-Rule $Sid $Read 0))
        function Get-Item { [pscustomobject]@{ PSIsContainer = $script:Plain; Attributes = $script:Attributes } }
        function Get-Acl {
            $acl = [pscustomobject]@{ Sddl = ""; AreAccessRulesProtected = $script:Protected }
            $acl | Add-Member ScriptMethod GetOwner { [pscustomobject]@{ Value = $script:Owner } }
            $acl | Add-Member ScriptMethod GetAccessRules { $script:Rules }
            $acl
        }
        function Write-Host($text) { }
        """,
        change,
        _function(OVER, "Assert-Rights"),
        """
        try { Assert-Rights "a look" } catch { $script:Fault = "$_" }
        ConvertTo-Json $script:Fault
        """,
    )
    assert found.startswith(error) if error else found == ""


# Value: protects=the trial ends red when an agent used another token than the one the server gave it, since the first agent settled; fails_when=such a request is not counted, one from before that moment is, or the letters' case is not compared; why_new=a good run of the trial shows the same token alone; seam=the requests the server keeps, written here; no_claim=what the agent sends
@pytest.mark.parametrize(
    "settled, token, seen",
    [
        ("$null", "first", False),
        ("100.5", "given", False),
        ("100.6", "first", False),
        ("100.5", "first", True),
        ("100.5", "Given", True),
        ("100.5", None, True),
    ],
)
def test_a_request_with_another_token_ends_the_trial(tmp_path, settled, token, seen):
    requests = [
        {"t": 90.0, "path": "/collect", "token": "first", "version": "1.25.2"},
        {"t": 100.5, "path": "/apt_state", "token": token, "version": "1.26.0"},
        {"t": 110.0, "path": "/collect", "token": "given", "version": "1.26.0"},
    ]
    (tmp_path / "requests.jsonl").write_text(
        "".join(json.dumps(request) + "\n" for request in requests), encoding="ascii"
    )
    found = _play(
        tmp_path,
        f"""
        $Api = $PSScriptRoot; $Swapped = "given"
        $script:Settled = {settled}; $script:Fault = ""
        """,
        _function(OVER, "Get-Requests"),
        _function(OVER, "Assert-Token"),
        """
        try { Assert-Token } catch { $script:Fault = "$_" }
        ConvertTo-Json $script:Fault
        """,
    )
    said = "1 requests with another token, the first of the agent 1.26.0 to /apt_state"
    assert found == (said if seen else "")


# Value: protects=the step that fills the System log ends only when the log refuses an entry for a whole minute; fails_when=an entry after the first is not tried again, shares the first one's minute, is written twice, or the log's own error is replaced; why_new=the function is new; seam=the log's write and the clock, made here; no_claim=how long Windows refuses a new source
@pytest.mark.parametrize(
    "refused, for_seconds, written, error",
    [
        (1, 30, 400, ""),
        (200, 30, 400, ""),
        (200, 600, 199, "Cannot open log for source"),
    ],
)
def test_each_entry_of_the_full_log_has_its_own_minute(
    tmp_path, refused, for_seconds, written, error
):
    workflow = (REPO_ROOT / ".github/workflows/windows.yml").read_text(encoding="utf-8")
    found = re.findall(
        r"(?m)^( +)function Write-OrdinaryEntry \{\n(?:\1 .*\n)+\1\}\n", workflow
    )
    assert len(found) == 1
    start = workflow.index(found[0] + "function Write-OrdinaryEntry {")
    end = workflow.index("\n%s}\n" % found[0], start)
    function = workflow[start:end] + "\n}"
    write = (
        "[System.Diagnostics.EventLog]::WriteEntry($source, $message,"
        " [System.Diagnostics.EventLogEntryType]::Information, 1000)"
    )
    # The step writes its entries through it, and in no other way.
    step = workflow[start:].split("\n      - name:")[0]
    assert step.count("[System.Diagnostics.EventLog]::WriteEntry(") == 1
    assert "\n            Write-OrdinaryEntry\n" in step
    assert "foreach ($n in 1..2000) { Write-OrdinaryEntry }\n" in step
    assert function.count(write) == 1
    found = _play(
        tmp_path,
        f"""
        $script:Clock = [datetime]"2027-01-01T22:34:00"
        $script:Written = 0; $script:Since = $null; $script:Fault = ""
        function Get-Date {{ $script:Clock }}
        function Start-Sleep($Seconds) {{ $script:Clock = $script:Clock.AddSeconds($Seconds) }}
        function Write-Entry {{
            # Half a second each: the first entry's minute is long gone.
            $script:Clock = $script:Clock.AddSeconds(0.5)
            if ($script:Written + 1 -eq {refused}) {{
                if ($null -eq $script:Since) {{ $script:Since = $script:Clock }}
                if (($script:Clock - $script:Since).TotalSeconds -lt {for_seconds}) {{ throw "Cannot open log for source" }}
            }}
            $script:Written++
        }}
        """,
        function.replace(write, "Write-Entry"),
        """
        try { foreach ($n in 1..400) { Write-OrdinaryEntry } } catch { $script:Fault = "$_" }
        $waited = if ($script:Since) { ($script:Clock - $script:Since).TotalSeconds } else { 0 }
        ConvertTo-Json -Compress @{ written = $script:Written; error = $script:Fault; long = ($waited -ge 59) }
        """,
    )
    assert (found["written"], found["error"]) == (written, error)
    if error:
        assert found["long"] is True
