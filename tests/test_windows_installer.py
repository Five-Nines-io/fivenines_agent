"""Static checks on the Windows installer's PowerShell and WiX sources.

The scripts only run on Windows: .github/workflows/windows.yml exercises them
on a member server, and its smoke-msi-domain-controller job (on a push that
changes the installer, or on request) on real Windows Server 2019 domain
controllers (ci/windows-dc/). Each check here pins
a rule one of those runs taught, so a regression fails on any machine before
a Windows run is ever dispatched:

- a domain controller's directory-backed SAM makes the LocalAccounts cmdlets
  find nothing (the trial's 1603), so the account goes through ADSI WinNT;
- group and built-in principal names are translated with the install
  language, so nothing is looked up by its English name;
- GetSecurityDescriptor fails once an ACE names a deleted account, so the WMI
  namespace ACL is read in binary, and Windows PowerShell 5.1's -band on the
  byte enum AceFlags raises "Specified cast is not valid";
- helpers that cannot share a file (separate MSI custom actions, bootstrap
  scripts downloaded one by one) must not drift apart.
"""

import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from xml.etree import ElementTree

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent

CREATE_ACCOUNT = "windows/installer/CreateServiceAccount.ps1"
DELEGATE_WMI = "windows/installer/DelegateWmiStorageNamespace.ps1"
PRODUCT_WXS = "windows/installer/Product.wxs"
WINSW_XML = "windows/winsw/fivenines-agent.xml"
SETUP = "fivenines_setup.ps1"
UPDATE = "fivenines_update.ps1"
UNINSTALL = "fivenines_uninstall.ps1"
UPDATER = "fivenines_updater.ps1"
UPDATE_HELPER = "windows/installer/UpdateHelper.ps1"
WINDOWS_WORKFLOW = ".github/workflows/windows.yml"
RELEASE_WORKFLOW = ".github/workflows/build-release.yml"
DC_UNATTEND = "ci/windows-dc/autounattend.xml.in"
DC_RUNNER = "ci/windows-dc/run-vm.sh"
AGENT_RUNNING = "ci/windows-agent-running.ps1"
DC_STAGE_SCRIPTS = (
    "ci/windows-dc/common.ps1",
    "ci/windows-dc/stage1.ps1",
    "ci/windows-dc/stage2.ps1",
)


def _read(path):
    # Text mode: a CRLF checkout (Windows CI) reads as LF, so the multiline
    # regexes' ^ and $ hold there too.
    return (REPO_ROOT / path).read_text(encoding="utf-8")


def _strip_comments(text):
    """Text without its comments: full-line ones and ' # ' trailers."""
    lines = []
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        lines.append(re.sub(r"\s#\s.*$", "", line))
    return "\n".join(lines)


def _code(path):
    """The script without its comments."""
    return _strip_comments(_read(path))


def _code_without(path, name):
    """The script without function `name`, then without its comments."""
    raw = _read(path)
    function = _function(path, name)
    assert function in raw
    return _strip_comments(raw.replace(function, ""))


def _function(path, name):
    match = re.search(
        r"(?ms)^function %s \{.*?^\}" % re.escape(name),
        _read(path),
    )
    assert match, f"function {name} not found in {path}"
    return match.group(0)


def _constant(path, name):
    match = re.search(r'(?m)^\$%s = "([^"]*)"' % re.escape(name), _read(path))
    assert match, f"${name} not found in {path}"
    return match.group(1)


# Value: protects=the account/WMI helpers each custom action and bootstrap script carries its own copy of; fails_when=one copy is fixed and the other is not (an uninstall that reads the WMI ACL the old way, a TOKEN ACL resolving the account differently from the WMI grant); why_new=the same identity check runs in windows.yml, but only on a Windows runner after a push to a CI branch; seam=none; no_claim=that the helpers work, which the Windows runs prove
@pytest.mark.parametrize(
    "name, first, second",
    [
        ("Resolve-ServiceAccountSid", CREATE_ACCOUNT, DELEGATE_WMI),
        ("Resolve-ServiceAccountSid", CREATE_ACCOUNT, SETUP),
        ("Resolve-ServiceAccountSid", CREATE_ACCOUNT, UPDATE),
        ("ConvertTo-MsiPasswordArgument", SETUP, UPDATE),
        ("Get-SecretArguments", SETUP, UPDATE),
        ("Remove-SecretsFile", SETUP, UPDATE),
        ("Get-MsiProductCode", SETUP, UPDATE),
        ("Get-MsiProperty", SETUP, UPDATE),
        ("Test-ServiceRunsAsAgentAccount", SETUP, UPDATE),
        ("Set-AgentServiceDemandStart", SETUP, UPDATE),
        ("Confirm-AgentServiceAccount", SETUP, UPDATE),
        ("Restore-AgentServiceAfterFailure", SETUP, UPDATE),
        ("Get-AgentRunFault", SETUP, UPDATE),
        ("Test-AgentToken", SETUP, UPDATE),
        ("Get-ReleaseSigningKey", SETUP, UPDATE),
        ("ConvertFrom-DerEcdsaSignature", SETUP, UPDATE),
        ("Test-ReleaseManifestSignature", SETUP, UPDATE),
        ("Get-ManifestDigest", SETUP, UPDATE),
        ("Save-ReleaseFile", SETUP, UPDATE),
        ("Confirm-ReleaseMsi", SETUP, UPDATE),
        ("Write-MinVersionWarning", SETUP, UPDATE),
        ("Get-PreflightVerdict", SETUP, UPDATE),
        ("Invoke-AccountPreflight", SETUP, UPDATE),
        ("New-PrivateWorkDirectory", SETUP, UPDATE),
        ("Invoke-Msiexec", SETUP, UPDATE),
        ("Initialize-MsiexecAppData", SETUP, UPDATE),
        ("Invoke-Msiexec", SETUP, UNINSTALL),
        ("New-PrivateWorkDirectory", SETUP, UNINSTALL),
        ("Remove-EarlierWorkDirectories", SETUP, UPDATE),
        ("Remove-EarlierWorkDirectories", SETUP, UNINSTALL),
        ("Get-WorkDirectoryKey", SETUP, UPDATE),
        ("Get-WorkDirectoryKey", SETUP, UNINSTALL),
        ("Remove-WorkDirectory", SETUP, UPDATE),
        ("Remove-WorkDirectory", SETUP, UNINSTALL),
        ("Get-InstalledProduct", SETUP, UPDATE),
        ("Get-InstalledProduct", SETUP, UNINSTALL),
        ("Get-WindowsPowerShell", SETUP, UNINSTALL),
        ("Get-WinNTUser", CREATE_ACCOUNT, UNINSTALL),
        ("Initialize-AccountRightsType", CREATE_ACCOUNT, UNINSTALL),
        ("Get-WmiNamespaceSD", DELEGATE_WMI, UNINSTALL),
        ("Set-WmiNamespaceSD", DELEGATE_WMI, UNINSTALL),
        ("Get-AgentInstallDir", UPDATER, UPDATE_HELPER),
    ],
)
def test_duplicated_helpers_are_identical(name, first, second):
    assert _function(first, name) == _function(second, name)


# Value: protects=the install and uninstall on a domain controller; fails_when=a LocalAccounts cmdlet comes back into the account scripts: on a DC it finds no user or group (v1.22.0 failed there with 1603, reproduced on a Server 2019 DC); why_new=the member-server E2E cannot see it, LocalAccounts works there; seam=none; no_claim=that the WinNT calls replacing them work, which the DC runs prove
@pytest.mark.parametrize("path", [CREATE_ACCOUNT, UNINSTALL])
def test_account_scripts_avoid_the_local_accounts_cmdlets(path):
    code = _code(path)
    for cmdlet in (
        "Get-LocalUser",
        "New-LocalUser",
        "Set-LocalUser",
        "Remove-LocalUser",
        "Get-LocalGroup",
        "Add-LocalGroupMember",
    ):
        assert (
            cmdlet not in code
        ), f"{path} calls {cmdlet}, which sees nothing on a domain controller"


# Value: protects=installs on a non-English Windows; fails_when=a group or built-in principal is looked up by its English name again (the German "Leistungsueberwachungsbenutzer" is not "Performance Monitor Users"); why_new=the English runner finds English names; the E2E only catches the three groups it renames; seam=none; no_claim=that every SID is the right one
@pytest.mark.parametrize("path", [CREATE_ACCOUNT, DELEGATE_WMI, UNINSTALL, UPDATE])
def test_no_group_or_builtin_principal_by_english_name(path):
    code = _code(path)
    for name in (
        "Performance Monitor Users",
        '"Users"',
        "BUILTIN\\Administrators",
        "NT AUTHORITY\\SYSTEM",
    ):
        assert name not in code, f"{path} names {name!r} instead of its SID"


# Value: protects=the config and log directories never existing with %ProgramData%'s inherited permissions, and no ACL written by name in them; fails_when=a CreateFolder or util:PermissionEx comes back on either directory (Windows Installer then creates it before the account step, open to every local user to create files in until that step runs, and PermissionEx writes its ACL by path, with propagation, in a directory the service account can change), or the account step stops creating them; why_new=only the Windows E2E installs the MSI, and nothing there sees a directory created a moment too early; seam=none; no_claim=that Windows Installer creates no directory for an empty component, which the E2E reads from the account step's log ("Created ...")
def test_msi_leaves_the_agent_directories_to_the_account_step():
    wxs = _xml_without_comments(PRODUCT_WXS)
    assert "<CreateFolder" not in wxs
    assert "util:PermissionEx" not in wxs
    for component in ("ConfigDirComponent", "LogDirComponent"):
        body = re.search(r'<Component Id="%s">(.*?)</Component>' % component, wxs, re.S)
        assert body, f"no component {component}"
        assert "<RemoveFolder " in body.group(1)
    assert 'Write-Host ("Created {0} for' in _read(CREATE_ACCOUNT)


# Value: protects=a reinstall after the account was deleted, and the inherit-only test of an existing WMI grant; fails_when=the WMI namespace ACL is read through GetSecurityDescriptor again (it fails with "unexpected error" once an ACE names a deleted account, failing the install with 1603, found on a DC) or AceFlags is combined with -band without an [int] cast first (Windows PowerShell 5.1 raises "Specified cast is not valid" on the byte enum, parenthesized or not); why_new=both only fail on Windows, after the build; seam=none; no_claim=that GetSD/SetSD are called correctly
@pytest.mark.parametrize("path", [DELEGATE_WMI, UNINSTALL])
def test_wmi_namespace_acl_is_read_in_binary(path):
    code = _code(path)
    assert not re.search(r"[GS]etSecurityDescriptor\b", code)
    assert not re.search(
        r"(?<!\[int\])\$[\w.]*AceFlags\)?\s*-band|-band\s*\$?inherited",
        code,
        re.IGNORECASE,
    )


# Value: protects=account creation and the uninstall's delete-or-keep decision on a DC; fails_when=a Description tag outgrows the 48-character SAM comment limit (creation fails) or the uninstall spells DC_MANAGED_PREFIX differently (it then keeps, or worse deletes, the wrong account); why_new=windows.yml checks the prefix only on a Windows runner; seam=none; no_claim=that the tags drive the right plan, which Get-AccountPlan's cases cover
def test_description_tags_fit_and_agree():
    prefix = _constant(CREATE_ACCOUNT, "DC_MANAGED_PREFIX")
    for tag in (
        _constant(CREATE_ACCOUNT, "MSI_MANAGED_DESCRIPTION"),
        _constant(CREATE_ACCOUNT, "DC_OPERATOR_DESCRIPTION"),
        prefix + "X" * 15,  # a NetBIOS computer name is at most 15 characters
    ):
        assert len(tag) <= 48, tag
    assert _constant(UNINSTALL, "DC_MANAGED_PREFIX") == prefix
    assert _constant(UNINSTALL, "MSI_MANAGED_DESCRIPTION") == _constant(
        CREATE_ACCOUNT, "MSI_MANAGED_DESCRIPTION"
    )


# Value: protects=the domain-controller E2E harness; fails_when=the autounattend template gains a field run-vm.sh does not fill (Setup then stops on a literal @FIELD@) or the runner copies a stage script or bootstrap script that no longer exists; why_new=a broken harness only shows after an hour-long VM run; seam=none; no_claim=that Windows Setup accepts the answer file
def test_dc_harness_fills_every_template_field_and_ships_its_scripts():
    fields = set(re.findall(r"@([A-Z_]+)@", _read(DC_UNATTEND)))
    runner = _read(DC_RUNNER)
    filled = set(re.findall(r'-e "s/@([A-Z_]+)@/', runner))
    assert fields and fields == filled
    copied = set(re.findall(r'"\$here/([A-Za-z0-9_.]+\.ps1)"', runner))
    copied |= set(re.findall(r'"\$repo/([A-Za-z0-9_.]+\.ps1)"', runner))
    assert {Path(p).name for p in DC_STAGE_SCRIPTS} <= copied
    assert {SETUP, UPDATE, UNINSTALL} <= copied
    for name in copied:
        candidates = [REPO_ROOT / name, REPO_ROOT / "ci/windows-dc" / name]
        assert any(c.is_file() for c in candidates), name


def test_dc_stage2_waits_for_a_located_controller_not_for_its_own_restart():
    """Restarting DFSR saves its 5-minute retry. It must not stand in for the
    wait: only Get-ADDomain without -Server, which needs SYSVOL shared and
    Netlogon advertising, ends the loop, and the deadline still fails."""
    stage2 = _read("ci/windows-dc/stage2.ps1")
    wait = stage2.split("stage2: waiting for Active Directory")[1]
    wait = wait.split("(Get-CimInstance Win32_ComputerSystem).DomainRole")[0]
    assert re.findall(r"\n\s*(\S[^\n]*)\n\s*break\n", wait) == [
        "Get-ADDomain | Out-Null"
    ]
    assert wait.count("$dfsr.Start()") == 1
    # Three stops and three starts at most, never of a DFSR that stopped by
    # itself, and no wait without a limit inside the loop.
    assert '"Running" -and $stops -lt 3' in wait
    assert '"Stopped" -and $stops -gt 0 -and $starts -lt 3' in wait
    assert "Restart-Service" not in wait and "WaitForStatus" not in wait
    deadline = 'throw "Active Directory did not come up: $_"'
    assert wait.index(deadline) < wait.index("$dfsr.Start()")
    assert "$began.AddMinutes(25)" in wait
    assert 'Check ([bool](Get-SmbShare -Name "SYSVOL"' in wait


# Value: protects=what the DC job downloads, and when it runs; fails_when=an evaluation ISO or the v1.22.0 MSI loses its pinned SHA-256, the job runs on a push that changed no installer file or on a tag (where a release would then depend on Microsoft's ISOs), or it stops running on a push that changed one; why_new=nothing else reads these pins or the trigger; seam=none; no_claim=that Microsoft still serves the same ISO, or that the path list names every file the DC scenarios exercise
def test_dc_job_pins_its_downloads_and_runs_when_the_installer_changes():
    workflow = _read(WINDOWS_WORKFLOW)
    start = workflow.index("  smoke-msi-domain-controller:")
    job = workflow[start:]
    assert "needs: [build-msi, installer-changed]" in job
    assert len(re.findall(r"iso_sha256: [0-9a-f]{64}\n", job)) == 2
    assert re.search(r"OLD_MSI_SHA256: [0-9a-f]{64}\n", job)
    assert "sha256sum -c -" in job
    # The script's own tests run here only: the Windows test job skips them.
    assert "-v tests/test_windows_dc_download.py\n" in job
    # The ISO's digest is the last word of the script that downloads it.
    assert '"$ISO_SHA256" /mnt/fn/server.iso' in job
    download = _read("ci/windows-dc/download-iso.sh")
    assert download.rstrip().endswith('echo "$sha256  $out" | sha256sum -c -')
    assert "\nset -euo pipefail\n" in download

    gate_start = workflow.index("  installer-changed:")
    gate = workflow[gate_start:start]
    paths = re.search(r"grep -E '\^\((.*)\)'", gate)
    assert paths, "installer-changed lost its path list"
    for watched in (
        "windows/installer/",
        "ci/windows-dc/",
        "ci/windows-agent-running\\.ps1$",
        "fivenines_(setup|update|updater|uninstall)\\.ps1$",
        "\\.github/workflows/windows\\.yml$",
    ):
        assert watched in paths.group(1), watched
    assert "grep -v '\\.md$'" in gate


# Value: protects=every release's MSI; fails_when=the release job stops waiting for windows.yml's member-server E2E, windows.yml triggers on tags again (a second, unwaited run), or one of its artifacts matches the release's fivenines-agent-* download pattern (the E2E's MSI published as a release asset, or an upload clash with any build-release.yml artifact in the same run); why_new=before this a release published whatever windows.yml said, and nothing reads the cross-workflow wiring; seam=none; no_claim=that the E2E itself is sufficient, which the E2E steps decide
def test_release_waits_for_the_windows_e2e():
    release = _read(RELEASE_WORKFLOW)
    call_start = release.index("  windows-e2e:")
    call = release[call_start:].split("\n  release:\n", 1)[0]
    assert "uses: ./.github/workflows/windows.yml" in call
    for publisher in ("release", "pre-release"):
        assert "windows-e2e" in _job_needs(_job(release, publisher)), publisher

    workflow = _read(WINDOWS_WORKFLOW)
    on_start = workflow.index("\non:\n")
    triggers = workflow[on_start:].split("\nconcurrency:", 1)[0]
    assert "workflow_call:" in triggers
    assert "tags:" not in triggers
    assert "group: ${{ github.workflow }}" not in workflow
    for name in re.findall(r"^\s+name: (\S+)$", workflow, re.MULTILINE):
        assert not name.startswith("fivenines-agent-"), name
    # Called on a tag, windows.yml's jobs run in build-release.yml's run, where
    # a second upload of one name fails and every download sees both
    # workflows' artifacts: no windows.yml upload may share a name with an
    # artifact build-release.yml uploads or downloads.
    uploads = _artifact_names(workflow, "upload")
    assert {"windows-ci-agent", "windows-ci-msi"} <= set(uploads), uploads
    theirs = _artifact_names(release, "upload") + _artifact_names(release, "download")
    assert {"fivenines-agent-windows-amd64", "fivenines-agent-*"} <= set(theirs), theirs
    for name in uploads:
        for other in theirs:
            assert not _may_name_one_artifact(name, other), (name, other)


def _artifact_names(workflow, action):
    """The name or pattern of every actions/<action>-artifact step, each
    ${{ }} expression read as *, and * for a step naming none (a download
    of every artifact)."""
    names = []
    lines = workflow.splitlines()
    for i, line in enumerate(lines):
        match = re.match(r"( +)(- +)?uses: actions/%s-artifact@" % action, line)
        if not match:
            continue
        indent = len(match.group(1)) + len(match.group(2) or "")
        next_line = i + 1
        found = []
        for following in lines[next_line:]:
            if following.strip() and len(following) - len(following.lstrip()) < indent:
                break
            key = re.match(r" {%d,}(?:name|pattern): (.+)$" % (indent + 1), following)
            if key:
                found.append(re.sub(r"\$\{\{[^}]*\}\}", "*", key.group(1).strip()))
        assert len(found) <= 1, found
        names.extend(found or ["*"])
    return names


def _may_name_one_artifact(first, second):
    """Whether two artifact names or patterns (* any text) can name the same
    artifact; two that differ before either's first * cannot."""
    first, second = first.lower(), second.lower()
    if "*" not in first and "*" not in second:
        return first == second
    if "*" not in first:
        return fnmatch.fnmatchcase(first, second)
    if "*" not in second:
        return fnmatch.fnmatchcase(second, first)
    a, b = first.split("*", 1)[0], second.split("*", 1)[0]
    return a.startswith(b) or b.startswith(a)


def _whole():
    """windows.yml's rule for a run that does everything, on its own lines."""
    rule = re.findall(
        r"(?m)^    if: &whole >-\n((?: {6}.*\n)+)", _read(WINDOWS_WORKFLOW)
    )
    assert len(rule) == 1
    return rule[0]


def _job(workflow, name):
    """Job `name` of a workflow, up to the next job's key, an `if:` that names
    the anchored rule read as GitHub reads it: with the rule in its place."""
    lines = workflow.splitlines(keepends=True)
    start = lines.index("  %s:\n" % name)
    end = next(
        (i for i in range(start + 1, len(lines)) if re.match(r"  [\w-]+:\n", lines[i])),
        len(lines),
    )
    job = "".join(lines[start:end]).replace("    if: &whole >-\n", "    if: >-\n")
    if "\n    if: *whole\n" in job:
        job = job.replace("    if: *whole\n", "    if: >-\n" + _whole())
    return job


def _job_needs(job):
    match = re.search(r"(?m)^    needs: (.*)$", job)
    if not match:
        return []
    value = match.group(1).strip()
    if value.startswith("["):
        return [name.strip() for name in value[1:-1].split(",")]
    return [value]


def _job_condition(job):
    """A job's if:, its folding and its ${{ }} wrapper undone; without one,
    GitHub's default."""
    match = re.search(r"(?m)^    if: (.*)$", job)
    if not match:
        return "success()"
    value = match.group(1).strip()
    if value in (">", ">-", "|"):
        folded = []
        end = match.end()
        for line in job[end:].splitlines()[1:]:
            if not line.startswith("      "):
                break
            folded.append(line.strip())
        value = " ".join(folded)
    if value.startswith("${{") and value.endswith("}}"):
        value = value[3:-2]
    return value.strip()


def _truthy(value):
    return value not in (None, False, 0, "")


_EXPRESSION_TOKEN = re.compile(
    r"\s*(?:(?P<op>\|\||&&|==|!=|!|\(|\)|,)|'(?P<str>[^']*)'|(?P<name>[A-Za-z_][\w.-]*))"
)


def _expression(text):
    """A GitHub Actions expression as a function of its contexts, for the
    subset these workflows use: ! (binding tightest), == and != (strings
    compared ignoring case), && and || (returning an operand), parentheses,
    strings, true/false/null, calls, and dotted names, each of which the
    contexts must name (KeyError otherwise)."""
    tokens = []
    pos = 0
    text = text.strip()
    while pos < len(text):
        match = _EXPRESSION_TOKEN.match(text, pos)
        assert match and match.end() > pos, f"cannot read {text[pos:]!r}"
        pos = match.end()
        tokens.append((match.lastgroup, match.group(match.lastgroup)))
    at = [0]

    def peek():
        return tokens[at[0]] if at[0] < len(tokens) else (None, None)

    def take(op=None):
        token = peek()
        assert op is None or token == ("op", op), (op, token)
        at[0] += 1
        return token

    def primary():
        kind, value = take()
        if (kind, value) == ("op", "("):
            inner = disjunction()
            take(")")
            return inner
        if kind == "str":
            return lambda ctx: value
        assert kind == "name", (kind, value)
        if peek() == ("op", "("):
            take("(")
            args = []
            while peek() != ("op", ")"):
                args.append(disjunction())
                if peek() == ("op", ","):
                    take(",")
            take(")")
            return lambda ctx: ctx[value + "()"](*(arg(ctx) for arg in args))
        if value in ("true", "false", "null"):
            literal = {"true": True, "false": False, "null": None}[value]
            return lambda ctx: literal
        return lambda ctx: ctx[value]

    def unary():
        if peek() == ("op", "!"):
            take("!")
            operand = unary()
            return lambda ctx: not _truthy(operand(ctx))
        return primary()

    def comparison():
        left = unary()
        if peek() not in (("op", "=="), ("op", "!=")):
            return left
        equal = take()[1] == "=="
        right = unary()

        def compare(ctx):
            a, b = left(ctx), right(ctx)
            if isinstance(a, str) and isinstance(b, str):
                a, b = a.lower(), b.lower()
            return (a == b) == equal

        return compare

    def chain(operand, op, stop_when):
        parts = [operand()]
        while peek() == ("op", op):
            take(op)
            parts.append(operand())

        def run(ctx):
            value = None
            for part in parts:
                value = part(ctx)
                if stop_when(value):
                    break
            return value

        return run

    def conjunction():
        return chain(comparison, "&&", lambda value: not _truthy(value))

    def disjunction():
        return chain(conjunction, "||", _truthy)

    expression = disjunction()
    assert at[0] == len(tokens), f"unread: {tokens[at[0]:]}"
    return expression


def _job_starts(job, contexts, needs, cancelled=False):
    """Whether GitHub starts a job: an if: with no status function is read
    as success() && (if:), and success() is false once a job it needs did
    not succeed, a skipped one included."""
    condition = _job_condition(job)
    needed = {name: needs[name] for name in _job_needs(job)}
    succeeded = not cancelled and all(n["result"] == "success" for n in needed.values())
    ctx = dict(contexts)
    ctx.update(
        {
            "success()": lambda: succeeded,
            "failure()": lambda: any(n["result"] == "failure" for n in needed.values()),
            "cancelled()": lambda: cancelled,
            "always()": lambda: True,
            "startsWith()": lambda text, prefix: str(text or "")
            .lower()
            .startswith(str(prefix).lower()),
        }
    )
    for name, need in needed.items():
        ctx["needs.%s.result" % name] = need["result"]
        for key, value in need["outputs"].items():
            ctx["needs.%s.outputs.%s" % (name, key)] = value
    explicit = re.search(r"\b(?:success|failure|always|cancelled)\(", condition)
    return bool(explicit or succeeded) and _truthy(_expression(condition)(ctx))


DISPATCH = "workflow_dispatch"


def _contexts(event, ref, draft=None, asked=None):
    return {
        "github.event_name": event,
        "github.ref": ref,
        "github.event.pull_request.draft": draft,
        "inputs.domain_controller": asked,
    }


def _jobs(workflow):
    return re.findall(r"(?m)^  ([\w-]+):$", workflow.split("\njobs:\n")[1])


FINAL = "windows-checks"
DC = "smoke-msi-domain-controller"
PULL = "refs/pull/7/merge"


# Value: protects=what each kind of run does: everything on a push, a request, a release and a pull request that is ready, the tests alone on a draft, and the DC job on its gate's yes; fails_when=a job loses the rule or gains one, a status function starts a job behind a failed or skipped one, the DC job starts without the gate's yes or in a cancelled run, or a job is left out of the final one's needs (a new job included); why_new=no run on a pull request existed, and nothing walked the jobs; seam=none; no_claim=GitHub's whole expression language, only the operators these conditions use
@pytest.mark.parametrize(
    "event, ref, draft, answer, broken, left_out",
    [
        ("push", "refs/heads/main", None, "true", None, set()),
        ("push", "refs/heads/main", None, "false", None, {DC}),
        # build-release.yml's call on a tag: the caller's event and ref.
        ("push", "refs/tags/v1.23.0", None, "false", None, {DC}),
        (DISPATCH, "refs/heads/ci-x", None, "true", None, set()),
        ("pull_request", PULL, False, "true", None, set()),
        ("pull_request", PULL, False, "false", None, {DC}),
        ("pull_request", PULL, True, "true", None, "all but the tests"),
        ("pull_request", PULL, False, "true", "build-msi", "all that needs it"),
        ("pull_request", PULL, False, None, "installer-changed", {DC}),
        ("pull_request", PULL, False, "true", "cancelled", {DC}),
    ],
)
def test_what_each_run_does(event, ref, draft, answer, broken, left_out):
    workflow = _read(WINDOWS_WORKFLOW)
    results = {}
    for name in _jobs(workflow):
        job = _job(workflow, name)
        if name == FINAL:
            assert set(_job_needs(job)) == set(_jobs(workflow)) - {FINAL}
        # The gate's yes, then the run is cancelled before the DC job starts.
        starts = _job_starts(
            job,
            _contexts(event, ref, draft),
            results,
            cancelled=broken == "cancelled" and name in (DC, FINAL),
        )
        results[name] = {
            "result": (
                "skipped" if not starts else "failure" if name == broken else "success"
            ),
            "outputs": {
                "domain_controller": (
                    answer if starts and name == "installer-changed" else None
                )
            },
        }
    if left_out == "all but the tests":
        left_out = set(results) - {"test-windows", FINAL}
    elif left_out == "all that needs it":
        left_out = {n for n in results if n.startswith("smoke-msi")}
    skipped = {n for n, job in results.items() if job["result"] == "skipped"}
    assert skipped == left_out


# Value: protects=a check that cannot say yes for a job that did not pass: the final job's own script; fails_when=it takes a failed, cancelled, missing or skipped job for a pass, takes the DC job's skip without its gate's clear no, or says a draft's run was whole; why_new=the job is new, and its answer is what a required check rests on; seam=needs is the JSON GitHub gives; no_claim=the shape of that JSON, seen in the pull request's own runs
@pytest.mark.parametrize(
    "whole, answer, change, passed",
    [
        ("true", "true", {}, True),
        ("true", "false", {DC: "skipped"}, True),
        ("true", "true", {DC: "skipped"}, False),
        ("true", None, {DC: "skipped"}, False),
        ("true", "", {DC: "skipped"}, False),
        ("true", "false", {DC: "failure"}, False),
        ("true", "false", {DC: "cancelled"}, False),
        ("true", "false", {DC: "skipped", "smoke-msi": "skipped"}, False),
        ("true", "false", {DC: "skipped", "installer-changed": "failure"}, False),
        ("true", "true", {"test-windows": "failure"}, False),
        ("true", "true", {"smoke-msi-helper": "cancelled"}, False),
        ("true", "true", {"build-msi": ""}, False),
        ("false", None, "all skipped", True),
        ("false", None, "failure", False),
        ("false", None, "cancelled", False),
        ("false", None, "skipped", False),
        ("", None, "all skipped", False),
        ("true", None, "all skipped", False),
        ("false", None, {}, False),
    ],
)
def test_the_final_check_is_red_unless_every_job_passed(
    tmp_path, whole, answer, change, passed
):
    job = _job(_read(WINDOWS_WORKFLOW), FINAL)
    needs = {n: {"result": "success", "outputs": {}} for n in _job_needs(job)}
    if isinstance(change, str):  # a draft's: the tests alone, and how they ended
        tests = "success" if change == "all skipped" else change
        change = {**dict.fromkeys(needs, "skipped"), "test-windows": tests}
    for name, result in change.items():
        needs[name]["result"] = result
    if answer is not None:
        needs["installer-changed"]["outputs"]["domain_controller"] = answer
    done = subprocess.run(
        [sys.executable, "-c", _step_script(job)],
        capture_output=True,
        text=True,
        env={
            **os.environ,
            "WHOLE": whole,
            "NEEDS": json.dumps(needs),
            "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
        },
    )
    assert (done.returncode == 0) is passed, done.stdout + done.stderr
    if passed:
        said = "draft: tests only\n"
        if whole == "true":
            said = "Every job this run needed passed\n"
        assert done.stdout == said == (tmp_path / "summary").read_text()
    elif whole == "true" and change != {}:
        assert "::error::" in done.stdout
    elif answer is None and change.get("test-windows") not in (None, "success"):
        assert "::error::test-windows" in done.stdout


def test_the_final_check_runs_whatever_failed_and_its_name_tells_the_run():
    """A skipped check counts as passed, and a check stays on its commit: with
    one name a draft's green, or a push run's, would pass for the whole run of
    the pull request."""
    workflow = _read(WINDOWS_WORKFLOW)
    job = _job(workflow, FINAL)
    assert "\n    permissions: {}\n" in job
    assert "          WHOLE: *whole\n" in job
    assert "          NEEDS: ${{ toJSON(needs) }}\n" in job
    name = re.search(r"(?m)^    name: >-\n((?: {6}.*\n)+)", job).group(1)
    # The rule's own text: an anchor cannot be a part of a string.
    rule, name = (
        re.fullmatch(r"\$\{\{ (.*) \}\}", " ".join(text.split())).group(1)
        for text in (_whole(), name)
    )
    assert name == (
        "( %s ) && (github.event_name == 'pull_request' && 'Windows checks' ||"
        " 'Windows checks (no pull request)') || 'Windows checks (tests only)'" % rule
    )
    said = _expression(name)
    for event, draft, whole, suffix in (
        ("push", None, True, " (no pull request)"),
        (DISPATCH, None, True, " (no pull request)"),
        ("pull_request", False, True, ""),
        ("pull_request", True, False, " (tests only)"),
    ):
        contexts = _contexts(event, PULL, draft)
        assert said(contexts) == "Windows checks" + suffix
        # GitHub reads a skipped required check as passed: a whole run never
        # skips it, whatever the others did. A draft's run does once cancelled,
        # by a newer push or by hand: nobody reads a red there.
        for result in ("success", "failure", "cancelled", "skipped"):
            needs = {n: {"result": result, "outputs": {}} for n in _job_needs(job)}
            for cancelled in (False, True):
                starts = _job_starts(job, contexts, needs, cancelled)
                assert starts == (whole or not cancelled), (event, draft, result)


# Value: protects=what starts windows.yml, and a run by hand that names a version to take plays the published updater; fails_when=a trigger or an input is added or lost, or the version is not handed to the trial, which then plays this build; why_new=nothing read how the trial gets its arguments; seam=none; no_claim=what the trial does with them (ci/windows-over-published.ps1)
def test_which_events_start_the_workflow():
    workflow = _read(WINDOWS_WORKFLOW)
    triggers = workflow.split("\non:\n")[1].split("\n# A literal group")[0]
    triggers = "".join(re.findall(r"(?m)^ *[^ #\n].*\n?", triggers + "\n"))
    assert triggers.startswith(
        "  push:\n    branches:\n      - main\n"
        "  pull_request:\n"
        "    types: [opened, synchronize, reopened, ready_for_review]\n"
        "  workflow_call:\n  workflow_dispatch:\n"
        "    inputs:\n      domain_controller:\n        description: "
    )
    # By hand only: the domain controllers, and which published release a job
    # starts from and takes. Left empty, a run is the one a push starts.
    inputs = triggers.split("    inputs:\n")[1]
    assert re.findall(r"(?m)^      (\w+):$", inputs) == [
        "domain_controller",
        "published",
        "take",
    ]
    assert re.findall(r"(?m)^        default: (.*)$", inputs) == ["false", '""']
    options = re.findall(r'(?m)^        options: \["([\d.]+)", "([\d.]+)"\]$', inputs)
    assert options == [("1.25.2", "1.25.1")]
    job = _job(workflow, "smoke-msi-over-published")
    assert "PUBLISHED: ${{ inputs.published || '1.25.2' }}\n" in job
    for version in options[0]:
        assert re.search(rf'(?m)^            "{version}" = "[0-9A-F]{{64}}"$', job)
    step = job.split("- name: Install this build over the published release\n")[1]
    step = step.split("\n      - name: ")[0]
    assert "        env:\n          TAKE: ${{ inputs.take }}\n        run: |\n" in step
    assert _step_script(step).splitlines() == [
        '$next = if ($env:TAKE) { "-Take", $env:TAKE }'
        ' else { "-Packages", "updater-e2e" }',
        "powershell.exe -NoProfile -ExecutionPolicy Bypass"
        " -File ci\\windows-over-published.ps1 -Published published\\agent.msi"
        " @next -Logs over-published-logs",
        "exit $LASTEXITCODE",
    ]
    # A stranger's pull request runs these jobs: nothing to take, nothing that
    # a run with more rights would trust.
    code = re.sub(r"(?m)^\s*#.*$", "", workflow)
    assert re.findall(r"permissions:.*(?:\n  \s*\S.*)?", code) == [
        "permissions:\n  contents: read",
        "permissions: {}\n    steps:",
    ]
    for word in ("pull_request_target", "secrets.", "github.token", "actions/cache"):
        assert word not in code, word
    # No checkout names a commit: a pull request's run tests its merge.
    assert not re.search(r"(?m)^\s+ref:", code)


# Value: protects=a draft made ready keeps its short run's green check, a newer push still cancels the run before it, a run by hand and a push's run leave each other alone, and a tag's run is never cancelled; fails_when=a draft and the same pull request made ready share a group, a run by hand shares the one of a push, two pushes to one of them do not, a push or a tag changes group, or a tag's run can be cancelled; why_new=nothing read the concurrency group; seam=none; no_claim=GitHub's own queueing
@pytest.mark.parametrize(
    "event, ref, draft, group, cancels",
    [
        ("pull_request", PULL, True, PULL + "-draft", True),
        ("pull_request", PULL, False, PULL, True),
        ("push", "refs/heads/main", None, "refs/heads/main", True),
        (DISPATCH, "refs/heads/ci-x", None, "by-hand-refs/heads/ci-x", True),
        ("push", "refs/heads/feature/x", None, "refs/heads/feature/x", True),
        ("push", "refs/tags/v1.23.0", None, "refs/tags/v1.23.0", False),
    ],
)
def test_which_run_a_newer_one_cancels(event, ref, draft, group, cancels):
    assert _concurrency(event, ref, draft) == ("windows-build-" + group, cancels)


def _concurrency(event, ref, draft=None):
    """The group of such a run, and whether a newer one of it cancels it."""
    block = _read(WINDOWS_WORKFLOW).split("\nconcurrency:\n")[1].split("\n\n")[0]
    lines = dict(line.strip().split(": ", 1) for line in block.splitlines())
    assert set(lines) == {"group", "cancel-in-progress"}
    contexts = _contexts(event, ref, draft)
    contexts["startsWith()"] = lambda text, prefix: text.startswith(prefix)

    def value(text):
        return _expression(text)(contexts)

    named = re.sub(r"\$\{\{ (.*?) \}\}", lambda m: value(m[1]), lines["group"])
    return named, value(lines["cancel-in-progress"][4:-3])


# Value: protects=a run by hand never cancels the run of another branch's push, which a pre-release waits for; fails_when=the word of a run by hand comes after the branch's name, where a branch's own name can end with it; why_new=the rows above look at one run at a time; seam=none; no_claim=GitHub's own queueing
def test_a_run_by_hand_and_another_branch_s_push_have_two_groups():
    by_hand = _concurrency(DISPATCH, "refs/heads/feature/x")
    pushed = _concurrency("push", "refs/heads/feature/x-by-hand")
    assert by_hand[0] != pushed[0]


def test_no_job_hides_a_failure_nor_waits_for_nothing():
    workflow = _read(WINDOWS_WORKFLOW)
    assert "continue-on-error" not in workflow
    # The one step whose failure is the last check's: never skipped.
    assert "\n        if:" not in _job(workflow, FINAL)
    for name in ("test-windows", "build-windows-binary", "installer-changed"):
        assert _job_needs(_job(workflow, name)) == [], name
    # No other check runs the bootstraps' whole MSI check.
    signed = "- name: Verify the bootstraps' MSI check against a signed release\n"
    assert _job(workflow, "smoke-msi-upgrade").count(signed) == 1


def _step(job, step_id):
    for block in re.split(r"(?m)^      - ", job)[1:]:
        if re.search(r"(?m)^        id: %s$" % re.escape(step_id), block):
            return block
    raise AssertionError(f"no step with id {step_id}")


def _step_script(step):
    """A step's run: | block, as the runner writes it to its script file."""
    match = re.search(r"(?m)^        run: \|\n", step)
    assert match, "the step has no run block"
    lines = []
    for line in step.split(match.group(0), 1)[1].splitlines():
        if line.strip() and not line.startswith(" " * 10):
            break
        lines.append(line[10:])
    return "\n".join(lines).rstrip() + "\n"


# Value: protects=a release and a pre-release published only after the Windows trials, the one over a published release included, and no second run of them for one push; fails_when=one of the two starts where windows.yml is not called, the call leaves the trial out, windows.yml also starts by itself on such a push, or a run that publishes nothing calls it; why_new=the pre-release waits for them too; seam=the evaluator above, for GitHub's; no_claim=GitHub's own evaluation
@pytest.mark.parametrize(
    "event, ref, publisher",
    [
        ("push", "refs/tags/v1.27.0", "release"),
        ("push", "refs/heads/release/1.27", "pre-release"),
        ("push", "refs/heads/feature/x", "pre-release"),
        ("push", "refs/heads/main", None),
        (DISPATCH, "refs/heads/feature/x", None),
        ("pull_request", PULL, None),
        ("schedule", "refs/heads/main", None),
    ],
)
def test_what_publishes_waits_for_the_windows_trials(event, ref, publisher):
    release = _read(RELEASE_WORKFLOW)
    contexts = _contexts(event, ref, draft=False)
    called = _job_starts(_job(release, "windows-e2e"), contexts, {})
    assert called is (publisher is not None)
    for name in ("release", "pre-release"):
        job = _job(release, name)
        for result in ("success", "failure", "cancelled", "skipped"):
            needs = {n: {"result": "success", "outputs": {}} for n in _job_needs(job)}
            needs["windows-e2e"]["result"] = result
            starts = _job_starts(job, contexts, needs)
            assert starts is (name == publisher and result == "success"), result
    windows = _read(WINDOWS_WORKFLOW)
    if called:
        pushed = windows.split("\n  push:\n")[1].split("\n  # A pull request")[0]
        assert pushed == "    branches:\n      - main"
        trial = _job(windows, "smoke-msi-over-published")
        assert _job_condition(trial) == "success()"
        assert _job_needs(trial) == ["build-msi"]
        # The call says nothing of the inputs: the trial of this build.
        assert "\n    with:" not in _job(release, "windows-e2e")


# The DC job's path filter, file by file: what a push changing it decides.
DC_WATCHED = (
    "windows/installer/Product.wxs",
    "windows/winsw/fivenines-agent.xml",
    "ci/windows-dc/run-vm.sh",
    AGENT_RUNNING,
    SETUP,
    UPDATE,
    UNINSTALL,
    WINDOWS_WORKFLOW,
)
DC_NOT_WATCHED = (
    "windows/installer/README.md",
    "ci/windows-dc/README.md",
    "fivenines_agent/agent.py",
    RELEASE_WORKFLOW,
    "docs/windows/installer/notes.ps1",
)


# Value: protects=a release published only after the Windows E2E succeeded on the tagged commit; fails_when=the release job's if: gains always() or !cancelled(), or windows-e2e leaves its needs; why_new=the existing test checks needs membership only, and an explicit status function overrides it; seam=none; no_claim=GitHub's own evaluation (the test's evaluator stands in for it)
@pytest.mark.parametrize(
    "e2e, publishes",
    [("success", True), ("failure", False), ("cancelled", False), ("skipped", False)],
)
def test_release_publishes_only_after_the_windows_e2e(e2e, publishes):
    release = _job(_read(RELEASE_WORKFLOW), "release")
    needs = {name: {"result": "success", "outputs": {}} for name in _job_needs(release)}
    assert "windows-e2e" in needs
    needs["windows-e2e"]["result"] = e2e
    contexts = {"github.event_name": "push", "github.ref": "refs/tags/v1.23.0"}
    assert (
        _job_starts(release, contexts, needs, cancelled=e2e == "cancelled") == publishes
    )


# Value: protects=which pushes run the hour-long DC job: the gate's own bash step, run on real git history as a push would; fails_when=the base is not cumulative (a run a newer push cancelled is never made up), main is not compared with its latest v* tag, or the path, Markdown or rename filter misreads a file; why_new=the existing test matches the step's text and never runs it; seam=none; no_claim=GitHub's runner git or its checkout's tags; skipped on Windows (no known bash there)
@pytest.mark.skipif(
    sys.platform == "win32" or not (shutil.which("git") and shutil.which("bash")),
    reason="runs the step's bash script against git",
)
def test_installer_changed_compares_cumulatively(tmp_path):
    gate = _job(_read(WINDOWS_WORKFLOW), "installer-changed")
    output = re.search(
        r"(?m)^      domain_controller: "
        r"\$\{\{ steps\.([\w-]+)\.outputs\.domain_controller \}\}$",
        gate,
    )
    assert output, "installer-changed does not publish its step's answer"
    step = _step(gate, output.group(1))
    script_file = tmp_path / "step.sh"
    script = _step_script(step)
    assert "${{" not in script  # what runs here is what the runner runs
    assert "          ASKED: ${{ inputs.domain_controller }}\n" in step
    script_file.write_text(script)

    repo = tmp_path / "repo"
    repo.mkdir()
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(tmp_path),
        "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_AUTHOR_NAME": "ci",
        "GIT_AUTHOR_EMAIL": "ci@example.invalid",
        "GIT_COMMITTER_NAME": "ci",
        "GIT_COMMITTER_EMAIL": "ci@example.invalid",
    }

    def git(*args):
        return subprocess.run(
            ["git", *args],
            cwd=repo,
            env=env,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()

    def commit(*paths, delete=(), move=None):
        for path in paths:
            (repo / path).parent.mkdir(parents=True, exist_ok=True)
            with open(repo / path, "a") as f:
                f.write("x\n")
        for path in delete:
            (repo / path).unlink()
        if move:
            (repo / move[1]).parent.mkdir(parents=True, exist_ok=True)
            git("mv", *move)
        git("add", "-A")
        git("commit", "-q", "-m", "change")
        return git("rev-parse", "HEAD")

    github_output = tmp_path / "github_output"

    def decide(event, ref, asked=""):
        github_output.write_text("")
        return subprocess.run(
            ["bash", "-e", str(script_file)],
            cwd=repo,
            env=dict(
                env,
                GITHUB_EVENT_NAME=event,
                GITHUB_REF=ref,
                GITHUB_OUTPUT=str(github_output),
                ASKED=asked,
            ),
            capture_output=True,
            text=True,
        )

    def answer(event, ref, asked=""):
        """The step's answer, and what it printed."""
        run = decide(event, ref, asked)
        assert run.returncode == 0, run.stderr
        answers = re.findall(r"(?m)^(\w+)=(.*)$", github_output.read_text())
        assert [name for name, _ in answers] == ["domain_controller"], answers
        return answers[0][1], run.stdout

    def push(ref, event="push"):
        """The step's answer and the base it compared HEAD with."""
        said, printed = answer(event, ref)
        compared = re.search(r"(?m)^Comparing (\w+) with (\w+)$", printed)
        assert compared and compared.group(2) == git("rev-parse", "HEAD"), printed
        return said, compared.group(1)

    branch = "refs/heads/fix/x"
    git("init", "-q")
    root = commit(*DC_WATCHED, *DC_NOT_WATCHED, "windows/installer/Old.ps1")
    git("update-ref", "refs/remotes/origin/main", root)

    # A branch is compared with where it left main, file by file.
    for path, changed in [(p, "true") for p in DC_WATCHED] + [
        (p, "false") for p in DC_NOT_WATCHED
    ]:
        git("checkout", "-q", "-B", "topic", root)
        commit(path)
        assert push(branch) == (changed, root), path
    # Cumulatively: the push that replaced an installer push (whose run it
    # cancelled) still runs the job, and so does every later one.
    git("checkout", "-q", "-B", "topic", root)
    commit("windows/installer/Product.wxs")
    commit("fivenines_agent/agent.py")
    assert push(branch) == ("true", root)
    commit("README.md")
    assert push(branch) == ("true", root)
    # Markdown under a watched directory is not tested; a deletion and a file
    # moved out of a watched directory are.
    git("checkout", "-q", "-B", "topic", root)
    commit("windows/installer/README.md")
    assert push(branch) == ("false", root)
    commit(move=("windows/installer/Old.ps1", "attic/Old.ps1"))
    assert push(branch) == ("true", root)
    git("checkout", "-q", "-B", "topic", root)
    commit(delete=["windows/installer/Old.ps1"])
    assert push(branch) == ("true", root)
    # Where it left main moves with main: an installer change main made
    # since is not this branch's.
    git("checkout", "-q", "-B", "main", root)
    main = commit("windows/installer/Product.wxs")
    git("update-ref", "refs/remotes/origin/main", main)
    git("checkout", "-q", "-B", "topic", main)
    commit("fivenines_agent/agent.py")
    assert push(branch) == ("false", main)
    git("checkout", "-q", "-B", "topic", root)
    commit("fivenines_agent/agent.py")
    assert push(branch) == ("false", root)
    # A branch at main's tip is its own base: compared with the commit before.
    git("checkout", "-q", "-B", "topic", main)
    assert push(branch) == ("true", root)

    # A pull request that goes into a release branch: compared with that
    # branch, whose own installer change it takes back here, which leaves
    # nothing against main.
    git("checkout", "-q", "-B", "release/1", root)
    release = commit("windows/winsw/fivenines-agent.xml")
    git("checkout", "-q", "-B", "topic", release)
    git("revert", "--no-edit", release)
    git("checkout", "-q", "release/1")
    git("merge", "-q", "--no-ff", "-m", "merge", "topic")
    assert push(PULL, "pull_request") == ("true", release)
    # A pull request's HEAD is its merge into main: what it changes, whatever
    # main changed since it left, and also once main moved on again.
    for path, changed in (
        ("fivenines_agent/agent.py", "false"),
        ("windows/installer/Package.wxs", "true"),
    ):
        git("checkout", "-q", "-B", "topic", root)
        commit(path)
        git("checkout", "-q", "-B", "merge", main)
        git("merge", "-q", "--no-ff", "-m", "merge", "topic")
        assert push(PULL, "pull_request") == (changed, main), path
        git("checkout", "-q", "-B", "later", main)
        git("update-ref", "refs/remotes/origin/main", commit("windows/winsw/x.xml"))
        git("checkout", "-q", "merge")
        assert push(PULL, "pull_request") == (changed, main), path
        git("update-ref", "refs/remotes/origin/main", main)
    # On request whatever changed, and never on a release's call, which asks
    # for nothing whether the release was pushed or started by hand.
    for event, ref, asked, said in (
        (DISPATCH, branch, "true", "true"),
        (DISPATCH, branch, "false", "false"),
        (DISPATCH, "refs/tags/v9.9.9", "", "false"),
        ("push", "refs/tags/v9.9.9", "", "false"),
    ):
        assert answer(event, ref, asked)[0] == said, (event, ref, asked)
    # A comparison that fails stops the step: it is no "no", on which the final
    # check would accept that the DC job did not run.
    fake = tmp_path / "bin" / "git"
    fake.parent.mkdir()
    fake.write_text(
        '#!/bin/sh\n[ "$1" != diff ] || exit 128\nexec "%s" "$@"\n'
        % shutil.which("git", path=env["PATH"])
    )
    fake.chmod(0o755)
    path, env["PATH"] = env["PATH"], f"{fake.parent}{os.pathsep}{env['PATH']}"
    assert decide("push", branch).returncode == 128
    assert github_output.read_text() == ""
    env["PATH"] = path

    # main is compared with its latest v* tag: every push until the next
    # release runs the job for an installer change since the last one.
    git("checkout", "-q", "main")
    git("tag", "v1.0.0", root)
    git("tag", "nightly", main)  # not a release tag
    assert push("refs/heads/main") == ("true", root)
    after = commit("fivenines_agent/agent.py")
    assert push("refs/heads/main") == ("true", root)
    git("tag", "v1.1.0", after)
    commit("fivenines_agent/agent.py")
    assert push("refs/heads/main") == ("false", after)
    # A main commit that is the tag itself: compared with the commit before.
    git("checkout", "-q", "main")
    git("reset", "-q", "--hard", after)
    assert push("refs/heads/main") == ("false", main)


# Value: protects=the DC VM's install finishing on a runner slow to fsync, and its logs read from a complete disk; fails_when=cache=unsafe leaves the system disk, QEMU is stopped by a signal it cannot handle, or the disk is read before QEMU exits; why_new=a slow runner fails the DC job only sometimes, an hour in, and logs lost to a SIGKILL show only on a timeout; seam=none; no_claim=that QEMU writes its cache out on SIGTERM (run-vm.sh's comment says it does), or that cache=unsafe is enough on every runner
def test_dc_vm_disk_ignores_flushes_and_is_complete_once_read():
    code = _code(DC_RUNNER)
    system = re.search(r'(?m)-drive file="\$work/disk\.qcow2",(\S+) \\$', code)
    assert system, "run-vm.sh lost the VM's system disk"
    assert "cache=unsafe" in system.group(1).split(",")
    # Its unsafe cache is complete on disk only once QEMU has exited, by
    # itself or on SIGTERM: a SIGKILL would leave the qcow2 the logs are read
    # from without what QEMU still held.
    kills = [k.strip() for k in re.findall(r'\bkill((?: +-\S+)*) +"\$qemu"', code)]
    assert "" in kills, "the timeout no longer stops the VM"
    assert set(kills) <= {"", "-0", "-TERM", "-15", "-s TERM"}, kills
    assert code.index('wait "$qemu"') < code.index("qemu-nbd --connect")


# Value: protects=the agent directories' ACLs and TOKEN, written as SYSTEM in directories the service account can change; fails_when=an icacls call comes back (it resolves the path again, and /T walks what the account planted), one of the two directories stops going through Grant-AgentDirectory, a security write goes back to an API that propagates inheritable ACEs to existing children (SetSecurityInfo, SetNamedSecurityInfo, ObjectSecurity.Persist, Set-Acl: a hard link shares its target's security descriptor), TOKEN is written by name again (WriteAllText, Set-Acl -Path), the TOKEN write moves before the directories are secured or before the service's account is read back, the log directory's link carve-out reaches the config directory, or -PlanOnly stops refusing before its exit; why_new=only the Windows unit step exercises the type, and it cannot see a call site that bypasses it; seam=none; no_claim=that the type behaves, which windows.yml's "Verify the agent directory grant" step and the E2E's planted links run for real
def test_agent_directories_and_token_are_written_through_handles():
    script = _read(CREATE_ACCOUNT)
    code = _code(CREATE_ACCOUNT)
    assert "icacls" not in code.lower()
    for by_name in (
        "SetSecurityInfo",
        "SetNamedSecurityInfo",
        "Persist(",
        "Set-Acl",
        "WriteAllText",
        "Test-Path",
    ):
        assert by_name not in code, f"{CREATE_ACCOUNT} calls {by_name}"
    helper = _function(CREATE_ACCOUNT, "Initialize-AgentDirectoryType")
    assert "SetKernelObjectSecurity" in helper
    assert "FILE_OPEN_REPARSE_POINT" in helper
    assert "info.Links != 1" in helper
    assert "function Grant-AgentDirectory {" in script
    assert (
        "$outcome = Grant-AgentDirectory -Path $d -Sid $sid -Root $programData"
        " -AllowLinked:($d -eq $logsDirectory)" in script
    )
    assert '$configDirectory = Join-Path $programData "fivenines_agent"' in script
    assert '$logsDirectory = Join-Path $programData "fivenines_agent\\logs"' in script
    assert "$agentDirectories = @($configDirectory, $logsDirectory)" in script
    # Only the log directory may be a link left as it is, and only one whose
    # target already carries the grant.
    assert script.count("-AllowLinked") == 1
    assert "TargetHasGrant(path, account)" in helper
    # Securing shares reading only (a writer holding the directory is
    # refused); the checks beside the running service share writing too.
    assert (
        "OpenChain(path, root, READ_CONTROL | WRITE_DAC | WRITE_OWNER,"
        " FILE_SHARE_READ, DirectoryDescriptor(account)" in helper
    )
    assert (
        "OpenChain(path, root, READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE,"
        in helper
    )
    # The files are updated on every run, not only when the directory's own
    # security changed.
    start = helper.index(
        "public static FiveninesDirectoryOutcome Secure(string path,"
        " string root, string sid, bool"
    )
    secure = helper[start:]
    write = secure.index(
        "if (outcome.TookOwnership || outcome.Protected || outcome.Granted"
        " || autoInherit) {"
    )
    assert "!autoInherit) { return outcome; }" not in secure
    # UpdateFiles is called after the conditional write's block closes, not
    # inside it.
    depth, end = 0, None
    for i in range(secure.index("{", write), len(secure)):
        if secure[i] == "{":
            depth += 1
        elif secure[i] == "}":
            depth -= 1
            if depth == 0:
                end = i
                break
    assert end is not None
    assert "UpdateFiles(" not in secure[write:end]
    assert "UpdateFiles(leaf, written.DiscretionaryAcl" in secure[end:]
    # The link carve-out is asked for the log directory alone, at both call
    # sites.
    assert (
        "[FiveninesAgentDirectory]::Refusal($d, $programData, $sidValue,"
        " ($d -eq $logsDirectory))" in script
    )
    assert "JunctionOrSymbolicLink(handle, current)" in helper
    # The TOKEN rename is retried while a reader holds the old file.
    first = helper.index("static void Rename(")
    last = helper.index("static void DeleteOnClose(")
    rename = helper[first:last]
    assert "for (int attempt = 1; attempt < 20" in rename
    assert "Thread.Sleep(500)" in rename
    assert (
        "status == STATUS_SHARING_VIOLATION || status == STATUS_ACCESS_DENIED" in rename
    )
    main = _main(CREATE_ACCOUNT)
    grant = main.index("Grant-AgentDirectory -Path $d")
    token = main.index(
        "Write-AgentToken -Directory $configDirectory -Sid $sid -Root $programData"
        " -Token $Token"
    )
    # TOKEN last: after the directories, the service's account and its
    # read-back.
    assert (
        grant
        < main.index('Set-ServiceAccount -Service "fivenines-agent"')
        < main.index("after it was set, not as")
        < token
    )
    # An install without TOKEN keeps the config directory's, and with none
    # there fails before the account is created or its password rotated,
    # after -PlanOnly's exit (the plan does not depend on it).
    empty = main.index('throw "TOKEN is empty: pass the agent token')
    assert (
        main.index('"FIVENINES_PLAN "')
        < main.index("[FiveninesAgentDirectory]::ReadToken(")
        < empty
    )
    assert empty < main.index("$entry.SetPassword($Password)")
    assert empty < main.index('$computer.Create("user", $bareName)')
    # Kept, it is written again for the service's account like a given one
    # (an account the step created or changed could not read the old file).
    kept = main.rindex("if ($keepToken) {\n    try {")
    assert main.index("after it was set, not as") < kept < token
    assert (
        "Write-AgentToken -Directory $configDirectory -Sid $sid -Root $programData"
        " -Token $keptToken"
    ) in main
    assert "$keptToken -cnotmatch '^[A-Za-z0-9._-]{1,256}\\z'" in main
    # -PlanOnly refuses what the account step would refuse, before its exit.
    assert script.index("[FiveninesAgentDirectory]::Refusal(") < script.index(
        '"FIVENINES_PLAN "'
    )


# Value: protects=the TOKEN fivenines_update.ps1 reads back from the config directory and hands to msiexec; fails_when=the read goes back to a path read (Get-Content, Test-Path, ReadAllText) that follows whatever the service account put at TOKEN or at the directory, or the reader stops refusing a link; why_new=only the Windows unit step runs Read-AgentTokenFile; seam=none; no_claim=that the reader behaves, which windows.yml's unit step checks
def test_update_reads_token_through_handles():
    main = _main(UPDATE)
    assert "Get-Content $tokenPath" not in main
    assert "Test-Path $tokenPath" not in main
    assert "Read-AgentTokenFile -Directory" in main
    reader = _function(UPDATE, "Read-AgentTokenFile")
    assert "FILE_FLAG_OPEN_REPARSE_POINT" in reader
    assert "info.Links != 1" in reader
    assert "$env:TEMP = $WorkDir" in reader


# Value: protects=the upgrade of every account an earlier release created, and what the DC harness expects of the tags; fails_when=MSI_MANAGED_DESCRIPTION is reworded (a member-server upgrade then finds the account v1.22.0 or older created "not MSI-managed" and fails with 1603, and a DC no longer adopts it) or stage2.ps1's $Legacy/$Own/$OtherDc/$Operator drift from the installer's tags (S2/S4/S5 fail an hour into the DC run); why_new=windows.yml's Get-AccountPlan cases read the constants from the script, so they follow a reword, and only the member smoke's literal and the DC run's S2 catch it, on Windows; seam=none; no_claim=that the tags drive the right plan, which the Get-AccountPlan cases cover
def test_tags_match_earlier_releases_and_the_dc_harness():
    legacy = _constant(CREATE_ACCOUNT, "MSI_MANAGED_DESCRIPTION")
    # Written by every release since Windows support (#57), v1.22.0 included.
    assert legacy == "Fivenines monitoring agent service account"
    stage2 = "ci/windows-dc/stage2.ps1"
    assert _constant(stage2, "Legacy") == legacy
    prefix = _constant(CREATE_ACCOUNT, "DC_MANAGED_PREFIX")
    own = r'(?m)^\$Own = "%s" \+ \$env:COMPUTERNAME$' % re.escape(prefix)
    assert re.search(own, _read(stage2))
    other_dc = _constant(stage2, "OtherDc")
    assert other_dc.startswith(prefix) and len(other_dc) > len(prefix)
    operator = _constant(CREATE_ACCOUNT, "DC_OPERATOR_DESCRIPTION")
    assert _constant(stage2, "Operator") == operator


# Value: protects=the token and -ServiceAccountPassword on their way to msiexec: the password refused before the MSI is downloaded, both handed over in a file that goes once msiexec has ended, and an MSI that does not read one still given its properties; fails_when=the check moves after the download, one of the two stops reaching the call, or a run that fails leaves the file; why_new=the E2Es run the scripts only on Windows after the MSI build, and ci/windows-secrets-file.ps1 plays the function, not how the scripts use it; seam=none; no_claim=that the custom action reads the file, which the smoke-msi jobs play
@pytest.mark.parametrize("path, token", [(SETUP, "$Token"), (UPDATE, "$token")])
def test_bootstrap_checks_the_password_first_and_hands_both_over_in_a_file(path, token):
    code = _main(path)
    checked = code.index("ConvertTo-MsiPasswordArgument $ServiceAccountPassword | ")
    assert checked < code.index("Save-ReleaseFile -Uri $MsiUrl")
    assert re.search(
        r"\$msiArgs = @\([^)]*\)(?s:.*)\n"
        r'    \$secretsFile = Join-Path \$WorkDir "secrets"\n'
        r"    try \{\n"
        r"        \$msiArgs \+= Get-SecretArguments -MsiPath \$MsiPath -Path"
        r" \$secretsFile -Token %s -Password \$ServiceAccountPassword\n"
        r"        \$exitCode = Invoke-Msiexec -Arguments \$msiArgs\n"
        r"    \} finally \{\n"
        r"        Remove-SecretsFile \$secretsFile\n    \}\n" % re.escape(token),
        code,
    )
    # A file another program holds open is tried again, then said.
    remover = _function(path, "Remove-SecretsFile")
    assert "$attempt -le 10" in remover and "Start-Sleep -Milliseconds 500" in remover
    # Neither the look nor the warning ends the script: a failed msiexec's
    # cure comes after.
    assert re.search(
        r"        try \{\n            Remove-Item [^\n]+\n"
        r"            if \(-not \(Test-Path [^\n]+\)\) \{ return \}\n"
        r"        \} catch \{\n            continue\n        \}\n    \}\n"
        r"    Write-Warning -WarningAction Continue \(",
        remover,
    )
    # Nothing else in the script puts either of them on a command line.
    for value in ("TOKEN=", "SERVICEACCOUNTPASSWORD="):
        assert value not in code
    helper = _function(path, "Get-SecretArguments")
    properties = helper.split('-cne "SECRETSFILE") {\n')[1].split("return")[0]
    assert 'if ($Token) { "TOKEN=$Token" }' in properties
    assert "ConvertTo-MsiPasswordArgument $Password" in properties
    assert helper.count("TOKEN=") == 1


# Value: protects=the token an agent received from its server while the update ran; fails_when=the update hands an MSI that keeps the installed TOKEN the one it read before it downloaded that MSI; why_new=the update gave its own in every case; seam=none; no_claim=that the MSI keeps TOKEN, which smoke-msi-upgrade reads after an update
def test_update_leaves_the_token_to_an_msi_that_keeps_it():
    code = _main(UPDATE)
    given_none = code.index(
        "    if ($plainToken -and (Get-MsiProperty -MsiPath $MsiPath -Name "
        '"UNATTENDEDUPGRADE") -ceq "1") { $token = "" }\n'
    )
    # A file the MSI would read otherwise (a byte order mark): it is given the
    # token as this script read it.
    plain = re.search(r"\n\$plainToken = \$token -cmatch '([^']+)\\z'\n", code)
    for text in ("abc-123", "abc-123\n", "abc-123\r\n"):
        assert re.fullmatch(plain.group(1), text), text
    for text in ("\ufeffabc-123", "abc-123\u00a0", " abc-123", "abc-123\n\n", ""):
        assert not re.fullmatch(plain.group(1), text), text
    assert plain.end() <= code.index("$token = $token.TrimStart([char]0xFEFF).Trim()\n")
    assert "TrimStart" not in _function(UPDATE, "Read-AgentTokenFile")
    assert "ASCII.GetString(data)" in _read(CREATE_ACCOUNT)
    # Read and checked first all the same.
    assert code.index("if (-not (Test-AgentToken $token)) {") < given_none
    assert given_none < code.index("$msiArgs += Get-SecretArguments ")
    assert '<Property Id="UNATTENDEDUPGRADE" Value="1" />' in _read(PRODUCT_WXS)
    assert "UNATTENDEDUPGRADE" not in _read(SETUP)


# Value: protects=the account's password and the token from the command lines of what the MSI runs; fails_when=the MSI stops saying it reads the file or stops passing it on, its launch condition refuses a first install given one, the account step reads it after it decides what it was given, or sc.exe sets the service's account again; why_new=the file is new; seam=none; no_claim=that the SCM takes them, which every Windows install plays
def test_the_account_step_takes_the_token_and_the_password_from_a_file():
    wxs = _read(PRODUCT_WXS)
    assert '<Property Id="SECRETSFILE" Secure="yes" />' in wxs
    assert '<Property Id="SECRETSPROPERTY" Value="SECRETSFILE" />' in wxs
    assert "OR SECRETSFILE OR" in wxs
    action = _set_property(wxs, "CreateServiceAccount")
    assert "-SecretsFile &quot;[SECRETSFILE]&quot;" in action
    main = _main(CREATE_ACCOUNT)
    read = main.index("$Token, $Password = [System.IO.File]::ReadAllText($SecretsFile)")
    assert read < main.index("$keepToken = ") < main.index("-Password $Password")
    code = _code(CREATE_ACCOUNT)
    assert "sc.exe" not in code
    assert (
        'Set-ServiceAccount -Service "fivenines-agent" -Account $qualified'
        " -Password $Password"
    ) in main


# Value: protects=-ServiceAccountPassword with a relative -MsiPath on the version already installed; fails_when=the bootstrap stops resolving -MsiPath, or resolves it after the download (the ProductCode read goes through COM, which resolves a relative path against the process's working directory, usually System32, instead of PowerShell's location: it found no MSI, msiexec ran a maintenance pass and the script reported success without applying the password); why_new=the smoke-msi E2E runs it from another location, but only on Windows after the MSI build; seam=none; no_claim=that the resolved path is the one Invoke-WebRequest writes, which the E2E proves
@pytest.mark.parametrize("path", [SETUP, UPDATE])
def test_bootstrap_resolves_a_relative_msi_path_first(path):
    code = _code(path)
    resolve = re.search(
        r"(?m)^\$MsiPath = \$ExecutionContext\.SessionState\.Path"
        r"\.GetUnresolvedProviderPathFromPSPath\(\$MsiPath\)$",
        code,
    )
    assert resolve, f"{path} does not resolve -MsiPath"
    assert resolve.start() < code.index(
        "Save-ReleaseFile -Uri $MsiUrl"
    ), f"{path} uses -MsiPath before resolving it"


# Value: protects=the downloaded MSI, its extracted copy and the install log; fails_when=a default path, the extraction or the log goes back to a bare $env:TEMP (C:\\Windows\\Temp under an RMM tool running as SYSTEM, where a file any local user created stays theirs to rewrite before msiexec runs it), or the account step run in this process compiles its C# in the operator's own %TEMP%; why_new=the E2E and the DC runs pass explicit -MsiPath/-LogFile, so the defaults run nowhere in CI; seam=none; no_claim=that the directory's ACL is private, which windows.yml's "Verify the bootstrap's private work directory" steps check on Windows, under PowerShell 5.1 and 7
@pytest.mark.parametrize("path", [SETUP, UPDATE])
def test_bootstrap_downloads_into_a_private_directory(path):
    code = _code(path)
    assert re.search(r'(?m)^    \[string\]\$MsiPath = "",$', code)
    assert re.search(r'(?m)^    \[string\]\$LogFile = "",$', code)
    assert re.search(r"(?m)^\$WorkDir = New-PrivateWorkDirectory ", code)
    assert re.search(
        r"(?m)^if \(-not \$MsiPath\) \{ \$MsiPath = Join-Path \$WorkDir ", code
    )
    assert re.search(
        r"(?m)^if \(-not \$LogFile\) \{ \$LogFile = Join-Path \$WorkDir ", code
    )
    assert '$image = Join-Path $WorkDir "plan"' in code
    assert "-WorkDir $WorkDir" in code
    # %TEMP% is only ever pointed at the work directory, around the MSI's
    # account step run in this process (its Add-Type compiles in %TEMP%).
    redirect = (
        "$savedTemp = $env:TEMP",
        "$env:TEMP = $WorkDir",
        "$env:TEMP = $savedTemp",
    )
    rest = code
    for line in redirect:
        assert line in code
        rest = rest.replace(line, "")
    assert "$env:TEMP" not in rest
    # Earlier runs' directories go right after this run's is created (a run
    # that keeps failing does not pile them up) and again as the last
    # statement of a run that succeeds; this one stays, as the recorded
    # install source a repair reads, or for a failed run's log. The
    # extraction goes in the preflight's finally either way.
    prune = "Remove-EarlierWorkDirectories -Keep $WorkDir"
    assert code.count(prune) == 2
    assert re.search(
        r'(?m)^\$WorkDir = New-PrivateWorkDirectory "[a-z-]+"\n(#[^\n]*\n)*'
        + re.escape(prune)
        + "$",
        code,
    )
    after = code.rsplit(prune, 1)[1].strip().splitlines()
    assert all(
        line.startswith("Write-Host ")
        or line in ("if ($restartPending) { exit 3010 }", "}")
        for line in after
        if line.strip()
    ), after
    assert "Remove-Item -LiteralPath $WorkDir" not in code
    assert "Get-ChildItem -LiteralPath $WorkDir" not in code
    assert re.search(
        r"\} finally \{\s*Remove-Item -LiteralPath \$image ",
        _function(path, "Invoke-AccountPreflight"),
    )
    # Under %SystemRoot%\Temp (no user can rename another's directory
    # there), owned by Administrators, its ACL checked after creation;
    # PowerShell 7's .NET has no Directory.CreateDirectory(path, ACL).
    helper = _function(path, "New-PrivateWorkDirectory")
    assert 'Join-Path (Join-Path $env:SystemRoot "Temp")' in helper
    assert "$security.SetOwner($admins)" in helper
    assert "did not keep its access control list" in helper
    assert "FileSystemAclExtensions]::CreateDirectory($security, $path)" in helper
    # Recorded with a marker before the directory exists (a run stopped in
    # between leaves no directory unrecorded), and the marker written in a
    # file whose own ACL, set while it is still empty, shuts out the user.
    # The record also names the process running this script (ID and start
    # time), so no other run touches the directory while it is alive.
    assert (
        '$run = "{0}|{1}|{2}" -f $marker, $PID, (Get-Process -Id $PID).StartTime'
        in helper
    )
    record = helper.index("-Name (Split-Path -Leaf $path) -Value $run")
    assert record < helper.index("CreateDirectory(")
    acl = helper.index("Set-Acl -LiteralPath $markerFile -AclObject $markerSecurity")
    assert acl < helper.index("Set-Content -LiteralPath $markerFile -Value $marker")
    assert "$markerSecurity.SetAccessRuleProtection($true, $false)" in helper
    # Windows PowerShell 5.1's Get-Acl and Set-Acl find no registry key by
    # -LiteralPath (the CI step failed on it).
    key_helper = _function(path, "Get-WorkDirectoryKey")
    assert "Get-Acl -Path $key" in key_helper
    assert "Set-Acl -Path $key" in key_helper
    assert "Acl -LiteralPath" not in key_helper
    # The pruning removes only recorded directories, never one found by its
    # name: any local user can create one of any name under %SystemRoot%\Temp
    # and turn it into a link at any moment. A recorded path must first be a
    # plain directory owned by Administrators before its marker is read, and
    # the removal goes through Remove-WorkDirectory, the marker last.
    prune_helper = _function(path, "Remove-EarlierWorkDirectories")
    assert "Get-ChildItem" not in prune_helper
    assert "Remove-Item " not in prune_helper
    assert ".GetValueNames()" in prune_helper
    # A record whose process is still running (same ID and start time,
    # another process than this one) is skipped before anything is read or
    # removed: that run still reads its directory back.
    alive = prune_helper.index("Get-Process -Id ([int]$ownerId)")
    assert "[int]$ownerId -ne $PID" in prune_helper
    assert alive < prune_helper.index("Get-Item -LiteralPath $path")
    owner = prune_helper.index('.Value -eq "S-1-5-32-544"')
    assert owner < prune_helper.index("$found = Get-Content")
    guard = prune_helper.index("if ($marker -and $found -eq $marker) {")
    assert prune_helper.index("Remove-WorkDirectory $path") > guard
    remover = _function(path, "Remove-WorkDirectory")
    assert remover.index('$_.Name -ne ".fivenines-work-directory"') < remover.index(
        "Remove-Item -LiteralPath $Path -Recurse"
    )


# Value: protects=an install, an update or an uninstall started from a 32-bit PowerShell; fails_when=a script looks for the installed product, or keeps the choice of the automatic updates, in the registry of the PowerShell that runs it, where a 32-bit one is shown neither; why_new=the lookup is new; seam=none; no_claim=what a 32-bit PowerShell does, which windows.yml's installs, update and uninstall play
@pytest.mark.parametrize("path", [SETUP, UPDATE, UNINSTALL])
def test_bootstraps_read_the_64_bit_registry(path):
    lookup = _function(path, "Get-InstalledProduct")
    assert "[Microsoft.Win32.RegistryView]::Registry64" in lookup
    code = _code(path)
    assert code.count("CurrentVersion\\Uninstall") == 1
    names = set(re.findall(r'"HKLM:\\SOFTWARE\\([^"]+)"', code))
    names.discard("Five-Nines.io\\fivenines-bootstrap")
    if path != UNINSTALL:
        assert not names
        return
    # The uninstall reads the agent's own keys, and the records of a 32-bit
    # setup: it runs in the 64-bit PowerShell, started before anything else.
    assert names == {
        "Five-Nines.io\\fivenines-agent",
        "WOW6432Node\\Five-Nines.io\\fivenines-bootstrap",
    }
    # An entry it could not read may be the agent's: never "not installed"
    # beside its service.
    assert "catch { $script:productUnread = $true; continue }" in lookup
    refusal = code.index(
        "if (-not $installed -and $script:productUnread -and (Get-Service "
    )
    assert refusal < code.index("Nothing to uninstall.")
    start = code[: code.index("$WorkDir = New-PrivateWorkDirectory")]
    assert re.search(
        r"(?s)\nif \([^\n]*\[Environment\]::Is64BitOperatingSystem -and "
        r"-not \[Environment\]::Is64BitProcess\)+ \{\n.*"
        r'if \(\$KeepAccount\) \{ \$arguments \+= "-KeepAccount" \}\n'
        r'    if \(\$LogFile\) \{ \$arguments \+= "-LogFile", \$LogFile \}\n.*'
        r"    \$global:LASTEXITCODE = 1\n    & \$powershell [^\n]*"
        r"-File \$PSCommandPath @arguments\n    exit \$LASTEXITCODE\n\}\n",
        start,
    )


# Value: protects=the removal of the account's read access to WMI by an uninstall started from PowerShell 7; fails_when=the uninstall goes on in a PowerShell that has no Get-WmiObject; why_new=the script never said which one it needs; seam=none; no_claim=that the access is gone, which windows.yml reads after such an uninstall
def test_the_uninstall_leaves_powershell_7_for_windows_powershell():
    code = _code(UNINSTALL)
    assert "Get-WmiObject" in code
    start = code[: code.index("$WorkDir = New-PrivateWorkDirectory")]
    assert re.search(
        r'\nif \(\$PSVersionTable\.PSEdition -eq "Core" -or [^\n]+\) \{\n'
        r"    \$powershell = Get-WindowsPowerShell\n",
        start,
    )


# Value: protects=what an administrator is told that an uninstall leaves: the configuration directory, with the agent's token and the machine's identity, and how to remove it; fails_when=a document says again that it goes, or stops giving the command, or the script or the package begins to remove it; why_new=the documents said it went; seam=none; no_claim=what Windows Installer leaves, which smoke-msi's reinstall over a kept TOKEN plays
def test_the_documents_say_that_an_uninstall_keeps_the_configuration():
    # The same from cmd, Windows PowerShell and PowerShell 7: no quotes inside
    # to lose, and cd takes a folder whose name holds a blank.
    command = 'cmd /c "cd /d %ProgramData% && rmdir /s /q fivenines_agent"'
    removal = _read("README.md").split("### Windows Removal\n")[1].split("\n## ")[0]
    assert command in removal and "`TOKEN`" in removal and "`MACHINE_ID`" in removal
    assert command in _read(UNINSTALL)
    package = _read("windows/installer/README.md").split("\n## Uninstall\n")[1]
    assert command in package.split("\n## ")[0]
    for path in ("README.md", "windows/installer/README.md", UNINSTALL, PRODUCT_WXS):
        text = " ".join(_read(path).replace("\n#", "\n").split())
        assert "config + log" not in text, path
        assert not re.search("(?i)removes [^.]*config dir, and", text), path
    assert "<RemoveFile" not in _read(PRODUCT_WXS)


# Value: protects=the uninstall log; fails_when=fivenines_uninstall.ps1's -LogFile default goes back to a bare $env:TEMP name (C:\\Windows\\Temp under an RMM tool running as SYSTEM) or a successful uninstall stops removing its work directory; why_new=the Windows runs pass an explicit -LogFile; seam=none; no_claim=that the ACL is private, which windows.yml's work directory steps check
def test_uninstall_logs_into_a_private_directory():
    code = _code(UNINSTALL)
    assert re.search(r'(?m)^    \[string\]\$LogFile = ""$', code)
    assert re.search(r"(?m)^\$WorkDir = New-PrivateWorkDirectory ", code)
    assert re.search(
        r"(?m)^if \(-not \$LogFile\) \{ \$LogFile = Join-Path \$WorkDir ", code
    )
    # Earlier runs' directories go at the start, as in setup and update.
    assert re.search(
        r'(?m)^\$WorkDir = New-PrivateWorkDirectory "fivenines-uninstall"\n(#[^\n]*\n)*'
        + re.escape("Remove-EarlierWorkDirectories -Keep $WorkDir")
        + "$",
        code,
    )
    # After it succeeds no repair is left to protect: every recorded
    # directory goes whatever its age, its own too, the marker last.
    helper = _function(UNINSTALL, "Remove-AllWorkDirectories")
    assert "Remove-EarlierWorkDirectories -Keep $WorkDir -MinAgeMinutes 0" in helper
    assert "Remove-WorkDirectory $WorkDir" in helper
    # Before -KeepAccount's exit 0, and at the end, each after the msiexec /x
    # failure exit.
    calls = re.findall(r"(?m)^\s*Remove-AllWorkDirectories$", code)
    assert len(calls) == 2
    first = re.search(r"(?m)^\s*Remove-AllWorkDirectories$", code)
    assert first.start() > code.index("exit $exitCode")
    rest = code.split(first.group(0), 1)[1].split("\n")
    assert [line.strip() for line in rest[1:3]] == [
        "if ($restartPending) { exit 3010 }",
        "exit 0",
    ], rest[:3]
    after = code.rsplit("Remove-AllWorkDirectories", 1)[1].strip().splitlines()
    assert all(
        line.startswith("Write-Host ")
        or line in ("if ($restartPending) { exit 3010 }", "}")
        for line in after
        if line.strip()
    ), after


# Value: protects=a script whose file is cut short running nothing: PowerShell reads a block whole before it runs any of it, and the last line closes the one that holds the script; fails_when=a statement goes before the block or after it, or the block reads its own $PSBoundParameters (always empty: -Server and -MsiUrl would read as not given); why_new=the block is new; seam=none; no_claim=that PowerShell refuses each cut, which ci/test-windows-updater.ps1 checks under 5.1
@pytest.mark.parametrize("path", [SETUP, UPDATE, UNINSTALL])
def test_the_scripts_are_one_block(path):
    code = "\n".join(line for line in _code(path).splitlines() if line.strip())
    before, block = code.split("\n. {\n")
    given = "\n$givenParameters = $PSBoundParameters"
    before = before[: -len(given)] if before.endswith(given) else before
    assert re.fullmatch(r"(?s)\[CmdletBinding\(\)\]\nparam\(\n    .*\n\)", before)
    assert "\n)" not in before[:-2]
    assert block.startswith('$ErrorActionPreference = "Stop"\n')
    assert block.endswith("\nif ($restartPending) { exit 3010 }\n}")
    assert "$PSBoundParameters" not in block
    assert ("$givenParameters" in block) == code.count(given)


# Value: protects=every install, update and uninstall the bootstraps run; fails_when=an msiexec call bypasses Invoke-Msiexec (no retry of the Windows Installer service's 1601/1618, an automatic restart under /qn) or a UI switch comes back at a call site, or the wrapper uses one that shows modal boxes (/qb, /qr, /qf), which hang an RMM or scheduled-task run forever; why_new=windows.yml tests Invoke-Msiexec's body, not that the scripts call it; seam=none; no_claim=that the retry and the window choice work, which windows.yml's "Verify msiexec retries" step runs
@pytest.mark.parametrize("path", [SETUP, UPDATE, UNINSTALL])
def test_bootstraps_run_msiexec_only_through_invoke_msiexec(path):
    outside = _code_without(path, "Invoke-Msiexec")
    assert "Invoke-Msiexec -Arguments" in outside
    # No other way to start msiexec, and no UI switch outside the wrapper.
    assert "Start-Process" not in outside
    assert not re.search(r"(?im)^\s*&\s*[\"']?msiexec", outside)
    assert not re.search(r"(?i)[\"']/(q[nbrf][+!-]*|quiet|passive)[\"']", outside)
    helper = _function(path, "Invoke-Msiexec")
    assert '"/norestart"' in helper
    assert "1601" in helper and "1618" in helper
    # Never a UI level that shows modal boxes (/qb, /qr, /qf).
    assert not re.search(r"(?i)[\"']/q[brf]", helper)


# Value: protects=the pre-flight of an update or install run as SYSTEM (the Windows updater's task, Intune, an RMM) on a host whose SYSTEM profile has no AppData\Roaming\Microsoft, where msiexec /a fails with 1603 (Error 1805, #484); fails_when=an msiexec /a runs without the folder being made first, or the helper makes folders elsewhere than in the running account's own profile (its parent, a redirected roaming folder, a junction), or a failure to make it throws instead of letting msiexec fail as before (a Join-Path on a drive the session lacks); why_new=new helper; seam=none; no_claim=that Windows Installer needs only that folder, which smoke-msi's SYSTEM step shows, nor the helper's branches, which ci/test-windows-updater.ps1 runs
@pytest.mark.parametrize("path", [SETUP, UPDATE, UPDATER])
def test_every_administrative_install_makes_the_profile_folder_first(path):
    code = _code(path)
    calls = [m.start() for m in re.finditer(r'Invoke-Msiexec -Arguments @\("/a"', code)]
    assert calls, path
    for at in calls:
        before = code[: code.rindex("\n", 0, at)].splitlines()
        # The two lines right before the call: the helper, then its log line.
        assert before[-2].strip() == "$appData = Initialize-MsiexecAppData", before[-2:]
        assert "$appData.Message" in before[-1], before[-1]
    helper = _function(path, "Initialize-MsiexecAppData")
    # The known folders of this process's token, never an environment
    # variable the caller set.
    assert "[Environment+SpecialFolder]::ApplicationData" in helper
    assert "[Environment+SpecialFolder]::UserProfile" in helper
    assert "$env:APPDATA" not in helper
    # Only inside the profile, only the Microsoft folder, and only when its
    # parent already exists.
    inside = helper.index("$AppData.StartsWith($UserProfile + '\\'")
    made = helper.index('$folder = [System.IO.Path]::Combine($AppData, "Microsoft")')
    assert inside < made
    # Never a cmdlet that resolves the drive: one this session does not have
    # (a redirected folder on a mapped drive) would throw and skip the check.
    code = _strip_comments(helper)
    assert "Join-Path" not in code and "Split-Path" not in code
    assert helper.count("CreateDirectory(") == 1
    assert helper.index("-PathType Container") < helper.index("CreateDirectory(")
    # Never through a link between the profile and the folder.
    assert helper.index("ReparsePoint") < helper.index("CreateDirectory(")
    assert "throw" not in _strip_comments(helper)


# Value: protects=the plan contract between CreateServiceAccount.ps1 -PlanOnly and the bootstraps' preflight; fails_when=one side renames a key (a verdict reading $Plan.verified finds nothing, so every password reads unchecked and every upgrade given one is refused; one reading $Plan.account finds no SID, so every in-place password step is refused); why_new=windows.yml checks each side alone (the real plan line's keys, the verdict on hand-built plans), so a rename on one side passes both; seam=none; no_claim=that the values are right, which those two steps check
def test_preflight_reads_only_what_the_plan_line_prints():
    line = re.search(
        r'"FIVENINES_PLAN " \+ \(ConvertTo-Json -Compress @\{(.*?)\}\)',
        _read(CREATE_ACCOUNT),
        re.S,
    )
    assert line, "no FIVENINES_PLAN line in CreateServiceAccount.ps1"
    printed = set(re.findall(r"(\w+) = ", line.group(1)))
    assert printed == {"action", "message", "sid", "checked", "needs_password"}
    for path in (SETUP, UPDATE):
        read = set()
        for name in ("Get-PreflightVerdict", "Invoke-AccountPreflight"):
            body = _function(path, name)
            read |= {key.lower() for key in re.findall(r"\$plan\.(\w+)", body, re.I)}
        # needs_password is the Windows updater's: a bootstrap that has the
        # password, or not, reads the action.
        assert read == printed - {
            "needs_password"
        }, f"{path} reads plan keys {sorted(read)}"
    body = _function(UPDATER, "Invoke-Preflight")
    read = {key.lower() for key in re.findall(r"\$decision\.(\w+)", body, re.I)}
    assert read == {"action", "message", "sid", "needs_password"}, sorted(read)


def _declared_parameters(path):
    match = re.search(r"(?ms)^param\($(.*?)^\)", _read(path))
    assert match, f"no param block in {path}"
    return {name.lower() for name in re.findall(r"\]\s*\$(\w+)", match.group(1))}


# Value: protects=the remedy operators are given: the DC refusals in the MSI log, the bootstraps' own refusals, the README and the scripts' usage lines name bootstrap parameters that exist; fails_when=-ServiceAccountPassword (or -Token, -KeepAccount, ...) is renamed in a bootstrap script while the 1603 message, the README or the DC harness still name the old spelling (PowerShell then refuses the command the operator was told to run); why_new=the Get-AccountPlan cases only check that a refusal mentions SERVICEACCOUNTPASSWORD, nothing reads the README, and the DC run's S5 would catch the harness call an hour in, for the setup script only; seam=none; no_claim=that the parameters do what the docs say
def test_documented_bootstrap_parameters_exist():
    scripts = {"setup": SETUP, "update": UPDATE, "uninstall": UNINSTALL}
    references = []
    # The refusals' remedy, as an operator reads it in the MSI log.
    remedy = (
        r"\(fivenines_(setup|update)\.ps1"
        r"(?: or fivenines_(setup|update)\.ps1)? -(\w+)\)"
    )
    for match in re.finditer(remedy, _read(CREATE_ACCOUNT)):
        for script in filter(None, match.group(1, 2)):
            references.append((CREATE_ACCOUNT, script, match.group(3)))
    # Every command line the docs, the usage lines and the DC harness give.
    invocation = (
        r'(?:\.\\|& "C:\\fn\\)(?:fivenines_)?'
        r'(setup|update|uninstall)\.ps1"?([^\n(#]*)'
    )
    for path in ("README.md", SETUP, UPDATE, UNINSTALL, "ci/windows-dc/stage2.ps1"):
        text = re.sub(r"`\n\s*", " ", _read(path))
        for match in re.finditer(invocation, text):
            for name in re.findall(r"(?<=\s)-(\w+)", match.group(2)):
                references.append((path, match.group(1), name))
    # The reinstall the bootstraps' own refusals and warnings advise.
    advised = r"fivenines_(setup|update|uninstall)\.ps1((?: -\w+(?: <\w+>)?)*)"
    for path in (SETUP, UPDATE):
        for literal in re.findall(r'"([^"\n]*fivenines_[^"\n]*)"', _code(path)):
            for match in re.finditer(advised, literal):
                for name in re.findall(r"-(\w+)", match.group(2)):
                    references.append((path, match.group(1), name))
    named = {name for _, _, name in references}
    assert {"Token", "ServiceAccountPassword", "LogFile", "KeepAccount"} <= named, named
    for path, script, name in references:
        assert name.lower() in _declared_parameters(
            scripts[script]
        ), f"{path} passes -{name}, which fivenines_{script}.ps1 does not declare"


# Source suffixes only: a local WiX build leaves fivenines-agent.msi (and
# .wixpdb) in windows/installer, which is not gitignored.
WINDOWS_SOURCE_SUFFIXES = {".ps1", ".wxs", ".xml", ".in", ".sh"}


def _windows_sources():
    paths = set(REPO_ROOT.glob("*.ps1"))
    paths |= set(REPO_ROOT.glob("windows/**/*"))
    paths |= set(REPO_ROOT.glob("ci/windows-dc/*"))
    paths.add(REPO_ROOT / AGENT_RUNNING)
    return sorted(
        p for p in paths if p.is_file() and p.suffix in WINDOWS_SOURCE_SUFFIXES
    )


# Value: protects=the Windows scripts parsing alike whatever the install language: Windows PowerShell 5.1, the custom actions' and bootstraps' runtime, reads a .ps1 without a BOM in the machine's ANSI code page; fails_when=a non-ASCII character lands in a .ps1, the WiX source or the DC answer file (a German group name typed with its umlaut matches nothing once read as cp1252, and an en dash's UTF-8 bytes end in 0x93, a curly quote PowerShell takes for a string delimiter); why_new=the lint job's ASCII check (build-release.yml) covers .py/.toml/.yml/.yaml/.json/.sh only; seam=none; no_claim=that a file saved with a BOM would be read right
def test_windows_sources_are_ascii():
    sources = _windows_sources()
    names = {p.relative_to(REPO_ROOT).as_posix() for p in sources}
    assert {CREATE_ACCOUNT, PRODUCT_WXS, SETUP, UNINSTALL, DC_UNATTEND} <= names
    for path in sources:
        data = path.read_bytes()
        bad = next((i for i, b in enumerate(data) if b > 0x7F), None)
        assert bad is None, f"{path}: non-ASCII byte at offset {bad}"


# Value: protects=TOKEN and SERVICEACCOUNTPASSWORD staying out of the /l*v MSI log the bootstrap scripts always write; fails_when=a custom action whose SetProperty data carries [TOKEN] or [SERVICEACCOUNTPASSWORD] loses HideTarget or its hidden property (the log then prints the data in cleartext: PROPERTY CHANGE, CustomActionData, the property dump, observed on a DC run); why_new=only the Windows E2E reads the logs, after a build; seam=none; no_claim=that Windows Installer masks every line, which the E2E and DC runs check
def test_custom_actions_carrying_secrets_hide_their_data():
    wxs = _read(PRODUCT_WXS)
    hidden = set(re.findall(r'<Property Id="([^"]+)"[^>]*Hidden="yes"', wxs))
    carriers = set()
    for match in re.finditer(r'<SetProperty Id="([^"]+)"\s+Value="([^"]*)"', wxs):
        if "[TOKEN]" in match.group(2) or "[SERVICEACCOUNTPASSWORD]" in match.group(2):
            carriers.add(match.group(1))
    assert carriers == {"CreateServiceAccount"}
    assert "-Token &quot;[TOKEN]&quot;" in _set_property(wxs, "CreateServiceAccount")
    for name in carriers:
        assert name in hidden, f"the {name} property is not hidden"
        action = re.search(r'<CustomAction Id="%s"[^>]*/>' % re.escape(name), wxs)
        assert action, f"no CustomAction {name}"
        assert 'HideTarget="yes"' in action.group(0), f"{name} logs its data"


# Value: protects=an unelevated run refused before it touches %SystemRoot%\Temp or HKLM; fails_when=#Requires -RunAsAdministrator is dropped from a bootstrap; why_new=no test checks #Requires, and New-PrivateWorkDirectory runs before Test-IsAdmin; seam=none; no_claim=a script fed to iex, where #Requires is not applied
@pytest.mark.parametrize("path", [SETUP, UPDATE, UNINSTALL])
def test_bootstraps_require_elevation(path):
    assert re.search(r"(?m)^#Requires -RunAsAdministrator$", _read(path))


# Value: protects=what an install, update or uninstall run reports: a 3010 is a warning, the script finishes its work and exits 3010, a failed msiexec exits with its own code; fails_when=3010 falls into the failure branch (the agent is left unstarted), the final exit 3010 goes (a deployment tool never schedules the restart), or a bare Write-Error under "Stop" turns every failure into exit 1; why_new=windows.yml's stand-in msiexec tests only Invoke-Msiexec, never a call site; seam=none; no_claim=that msiexec returns 3010 when a restart is needed, or how a given RMM reads 3010
@pytest.mark.parametrize("path", [SETUP, UPDATE, UNINSTALL])
def test_bootstraps_report_3010_as_a_warning_not_a_failure(path):
    outside = _code_without(path, "Invoke-Msiexec")
    site = re.search(
        r"\$exitCode = Invoke-Msiexec -Arguments [^\n]+\n"
        r"(\s*\} finally \{\n\s*Remove-SecretsFile \$secretsFile\n\s*\}\n)?"
        r"\s*if \(\$exitCode -eq 3010\) \{\n\s*\$restartPending = \$true\n"
        r"\s*Write-Warning [^\n]+\n"
        r"\s*\} elseif \(\$exitCode -ne 0\) \{\n"
        # The service set right first: a LocalSystem one made manual-start,
        # the agent an upgrade stopped started again (#293).
        r"(\s*Restore-AgentServiceAfterFailure -WasRunning \$agentWasRunning"
        r" -LogFile \$LogFile\n)?"
        r"\s*Write-Error [^\n]+ -ErrorAction Continue\n"
        r"\s*exit \$exitCode\n",
        outside,
    )
    assert (
        site
    ), f"{path}: 3010 is not a warning, or a failure does not exit with its code"
    # Under "Stop" a bare Write-Error ends the script with 1; the 3010 is
    # the script's own exit code once its work is done.
    assert outside.rstrip().endswith("\nif ($restartPending) { exit 3010 }\n}")


# Value: protects=an install or an update that says all is well only once one agent process has lived a while; fails_when=the call goes, comes before the service was started, is asked before the service's own answer, stops ending the script with 1, or a WMI that cannot answer ends it; why_new=windows.yml tests the function on scripted processes, and its installs an agent that runs; seam=none; no_claim=that an agent that lives 10 seconds stays afterwards
@pytest.mark.parametrize("path", [SETUP, UPDATE])
def test_bootstraps_end_well_only_on_an_agent_that_stays(path):
    outside = _code_without(path, "Get-AgentRunFault")
    assert len(re.findall("Get-AgentRunFault", outside)) == 1
    asked = re.search(
        r"try \{\n    \$runFault = Get-AgentRunFault\n\} catch \{\n"
        r"    Write-Warning [^\n]+\n\}\n"
        r"if \(\$runFault\) \{\n    Write-Warning [^\n]+\n"
        r"    if \(\$restartPending\) \{\n(?:        [^\n]+\n)+        exit 3010\n    \}\n"
        r"    exit 1\n\}\n",
        outside,
    )
    assert asked, path
    started = outside.index('Start-Service -Name "fivenines-agent"')
    answered = outside.index('if ($svc.Status -ne "Running") {')
    assert started < answered < asked.start()


# Value: protects=a setup or update that finds the Windows Installer service still busy during the preflight's msiexec /a: it stops before anything changes, with msiexec's code; fails_when=the busy check goes (the run falls through to msiexec /i without the account preflight, after a second retry budget), the preflight's catch swallows the busy error as a warning, or the caller exits 1 instead of the code; why_new=windows.yml tests Invoke-Msiexec alone, never the preflight around it; seam=none; no_claim=that msiexec returns 1601/1618 while another installation runs
@pytest.mark.parametrize("path", [SETUP, UPDATE])
def test_preflight_stops_on_a_busy_windows_installer(path):
    preflight = _strip_comments(_function(path, "Invoke-AccountPreflight"))
    busy = preflight.index("if ($extract -eq 1601 -or $extract -eq 1618) {")
    assert preflight.index('$busy.Data["MsiexecExitCode"] = $extract') > busy
    assert preflight.index("throw $busy") > busy
    assert busy < preflight.index("if ($extract -ne 0) {")
    rethrow = 'if ($_.Exception.Data.Contains("MsiexecExitCode")) { throw }'
    assert rethrow in preflight
    code = _code_without(path, "Invoke-AccountPreflight")
    assert re.search(
        r"\$applied = Invoke-AccountPreflight [^\n]+\n\} catch \{\n"
        r"\s*Write-Error \$_ -ErrorAction Continue\n"
        r'\s*if \(\$_\.Exception\.Data\.Contains\("MsiexecExitCode"\)\) '
        r'\{ exit \$_\.Exception\.Data\["MsiexecExitCode"\] \}\n'
        r"\s*exit 1\n",
        code,
    )


# Value: protects=the agent starting after the network on every boot of an MSI install; fails_when=the MSI stops making the service Automatic (Delayed Start) with its deferred sc.exe custom action, runs it without checking its result, after StartAgentService or only on a repair, goes back to WiX's ServiceConfig (MsiConfigureServices: WIX1149, documented as not working), or the WinSW definition stops asking for the delay (WinSW applies its <delayedAutoStart> only to a service it installs itself, so every MSI install up to 1.23.0 started with the plain automatic services, and one ran its first DNS lookup before DHCP had given the machine a DNS server); why_new=only the Windows E2E reads the service's start type, after a build; seam=none; no_claim=that sc.exe applies it, which the E2E checks on install and on an upgrade from v1.22.1
def test_msi_registers_the_service_with_a_delayed_start():
    wxs = _xml_without_comments(PRODUCT_WXS)
    assert not re.search(
        r"<ServiceConfig(FailureActions)?\s", wxs
    ), "WiX's ServiceConfig elements go through MsiConfigureServices (WIX1149)"
    assert (
        _set_property(wxs, "ConfigureServiceStart")
        == "&quot;sc.exe&quot; config fivenines-agent start= delayed-auto"
    )
    _assert_checked_deferred_before_start(wxs, "ConfigureServiceStart")
    assert "<delayedAutoStart>true</delayedAutoStart>" in _xml_without_comments(
        WINSW_XML
    )


# Value: protects=the service running with only the privileges the agent needs; fails_when=the MSI stops giving the service a required-privileges list (the SCM then hands it every privilege its account holds, those the SERVICE group gives every service included), the list grows without a measurement, the action runs unchecked, after StartAgentService or before the account switch, or only on a repair; why_new=only the Windows E2E reads the service's RequiredPrivileges and the running token, after a build; seam=none; no_claim=that the agent needs nothing more, which the E2E measures by running every Windows collector with and without the list
def test_msi_gives_the_service_its_required_privileges():
    wxs = _xml_without_comments(PRODUCT_WXS)
    assert (
        _set_property(wxs, "ConfigureServicePrivileges")
        == "&quot;sc.exe&quot; privs fivenines-agent SeChangeNotifyPrivilege"
    )
    _assert_checked_deferred_before_start(wxs, "ConfigureServicePrivileges")
    assert re.search(
        r'<Custom Action="ConfigureServicePrivileges" After="CreateServiceAccount"'
        r' Condition="NOT Installed" />',
        wxs,
    )


# Value: protects=no boot ever starting the agent as LocalSystem: the service is registered with the LocalSystem placeholder and only becomes automatic once the account step switched it to the service account and read it back; fails_when=ServiceInstall goes back to Start="auto" (an install or upgrade cut short between InstallServices and the account switch left an automatic LocalSystem service for the next boot), ConfigureServiceStart moves before CreateServiceAccount, or CreateServiceAccount stops reading the stored account back; why_new=only the Windows E2E reads the service after a build, and no run interrupts an install; seam=none; no_claim=that Windows Installer honours the order, which the E2E's start-type checks cover
def test_service_is_automatic_only_after_the_account_switch():
    wxs = _xml_without_comments(PRODUCT_WXS)
    service = re.search(r'<ServiceInstall Id="FivninesAgentService"([^>]*)/>', wxs)
    assert service and 'Start="demand"' in service.group(1)
    assert "Account=" not in service.group(1)
    after = dict(
        re.findall(
            r'<Custom Action="([^"]+)" After="([^"]+)" Condition="NOT Installed" />',
            wxs,
        )
    )
    step, chain = "ConfigureServiceStart", []
    while step in after and step not in chain:
        chain.append(step)
        step = after[step]
    assert (
        "CreateServiceAccount" in chain
    ), "ConfigureServiceStart runs before the account switch"
    code = _code(CREATE_ACCOUNT)
    switch = code.index('Set-ServiceAccount -Service "fivenines-agent"')
    readback = code.index(r"Services\fivenines-agent", switch)
    assert code.index("throw", readback) < code.index("Configured service", readback)


# Value: protects=the account's SeServiceLogonRight granted and removed by SID through the LSA policy API, with no file in %TEMP% and no rewrite of the other user rights; fails_when=CreateServiceAccount.ps1 or fivenines_uninstall.ps1 goes back to a secedit export/configure round-trip (files in %TEMP%, an ASCII re-encoding that dropped localized principals, substring SID matching, an unchecked exit code: #261), or the uninstall compiles the LSA type outside its private work directory; why_new=only the Windows runs grant the right, and nothing there checks the other rights survive; seam=none; no_claim=that LsaAddAccountRights grants it, which the E2E proves by starting the service
def test_user_rights_go_through_the_lsa_policy_api():
    for path in (CREATE_ACCOUNT, UNINSTALL):
        code = _code(path)
        assert "secedit" not in code.lower(), path
        assert "secpolicy" not in code.lower(), path
    helper = _function(CREATE_ACCOUNT, "Initialize-AccountRightsType")
    for call in (
        "LsaAddAccountRights",
        "LsaRemoveAccountRights",
        "LsaEnumerateAccountRights",
    ):
        assert call in helper
    assert "[MarshalAs(UnmanagedType.U1)] bool allRights" in helper
    assert '[FiveninesAccountRights]::Grant($sid, "SeServiceLogonRight")' in _code(
        CREATE_ACCOUNT
    )
    uninstall = _code(UNINSTALL)
    revoke = uninstall.index(
        '[FiveninesAccountRights]::Revoke($sid, "SeServiceLogonRight")'
    )
    redirect = uninstall.rindex("$env:TEMP = $WorkDir", 0, revoke)
    assert uninstall.index("Initialize-AccountRightsType", redirect) < revoke


# Value: protects=a crashed agent restarted on every MSI install, on the schedule the WinSW definition and the README describe; fails_when=the MSI loses its deferred sc.exe failure custom action, runs it unchecked, after StartAgentService or only on a repair, or its delays or reset period drift from fivenines-agent.xml's (WinSW applies <onfailure> only to a service it installs itself, so no MSI install up to 1.23.0 had failure actions and a crashed agent stayed stopped until the next boot); why_new=only the Windows E2E reads the service's failure actions, after a build; seam=none; no_claim=that sc.exe applies them or that the SCM restarts the agent, which the E2E checks (registry, and a killed agent restarted)
def test_msi_restarts_the_service_on_failure_as_winsw_describes():
    wxs = _xml_without_comments(PRODUCT_WXS)
    command = re.fullmatch(
        r"&quot;sc\.exe&quot; failure fivenines-agent reset= (\d+) actions= (\S+)",
        _set_property(wxs, "ConfigureServiceRecovery"),
    )
    assert command, "ConfigureServiceRecovery is not an sc.exe failure command"
    _assert_checked_deferred_before_start(wxs, "ConfigureServiceRecovery")
    fields = command.group(2).split("/")
    assert len(fields) % 2 == 0
    assert set(fields[0::2]) == {"restart"}, "every failure action restarts"
    msi_delays = [int(delay) for delay in fields[1::2]]

    winsw = _xml_without_comments(WINSW_XML)
    seconds = {"sec": 1, "min": 60, "hour": 3600}
    winsw_delays = [
        int(value) * seconds[unit] * 1000
        for value, unit in re.findall(
            r'<onfailure action="restart" delay="(\d+) (sec|min|hour)"/>', winsw
        )
    ]
    assert len(winsw_delays) == winsw.count("<onfailure ")
    winsw_reset = re.search(r"<resetfailure>(\d+) (sec|min|hour)</resetfailure>", winsw)
    assert winsw_reset, "fivenines-agent.xml has no resetfailure"
    assert msi_delays == winsw_delays == [10000, 30000, 60000]
    assert (
        int(command.group(1))
        == int(winsw_reset.group(1)) * seconds[winsw_reset.group(2)]
    )


# Value: protects=the upgraded agent's first start (#293): the Restart Manager session of an install registers the package's files a running process holds and, once the whole install has run, opens each one with no sharing, which a new agent started by StartAgentService met while importing from base_library.zip (PermissionError, the SCM's 7031, about one Windows E2E upgrade in three); fails_when=the package lets Windows Installer use the Restart Manager again; why_new=only the Windows E2E upgrades a running agent, after a build, and loses the race only some of the time; seam=none; no_claim=that Windows Installer honours the property, which the E2E upgrade (no unexpected stop) and its upgrade.log ("Disabled by MSIRESTARTMANAGERCONTROL") show
def test_msi_does_not_use_the_restart_manager():
    wxs = _xml_without_comments(PRODUCT_WXS)
    found = re.findall(r'<Property Id="MSIRESTARTMANAGERCONTROL" Value="([^"]*)"', wxs)
    assert found == ["Disable"]


# Value: protects=the Windows updater's rollback, which reinstalls the previous release's MSI over the release it rolls back: an MSI decides with its own Upgrade table whether it may replace a newer product, so a release without AllowDowngrades can never be rolled back to; fails_when=AllowDowngrades goes or is not "yes", DowngradeErrorMessage comes back (WiX refuses the two together), the NEWERPRODUCTDETECTED row or its launch condition goes or stops asking for ALLOWDOWNGRADE=1 (a deployment tool reinstalling an assigned MSI would take back every host an update moved forward), DOWNGRADEPROPERTY stops naming it, the bootstraps pass ALLOWDOWNGRADE=1 without their override or stop refusing an MSI that does not name it, the removal is rescheduled after the install (a downgrade would then meet files of the newer release), or smoke-msi-upgrade stops downgrading this build over the next version, by hand, or stops checking that v1.24.7's MSI, and this build without ALLOWDOWNGRADE=1, refuse and leave the newer release running; why_new=only the Windows E2E installs an MSI over a newer one; seam=none; no_claim=that Windows Installer replaces the newer release and keeps the account, TOKEN and service configuration, which the E2E's downgrade step checks
def test_msi_replaces_a_newer_release():
    wxs = _xml_without_comments(PRODUCT_WXS)
    majors = re.findall(r"<MajorUpgrade\s([^>]*)/>", wxs)
    assert len(majors) == 1, majors
    attributes = dict(re.findall(r'(\w+)="([^"]*)"', majors[0]))
    assert attributes == {"AllowDowngrades": "yes"}, attributes
    # Asked for, never implied: a newer release found (an OnlyDetect row of
    # the package's own UpgradeCode, above its own version) refuses the
    # install at LaunchConditions, before anything changes, unless
    # ALLOWDOWNGRADE=1.
    code = re.search(r'UpgradeCode="([^"]+)"', wxs).group(1)
    upgrade = re.search(r'<Upgrade Id="([^"]+)">(.*?)</Upgrade>', wxs, re.S)
    assert upgrade and upgrade.group(1) == code
    rows = re.findall(r"<UpgradeVersion\s([^>]*)/>", upgrade.group(2))
    assert len(rows) == 1, rows
    row = dict(re.findall(r'(\w+)="([^"]*)"', rows[0]))
    assert row == {
        "Minimum": "$(var.Version)",
        "IncludeMinimum": "no",
        "OnlyDetect": "yes",
        "Property": "NEWERPRODUCTDETECTED",
    }, row
    assert re.search(r'<Property Id="ALLOWDOWNGRADE" Secure="yes" />', wxs)
    assert re.search(r'<Property Id="DOWNGRADEPROPERTY" Value="ALLOWDOWNGRADE" />', wxs)
    launches = re.findall(
        r'<Launch\s+Condition="([^"]*)"\s+Message="([^"]*)"\s*/>', wxs
    )
    gates = [launch for launch in launches if "NEWERPRODUCTDETECTED" in launch[0]]
    assert gates == [
        (
            "Installed OR NOT NEWERPRODUCTDETECTED OR ALLOWDOWNGRADE = &quot;1&quot;",
            gates[0][1] if gates else "",
        )
    ], launches
    assert "pass ALLOWDOWNGRADE=1 to msiexec" in gates[0][1]
    assert not re.search(r"[\[\]{}]", gates[0][1]), "MSI formatting would read it"
    # The bootstraps pass it only under their override, which
    # Confirm-ReleaseMsi refuses for an MSI that does not name it.
    for path in (SETUP, UPDATE):
        text = _read(path)
        assert re.search(
            r'if \(\$env:FIVENINES_ALLOW_DOWNGRADE -eq "1"\) \{\s*\$msiArgs \+= "ALLOWDOWNGRADE=1"\s*\}\s*(if \(\$NoAutoUpdate\) \{\s*\$msiArgs \+= "AUTOUPDATE=0"\s*\}\s*)?\$secretsFile = [^\n]+\s*try \{\s*\$msiArgs \+= [^\n]+\s*\$exitCode = Invoke-Msiexec -Arguments \$msiArgs',
            text,
        ), path
        assert (
            '(Get-MsiProperty -MsiPath $MsiPath -Name "DOWNGRADEPROPERTY") -cne "ALLOWDOWNGRADE"'
            in text
        ), path
    smoke = _job(_read(WINDOWS_WORKFLOW), "smoke-msi-upgrade")
    start = smoke.index("      - name: Downgrade from the next version")
    end = smoke.index("      - name: ", start + 1)
    step = smoke[start:end]
    next_install = step.index('"/i fivenines-agent-next.msi TOKEN=$token /qn')
    refused = step.index('"/i old-1.24.7.msi TOKEN=$token /qn')
    unasked = step.index('"/i fivenines-agent.msi TOKEN=$token /qn')
    downgrade = step.index('"/i fivenines-agent.msi TOKEN=$token ALLOWDOWNGRADE=1 /qn')
    assert next_install < refused < unasked < downgrade
    assert "A newer version of Fivenines Agent is already installed" in step
    assert '-Pattern "pass ALLOWDOWNGRADE=1 to msiexec"' in step
    assert 'throw "the refused downgrade stopped the agent' in step
    assert 'throw "the refused downgrade changed the service' in step
    assert "FailureActions={4}" in step
    # A function returning one product returns it unwrapped, whose .Count
    # Windows PowerShell 5.1 does not have.
    assert not re.search(r"[^@]\(Get-Products\)|= Get-Products", step)
    assert '-Pattern "fivenines-agent: Stopped"' in step
    for check in (
        'if ($after -ne $before) { throw "the downgrade changed the service',
        'throw "the downgrade replaced the account"',
        'throw "the downgrade did not keep TOKEN"',
        'throw "the downgraded agent did not keep running on one process"',
    ):
        assert check in step, check
    # old-1.24.7.msi is the upgrade step's, pinned by its digest.
    assert smoke.index("- name: Upgrade from v1.22.1 and v1.24.7") < start


# Value: protects=the first start of an agent upgraded from a release whose package still uses the Restart Manager (every release up to 1.24.2): that release's own removal registers the files the running agent holds unless the service is already stopped; fails_when=the stop moves into the deferred script (which runs after RemoveExistingProducts), after RemoveExistingProducts, off upgrades, fails the install when it fails, stops waiting or waits without a bound, no longer waits for the WinSW and agent processes to exit (the SCM reads Stopped before they have), loads a cmdlet before PSModulePath is reset to PowerShell's own modules (the action runs as the installing user, elevated), names another service, or carries a square bracket or brace MSI's formatting would read; why_new=only the Windows E2E upgrades from v1.22.1, and loses the race only some of the time; seam=none; no_claim=that PowerShell stops the service, which the E2E's upgrade.log ("fivenines-agent: Stopped") and its no-unexpected-stop check show
def test_upgrade_stops_the_old_agent_before_removing_its_release():
    wxs = _xml_without_comments(PRODUCT_WXS)
    custom = re.search(r'<CustomAction Id="StopAgentServiceForUpgrade"([^>]*)/>', wxs)
    assert custom, "no CustomAction StopAgentServiceForUpgrade"
    for attribute in (
        'DllEntry="WixQuietExec"',
        'Execute="immediate"',
        'Return="ignore"',
    ):
        assert attribute in custom.group(1), f"the stop lacks {attribute}"
    assert re.findall(r'<Custom Action="StopAgentServiceForUpgrade"([^>]*)/>', wxs) == [
        ' Before="RemoveExistingProducts" Condition="WIX_UPGRADE_DETECTED" '
    ]
    # RemoveExistingProducts right after InstallValidate (the default), so the
    # earlier release is removed before the deferred script, outside it.
    major = re.search(r"<MajorUpgrade\s([^>]*)/>", wxs)
    assert major and "Schedule=" not in major.group(1)

    setter = re.search(
        r'<SetProperty Id="WixQuietExecCmdLine"\s+Value="([^"]*)"([^>]*)/>', wxs
    )
    assert setter, "the immediate WixQuietExec reads WixQuietExecCmdLine"
    assert 'Before="StopAgentServiceForUpgrade"' in setter.group(2)
    assert 'Sequence="execute"' in setter.group(2)
    command = setter.group(1).replace("&quot;", '"').replace("&amp;", "&")
    assert not re.search(r"[\[\]{}]", command), "MSI formatting reads [ ] { }"
    assert command.startswith('"powershell.exe" -NoProfile -NonInteractive ')
    script = command.split(" -Command ", 1)[1].strip('"')
    steps = [step.strip() for step in script.split(";")]
    assert steps[:5] == [
        "$env:PSModulePath = $PSHOME + '\\Modules'",
        # The Windows Update helper's run uses the same executable: stopped
        # first, before Get-Service (which ends the command on a host
        # without the service), the wait below then covering it.
        "Stop-ScheduledTask -TaskPath '\\Fivenines\\'"
        " -TaskName 'fivenines-agent-update-helper' -ErrorAction SilentlyContinue",
        "$s = Get-Service -Name 'fivenines-agent' -ErrorAction Stop",
        "& sc.exe stop 'fivenines-agent' | Out-Null",
        "$s.WaitForStatus('Stopped', '00:01:00')",
    ], steps
    # Stopped is reported before WinSW and the agent it killed have exited.
    assert (
        steps[5]
        == "$names = 'fivenines-agent-service', 'fivenines-agent-windows-amd64'"
    )
    assert steps[6] == (
        "Get-Process -Name $names -ErrorAction SilentlyContinue"
        " | Wait-Process -Timeout 60"
    )
    for name in ("fivenines-agent-service.exe", "fivenines-agent-windows-amd64.exe"):
        assert f'Name="{name}"' in wxs, f"no installed file {name}"


# Value: protects=the agent of an earlier release whose removal fails during an upgrade (#293's stop runs before RemoveExistingProducts, outside any rollback, so that release stays installed with its agent stopped), and no boot starting a service left on LocalSystem by such a failure (a release up to 1.24.6 registers its service automatic and LocalSystem, and its rollback leaves that registration); fails_when=a bootstrap exits on an msiexec failure without the fallback, the fallback starts the agent when it was not running before msiexec (an agent the operator stopped) or when this run's MSI log does not show the stop (a 1618 never ran the package; another installer may be setting up the service), starts it with a call that waits for Running (a hang before the failure is reported), starts a service that is not on its account, or leaves such a service automatic (only declined to start it, so the next boot ran it as SYSTEM); why_new=no Windows job makes an upgrade's removal fail (windows.yml runs the fallback function itself, on a LocalSystem service and on its account); seam=none; no_claim=that the log line is written, which the E2E's upgrade.log ("fivenines-agent: Stopped") shows
@pytest.mark.parametrize("path", [SETUP, UPDATE])
def test_bootstrap_restarts_the_agent_when_the_upgrade_fails(path):
    code = _code(path)
    running = code.index(
        '$agentWasRunning = @(Get-Service -Name "fivenines-agent"'
        ' -ErrorAction SilentlyContinue | Where-Object Status -eq "Running").Count -gt 0'
    )
    assert running < code.index("$exitCode = Invoke-Msiexec -Arguments $msiArgs")
    failed = re.search(
        r"\} elseif \(\$exitCode -ne 0\) \{\n(.*?)\n\s*exit \$exitCode\n", code, re.S
    )
    assert failed, "no msiexec failure branch"
    lines = [line.strip() for line in failed.group(1).splitlines()]
    assert lines[0] == (
        "Restore-AgentServiceAfterFailure -WasRunning $agentWasRunning -LogFile $LogFile"
    ), lines
    assert "Start-Service" not in failed.group(1)
    assert "sc.exe" not in failed.group(1)

    fallback = [
        line.strip()
        for line in _strip_comments(
            _function(path, "Restore-AgentServiceAfterFailure")
        ).splitlines()
    ]
    body = "\n".join(fallback)
    # Not on its account: made manual-start before anything else, whatever
    # ran before msiexec, and never started.
    off_account = re.search(
        r"if \(-not \(Test-ServiceRunsAsAgentAccount\)\) \{\n(.*?)\nreturn\n\}",
        body,
        re.S,
    )
    assert off_account, body
    assert off_account.group(1).startswith("if (Set-AgentServiceDemandStart) {")
    assert "sc.exe start" not in off_account.group(1)
    assert "manual start" in off_account.group(1)
    assert body.index("Test-ServiceRunsAsAgentAccount") < body.index("if ($WasRunning")
    # On its account: started again only after the upgrade's own stop, with
    # sc.exe (which returns once the SCM accepts it).
    assert fallback[-4:] == [
        "if ($WasRunning -and (Select-String -LiteralPath $LogFile"
        ' -SimpleMatch "fivenines-agent: Stopped" -Quiet -ErrorAction SilentlyContinue)) {',
        "& sc.exe start fivenines-agent | Out-Null",
        "}",
        "}",
    ], fallback
    assert "Start-Service" not in body and "Restart-Service" not in body
    assert "& sc.exe config fivenines-agent start= demand | Out-Null" in _function(
        path, "Set-AgentServiceDemandStart"
    )
    # Never a LocalSystem, LocalService or NetworkService service: the check
    # resolves the registered account and refuses their SIDs, or anything it
    # cannot read.
    check = _function(path, "Test-ServiceRunsAsAgentAccount")
    assert "Services\\fivenines-agent" in check and "-Name ObjectName" in check
    assert (
        "(Resolve-ServiceAccountSid $objectName).Value -notin"
        ' @("S-1-5-18", "S-1-5-19", "S-1-5-20")' in check
    )
    assert re.search(r"\} catch \{\s*return \$false\s*\}", check)
    assert check.count("return $true") == 0
    # The line it looks for is the one the MSI's stop prints.
    assert "'fivenines-agent: ' + $s.Status" in _read(PRODUCT_WXS)


# Value: protects=no start of a service that does not run as its own account on a run that succeeded: a run over the version already installed is a maintenance pass that never reaches the MSI's account step, so a service an earlier failure left on LocalSystem was started as SYSTEM by the final Start-Service (and by the in-place password step's restart); fails_when=a bootstrap starts or restarts the service without Confirm-AgentServiceAccount right before, the check stops making such a service manual-start, or its refusal stops exiting 1; why_new=windows.yml runs it on a LocalSystem service only after an MSI build; seam=none; no_claim=that the maintenance pass reaches the check, which windows.yml's same-version run shows
@pytest.mark.parametrize("path", [SETUP, UPDATE])
def test_bootstrap_starts_the_service_only_on_its_account(path):
    # Every start the script makes: the in-place step's restart, the final
    # start, and the failure fallback's (test above). A new one needs a guard.
    sites = re.findall(
        r"[^\n]*\b(?:Start-Service|Restart-Service|sc\.exe start)\b[^\n]*",
        _strip_comments(_read(path)),
    )
    assert sorted(site.strip() for site in sites) == [
        "& sc.exe start fivenines-agent | Out-Null",
        'Restart-Service -Name "fivenines-agent" -ErrorAction Stop',
        'Start-Service -Name "fivenines-agent" -ErrorAction Stop',
    ], sites
    assert "sc.exe start" in _function(path, "Restore-AgentServiceAfterFailure")
    main = _main(path)
    assert re.search(
        r"try \{\n\s*Confirm-AgentServiceAccount\n\s*\} catch \{\n"
        r"\s*Write-Error \$_ -ErrorAction Continue\n\s*exit 1\n\}\n"
        r"Start-Service -Name \"fivenines-agent\" -ErrorAction Stop\n",
        main,
    ), "the final Start-Service is not preceded by the account check"
    preflight = _strip_comments(_function(path, "Invoke-AccountPreflight"))
    assert re.search(
        r"\n\s*Confirm-AgentServiceAccount\n"
        r"\s*Restart-Service -Name \"fivenines-agent\" -ErrorAction Stop\n",
        preflight,
    ), "the in-place step's restart is not preceded by the account check"
    confirm = _strip_comments(_function(path, "Confirm-AgentServiceAccount"))
    assert confirm.index(
        "if (Test-ServiceRunsAsAgentAccount) { return }"
    ) < confirm.index("Set-AgentServiceDemandStart")
    assert "throw" in confirm
    assert "Start-Service" not in confirm and "sc.exe start" not in confirm


def _xml_without_comments(path):
    # A commented-out element is not one.
    return re.sub(r"<!--.*?-->", "", _read(path), flags=re.S)


def _set_property(wxs, action):
    found = re.findall(r'<SetProperty Id="%s"\s+Value="([^"]*)"' % action, wxs)
    assert len(found) == 1, f"expected one SetProperty for {action}"
    return found[0]


def _assert_checked_deferred_before_start(wxs, action):
    """A deferred, elevated, checked WixQuietExec custom action, run on a fresh
    install or major upgrade (NOT Installed) before StartAgentService."""
    custom = re.search(r'<CustomAction Id="%s"([^>]*)/>' % action, wxs)
    assert custom, f"no CustomAction {action}"
    for attribute in (
        'DllEntry="WixQuietExec"',
        'Execute="deferred"',
        'Impersonate="no"',
        'Return="check"',
    ):
        assert attribute in custom.group(1), f"{action} lacks {attribute}"
    after = dict(
        re.findall(
            r'<Custom Action="([^"]+)" After="([^"]+)" Condition="NOT Installed" />',
            wxs,
        )
    )
    assert action in after, f"{action} is not scheduled on NOT Installed"
    step, chain = "StartAgentService", []
    while step in after and step not in chain:
        chain.append(step)
        step = after[step]
    assert action in chain[1:], f"{action} does not run before StartAgentService"
    assert step == "InstallServices", "the chain does not start after InstallServices"


def _pem_body(text):
    match = re.search(
        r"-----BEGIN PUBLIC KEY-----\n(.*?)-----END PUBLIC KEY-----", text, re.S
    )
    assert match, "no public key"
    return "".join(match.group(1).split())


# Value: protects=the release key the Windows bootstraps check SHA256SUMS.sig with; fails_when=the key is rotated in fivenines_common.sh (and the four shell installers) but not in the two bootstraps, which would then refuse every release, or the other way round; why_new=ci/build-scripts.sh compares the shell copies only; seam=none; no_claim=that the key verifies a release, which windows.yml checks against the published SHA256SUMS
@pytest.mark.parametrize("path", [SETUP, UPDATE])
def test_bootstrap_embeds_the_release_key_of_the_shell_installers(path):
    shell = _pem_body(_function_text("fivenines_common.sh", "release_signing_pubkey"))
    assert _pem_body(_function(path, "Get-ReleaseSigningKey")) == shell


def _function_text(path, name):
    match = re.search(r"(?ms)^%s\(\) \{.*?^\}" % re.escape(name), _read(path))
    assert match, f"{name} not found in {path}"
    return match.group(0)


def _main(path):
    """The script's top level: its comments and every function removed."""
    raw = _read(path)
    for match in re.finditer(r"(?ms)^function [\w-]+ \{.*?^\}", _read(path)):
        raw = raw.replace(match.group(0), "")
    return _strip_comments(raw)


# Value: protects=the MSI the bootstraps hand to an elevated msiexec; fails_when=the check against the signed SHA256SUMS moves after the preflight's msiexec /a or the install's msiexec /i, or its refusal stops exiting; why_new=windows.yml tests the helpers, and its E2E pins a digest, so the order of the main flow runs nowhere unpinned; seam=none; no_claim=that the check itself is right, which windows.yml proves under PowerShell 5.1
@pytest.mark.parametrize("path", [SETUP, UPDATE])
def test_bootstrap_checks_the_msi_before_msiexec_reads_it(path):
    code = _main(path)
    download = code.index("Save-ReleaseFile -Uri $MsiUrl -OutFile $MsiPath")
    check = re.search(
        r"\$msiVersion = Confirm-ReleaseMsi -MsiPath \$MsiPath -MsiUrl \$MsiUrl -WorkDir \$WorkDir ",
        code,
    )
    assert check, f"{path} does not check the MSI"
    assert download < check.start()
    after = code.split(check.group(0), 1)[1]
    handled = after[: after.index("Invoke-AccountPreflight")]
    assert re.match(
        r"[^\n]*\n\} catch \{\n\s*Write-Error [^\n]*\n\s*exit 1\n\}", handled
    ), f"{path} goes on after a refused MSI"
    for msiexec in ("Invoke-AccountPreflight", "Invoke-Msiexec", "Unblock-File"):
        assert check.start() < code.index(
            msiexec
        ), f"{path} runs {msiexec} before the MSI is checked"
    # The manifest is fetched once, in the one helper, beside the MSI.
    helper = _function(path, "Confirm-ReleaseMsi")
    assert helper.count('($base + "SHA256SUMS")') == 1
    assert helper.count('($base + "SHA256SUMS.sig")') == 1
    assert "Join-Path $WorkDir" in helper


# Value: protects=the time an install or an update spends downloading under Windows PowerShell 5.1, whose progress display took 35 s for a 21 MB MSI that arrives in under one; fails_when=a bootstrap calls Invoke-WebRequest outside Save-ReleaseFile, or that function shows the progress again, or the whole script stops showing any; why_new=the E2E installs either way, only slower; seam=none; no_claim=the time itself, measured on a runner in the pull request
@pytest.mark.parametrize("path", [SETUP, UPDATE])
def test_bootstrap_downloads_without_the_progress_display(path):
    code = _code(path)
    helper = _strip_comments(_function(path, "Save-ReleaseFile"))
    assert code.count("Invoke-WebRequest") == helper.count("Invoke-WebRequest") == 1
    assert code.count("$ProgressPreference") == 1
    assert helper.index('$ProgressPreference = "SilentlyContinue"') < helper.index(
        "Invoke-WebRequest"
    )


# Value: protects=the TOKEN file, and the command line of an MSI given TOKEN=<value>, one argument only while the value is one word without a quote; fails_when=a bootstrap passes -Token or the TOKEN file to msiexec unchecked, or with another alphabet than the agent's; why_new=the agent-side check covers only what the agent writes; seam=none; no_claim=that the server's tokens fit, which the server's generators (UUID, hex) do
@pytest.mark.parametrize("path, variable", [(SETUP, "Token"), (UPDATE, "token")])
def test_bootstrap_validates_the_token_before_msiexec(path, variable):
    code = _main(path)
    check = code.index("if (-not (Test-AgentToken $%s)) {" % variable)
    assert check < code.index("Save-ReleaseFile -Uri $MsiUrl")
    assert check < code.index("Get-SecretArguments")
    download = code.index("Save-ReleaseFile -Uri $MsiUrl")
    assert "exit 1" in code[:download].split("Test-AgentToken", 1)[1]
    pattern = re.search(
        r"-cmatch '\^(\[[^\]]+\]\{\d+,\d+\})\\z'", _function(path, "Test-AgentToken")
    )
    assert pattern, "Test-AgentToken's pattern changed shape"
    from fivenines_agent.synchronizer import TOKEN_PATTERN

    assert pattern.group(1) == TOKEN_PATTERN.pattern


# Value: protects=the MSI the bootstraps install being the release they were served, not any earlier one: every earlier release's SHA256SUMS is genuinely signed too, so on a fresh install (or an installed version that does not parse) a mirror could serve an older release's manifest and MSI, which the signature and digest checks accept (every release up to 1.24.6 registers an automatic LocalSystem placeholder); fails_when=Confirm-ReleaseMsi stops requiring VERSION in the manifest, stops checking VERSION's digest or its MAJOR.MINOR.PATCH shape, stops comparing it with the MSI's ProductVersion, lets a missing ProductVersion through on any path, lets an installed agent whose version does not parse, or an MSI older than the installed agent, through without FIVENINES_ALLOW_DOWNGRADE=1, or a bootstrap stops saying whether an agent is installed; why_new=windows.yml runs the refusals on a Windows runner after the MSI build only; seam=none; no_claim=that the comparison is right on Windows, which windows.yml's "Verify the bootstraps' MSI check against a signed release" step runs
@pytest.mark.parametrize("path", [SETUP, UPDATE])
def test_bootstrap_requires_the_signed_version_of_the_msi(path):
    helper = _strip_comments(_function(path, "Confirm-ReleaseMsi"))
    branch_start = helper.index("} else {\n            $base = ")
    branch_end = helper.index("if ($actual -ne $expected)")
    manifest_branch = helper[branch_start:branch_end]
    # VERSION is listed, fetched once beside the manifest, checked against
    # its digest and read as MAJOR.MINOR.PATCH, on the manifest path only.
    assert '$versionDigest = Get-ManifestDigest -Manifest $text -Name "VERSION"' in (
        manifest_branch
    )
    assert re.search(r"if \(-not \$versionDigest\) \{\s*throw ", manifest_branch)
    assert helper.count('($base + "VERSION")') == 1
    assert '($base + "VERSION")' in manifest_branch
    assert '$versionPath = Join-Path $WorkDir "VERSION"' in manifest_branch
    assert re.search(
        r"if \(\$versionActual -ne \$versionDigest\) \{\s*throw ", manifest_branch
    )
    assert r"$releaseVersion -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+\z'" in manifest_branch
    assert "FIVENINES_AGENT_SHA256" not in manifest_branch
    # The ProductVersion: read and parsed on every path (before the
    # FIVENINES_SKIP_VERIFY branch that skips Authenticode), and equal to
    # VERSION whenever VERSION was read.
    unreadable = helper.index("if (-not $msiVersion) {")
    assert re.match(r"if \(-not \$msiVersion\) \{\s*throw ", helper[unreadable:])
    assert unreadable < helper.index('if ($env:FIVENINES_SKIP_VERIFY -ne "1")')
    assert re.search(
        r"if \(\$releaseVersion\) \{\s*if \(\$msiVersion -ne \(& \$parse \$releaseVersion\)\) \{\s*throw ",
        helper,
    )
    # A missing fourth component reads as 0, as Windows Installer reads it.
    assert "[Math]::Max($parsed.Build, 0), [Math]::Max($parsed.Revision, 0)" in helper
    # An installed agent: neither an older MSI nor an unparsable installed
    # version without the Linux installers' override.
    installed = helper.split("if ($Installed) {", 1)[1]
    assert re.search(
        r'if \(-not \$old\) \{\s*if \(\$env:FIVENINES_ALLOW_DOWNGRADE -ne "1"\) \{\s*throw ',
        installed,
    )
    assert re.search(
        r'\} elseif \(\$msiVersion -lt \$old\) \{\s*if \(\$env:FIVENINES_ALLOW_DOWNGRADE -ne "1"\) \{\s*throw ',
        installed,
    )
    call = re.search(r"\$msiVersion = Confirm-ReleaseMsi ([^\n]+)", _main(path))
    assert call and " -Installed " in call.group(
        1
    ), "the bootstrap does not say whether an agent is installed"


# Value: protects=the service's account after a repair: a repair (msiexec /f, Repair in Apps & Features) runs InstallServices again, which registers the service with no account, while the account step, the delayed start, the recovery and the start run on NOT Installed only, so nothing switched it back; fails_when=the launch condition goes or stops being on REINSTALL alone (a condition that also blocked a first install, an upgrade, an uninstall or the same-version maintenance pass would break those), its message names a property MSI formatting would read, ARPNOREPAIR goes, or windows.yml stops running the refused repair; why_new=only the Windows E2E runs a repair, after a build; seam=none; no_claim=that Windows Installer fails the repair before any change, which the E2E checks (exit code, the message in repair.log, the service's account, start type and process unchanged)
def test_msi_refuses_a_repair():
    wxs = _xml_without_comments(PRODUCT_WXS)
    launches = re.findall(
        r'<Launch\s+Condition="([^"]*)"\s+Message="([^"]*)"\s*/>', wxs
    )
    repairs = [launch for launch in launches if "REINSTALL" in launch[0]]
    assert len(repairs) == 1, launches
    condition, message = repairs[0]
    assert condition == "NOT REINSTALL"
    assert "fivenines_setup.ps1" in message
    assert not re.search(r"[\[\]{}]", message), "MSI formatting would read it"
    # The remedy it gives names parameters the bootstraps declare.
    assert "fivenines_uninstall.ps1 -KeepAccount" in message
    assert "fivenines_setup.ps1 -Token" in message
    assert "keepaccount" in _declared_parameters(UNINSTALL)
    assert "token" in _declared_parameters(SETUP)
    assert re.search(r'<Property Id="ARPNOREPAIR" Value="[^"]+"', wxs)
    # What a repair would skip: the account switch and the delayed start.
    for action in ("CreateServiceAccount", "ConfigureServiceStart"):
        assert re.search(
            r'<Custom Action="%s" [^>]*Condition="NOT Installed" />' % action, wxs
        )
    smoke = _job(_read(WINDOWS_WORKFLOW), "smoke-msi")
    repair = smoke.index(
        'msiexec -ArgumentList "/fa fivenines-agent.msi /qn /l*v repair.log"'
    )
    assert repair < smoke.index("- name: Uninstall MSI silently")
    step_start = smoke.rindex("      - name: ", 0, repair)
    step_end = smoke.index("      - name: Uninstall MSI silently")
    step = smoke[step_start:step_end]
    assert "Repairing the Fivenines Monitoring Agent is not supported" in step
    assert message.startswith(
        "Repairing the Fivenines Monitoring Agent is not supported"
    )
    assert "$after -ne $before" in step


def test_every_uninstall_in_the_workflow_checks_msiexecs_exit_code():
    """A plain `msiexec /x` run without looking at its exit code let a failed
    uninstall pass. Only the updater step's cleanup, in its finally block after
    the checked uninstall, ignores it. A run that accepts 3010 passes
    /norestart: under /qn alone msiexec would restart the runner itself."""
    lines = _read(WINDOWS_WORKFLOW).splitlines()
    unchecked, checked = [], 0
    for i, line in enumerate(lines):
        if not re.search(r'Start-Process msiexec -ArgumentList "/x ', line):
            continue
        run = re.match(
            r"\s*\$(p|code) = \(?Start-Process .* -Wait -PassThru(\)\.ExitCode)?$", line
        )
        guard = None
        if run:
            exit_code = r"\$code" if run.group(1) == "code" else r"\$p\.ExitCode"
            guard = re.search(
                rf"^\s*if \({exit_code} (-ne 0|-notin 0, 3010)\) \{{ throw ",
                "\n".join(lines[i:][1:3]),
                re.M,
            )
        if guard and ("3010" not in guard.group(1) or " /norestart " in line):
            checked += 1
        else:
            unchecked.append(line.strip())
    assert unchecked == [
        "if (@(Get-Products).Count -gt 0) "
        '{ Start-Process msiexec -ArgumentList "/x `"$msi`" /qn" -Wait | Out-Null }'
    ]
    assert checked == 9


def test_the_e2e_jobs_start_together_and_rename_the_groups_first():
    """The E2E's jobs share no machine: each renames the built-in groups
    before its first install, or its installs would find them by their English
    names, and none waits for another."""
    workflow = _read(WINDOWS_WORKFLOW)
    first_install = {
        "smoke-msi": "- name: Install MSI silently",
        "smoke-msi-upgrade": "- name: Upgrade from v1.22.1",
        "smoke-msi-updater": "- name: The updater installs, switches back",
        "smoke-msi-helper": "- name: An install without UPDATEHELPER installs",
        "smoke-msi-folder": "- name: Install, upgrade and remove the agent in named",
        "smoke-msi-own-server": "- name: Install, update, roll back and remove with",
        "smoke-msi-updater-cut": "- name: Cut an update in the middle, and let",
        "smoke-msi-over-published": "- name: Install this build over the published",
    }
    for name, step in first_install.items():
        job = _job(workflow, name)
        assert _job_needs(job) == ["build-msi"], name
        rename = job.index("- name: Rename the built-in groups as a German Windows")
        assert rename < job.index(step), name
        assert workflow.count(step) == 1, step
    # Uploading two artifacts of one name in a run fails.
    names = re.findall(r"(?m)^          name: (msi-logs.*)$", workflow)
    assert sorted(names) == [
        "msi-logs",
        "msi-logs-folder-${{ matrix.part }}",
        "msi-logs-helper",
        "msi-logs-over-published-${{ matrix.os }}",
        "msi-logs-own-server",
        "msi-logs-updater",
        "msi-logs-updater-cut",
        "msi-logs-upgrade",
    ]


def test_the_uninstall_step_fails_on_a_surviving_install_directory():
    """The step used to print what stayed and pass."""
    name = "- name: Verify uninstall removed the service and the install directory"
    step = _read(WINDOWS_WORKFLOW).split(name)[1].split("\n      - name: ")[0]
    assert re.search(
        r'\$installDir = Join-Path \$env:ProgramFiles "fivenines-agent"\n'
        r"\s*if \(Test-Path -LiteralPath \$installDir\) \{\n"
        r"[^}]*\n\s*throw ",
        step,
    )


# The top-level names of every released MSI up to v1.24.11, read from their
# File tables.
RELEASED_TOP_LEVEL_NAMES = (
    "_internal",
    "CHECK_IMPORTS",  # v1.24.9 on
    "CreateServiceAccount.ps1",
    "DelegateWmiStorageNamespace.ps1",
    "SetTokenFileAcl.ps1",  # up to v1.24.7
    "fivenines-agent-service.exe",
    "fivenines-agent-service.xml",
    "fivenines-agent-windows-amd64.exe",
    "fivenines_updater.ps1",  # v1.24.9 on
)
NAMED_FOLDER = "NOT Installed AND NOT INSTALLFOLDER ~= DefaultInstallFolder"


def _folder_script(action):
    """The inline PowerShell of CheckInstallFolder or SecureInstallFolder."""
    found = re.findall(
        r'<Property Id="%sScript" Value="([^"]*)" />' % action,
        _xml_without_comments(PRODUCT_WXS),
    )
    assert len(found) == 1, f"expected one {action}Script"
    return found[0].replace("&amp;", "&").replace("&gt;", ">").replace("&lt;", "<")


def _command_setters(wxs):
    """(attributes, value) of each SetProperty of WixQuietExecCmdLine, the
    command every immediate WixQuietExec reads."""
    setters = []
    for element in re.findall(r"<SetProperty\s([^>]*)/>", wxs):
        attributes = dict(re.findall(r'(\w+)="([^"]*)"', element))
        if attributes["Id"] == "WixQuietExecCmdLine":
            setters.append(attributes)
    return setters


# Value: protects=a folder named in INSTALLFOLDER is ready before a file is written in it or anything runs from it, and a refusal comes while nothing has changed; fails_when=either action is unchecked, deferred where it must be immediate or the reverse, scheduled after the installed release's stop, after InstallFiles, or on another condition, or an action running an installed file moves before InstallFiles; why_new=the smoke-msi-folder job installs only after a push and a build; seam=none; no_claim=that Windows Installer runs them in this order, which that job's logs show
def test_a_named_install_folder_is_ready_before_a_file_is_written():
    wxs = _xml_without_comments(PRODUCT_WXS)
    for action, attributes in (
        ("CheckInstallFolder", ('Execute="immediate"', 'Return="check"')),
        (
            "SecureInstallFolder",
            ('Execute="deferred"', 'Impersonate="no"', 'Return="check"'),
        ),
    ):
        custom = re.search(r'<CustomAction Id="%s"([^>]*)/>' % action, wxs)
        assert custom, f"no CustomAction {action}"
        for attribute in ('DllEntry="WixQuietExec"', *attributes):
            assert attribute in custom.group(1), f"{action} lacks {attribute}"
    schedule = {
        action: (where, anchor, condition)
        for action, where, anchor, condition in re.findall(
            r'<Custom Action="(\w+)" (Before|After)="(\w+)" Condition="([^"]*)" />',
            wxs,
        )
    }
    assert len(schedule) == wxs.count("<Custom Action=")
    assert schedule["CheckInstallFolder"] == (
        "Before",
        "SetWixQuietExecCmdLine",
        NAMED_FOLDER,
    )
    assert schedule["StopAgentServiceForUpgrade"][:2] == (
        "Before",
        "RemoveExistingProducts",
    )
    assert schedule["SecureInstallFolder"] == ("Before", "InstallFiles", NAMED_FOLDER)
    # Whatever runs an installed file comes after InstallServices (itself
    # after InstallFiles), or belongs to a removal.
    runs = re.findall(
        r'<SetProperty Id="(\w+)"\s+Value="[^"]*\[(?:#\w+|INSTALLFOLDER)\][^"]*"', wxs
    )
    runs.remove("SecureInstallFolder")
    assert len(runs) >= 7, runs
    for action in runs:
        where, anchor, condition = schedule[action]
        if where == "Before":
            assert anchor == "RemoveFiles", action
            assert condition.startswith("REMOVE = &quot;ALL&quot;"), action
            continue
        while anchor != "InstallServices":
            where, anchor, _ = schedule[anchor]
            assert where == "After", action


# Value: protects=the folder's actions run nothing from the folder and pass its name as data; fails_when=a script is run by path or in a script engine, is encoded, holds a character Windows Installer's formatting or the command line reads (a square bracket, a double quote, a number sign that would comment out the rest), the name is placed before the last statement, which exits, or a name holding a square bracket is let through; why_new=a formatted-away type name failed every named install with 1603, seen only on a Windows runner; seam=none; no_claim=that PowerShell reads such names as they are, which the smoke-msi-folder job's names show
@pytest.mark.parametrize("action", ["CheckInstallFolder", "SecureInstallFolder"])
def test_the_folder_actions_are_inline_and_read_the_name_as_data(action):
    wxs = _xml_without_comments(PRODUCT_WXS)
    commands = {
        "CheckInstallFolder": [
            setter["Value"]
            for setter in _command_setters(wxs)
            if setter["Before"] == "CheckInstallFolder"
        ],
        "SecureInstallFolder": [_set_property(wxs, "SecureInstallFolder")],
    }[action]
    assert commands == [
        "&quot;powershell.exe&quot; -NoProfile -NonInteractive"
        " -ExecutionPolicy Bypass -Command"
        f" &quot;[{action}Script] #|[INSTALLFOLDER]|&quot;"
    ]
    script = _folder_script(action)
    assert not re.search(r'[\[\]"#]', script)
    # Every statement ends in a semicolon: line ends are read as spaces.
    # Both ways out exit, so what follows, a name's own line end included,
    # is never reached.
    ending = script.splitlines()[-4:]
    assert (
        ending[-1] == "exit 0;"
        if action == "CheckInstallFolder"
        else ending[-2:]
        == [
            "  exit 1;",
            "}",
        ]
    ), ending
    if action == "SecureInstallFolder":
        body = script.split("\n} catch {\n")
        assert len(body) == 2 and body[0].endswith("\n  exit 0;")
    # The modules are PowerShell's own, set before a cmdlet is looked up.
    assert script.splitlines()[:2] == [
        "$ErrorActionPreference = 'Stop';",
        "$env:PSModulePath = $PSHOME + '\\Modules';",
    ]
    assert "::CommandLine.Split('|')" in script
    assert "$parts.GetValue($parts.Length - 2)" in script
    assert not re.search(r"(?i)invoke-expression|\biex\b|scriptblock", script)
    assert '<Launch Condition="Installed OR NOT INSTALLFOLDER &gt;&lt; ' in wxs
    assert not re.search(r'(?i)Script="(vb|j)script"|VBScriptCall|JScriptCall', wxs)


# Value: protects=the agent's folder: Administrators own it, nothing is inherited, SYSTEM and Administrators have full control and Users read and execute, by SID, before a file is written and until the removal; fails_when=the descriptor changes, is no longer given in the call that makes the folder, is not read back, the folder may hold something, or anything else in the package sets permissions or makes a folder there; why_new=the smoke-msi-folder job reads the result only after a push and a build; seam=none; no_claim=that NTFS gives the files the folder's entries, which that job compares one by one
def test_the_install_folder_is_made_with_its_permissions():
    script = _folder_script("SecureInstallFolder")
    assert re.findall(r"\$sddl = '([^']*)';", script) == [
        "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"
    ]
    made = script.index("$null = $folders::CreateDirectory($folder, $security);")
    confirms = [m.start() for m in re.finditer(r"& \$confirm;", script)]
    entered = script.index("$environment::CurrentDirectory = $folder;")
    read = script.index("if ($now -ne $sddl) { throw")
    empty = script.index("if (@($folders::GetFileSystemEntries($folder)).Count)")
    assert made < confirms[1] < entered < confirms[2] < read < empty
    assert empty < script.index("is writable by administrators only.")
    # What was there is moved beside it; only an empty folder is deleted.
    assert "$aside = $folder + '.previous-' + (New-Guid).ToString('N');" in script
    assert re.findall(r"\$(?:folders|files)::Delete\([^)]*\)", script) == [
        "$folders::Delete($aside)"
    ]
    assert not re.search(r"(?i)remove-item|, \$true\)[^)]*delete", script)
    # A folder that cannot be moved is checked, then emptied: its permissions
    # are set after that, or Windows would give them to what it held.
    held = script.index("if (-not $moved) {")
    out = script.index("$folders::Move($entry, (Join-Path $aside")
    assert held < confirms[0] < out < made < confirms[1]
    assert confirms[1] < script.index("SetAccessControl($folder, $security)") < entered
    wxs = _xml_without_comments(PRODUCT_WXS)
    for element in (
        "PermissionEx",
        "<Permission ",
        "<CreateFolder",
        "MsiLockPermissionsEx",
        "icacls",
        "SetAccessControl",
    ):
        want = 1 if element == "SetAccessControl" else 0
        assert wxs.count(element) == want, element


# Value: protects=an operator's folder: one the agent would share, or whose permissions cannot be the agent's alone, is refused with nothing changed and a message saying what to do, and so is what cannot be read; fails_when=a case is dropped or passes, an unread folder passes, the message loses its way out, or the check changes anything; why_new=the smoke-msi-folder job runs the cases only after a push and a build; seam=none; no_claim=that each case is told apart on a real volume, which that job shows
def test_a_folder_that_cannot_be_the_agents_alone_is_refused():
    script = _folder_script("CheckInstallFolder")
    for reason in (
        "is not a folder of a local drive",
        "has a percent sign in its name",
        "is the root of a volume",
        "is on a volume without permissions (",
        "is a junction or a symbolic link",
        "is below a junction, a symbolic link or a mounted volume (",
        "is where the agent keeps its data",
        "is below a file (",
        "is not a folder",
        "holds other files (",
        "cannot be checked: ",
    ):
        assert f"$why = '{reason}" in script, reason
    assert "elseif ($folder -match '%') { $why = 'has a percent" in script
    # Any error of the reading is a refusal; only a folder that is not there
    # reads as absent.
    assert "\n} catch { $why = 'cannot be checked: ' + $_.Exception.Message };" in (
        script
    )
    assert re.findall(r"if \('([^)]*)' -notcontains .* \{ throw \}", script) == [
        "FileNotFoundException', 'DirectoryNotFoundException"
    ]
    # Every folder above is read. Only a link's or a mounted volume's tag
    # refuses (other features mark ordinary folders), and one that cannot be
    # read does too.
    assert (
        "    $above = $paths::GetDirectoryName($folder);\n"
        "    while ($above) {\n"
        "      $kind = & $attributes $above;\n"
        "      if ($null -ne $kind -and -not ($kind -band 0x10)) { $file = $above };\n"
        "      if ($kind -band 0x400) {\n"
        "        $tag = & fsutil.exe reparsepoint query $above;\n"
        "        if ($LASTEXITCODE -ne 0) { throw $above + ' cannot be read' };\n"
        "        if ($tag -match '0xA0000003|0xA000000C') { $link = $above };\n"
        "      };\n"
        "      $above = $paths::GetDirectoryName($above);\n"
        "    };\n" in script
    )
    # Told before a folder that is not there passes: past that, a refusal
    # would come after the installed release's removal.
    absent = script.index("elseif ($null -eq $found) { }")
    for name in ("$link", "$file", "$state"):
        assert script.index("elseif (%s) { $why" % name) < absent, name
    # The agent's data folders, which its account writes in, and all below.
    assert (
        "$state = 'fivenines_agent', 'fivenines_updater', 'fivenines_update_helper'"
        " | Where-Object { ($folder + '\\').StartsWith((Join-Path $data $_) + '\\',"
        " 'OrdinalIgnoreCase') };" in script
    )
    assert "GetFolderPath('CommonApplicationData')" in script
    assert re.search(
        r"if \(\$why\) \{\n  'The install folder ' \+ \$folder \+ ' ' \+ \$why \+ "
        r"'\. Nothing was changed\. Name a new or an empty folder of its own for the "
        r"agent in INSTALLFOLDER, or leave INSTALLFOLDER out\.';\n  exit 1;\n\};",
        script,
    )
    # It reads only.
    assert not re.search(
        r"(?i)::(Create|Delete|Move|Set|Write)|(Set|New|Remove|Move|Copy)-Item|"
        r"SetAccessControl|Set-Acl",
        script,
    )


# Value: protects=an upgrade over the folder an earlier release used: none of the package's own names there, of any release, reads as another's file; fails_when=a name a released MSI installed leaves the check's list, Product.wxs installs a new top-level file the list lacks, or WinSW is set to write its logs in the folder; why_new=the smoke-msi-folder job upgrades from one release only; seam=none; no_claim=files an operator added, which the check refuses
def test_the_folder_check_knows_every_name_a_release_installed():
    script = _folder_script("CheckInstallFolder")
    found = re.findall(r"\$ours = ('[^;]*');", script)
    assert len(found) == 1, found
    ours = re.findall(r"'([^']+)'", found[0])
    assert len(ours) == len(set(ours))
    wxs = _xml_without_comments(PRODUCT_WXS)
    installed = re.findall(r'<File Id="\w+"\s+Source="[^"]*"\s+Name="([^"]+)"', wxs)
    assert len(installed) == wxs.count("<File Id=") >= 8, installed
    assert set(ours) == set(RELEASED_TOP_LEVEL_NAMES) | set(installed)
    # The one harvested directory.
    assert re.findall(r'<Files Subdirectory="([^"]*)"', wxs) == ["_internal"]
    assert wxs.count("<Files ") == 1
    # Compared only over the installed service's own folder.
    assert "Services\\fivenines-agent' -ErrorAction SilentlyContinue).ImagePath" in (
        script
    )
    # WinSW's logs, its only files, are not in it.
    assert re.findall(r"<logpath>([^<]*)</logpath>", _read(WINSW_XML)) == [
        r"%ProgramData%\fivenines_agent\logs"
    ]


# Value: protects=the way out of an install that fails once the earlier release was removed; fails_when=the message stops naming the cause or what to do, or a failure passes; why_new=only the smoke-msi-folder job makes the step fail; seam=none; no_claim=that the second run works, which that job shows
def test_a_folder_that_cannot_be_prepared_says_what_to_do():
    script = _folder_script("SecureInstallFolder")
    assert script.endswith(
        "\n} catch {\n"
        "  'The install folder could not be prepared: ' +"
        " $_.Exception.GetBaseException().Message + ' Run the install again without"
        " INSTALLFOLDER, or close what holds the folder, empty it and run the"
        " install again.';\n"
        "  exit 1;\n}"
    )
    # The cause ends as a sentence.
    thrown = re.findall(r"throw \$folder \+ ([^}]*?);? \}", script)
    assert len(thrown) == 5
    for cause in thrown:
        assert cause.endswith(".'"), cause


# Value: protects=a folder a process holds, which is used as it is: only one SYSTEM or Administrators own and no other account can write in; fails_when=the owner, the link or a write right is no longer checked, the mask is narrower than UpdateHelper.ps1's, another account is trusted, or an error of the reading passes; why_new=the smoke-msi-folder job shows one owner and one right only; seam=none; no_claim=inherit-only entries, which give nothing on the folder itself and are replaced
def test_a_held_folder_is_used_only_when_no_other_account_can_write_in_it():
    script = _folder_script("SecureInstallFolder")
    assert "  $trusted = 'S-1-5-18', 'S-1-5-32-544';\n" in script
    confirm = script.split("  $confirm = {\n")[1].split("\n  };\n")[0]
    assert "GetAttributes($folder) -as 'int') -band 0x400) { throw" in confirm
    assert "if ($trusted -notcontains $acl.GetOwner($sid).Value) { throw" in confirm
    assert "$acl.GetAccessRules($true, $true, $sid)" in confirm
    helper = _code("windows/installer/UpdateHelper.ps1")
    tree = helper.split("function Get-UnsafeInstallTreePath")[1]
    mask = re.search(r"\$mask = (0x[0-9A-F]+)", tree).group(1)
    assert mask == "0x520D0156"
    assert (
        "if ($rule.AccessControlType -eq 'Allow'"
        " -and $rule.PropagationFlags -notmatch 'InheritOnly'"
        " -and $trusted -notcontains $rule.IdentityReference.Value"
        " -and (($rule.FileSystemRights -as 'int') -band %s)) { throw" % mask in confirm
    )
    assert "catch" not in confirm
    # Only a folder that is not there passes the first reading.
    assert re.findall(r"if \('([^)]*)' -notcontains [^{]* \{ throw \}", script) == [
        "FileNotFoundException', 'DirectoryNotFoundException"
    ]


# Value: protects=the installed release's stop and the folder's check, two immediate actions reading one property for their command: each runs its own; fails_when=a command is set anywhere but right before its own action, a third one appears, or the check sits between the stop's command and the stop; why_new=nothing else sets the property twice, and an upgrade whose stop ran the check instead would fail only on Windows; seam=none; no_claim=that the stop works, which the upgrades' logs show
def test_each_immediate_action_gets_its_own_command():
    wxs = _xml_without_comments(PRODUCT_WXS)
    setters = {setter["Before"]: setter for setter in _command_setters(wxs)}
    assert sorted(setters) == ["CheckInstallFolder", "StopAgentServiceForUpgrade"]
    assert len(_command_setters(wxs)) == 2
    immediate = re.findall(
        r'<CustomAction Id="(\w+)"\s+DllEntry="WixQuietExec"\s+Execute="immediate"', wxs
    )
    assert sorted(immediate) == sorted(setters)
    check, stop = (
        setters["CheckInstallFolder"],
        setters["StopAgentServiceForUpgrade"],
    )
    assert check["Action"] == "SetCheckInstallFolder"
    assert check["Condition"] == NAMED_FOLDER
    # WiX names the other one Set<Id>, the check's anchor: check's command,
    # check, stop's command, stop.
    assert "Action" not in stop
    # Each on its own action's condition.
    assert stop["Condition"] == "WIX_UPGRADE_DETECTED"
    assert "[CheckInstallFolderScript]" in check["Value"]
    assert "sc.exe stop 'fivenines-agent'" in stop["Value"]


def _files_by_directory():
    """{directory Id: {file Id: name}} of Product.wxs's File elements."""
    wix = "{http://wixtoolset.org/schemas/v4/wxs}"
    found = {}
    for group in ElementTree.fromstring(_read(PRODUCT_WXS)).iter(
        wix + "ComponentGroup"
    ):
        for component in group.findall(wix + "Component"):
            # Windows Installer knows a file by its component: WiX makes the
            # GUID from the folder's and the file's names.
            assert set(component.attrib) == {"Id"}, component.attrib
            for file in component.findall(wix + "File"):
                names = found.setdefault(group.get("Directory"), {})
                names[file.get("Id")] = file.get("Name")
    return found


# Value: protects=the installer's own steps run from %ProgramFiles%\fivenines-agent, wherever INSTALLFOLDER puts the agent; fails_when=an action, one added later included, runs a file of another folder or runs one any other way than WixQuietExec, a script or MIN_VERSION moves to the agent's folder, ScriptsFolder can be set by a property, or a component is given a GUID of its own, which would leave an upgrade without its file; why_new=the smoke-msi-folder job shows it only after a push and a build; seam=none; no_claim=what Windows Installer does with two names of one folder, which that job's upgrades and removals show
def test_the_installer_runs_its_scripts_from_the_default_folder():
    files = _files_by_directory()
    assert sorted(files) == ["INSTALLFOLDER", "ScriptsFolder"]
    assert files["ScriptsFolder"] == {
        "CreateServiceAccountPs1": "CreateServiceAccount.ps1",
        "DelegateWmiPs1": "DelegateWmiStorageNamespace.ps1",
        "MinVersion": "MIN_VERSION",
        "UpdateHelperPs1": "UpdateHelper.ps1",
        "UpdaterPs1": "fivenines_updater.ps1",
    }
    wxs = _xml_without_comments(PRODUCT_WXS)
    assert wxs.count('<Directory Id="ScriptsFolder" Name="fivenines-agent" />') == 1
    # The folder and its components' group, no property.
    assert wxs.count("ScriptsFolder") == 2
    assert '<ComponentGroupRef Id="ScriptComponents" />' in wxs
    actions = re.findall(r"<CustomAction\s([^>]*)/>", wxs)
    assert len(actions) == wxs.count("<CustomAction") >= 14
    for action in actions:
        attributes = dict(re.findall(r'(\w+)="([^"]*)"', action))
        assert set(attributes) <= {
            "Id",
            "DllEntry",
            "Execute",
            "Impersonate",
            "Return",
            "HideTarget",
            "BinaryRef",
        }, attributes
        assert attributes["DllEntry"] == "WixQuietExec", attributes
        assert attributes["BinaryRef"] == "Wix4UtilCA_X64", attributes
    values = re.findall(r'\sValue="([^"]*)"', wxs)
    run = [name for value in values for name in re.findall(r"\[[#!$]([^\]]*)\]", value)]
    assert len(run) == 8, run
    assert set(run) == set(files["ScriptsFolder"]) - {"MinVersion"}
    # The agent's folder is named as data alone, after what the action runs.
    named = [value for value in values if "INSTALLFOLDER]" in value.upper()]
    assert len(named) == 2
    for value in named:
        assert value.count("INSTALLFOLDER]") == 1
        assert value.endswith("Script] #|[INSTALLFOLDER]|&quot;"), value


# Value: protects=an install into the default folder, which keeps the permissions Windows gives it; fails_when=DefaultInstallFolder names another folder than the Directory element's, is set before the folders are known, or either script stops leaving the default folder alone under another spelling; why_new=the smoke-msi-folder job compares the default folder's permissions with v1.24.11's only after a build; seam=none; no_claim=the permissions themselves
def test_the_default_install_folder_is_left_to_windows():
    wxs = _xml_without_comments(PRODUCT_WXS)
    default = re.search(r'<SetProperty Id="DefaultInstallFolder"([^>]*)/>', wxs)
    assert default
    assert dict(re.findall(r'(\w+)="([^"]*)"', default.group(1))) == {
        "Value": "[ProgramFiles64Folder]fivenines-agent\\",
        "After": "CostFinalize",
        "Sequence": "execute",
    }
    assert re.search(
        r'<StandardDirectory Id="ProgramFiles64Folder">\s*'
        r'<Directory Id="INSTALLFOLDER" Name="fivenines-agent" />',
        wxs,
    )
    for action in ("CheckInstallFolder", "SecureInstallFolder"):
        assert (
            "if ($folder -eq (Join-Path $env:ProgramFiles 'fivenines-agent'))"
            " { exit 0 };" in _folder_script(action)
        ), action


# Value: protects=the two checks of the folders above the agent's, which the installer leaves as they are: a task that runs as SYSTEM is not registered below a folder another account can change; fails_when=either script stops asking, or the helper's job stops showing the refusal below such a folder; why_new=the jobs show the refusals only after a push and a build; seam=none; no_claim=how the checks read a folder, which their own tests cover
def test_the_folders_above_are_still_checked_for_the_tasks():
    assert "$unsafe = Get-UnsafeScriptPath $ScriptPath" in _code(UPDATER)
    assert "$unsafe = Get-UnsafeScriptPath $exe" in _code(
        "windows/installer/UpdateHelper.ps1"
    )
    job = _job(_read(WINDOWS_WORKFLOW), "smoke-msi-helper")
    step = job.split(
        "- name: An install folder below one other accounts can change is refused"
    )[1].split("\n      - name: ")[0]
    assert '$folder = Join-Path $above "agent"' in step
    assert '& icacls.exe $above /grant "*S-1-5-32-545:(OI)(CI)F"' in step
    assert 'INSTALLFOLDER=`"$folder`"' in step
    assert "canbechangedbyanotheraccountthanSYSTEMandAdministrators" in step
    assert '-cne $before) { throw "the folder above was changed" }' in step


# Value: protects=the smoke-msi-folder job: every part of ci/windows-install-folder.ps1 runs, on this build, and a failed check fails it; fails_when=a part is added to the script and not to the matrix, the exit code is dropped, or the packages are swapped; why_new=a part nothing runs would read as covered; seam=none; no_claim=what the parts check
def test_the_folder_job_runs_every_part():
    script = _read("ci/windows-install-folder.ps1")
    declared = re.search(r"\[ValidateSet\(([^)]*)\)\]\[string\]\$Part", script)
    parts = re.findall(r'"([^"]+)"', declared.group(1))
    assert parts == re.findall(r'(?m)^    if \(\$Part -eq "([^"]+)"\) \{$', script)
    job = _job(_read(WINDOWS_WORKFLOW), "smoke-msi-folder")
    assert re.search(r"part: \[([^\]]*)\]", job).group(1).split(", ") == parts
    assert "fail-fast: false" in job
    assert (
        "-File ci\\windows-install-folder.ps1 -Package fivenines-agent.msi"
        " -Next fivenines-agent-next.msi -Old $msi -Logs folder-logs"
        ' -Part "${{ matrix.part }}"\n          exit $LASTEXITCODE\n' in job
    )
    assert script.rstrip().endswith('    exit 1\n}\nWrite-Host "== every check passed"')
    # It prints a check's name and an exit code, never what it read.
    for line in re.findall(r"(?m)^.*\bAssert \".*$", script):
        assert re.search(r'\)( "\(exit \$code\)")?( \})?$', line), line


# Value: protects=the folder job's checks compare what they mean to: PowerShell ignores a name's case, so a part's $case would be $script:Case; fails_when=an assignment or a loop variable of ci/windows-install-folder.ps1 bears the name of a $script: variable without the prefix, or of a constant or a parameter in another case; why_new=two cases lost their owner and their reason that way, which a run shows only as red; seam=none; no_claim=a value read under the wrong name
def test_the_folder_job_overwrites_none_of_its_own_variables():
    script = _read("ci/windows-install-folder.ps1")
    head = script[: script.index("function Start-Case")]
    shared = {name.lower() for name in re.findall(r"\$script:(\w+)", script)}
    assert {"case", "said", "log", "run", "failures"} <= shared
    constants = set(re.findall(r"(?m)^\$(\w+)(?:, \$\w+)* = ", head))
    constants |= set(re.findall(r"\[string\]\$(\w+)", head))
    constants -= {"ErrorActionPreference"}
    assert {"Expected", "Default", "Package", "Next", "Old", "Part"} <= constants
    spelled = {name.lower(): name for name in constants}
    assigned = re.findall(
        r"(?m)(?:^|[\s;{(,])\$(\w+)(?=(?:, \$\w+)*\s*[-+]?=[^=])|\$(\w+)(?:\+\+|--)"
        r"|foreach \(\$(\w+) in|\[[\w.\[\]]+\]\$(\w+)",
        script,
    )
    names = {name for found in assigned for name in found if name}
    assert {"folder", "code", "cause", "target", "p", "made", "read"} <= names
    for name in names:
        assert name.lower() not in shared, name
        assert spelled.get(name.lower(), name) == name, name


# Value: protects=what an operator reads before naming a folder: who can write in it, which folder to name, and that an update without the property goes to the default one; fails_when=a sentence goes from the README while the installer still behaves so; why_new=nothing else ties the README to INSTALLFOLDER; seam=none; no_claim=the rest of the section
def test_the_readme_documents_the_install_folder():
    rows = re.findall(r"(?m)^\| `INSTALLFOLDER` \| (.*) \|$", _read("README.md"))
    assert len(rows) == 1
    for sentence in (
        "The installer keeps the agent's folder writable by administrators only,"
        " wherever it is installed",
        "Name a folder below ones that only administrators can change; below another"
        " one, automatic updates stay off.",
        "Name a new or an empty folder",
        "An update that does not name `INSTALLFOLDER`, an automatic one included,"
        " installs into the default folder.",
    ):
        assert sentence in rows[0], sentence


# Every look at "Running" that is not Assert-AgentRunning's own, by step or
# file: how many, and what else proves the agent, or why none has to.
LOOKS_AT_RUNNING = {
    # Held 30 seconds on one process, then killed to see it restarted.
    "Verify service is registered and running": 4,
    # The process ID is compared across the refused repair.
    "A repair is refused and leaves the service as it was": 1,
    # An earlier release, let start before it is replaced; the upgraded agent
    # is held 20 seconds on one process, with no unexpected stop.
    "Upgrade from v1.22.1 and v1.24.7 keeps the account, TOKEN and service"
    " configuration": 4,
    # The process then goes through both refusals; the downgraded agent is held
    # 20 seconds on one process, with no unexpected stop.
    "Downgrade from the next version keeps the account, TOKEN and service"
    " configuration": 4,
    # Two are the updater's task. The service's two are Assert-Installed's: see
    # test_the_updater_e2e_proves_each_agent_it_looks_at.
    "The updater installs, switches back and rolls back through its task": 4,
    # The helper's scheduled task.
    "UpdateHelper.ps1 -Enable over a running and over a disabled task": 2,
    # Get-AgentProcess's.
    AGENT_RUNNING: 1,
    # Wait-AgentRunning, called by Test-Installed alone, which then holds the
    # agent 20 seconds on one process; the other two are DFSR's.
    "ci/windows-dc/stage2.ps1": 4,
    # Its agent is held 10 seconds on one process; the other two are the
    # updater's task.
    "ci/windows-own-server.ps1": 3,
    # The updater's task, before a run and at its end. The agent is
    # Get-AgentFault's, and a tick since.
    "ci/windows-over-published.ps1": 2,
}


def _looks_at_running(code):
    """How many of these lines compare something with Running, wait for it, or
    call a function that does nothing more."""
    operator = r"-[ci]?(?:eq|ne|(?:not)?(?:match|like|in|contains))\b"
    running = r"(?:[\"'][^\"'\n]*\bRunning\s*[\"']|::Running\b)"
    # A list, a variable or a type's name can stand between the two, nothing else.
    between = r"(?:[ \t(@,$\[\].\w]|'[^'\n]*'|\"[^\"\n]*\")*"
    look = (
        rf"(?:{operator}|WaitForStatus\(){between}{running}"
        # The constant can stand on the left.
        rf"|{running}[\s)]*{operator}"
        r"|(?<!function )\bWait-(?:Agent)?Running\b"
    )
    return len(re.findall(rf"(?mi)^(?!\s*#).*(?:{look}).*$", code))


# Value: protects=the guard below, which counts what this finds; fails_when=a way to compare a service with Running is no longer found, the constant on the left included, or a line that compares nothing is; why_new=a comparison starting with the constant went unseen; seam=none; no_claim=a state kept in a variable of another name first
@pytest.mark.parametrize(
    "line, looks",
    [
        ('if ((Get-Service $s).Status -ne "Running") { throw }', 1),
        ("if ('Running' -ne (Get-Service $s).Status) { throw }", 1),
        ('if ("Running" -notin (Get-Service $s).Status) { throw }', 1),
        ('if ((Get-Service $s).Status -ine "Running") { throw }', 1),
        ("if ($s.Status -notin @('StartPending', 'Running')) { throw }", 1),
        ("if ($s.Status -notin @($pending, 'Running')) { throw }", 1),
        ("while ([ServiceControllerStatus]::Running -ne $s.Status) { }", 1),
        ('$s.WaitForStatus("Running", "00:01:00")', 1),
        ("Wait-Running $Label", 1),
        ("function Wait-Running($Label) {", 0),
        ("# if ('Running' -ne $s.Status) { throw }", 0),
        ('Write-Error "Service did not reach Running"', 0),
        ('if ($name -notin $excluded) { Write-Host "$name is Running" }', 0),
    ],
)
def test_every_way_to_look_at_running_is_found(line, looks):
    assert _looks_at_running(f"          {line}\n") == looks


# Value: protects=the E2E's word that the agent runs: the service manager restarts a crashed agent after 10 seconds, so one look at Running passes on an agent that crashes at every start; fails_when=a step or a script takes one more look at Running, or waits for it, instead of calling Assert-AgentRunning; why_new=ten such looks were green whatever the agent did; seam=none; no_claim=that Assert-AgentRunning is red on such an agent, which only a Windows machine shows
def test_no_step_takes_one_look_at_running_for_proof():
    found = {}
    for block in re.split(r"(?m)^      - ", _read(WINDOWS_WORKFLOW))[1:]:
        # Every step is counted, one without a name too.
        name = re.match(r"(?:name: )?(.*)", block).group(1).strip()
        found[name] = found.get(name, 0) + _looks_at_running(block)
    scripts = set(REPO_ROOT.glob("ci/windows-*.ps1"))
    scripts |= set(REPO_ROOT.glob("ci/windows-dc/*.ps1"))
    assert len(scripts) >= 8
    for path in scripts:
        name = path.relative_to(REPO_ROOT).as_posix()
        found[name] = _looks_at_running(_read(name))
    assert {name: n for name, n in found.items() if n} == LOOKS_AT_RUNNING


# Value: protects=the updater's E2E, whose Assert-Installed takes one look at the service; fails_when=a call of it is followed neither by a metrics payload of that agent nor by Assert-AgentRunning; why_new=five calls had nothing after them; seam=none; no_claim=what either proves, which the E2E shows
def test_the_updater_e2e_proves_each_agent_it_looks_at():
    job = _job(_read(WINDOWS_WORKFLOW), "smoke-msi-updater")
    after = re.split(r"(?m)^ +Assert-Installed \$v[ab]$", job)[1:]
    assert len(after) == 9
    for text in after:
        until = re.split(r"(?m)^ +(?:Invoke-UpdaterTask|&) ", text)[0]
        assert re.search(r"(?m)^ +(?:Wait-Metrics|Assert-AgentRunning) ", until), until


# Value: protects=the shared check of a running agent; fails_when=it starts the service itself (a refusal that stopped the agent would pass, as in the domain controller's old check), holds the process for less than the restart delay, forgets the unexpected stops, takes a missing earlier process for "no process to compare", accepts after an install a process from before it, or does not reach the domain controller; why_new=new script; seam=none; no_claim=its behavior, which the Windows tests job plays fault by fault
def test_the_shared_check_of_a_running_agent():
    code = _code(AGENT_RUNNING)
    assert not re.search(r"Start-Service|Restart-Service|\.Start\(|sc\.exe", code)
    delay = re.search(
        r'<onfailure action="restart" delay="(\d+) sec"', _read(WINSW_XML)
    )
    hold = re.search(r"(?m)^\$AgentHoldSeconds = (\d+)$", code)
    assert int(hold.group(1)) >= int(delay.group(1)) == 10
    assert "Id = 7031, 7034; StartTime = $Since" in code
    assert '-not $Same) { return "no agent process was running before" }' in code
    assert "$start -lt $StartedAfter) { return" in code
    # The age is the one at the look, whatever the event log takes to read.
    look = re.search(
        r"(?s)\$looked = Get-Date\n +\$agent = Get-AgentProcess\n(.*?)\n}", code
    )
    assert "($looked - $start).TotalSeconds -ge" in look.group(1)
    assert "Get-Date" not in look.group(1)
    # The Windows tests job, a draft's too, shows that it still turns red.
    tests = _job(_read(WINDOWS_WORKFLOW), "test-windows")
    assert tests.count(". ./%s" % AGENT_RUNNING) == 1
    faults = (
        "no agent process was running before",
        "ended unexpectedly",
        "is gone",
        "is another process",
        "is from before",
        "no agent process after",
    )
    assert len(re.findall(r'\breturn "(?!\{0\})', code)) == len(faults)
    for fault in faults:
        assert fault in code and '"%s"' % fault in tests, fault
    # Each caller says which process it means: the one from before a refusal,
    # or one started after the install.
    calls = re.findall(r"(?m)^ +Assert-AgentRunning .*$", _read(WINDOWS_WORKFLOW))
    assert len(calls) >= 13
    for call in calls:
        assert re.search(r"-Same \$agent$|-StartedAfter \$began$", call), call
    assert '"$repo/%s" "$payload/fivenines-dc/"' % AGENT_RUNNING in _read(DC_RUNNER)
    stage2 = _code("ci/windows-dc/stage2.ps1")
    assert '. "C:\\fn\\windows-agent-running.ps1"' in stage2
    # Wait-AgentRunning starts the service after 30 seconds: Test-Installed's.
    assert stage2.count("Wait-AgentRunning") == 2
    for refusal in ("S10", "S11", "S13"):
        assert (
            'Check-AgentRunning "%s the agent was not stopped" -Same $agent' % refusal
            in stage2
        )
