"""The oldest version the updaters still accept (MIN_VERSION, issue #497).

One file, MIN_VERSION, published with each release and shipped inside its
packages; the updaters keep the highest value they read and refuse a request
below it. What the updaters do at runtime is checked in CI on real systems
(ci/test-updater.sh, ci/test-updater-user.sh, ci/test-windows-updater.ps1 and
both end-to-end jobs). Here: the file, the release job's check run on
throwaway repositories, the contract other programs read, and the order of
the updaters' steps.
"""

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
VERSION_RE = re.compile(r"(0|[1-9][0-9]{0,3})(\.(0|[1-9][0-9]{0,3})){2}")
CONTRACT = json.loads(
    (REPO_ROOT / "tests" / "fixtures" / "min_version_contract.json").read_text()
)
_RUNS_SH = pytest.mark.skipif(sys.platform == "win32", reason="runs a POSIX sh script")


def _read(path):
    return (REPO_ROOT / path).read_text(encoding="utf-8")


def _sh_function(name, path="fivenines_updater.sh"):
    match = re.search(r"(?ms)^%s\(\) \{.*?^\}" % re.escape(name), _read(path))
    assert match, f"{name} not found in {path}"
    return match.group(0)


def _ps_function(name):
    match = re.search(
        r"(?ms)^function %s \{.*?^\}" % re.escape(name), _read("fivenines_updater.ps1")
    )
    assert match, f"{name} not found"
    return match.group(0)


def _in_order(text, steps):
    at = [text.index(step) for step in steps]
    assert at == sorted(at), steps


def _parts(version):
    return tuple(int(part) for part in version.split("."))


# Value: protects=the value the next release publishes; fails_when=MIN_VERSION is no version, holds more than one line, or is above the version pyproject.toml carries; why_new=new file; seam=none; no_claim=that it is not below an earlier release's, which the release job checks against the tags
def test_the_repository_states_one_version():
    raw = (REPO_ROOT / "MIN_VERSION").read_bytes().replace(b"\r\n", b"\n")
    assert raw.endswith(b"\n")
    stated = raw[:-1].decode("ascii")
    assert VERSION_RE.fullmatch(stated)
    own = re.search(r'(?m)^version = "([^"]+)"', _read("pyproject.toml"))
    assert own and _parts(stated) <= _parts(own.group(1))
    held_at = _held_at()
    assert not held_at or _parts(stated) <= _parts(held_at), (
        "MIN_VERSION cannot be raised yet: see 'The oldest version the updaters"
        " accept' in CONTRIBUTING.md"
    )


def _git(repo, *args):
    environment = {
        "PATH": os.environ["PATH"],
        "HOME": str(repo.parent),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.invalid",
    }
    subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        env=environment,
        capture_output=True,
    )


def _repository(tmp_path, releases, stated):
    """A repository with a tag per (tag, MIN_VERSION or None) of `releases`,
    then the release being checked, v1.30.0, whose file holds `stated`."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    for tag, value in [*releases, ("v1.30.0", stated)]:
        if value is None:
            (repo / "MIN_VERSION").unlink(missing_ok=True)
        else:
            (repo / "MIN_VERSION").write_bytes(value.encode())
        _git(repo, "add", "-A")
        _git(repo, "commit", "-q", "--allow-empty", "-m", tag)
        _git(repo, "tag", tag)
    return repo


def _held_at():
    """The highest value a release may state for now ("" = no such limit)."""
    lines = re.findall(r"(?m)^HELD_AT=(.*)$", _read("ci/check-min-version.sh"))
    assert len(lines) == 1, lines
    return lines[0]


def _check(repo, version="1.30.0", held_at=""):
    """Run the release job's check on `repo`, with the limit it is given in
    place of the script's own."""
    text = _read("ci/check-min-version.sh")
    script = repo.parent / "check-min-version.sh"
    script.write_text(
        text.replace(f"\nHELD_AT={_held_at()}\n", f"\nHELD_AT={held_at}\n"),
        encoding="utf-8",
    )
    return subprocess.run(
        ["sh", str(script), version],
        cwd=repo,
        capture_output=True,
        text=True,
    )


# Value: protects=the value a release publishes, which every updater keeps for good; fails_when=the check takes a malformed value, one above the release, or one below what an earlier release stated, counts a later or a pre-release tag, or a value the updaters themselves refused; why_new=new script; seam=none; no_claim=that the release job runs it, checked below
@_RUNS_SH
@pytest.mark.parametrize(
    "releases, stated, code, said",
    [
        ([], "0.0.0\n", 0, "holds"),
        ([("v1.24.12", None)], "0.0.0\n", 0, "holds"),
        ([("v1.24.12", None)], "1.30.0\n", 0, "holds"),
        ([("v1.29.0", "1.20.0\n")], "1.20.0\n", 0, "holds"),
        ([("v1.29.0", "1.20.0\n")], "1.20.1\n", 0, "holds"),
        # Compared as numbers.
        ([("v1.29.0", "1.9.0\n")], "1.10.0\n", 0, "holds"),
        # Below an earlier release's: the tag and its value are named.
        ([("v1.29.0", "1.10.0\n")], "1.9.0\n", 1, r"below 1\.10\.0, which v1\.29\.0"),
        ([("v1.29.0", "1.20.0\n")], "0.0.0\n", 1, r"below 1\.20\.0, which v1\.29\.0"),
        # The highest of all of them, not the last one's.
        (
            [("v1.28.0", "1.25.0\n"), ("v1.29.0", None)],
            "1.24.0\n",
            1,
            r"below 1\.25\.0, which v1\.28\.0",
        ),
        # Nothing a later release, or a tag that is no release, stated.
        ([("v1.31.0", "1.31.0\n")], "1.20.0\n", 0, "holds"),
        ([("v1.29.0-rc1", "1.29.0\n")], "1.20.0\n", 0, "holds"),
        # A value the updaters refused with its release.
        ([("v1.29.0", "1.29.1\n")], "1.20.0\n", 0, "holds"),
        ([("v1.29.0", "junk\n")], "1.20.0\n", 0, "holds"),
        # Above the release's own version.
        ([], "1.30.1\n", 1, "above the release's own version"),
        # Not one version.
        ([], None, 1, "missing"),
        ([], "", 1, "must hold one version"),
        ([], "1.20\n", 1, "must hold one version"),
        ([], "v1.20.0\n", 1, "must hold one version"),
        ([], "1.020.0\n", 1, "must hold one version"),
        ([], "1.20.00000\n", 1, "must hold one version"),
        ([], "1.20.0\n1.20.0\n", 1, "must hold one version"),
        ([], "1.20.0\n\n", 1, "must hold one version"),
        ([], "1.20.0", 1, "must hold one version"),
        ([], "1.20.0\r\n", 1, "must hold one version"),
    ],
)
def test_release_check(tmp_path, releases, stated, code, said):
    result = _check(_repository(tmp_path, releases, stated))
    assert result.returncode == code, result.stdout + result.stderr
    assert re.search(said, result.stdout + result.stderr)
    assert ("::error::" in result.stderr) == (code != 0)


# Value: protects=MIN_VERSION staying where the release job holds it for now; fails_when=the check takes a value above HELD_AT, or refuses HELD_AT itself; why_new=new limit; seam=HELD_AT replaced in a copy of the script; no_claim=when the limit may be lifted
@_RUNS_SH
@pytest.mark.parametrize(
    "held_at, stated, code",
    [
        ("0.0.0", "0.0.0\n", 0),
        ("0.0.0", "0.0.1\n", 1),
        ("0.0.0", "1.30.0\n", 1),
        ("1.20.0", "1.9.0\n", 0),
        ("1.20.0", "1.20.0\n", 0),
        ("1.20.0", "1.20.1\n", 1),
        ("", "1.30.0\n", 0),
    ],
)
def test_release_check_holds_the_value(tmp_path, held_at, stated, code):
    result = _check(_repository(tmp_path, [], stated), held_at=held_at)
    assert result.returncode == code, result.stdout + result.stderr
    if code:
        assert f"must stay at {held_at} for now" in result.stderr
        assert "CONTRIBUTING.md" in result.stderr


# Value: protects=the person about to raise MIN_VERSION, who reads this section first; fails_when=the guide's sentence and the script's limit no longer say the same, or one is lifted without the other; why_new=new limit; seam=none; no_claim=nothing about the script's own behaviour, checked above
def test_the_guide_says_the_value_is_held():
    held_at = _held_at()
    guide = " ".join(_read("CONTRIBUTING.md").split())
    said = f"**Do not raise it yet: it stays at `{held_at}`.**"
    assert (said in guide) == bool(held_at)
    assert ("Do not raise it yet" in guide) == bool(held_at)


# Value: protects=a clone without every earlier tag never passing for one where no release stated anything; fails_when=the check passes in a shallow clone, or where the release's own tag is not there; why_new=new script; seam=none; no_claim=nothing about actions/checkout
@_RUNS_SH
def test_release_check_needs_the_tags(tmp_path):
    repo = _repository(tmp_path, [("v1.29.0", "1.20.0\n")], "0.0.0\n")
    shallow = tmp_path / "shallow"
    _git(repo, "clone", "-q", "--depth", "1", repo.as_uri(), str(shallow))
    _git(shallow, "fetch", "-q", "--depth", "1", "origin", "tag", "v1.30.0")
    result = _check(shallow)
    assert result.returncode == 2, result.stdout + result.stderr
    assert "shallow" in result.stderr
    result = _check(repo, "1.30.1")
    assert result.returncode == 2
    assert "v1.30.1 is not in this clone" in result.stderr
    assert _check(repo, "1.30").returncode == 2


# Value: protects=the check running before anything is signed or published, and the file reaching both the signed manifest and every package; fails_when=the step moves after the signature, loses the full history it reads, or a package stops carrying the file; why_new=new steps; seam=none; no_claim=what the mirrors serve
def test_the_release_publishes_the_checked_file():
    workflow = _read(".github/workflows/build-release.yml")
    job = workflow.split("\n  release:\n", 1)[1].split("\n  sync-to-r2:\n", 1)[0]
    assert "fetch-depth: 0" in job.split("- name: Refuse", 1)[0]
    _in_order(
        job,
        [
            "- name: Refuse a tag that is not a release version",
            "- name: Refuse a MIN_VERSION that does not hold",
            'sh ci/check-min-version.sh "${GITHUB_REF#refs/tags/v}"',
            "- name: Prepare release assets",
            "cp MIN_VERSION release/",
            "- name: Generate SHA256SUMS",
            "- name: Sign SHA256SUMS",
        ],
    )
    bundle = _read("ci/bundle-updater.sh")
    assert re.search(r"for f in fivenines_updater\.sh [^;]*\bMIN_VERSION; do", bundle)
    wxs = _read("windows/installer/Product.wxs")
    component = wxs.split('<Component Id="MinVersionFile">', 1)[1]
    component = component.split("</Component>", 1)[0]
    assert 'Source="..\\..\\MIN_VERSION"' in component
    assert 'Name="MIN_VERSION"' in component


# Value: protects=the file and the feature line other programs read, at the path, with the owner, mode and content the contract states; fails_when=an updater changes one without the contract; why_new=new contract; seam=none; no_claim=what the updaters write at runtime, which ci/test-updater.sh and ci/test-windows-updater.ps1 compare with the same file
def test_the_updaters_follow_the_contract():
    pattern = re.compile(CONTRACT["content_pattern"])
    assert pattern.fullmatch(CONTRACT["first_content"])
    assert not pattern.fullmatch("version=1.2.3\r\n")
    assert not pattern.fullmatch("version=1.2.3\nversion=1.2.3\n")
    assert CONTRACT["agent_min_version"] == "1.24.13"
    assert CONTRACT["_agent_min_version_note"].startswith("1.24.13 is the first")

    shell = _read("fivenines_updater.sh")
    linux = CONTRACT["linux"]
    assert f"\nSTATE_DIR={linux['directory']}\n" in shell
    assert linux["path"] == linux["directory"] + "/min_version"
    write = _sh_function("raise_min_version")
    assert f'state_write min_version {linux["mode"]} "version=${{1}}\n"' in write
    assert "\nACTIVE_DIR=%s\n" % os.path.dirname(linux["feature_command"][1]) in shell

    windows = CONTRACT["windows"]
    assert windows["path"] == windows["directory"] + "\\min_version"
    script = _read("fivenines_updater.ps1")
    assert '$StateDir = Join-Path $ProgramDataDir "fivenines_updater"' in script
    write = _ps_function("Set-MinVersion")
    assert (
        'Write-StateText "min_version" ("version={0}`n" -f $Version) -AdministratorsOwn'
        in write
    )

    line = CONTRACT["feature_line"]
    assert f'echo "{line}"' in shell
    assert f'Write-Output "{line}"' in script


# Value: protects=the feature line read by any account, on a host where nothing ran yet, in a system and in a user installation; fails_when=--features needs root, a state directory or the lock, or writes something; why_new=new option; seam=none; no_claim=that an updater before it answers with an error, which the shellcheck-scripts job runs on v1.24.12
@_RUNS_SH
@pytest.mark.parametrize("user_installation", [False, True])
def test_features_writes_nothing(tmp_path, user_installation):
    # A copy: the scripts are never run from the repository.
    script = tmp_path / "fivenines_updater.sh"
    shutil.copy(REPO_ROOT / "fivenines_updater.sh", script)
    if user_installation:
        (tmp_path / "start.sh").write_text('export CONFIG_DIR="/nonexistent"\n')
    before = sorted(os.listdir(tmp_path))
    result = subprocess.run(
        ["sh", str(script), "--features"], capture_output=True, text=True, cwd=tmp_path
    )
    assert (result.returncode, result.stdout) == (0, CONTRACT["feature_line"] + "\n")
    assert sorted(os.listdir(tmp_path)) == before


# Value: protects=the floor recorded before anything else of a release is fetched, and a request below it refused before any other rule; fails_when=either updater reads MIN_VERSION after the package, or looks at the failed set, the backoff or the kept releases first; why_new=new rule; seam=none; no_claim=the runtime behaviour, which the CI tests run
def test_the_order_in_both_updaters():
    manifest = _sh_function("load_manifest")
    _in_order(
        manifest,
        [
            "verify_sums_signature",
            "check_artifact VERSION",
            '!= "$TARGET" ]',
            "read_signed_min_version",
        ],
    )
    _in_order(
        _sh_function("fetch_and_stage"),
        ["load_manifest", 'check_artifact "${BINARY_NAME}.tar.gz"'],
    )
    _in_order(
        _sh_function("handle_request"),
        [
            'refuse "$TARGET" "$hr_live" below_min_version',
            "is_failed",
            "committed_dir_of",
            "fetch_and_stage",
        ],
    )
    _in_order(
        _ps_function("Get-VerifiedRelease"),
        [
            "Test-ReleaseManifestSignature -Manifest $manifest",
            "$signedVersion -cne $Version",
            "Read-SignedMinVersion -Manifest $text",
            "if ($ManifestOnly) { return }",
            "Get-Download -Url ($base + $MsiName)",
        ],
    )
    # The failed set and the backoffs come after the refusal, in any order.
    for step in ("Get-FailedSet", "(Get-Backoffs)[$Target]"):
        _in_order(
            _ps_function("Invoke-Request"),
            [
                "$Target -eq $installed.Version",
                "Test-BelowMinVersion $Target",
                '"refused" "below_min_version"',
                step,
                "Invoke-Transaction -Target $Target",
            ],
        )


# Value: protects=the rollback of an open transaction, which must work below the floor or a host stays without an agent; fails_when=a rollback or a reconcile starts reading it; why_new=new rule; seam=none; no_claim=that a rollback succeeds
def test_no_rollback_reads_the_floor():
    shell = _read("fivenines_updater.sh")
    readers = set()
    name = None
    for line in shell.splitlines():
        started = re.match(r"([a-z_]+)\(\) \{", line)
        if started:
            name = started.group(1)
        if "below_min_version " in line and not line.lstrip().startswith("#"):
            readers.add(name)
    assert readers == {"handle_request", "install_tarball", "write_status"}
    script = _read("fivenines_updater.ps1")
    functions = re.findall(r"(?ms)^function ([\w-]+) \{(.*?)^\}", script)
    users = {name for name, body in functions if "Test-BelowMinVersion $" in body}
    assert users == {"Invoke-Request", "Invoke-Transaction", "Write-UpdaterStatus"}
    # In a transaction: once the installed release's manifest was read, and
    # before the journal that opens it.
    _in_order(
        _ps_function("Invoke-Transaction"),
        [
            "Confirm-RollbackTarget -Installed",
            "Test-BelowMinVersion $Target",
            "Get-VerifiedRelease -Version $Target",
            "Save-Journal $journal",
        ],
    )


# Value: protects=the daily read staying off until it is asked for, after the request, on one address each updater chooses in one place, at the same pace on both systems; fails_when=a default turns it on, it runs before the request, picks an address itself, or the periods drift apart; why_new=new read; seam=none; no_claim=what it reads, which the CI tests check on their mirrors
def test_the_daily_read():
    due = _sh_function("min_version_read_due")
    assert (
        '"$(kv "${STATE_DIR}/min_version_refresh" enabled)" = "1" ] || return 1' in due
    )
    due = _ps_function("Test-MinVersionReadDue")
    assert '["enabled"] -ne "1") { return $false }' in due
    assert "read_latest_min_version " in _sh_function("refresh_min_version")
    read = _sh_function("read_latest_min_version")
    assert "latest_version_hint" in read and "load_manifest" in read
    ps_read = _ps_function("Invoke-MinVersionRead")
    assert "Get-LatestReleaseVersion" in ps_read
    assert (
        "Get-VerifiedRelease -Version $latest -Directory $WorkRoot -ManifestOnly"
        in (ps_read)
    )
    for body in (_sh_function("refresh_min_version"), read, ps_read):
        assert not re.search(r"fetch_url|https?:|_URL|Mirror|Url", body)
    _in_order(
        _sh_function("updater_main"),
        ["run_once || mr=$?", "min_version_read_due", "refresh_min_version || true"],
    )
    main = _read("fivenines_updater.ps1").split("-and -not $Recover) { return }", 1)[1]
    _in_order(
        main,
        [
            'Write-Output "min_version=1"',
            "Test-Elevated",
            "Update-MinVersionFromPackage",
            "Invoke-UpdaterRun -Now",
            "if (Test-MinVersionReadDue) {",
            "try { Write-UpdaterStatus }",
            "Invoke-MinVersionRead",
        ],
    )
    # And once more after the read, which may have raised the floor.
    after = main.split("Invoke-MinVersionRead", 1)[1]
    assert "try { Write-UpdaterStatus }" in after
    for ps, sh in (
        ("MinVersionPeriod", "MIN_VERSION_PERIOD"),
        ("MinVersionRetry", "MIN_VERSION_RETRY"),
    ):
        ps_value = re.search(rf"(?m)^\${ps} = (\d+)$", _read("fivenines_updater.ps1"))
        sh_value = re.search(rf"(?m)^{sh}=(\d+)$", _read("fivenines_updater.sh"))
        assert ps_value and sh_value and ps_value.group(1) == sh_value.group(1)


# Value: protects=a host installed for a server of its own never asking fivenines.io or GitHub, the daily read included; fails_when=a download picks its address outside of the one function that knows the recorded server; why_new=the daily read came with one such rule, the recorded server with another; seam=none; no_claim=what is asked, which ci/test-own-server.sh and ci/test-windows-updater.ps1 count
def test_one_place_decides_where_releases_come_from():
    callers = set()
    name = None
    for line in _read("fivenines_updater.sh").splitlines():
        started = re.match(r"([a-z_]+)\(\) \{", line)
        if started:
            name = started.group(1)
        if re.search(r"(^|[\s!])fetch_url ", line) and not line.lstrip().startswith(
            "#"
        ):
            callers.add(name)
    assert callers == {"fetch_from_release"}
    assert "fetch_from_release latest VERSION" in _sh_function("latest_version_hint")
    script = _read("fivenines_updater.ps1")
    functions = re.findall(r"(?ms)^function ([\w-]+) \{(.*?)^\}", script)
    users = {
        name
        for name, body in functions
        if "$ReleaseMirrors" in body or "$LatestVersionUrl" in body
    }
    assert users == {"Get-ReleaseSource"}
