"""Static and run checks on how a release is published.

One manifest per release: the release job builds SHA256SUMS once over every
file both mirrors serve, VERSION included, signs it once and hands that exact
set to sync-to-r2, which checks it and publishes it as is. A published version
is write-once on both mirrors, and resumable: GitHub's release is a draft until
every asset is there, and an R2 prefix that already holds part of the very same
set is completed. Both latest pointers follow the highest vMAJOR.MINOR.PATCH
tag only. The installers (fivenines_common.sh, load_release_manifest) read that
one manifest per run and refuse one without a VERSION, so each of these is a
rule they rely on.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
RELEASE_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "build-release.yml"


def _workflow():
    return RELEASE_WORKFLOW.read_text(encoding="utf-8")


def _job(name):
    """Job `name` of the release workflow, up to the next job's key."""
    lines = _workflow().splitlines(keepends=True)
    start = lines.index("  %s:\n" % name)
    end = next(
        (i for i in range(start + 1, len(lines)) if re.match(r"  [\w-]+:\n", lines[i])),
        len(lines),
    )
    return "".join(lines[start:end])


def _steps(job):
    """A job's steps as (name, text), in order."""
    steps = []
    for block in re.split(r"(?m)^      - ", job)[1:]:
        name = re.match(r"name: (.*)", block)
        steps.append((name.group(1).strip() if name else "", block))
    return steps


def _step(job, name):
    for step_name, block in _steps(job):
        if step_name == name:
            return block
    raise AssertionError(f"no step named {name}")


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


def _code(text):
    """Text without its comment lines."""
    return "\n".join(
        line for line in text.splitlines() if not line.lstrip().startswith("#")
    )


# Value: protects=one signed manifest per release, the same on both mirrors; fails_when=sync-to-r2 builds or signs a manifest of its own again, or the release job's manifest stops covering the install scripts or VERSION; why_new=each job used to build and sign its own manifest, so GitHub's and R2's differed; seam=none; no_claim=what GitHub or R2 serve once published
def test_one_manifest_built_and_signed_once():
    release = _code(_job("release"))
    sync = _code(_job("sync-to-r2"))
    assert release.count("> SHA256SUMS") == 1
    assert release.count("-sign ") == 1
    assert "> SHA256SUMS" not in sync
    assert "-sign " not in sync
    assert "RELEASE_SIGNING_KEY" not in sync
    prepare = _step(_job("release"), "Prepare release assets")
    for script in (
        "fivenines_setup.sh",
        "fivenines_update.sh",
        "fivenines_setup_user.sh",
        "fivenines_update_user.sh",
        "fivenines_uninstall.sh",
        "fivenines_uninstall_user.sh",
        "fivenines_setup.ps1",
        "fivenines_update.ps1",
        "fivenines_uninstall.ps1",
        "fivenines_updater.ps1",
    ):
        assert script in prepare, script
    assert re.search(r"printf .*refs/tags/v.* > release/VERSION", prepare)


# Value: protects=R2 publishes the very bytes the release job signed; fails_when=the hand-over comes before the signature, after the GitHub release, under a name a build download pattern matches, or sync-to-r2 publishes anything but it; why_new=new hand-over; seam=none; no_claim=the artifact service itself
def test_the_signed_set_is_handed_to_sync_to_r2():
    names = [name for name, _ in _steps(_job("release"))]
    hand = names.index("Hand the signed release to sync-to-r2")
    assert (
        names.index("Sign SHA256SUMS")
        < names.index("Resume an unpublished draft")
        < hand
        < names.index("Upload the release as a draft")
    )
    assert names.index("Refuse a tag already released") < names.index("Sign SHA256SUMS")
    step = _step(_job("release"), "Hand the signed release to sync-to-r2")
    assert "name: signed-release" in step
    assert "path: release/" in step
    # A resumed release job hands the set again, under the same name.
    assert "overwrite: true" in step
    assert not "signed-release".startswith("fivenines-agent-")
    sync = _job("sync-to-r2")
    download = _step(sync, "Download the signed release")
    assert "name: signed-release" in download
    publish = _step_script(_step(sync, "Sync to R2"))
    sources = re.findall(r"rclone (?:copy|sync) (\S+)", publish)
    assert sources and set(sources) == {"r2-upload/release/"}


def _rclone_commands(script):
    """Each rclone command line of a script as (verb, source, destination)."""
    commands = []
    for line in _code(script).splitlines():
        if not re.search(r"(?:^|[\s($])rclone ", line):
            continue
        words = []
        command = line.split("rclone ", 1)[1]
        for word in re.findall(r'"[^"]*"|[^\s)]+', "rclone " + command):
            if word in ("||", "&&", ";", "then", "|"):
                break
            words.append(word)
        values = ("--header-upload", "--include", "--exclude")
        operands = [
            w.strip('"')
            for i, w in enumerate(words[2:], 2)
            if not w.startswith("-") and words[i - 1] not in values
        ]
        commands.append((words[1], operands[0], operands[1] if operands[1:] else ""))
    return commands


# Value: protects=a published version is never rewritten, on either mirror; fails_when=anything writes the version prefix but rclone copy --immutable, the prefix is written before it is listed and checked, or the GitHub release may replace assets, picks its latest release itself, or runs over a published release; why_new=rclone sync rewrote v<tag>/ on any re-run; seam=none; no_claim=R2 object retention, which is a bucket setting
def test_published_versions_are_write_once():
    publish = _step_script(_step(_job("sync-to-r2"), "Sync to R2"))
    commands = _rclone_commands(publish)
    versioned = "r2:${BUCKET}/${VERSION}/"
    writes = [c for c in commands if c[2] and c[2].startswith(versioned)]
    assert writes == [("copy", "r2-upload/release/", versioned)]
    reads = [c[0] for c in commands if c[1].startswith(versioned)]
    assert reads == ["lsf", "copyto", "check"]
    code = _code(publish)
    copy = next(line for line in code.splitlines() if "rclone copy " in line)
    assert "--immutable" in copy and "--checksum" in copy
    assert code.index("rclone lsf") < code.index("rclone check") < code.index(copy)
    # The check reads every object of the prefix back (--download), and
    # accepts files still missing from it (--one-way): it is the R2 side
    # that must be a part of the signed set.
    check = next(line for line in code.splitlines() if "rclone check" in line)
    assert "--one-way" in check and "--download" in check
    create = _step(_job("release"), "Upload the release as a draft")
    assert "draft: true" in create
    assert "overwrite_files: false" in create
    assert "make_latest" not in _code(create)
    refuse = _step_script(_step(_job("release"), "Refuse a tag already released"))
    assert 'gh release view "$GITHUB_REF_NAME"' in refuse
    assert "exit 1" in refuse


# Value: protects=latest/ follows the highest release tag, and never pairs one release's manifest with another's files; fails_when=an older tag's run writes latest/, or the manifest lands before the files it lists; why_new=TODOS P2 (an older tag re-run rolled every install back); seam=none; no_claim=git ls-remote on the runner
def test_latest_follows_the_highest_tag_manifest_last():
    sync = _job("sync-to-r2")
    names = [name for name, _ in _steps(sync)]
    assert names.index("Find the highest release tag") < names.index("Sync to R2")
    publish = _code(_step_script(_step(sync, "Sync to R2")))
    assert "LATEST: ${{ steps.highest.outputs.latest }}" in _step(sync, "Sync to R2")
    highest = publish.index('if [ "$LATEST" != true ]')
    latest = [
        line for line in publish.splitlines() if "/latest/" in line and "rclone" in line
    ]
    assert len(latest) == 2
    first, last = latest
    assert highest < publish.index(first)
    assert "--exclude 'SHA256SUMS*'" in first
    assert "--include 'SHA256SUMS*'" in last
    assert publish.index(first) < publish.index(last)


def _signed_set(tmp_path, workspace):
    """A release set signed with a throwaway key embedded in a workspace copy
    of fivenines_common.sh, as the release job signs it."""
    key = tmp_path / "test.key"
    subprocess.run(
        [
            "openssl",
            "ecparam",
            "-name",
            "prime256v1",
            "-genkey",
            "-noout",
            "-out",
            str(key),
        ],
        check=True,
        capture_output=True,
    )
    pub = subprocess.run(
        ["openssl", "ec", "-in", str(key), "-pubout"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    workspace.mkdir()
    (workspace / "fivenines_common.sh").write_text(
        "release_signing_pubkey() {\n" + pub + "}\n"
    )
    release = tmp_path / "release"
    release.mkdir()
    (release / "VERSION").write_text("1.24.7\n")
    (release / "fivenines-agent-linux-amd64.tar.gz").write_bytes(b"agent")
    (release / "fivenines_setup.sh").write_text("#!/bin/sh\n")

    def sign():
        names = sorted(
            p.name for p in release.iterdir() if not p.name.startswith("SHA256SUMS")
        )
        sums = subprocess.run(
            ["sha256sum", *names],
            cwd=release,
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        (release / "SHA256SUMS").write_text(sums)
        subprocess.run(
            [
                "openssl",
                "dgst",
                "-sha256",
                "-sign",
                str(key),
                "-out",
                "SHA256SUMS.sig",
                "SHA256SUMS",
            ],
            cwd=release,
            check=True,
            capture_output=True,
        )

    sign()
    return release, sign


# Value: protects=sync-to-r2 publishes only a set that is exactly the signed manifest's, for this tag; fails_when=the check takes a bad signature, a tampered file, a file the manifest does not list, or a VERSION other than the tag's; why_new=R2 used to publish whatever it had and sign it itself; seam=a throwaway key embedded in a copy of fivenines_common.sh; no_claim=the runner's own bash or openssl
@pytest.mark.skipif(
    sys.platform == "win32" or not (shutil.which("bash") and shutil.which("openssl")),
    reason="runs the step's bash script with openssl",
)
@pytest.mark.parametrize(
    "change, accepted",
    [
        ("none", True),
        ("tampered", False),
        ("unlisted", False),
        ("bad-signature", False),
        ("other-version", False),
    ],
)
def test_sync_checks_the_signed_set(tmp_path, change, accepted):
    workspace = tmp_path / "workspace"
    release, sign = _signed_set(tmp_path, workspace)
    if change == "tampered":
        (release / "fivenines_setup.sh").write_text("#!/bin/sh\necho changed\n")
    elif change == "unlisted":
        (release / "extra.sh").write_text("#!/bin/sh\n")
    elif change == "bad-signature":
        (release / "fivenines_setup.sh").write_text("#!/bin/sh\necho changed\n")
        signature = (release / "SHA256SUMS.sig").read_bytes()
        sign()
        (release / "SHA256SUMS.sig").write_bytes(signature)
    elif change == "other-version":
        (release / "VERSION").write_text("1.24.6\n")
        sign()
    script = tmp_path / "check.sh"
    script.write_text(
        _step_script(_step(_job("sync-to-r2"), "Check the signed release"))
    )
    runner_temp = tmp_path / "runner"
    runner_temp.mkdir()
    env = {
        "PATH": os.environ.get("PATH", ""),
        "LC_ALL": "C",
        "GITHUB_WORKSPACE": str(workspace),
        "GITHUB_REF_NAME": "v1.24.7",
        "RUNNER_TEMP": str(runner_temp),
    }
    result = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", str(script)],
        cwd=release,
        env=env,
        capture_output=True,
        text=True,
    )
    assert (result.returncode == 0) == accepted, result.stdout + result.stderr


_RUNS_BASH = pytest.mark.skipif(
    sys.platform == "win32" or not (shutil.which("bash") and shutil.which("openssl")),
    reason="runs the step's bash script with openssl",
)


def _run_step(job, name, cwd, env, stubs=None):
    """Run step `name` of `job` as the runner does (bash -e, no profile),
    with the stub commands of `stubs` (a directory) first on PATH."""
    script = Path(cwd).parent / ("%s-%s.sh" % (job, re.sub(r"\W+", "-", name)))
    script.write_text(_step_script(_step(_job(job), name)))
    path = os.environ.get("PATH", "")
    full_env = {"PATH": (str(stubs) + os.pathsep + path) if stubs else path}
    full_env.update({"LC_ALL": "C"}, **env)
    return subprocess.run(
        ["bash", "--noprofile", "--norc", "-e", str(script)],
        cwd=cwd,
        env=full_env,
        capture_output=True,
        text=True,
    )


def _stub(directory, name, body):
    """An executable stub `name` in `directory`, written in Python."""
    directory.mkdir(exist_ok=True)
    path = directory / name
    path.write_text("#!%s -I\n%s" % (sys.executable, body))
    path.chmod(0o755)
    return directory


# --- the highest release tag ------------------------------------------------

_LS_REMOTE = "".join(
    "%040x\trefs/tags/%s\n" % (i, tag)
    for i, tag in enumerate(
        [
            "v.1.0.5",
            "v.1.0.6",
            "v1.9.0",
            "v1.24.6",
            "v1.24.7",
            "v1.25.0-rc1",
            "v2.0.0beta",
            "vnext",
        ]
    )
)

_FAKE_GIT = """import os, sys
if sys.argv[1:] != ["ls-remote", "--tags", "--refs", "origin", "refs/tags/v*"]:
    sys.exit("unexpected git call: %r" % sys.argv[1:])
sys.stdout.write(open(os.environ["FAKE_LS_REMOTE"]).read())
sys.exit(int(os.environ.get("FAKE_GIT_STATUS", "0")))
"""


# Value: protects=both latest pointers move to a new release; fails_when=a malformed tag (v.1.0.6, which origin has and sort -V puts after every release) or a pre-release tag counts as the highest, the lookup's failure or an empty list reads as "not the highest" (exit 0, latest left behind), or the two jobs decide differently; why_new=the unfiltered sort -V named v.1.0.6 the highest, so v1.24.7 would never have reached latest/; seam=a fake git printing a recorded-shape ls-remote; no_claim=what origin really lists
@_RUNS_BASH
@pytest.mark.parametrize(
    "ref, listing, status, highest, latest",
    [
        ("v1.24.7", _LS_REMOTE, 0, "v1.24.7", "true"),
        ("v1.24.6", _LS_REMOTE, 0, "v1.24.7", "false"),
        ("v1.9.0", _LS_REMOTE, 0, "v1.24.7", "false"),
        ("v1.24.7", _LS_REMOTE, 128, None, None),
        ("v1.24.7", "%040x\trefs/tags/v.1.0.6\n" % 1, 0, None, None),
        ("v1.24.7", "", 0, None, None),
        ("v1.24.8", _LS_REMOTE, 0, None, None),
    ],
    ids=[
        "highest",
        "older",
        "much-older",
        "lookup-fails",
        "malformed-only",
        "no-tags",
        "tag-not-listed",
    ],
)
def test_highest_release_tag(tmp_path, ref, listing, status, highest, latest):
    steps = [
        _step(_job(j), "Find the highest release tag")
        for j in ("release", "sync-to-r2")
    ]
    assert _step_script(steps[0]) == _step_script(steps[1])
    assert all(re.search(r"(?m)^        id: highest$", step) for step in steps)
    stubs = _stub(tmp_path / "stubs", "git", _FAKE_GIT)
    (tmp_path / "ls-remote").write_text(listing)
    output = tmp_path / "output"
    output.write_text("")
    work = tmp_path / "work"
    work.mkdir()
    result = _run_step(
        "release",
        "Find the highest release tag",
        work,
        {
            "FAKE_LS_REMOTE": str(tmp_path / "ls-remote"),
            "FAKE_GIT_STATUS": str(status),
            "GITHUB_REF_NAME": ref,
            "GITHUB_OUTPUT": str(output),
        },
        stubs,
    )
    if highest is None:
        assert result.returncode != 0, result.stdout + result.stderr
        assert "::error::" in result.stdout
        assert output.read_text() == ""
    else:
        assert result.returncode == 0, result.stdout + result.stderr
        assert output.read_text() == "tag=%s\nlatest=%s\n" % (highest, latest)


# Value: protects=VERSION and every name the release derives from its tag are a plain MAJOR.MINOR.PATCH; fails_when=a malformed or pre-release tag reaches the release assets or the signature; why_new=VERSION was written from the tag unchecked; seam=none; no_claim=the tag ruleset on GitHub
@_RUNS_BASH
@pytest.mark.parametrize(
    "ref, accepted",
    [
        ("refs/tags/v1.24.7", True),
        ("refs/tags/v10.0.123", True),
        ("refs/tags/v.1.0.6", False),
        ("refs/tags/v1.25.0-rc1", False),
        ("refs/tags/v1.24", False),
        ("refs/tags/v1.24.7.1", False),
        ("refs/tags/1.24.7", False),
        ("refs/tags/v1.24.7\nrefs/tags/x", False),
        ("refs/heads/v1.24.7", False),
    ],
)
def test_release_tag_is_a_release_version(tmp_path, ref, accepted):
    names = [name for name, _ in _steps(_job("release"))]
    check = names.index("Refuse a tag that is not a release version")
    assert (
        check < names.index("Prepare release assets") < names.index("Sign SHA256SUMS")
    )
    work = tmp_path / "work"
    work.mkdir()
    result = _run_step(
        "release",
        "Refuse a tag that is not a release version",
        work,
        {"GITHUB_REF": ref, "GITHUB_REF_NAME": ref.rsplit("/", 1)[-1]},
    )
    assert (result.returncode == 0) == accepted, result.stdout + result.stderr


# --- R2: write-once, resumable ------------------------------------------------

# Every flag the stub accepts was checked against rclone v1.75.1, the version
# the job installs: an unknown one fails the test.
_FAKE_RCLONE = r"""import filecmp, fnmatch, os, shutil, sys
ROOT = os.environ["FAKE_R2"]
FLAGS = {"-R", "--s3-no-check-bucket", "--one-way", "--download", "--immutable",
         "--checksum", "--verbose"}
VALUED = {"--header-upload", "--include", "--exclude"}
args, opts, i = [], {}, 2
while i < len(sys.argv):
    a = sys.argv[i]
    if a in VALUED:
        opts[a] = sys.argv[i + 1]
        i += 2
        continue
    if a.startswith("-"):
        if a not in FLAGS:
            sys.exit("unknown rclone flag %s" % a)
        opts[a] = True
    else:
        args.append(a)
    i += 1
with open(os.path.join(ROOT, "calls"), "a") as log:
    log.write(" ".join(sys.argv[1:]) + "\n")
def path(p):
    return os.path.join(ROOT, p[len("r2:"):]) if p.startswith("r2:") else p
def files(d):
    out = []
    for base, _, names in os.walk(d):
        out += [os.path.relpath(os.path.join(base, n), d) for n in names]
    return sorted(out)
def keep(name):
    if "--include" in opts:
        return fnmatch.fnmatch(name, opts["--include"])
    if "--exclude" in opts:
        return not fnmatch.fnmatch(name, opts["--exclude"])
    return True
verb = sys.argv[1]
if verb == "lsf":
    status = int(os.environ.get("FAKE_LSF_STATUS", "0"))
    if status:
        sys.exit(status)
    for name in files(path(args[0])):
        print(name)
elif verb == "copyto":
    shutil.copyfile(path(args[0]), path(args[1]))
elif verb == "check":
    assert opts.get("--one-way") and opts.get("--download")
    src, dst = path(args[0]), path(args[1])
    bad = [n for n in files(src) if not os.path.isfile(os.path.join(dst, n))
           or not filecmp.cmp(os.path.join(src, n), os.path.join(dst, n), shallow=False)]
    sys.exit(1 if bad else 0)
elif verb in ("copy", "sync"):
    src, dst = path(args[0]), path(args[1])
    os.makedirs(dst, exist_ok=True)
    wanted = [n for n in files(src) if keep(n)]
    for n in wanted:
        target = os.path.join(dst, n)
        if os.path.exists(target):
            if filecmp.cmp(os.path.join(src, n), target, shallow=False):
                continue
            if opts.get("--immutable"):
                sys.exit("immutable file modified: %s" % n)
        shutil.copyfile(os.path.join(src, n), target)
    if verb == "sync":
        for n in files(dst):
            if keep(n) and n not in wanted:
                os.remove(os.path.join(dst, n))
else:
    sys.exit("unexpected rclone verb %s" % verb)
"""


def _tree(directory):
    if not directory.is_dir():
        return None
    return {p.name: p.read_bytes() for p in directory.iterdir()}


# Value: protects=a sync to R2 cut short can be run again and completes the very same set, while a prefix holding anything else is refused, and v<tag>/ and latest/ always carry the same signature; fails_when=a non-empty prefix is refused outright (no resume), a prefix holding another or an extra file is completed, a failed listing reads as empty, a second valid signature of the same manifest replaces the published one or reaches latest/ beside it, an unverifiable one is accepted, or an older tag writes latest/; why_new=an interrupted sync could never be rerun, and the listing's errors were read as "empty"; seam=a fake rclone over a local tree (its flags pinned to those of the rclone the job installs); no_claim=R2's own listing or hashing
@_RUNS_BASH
@pytest.mark.parametrize(
    "case, accepted",
    [
        ("fresh", True),
        ("partial", True),
        ("complete", True),
        ("other-signature", True),
        ("not-latest", True),
        ("bad-signature", False),
        ("other-file", False),
        ("extra-file", False),
        ("listing-fails", False),
    ],
)
def test_sync_to_r2_resumes_only_the_signed_set(tmp_path, case, accepted):
    workspace = tmp_path / "workspace"
    release, sign = _signed_set(tmp_path, workspace)
    signature = (release / "SHA256SUMS.sig").read_bytes()
    sign()
    other_signature = (release / "SHA256SUMS.sig").read_bytes()
    (release / "SHA256SUMS.sig").write_bytes(signature)
    assert other_signature != signature  # ECDSA signatures are randomized
    job = tmp_path / "job"
    shutil.copytree(release, job / "r2-upload" / "release")
    r2 = tmp_path / "r2"
    prefix = r2 / "bucket" / "v1.24.7"
    latest = r2 / "bucket" / "latest"
    latest.mkdir(parents=True)
    (latest / "fivenines-agent-linux-amd64.tar.gz").write_bytes(b"older agent")
    (latest / "SHA256SUMS").write_text("older manifest\n")
    old_latest = _tree(latest)
    prefix.mkdir()
    if case == "partial":
        shutil.copy(release / "VERSION", prefix)
        shutil.copy(release / "SHA256SUMS.sig", prefix)
    elif case == "complete":
        shutil.copytree(release, prefix, dirs_exist_ok=True)
    elif case == "other-signature":
        shutil.copy(release / "SHA256SUMS", prefix)
        (prefix / "SHA256SUMS.sig").write_bytes(other_signature)
    elif case == "bad-signature":
        (prefix / "SHA256SUMS.sig").write_bytes(signature[:-4] + b"\0\0\0\0")
    elif case == "other-file":
        (prefix / "VERSION").write_text("1.24.6\n")
    elif case == "extra-file":
        shutil.copy(release / "VERSION", prefix)
        (prefix / "extra.sh").write_text("#!/bin/sh\n")
    before = _tree(prefix)
    runner = tmp_path / "runner"
    runner.mkdir()
    result = _run_step(
        "sync-to-r2",
        "Sync to R2",
        job,
        {
            "FAKE_R2": str(r2),
            "FAKE_LSF_STATUS": "1" if case == "listing-fails" else "0",
            "BUCKET": "bucket",
            "HIGHEST": "v1.24.7",
            "LATEST": "false" if case == "not-latest" else "true",
            "GITHUB_REF": "refs/tags/v1.24.7",
            "GITHUB_WORKSPACE": str(workspace),
            "RUNNER_TEMP": str(runner),
        },
        _stub(tmp_path / "stubs", "rclone", _FAKE_RCLONE),
    )
    assert (result.returncode == 0) == accepted, result.stdout + result.stderr
    if not accepted:
        assert "::error::" in result.stdout
        assert _tree(prefix) == before
        assert _tree(latest) == old_latest
        return
    published = _tree(release)
    if case == "other-signature":
        published["SHA256SUMS.sig"] = other_signature
    assert _tree(prefix) == published
    if case == "not-latest":
        assert _tree(latest) == old_latest
    else:
        assert _tree(latest) == published
    calls = (r2 / "calls").read_text().splitlines()
    latest_calls = [c for c in calls if "/latest/" in c]
    if case == "not-latest":
        assert latest_calls == []
    else:
        assert "--exclude SHA256SUMS*" in latest_calls[0]
        assert "--include SHA256SUMS*" in latest_calls[-1]


# --- GitHub: a draft, resumed, published last ----------------------------------

# The gh calls the steps make, and the jq programs they pass (each checked
# against the real gh on a published release): an unknown one fails the test.
_FAKE_GH = r"""import hashlib, json, os, shutil, sys
ROOT = os.environ["FAKE_GH"]
STATE = os.path.join(ROOT, "release.json")
ASSETS = os.path.join(ROOT, "assets")
with open(os.path.join(ROOT, "calls"), "a") as log:
    log.write(" ".join(sys.argv[1:]) + "\n")
argv = sys.argv[1:]
assert argv[:1] == ["release"] and argv[3:5] == ["--repo", "Five-Nines-io/fivenines_agent"] or \
    argv[:2] == ["release", "delete-asset"], argv
if os.path.exists(os.path.join(ROOT, "fail")):
    sys.exit("HTTP 502: Bad Gateway")
if not os.path.exists(STATE):
    sys.stderr.write("release not found\n")
    sys.exit(1)
state = json.load(open(STATE))
def save():
    json.dump(state, open(STATE, "w"))
def assets():
    out = []
    for a in state["assets"]:
        data = open(os.path.join(ASSETS, a["name"]), "rb").read()
        digest = "sha256:" + hashlib.sha256(data).hexdigest()
        out.append(dict({"size": len(data), "digest": digest}, **a))
    return out
verb = argv[1]
if verb == "view":
    fields = argv[argv.index("--json") + 1]
    jq = argv[argv.index("--jq") + 1]
    if fields == "isDraft" and jq == ".isDraft":
        print("true" if state["isDraft"] else "false")
    elif fields == "assets" and jq == '.assets[] | select(.state != "uploaded") | .name':
        for a in assets():
            if a["state"] != "uploaded":
                print(a["name"])
    elif fields == "assets" and jq == '.assets[] | select(.state == "uploaded") | .name':
        for a in assets():
            if a["state"] == "uploaded":
                print(a["name"])
    elif fields == "assets" and jq == '.assets[] | [.name, .state, (.size | tostring), (.digest // "")] | @tsv':
        for a in assets():
            print("\t".join([a["name"], a["state"], str(a["size"]), a["digest"] or ""]))
    else:
        sys.exit("unexpected gh view: %r" % argv)
elif verb == "delete-asset":
    assert argv[4:] == ["--repo", "Five-Nines-io/fivenines_agent", "--yes"], argv
    state["assets"] = [a for a in state["assets"] if a["name"] != argv[3]]
    os.remove(os.path.join(ASSETS, argv[3]))
    save()
elif verb == "download":
    assert argv[5] == "--dir", argv
    names = [a["name"] for a in state["assets"] if a["state"] == "uploaded"]
    if not names:
        sys.exit("no assets to download")
    for name in names:
        shutil.copyfile(os.path.join(ASSETS, name), os.path.join(argv[6], name))
elif verb == "edit":
    assert argv[5:] in (["--draft=false", "--latest=true"], ["--draft=false", "--latest=false"]), argv
    edit_fails = os.path.join(ROOT, "edit_fails")
    if os.path.exists(edit_fails) and open(edit_fails).read() == "before":
        sys.exit("HTTP 502: Bad Gateway")
    state["isDraft"] = False
    state["latest"] = argv[6].split("=")[1]
    save()
    if os.path.exists(edit_fails):
        sys.exit("HTTP 502: Bad Gateway")
else:
    sys.exit("unexpected gh call: %r" % argv)
"""


def _github(tmp_path, draft, assets, fail=False):
    """A fake GitHub release: `draft` None = no release; `assets` maps a name
    to (bytes, state, digest override or ...)."""
    root = tmp_path / "github"
    (root / "assets").mkdir(parents=True)
    if fail:
        (root / "fail").write_text("")
    if draft is not None:
        entries = []
        for name, (data, state, *digest) in assets.items():
            (root / "assets" / name).write_bytes(data)
            entry = {"name": name, "state": state}
            if digest:
                entry["digest"] = digest[0]
            entries.append(entry)
        (root / "release.json").write_text(
            json.dumps({"isDraft": draft, "assets": entries})
        )
    return root


def _release_job(tmp_path):
    """The release job's workspace: release/ signed, the embedded key, and a
    second valid signature of the same manifest."""
    workspace = tmp_path / "workspace"
    release, sign = _signed_set(tmp_path, workspace)
    signature = (release / "SHA256SUMS.sig").read_bytes()
    sign()
    other_signature = (release / "SHA256SUMS.sig").read_bytes()
    (release / "SHA256SUMS.sig").write_bytes(signature)
    job = tmp_path / "job"
    shutil.copytree(release, job / "release")
    runner = tmp_path / "runner"
    runner.mkdir()
    return job, workspace, runner, other_signature


def _gh_env(github, workspace, runner, **extra):
    env = {
        "FAKE_GH": str(github),
        "GH_TOKEN": "token",
        "GITHUB_REF_NAME": "v1.24.7",
        "GITHUB_REPOSITORY": "Five-Nines-io/fivenines_agent",
        "GITHUB_WORKSPACE": str(workspace),
        "RUNNER_TEMP": str(runner),
    }
    env.update(extra)
    return env


# Value: protects=a published release is never run over, while a draft an earlier attempt left is resumed; fails_when=a published release passes, a draft is refused, or a failed lookup reads as "no release"; why_new=any existing release, a draft included, used to stop the run, so a failed upload could never be resumed; seam=a fake gh; no_claim=gh's own lookup of a draft by tag (it finds one: cli/cli FetchRelease)
@_RUNS_BASH
@pytest.mark.parametrize(
    "draft, fail, accepted",
    [
        (None, False, True),
        (True, False, True),
        (False, False, False),
        (None, True, False),
    ],
)
def test_refuse_only_a_published_release(tmp_path, draft, fail, accepted):
    job, workspace, runner, _ = _release_job(tmp_path)
    github = _github(tmp_path, draft, {}, fail)
    result = _run_step(
        "release",
        "Refuse a tag already released",
        job,
        _gh_env(github, workspace, runner),
        _stub(tmp_path / "stubs", "gh", _FAKE_GH),
    )
    assert (result.returncode == 0) == accepted, result.stdout + result.stderr


# Value: protects=a resumed draft holds only this run's signed set, and GitHub and R2 serve one signature; fails_when=a draft holding another manifest, another file or an extra file is resumed, a draft signature that does not verify is kept, a valid draft signature is replaced by this run's (two signatures of one release), an unfinished asset is kept, or a published release is resumed; why_new=new resume path; seam=a fake gh over a local asset tree; no_claim=GitHub's asset states and downloads
@_RUNS_BASH
@pytest.mark.parametrize(
    "case, accepted",
    [
        ("none", True),
        ("empty", True),
        ("same", True),
        ("other-signature", True),
        ("unfinished", True),
        ("published", False),
        ("bad-signature", False),
        ("other-manifest", False),
        ("other-file", False),
        ("extra-file", False),
    ],
)
def test_resume_an_unpublished_draft(tmp_path, case, accepted):
    job, workspace, runner, other_signature = _release_job(tmp_path)
    release = job / "release"
    own = _tree(release)
    assets = {}
    if case in ("same", "unfinished", "published"):
        assets = {
            "VERSION": (own["VERSION"], "uploaded"),
            "SHA256SUMS": (own["SHA256SUMS"], "uploaded"),
            "SHA256SUMS.sig": (own["SHA256SUMS.sig"], "uploaded"),
        }
    if case == "unfinished":
        assets["fivenines_setup.sh"] = (b"#!/bi", "starter")
    elif case == "other-signature":
        assets = {"SHA256SUMS.sig": (other_signature, "uploaded")}
    elif case == "bad-signature":
        assets = {
            "SHA256SUMS.sig": (own["SHA256SUMS.sig"][:-4] + b"\0\0\0\0", "uploaded")
        }
    elif case == "other-manifest":
        assets = {"SHA256SUMS": (own["SHA256SUMS"] + b"0  other\n", "uploaded")}
    elif case == "other-file":
        assets = {"VERSION": (b"1.24.6\n", "uploaded")}
    elif case == "extra-file":
        assets = {"extra.sh": (b"#!/bin/sh\n", "uploaded")}
    github = _github(tmp_path, None if case == "none" else case != "published", assets)
    result = _run_step(
        "release",
        "Resume an unpublished draft",
        job,
        _gh_env(github, workspace, runner),
        _stub(tmp_path / "stubs", "gh", _FAKE_GH),
    )
    assert (result.returncode == 0) == accepted, result.stdout + result.stderr
    expected = dict(own)
    if case == "other-signature":
        expected["SHA256SUMS.sig"] = other_signature
    if accepted:
        assert _tree(release) == expected
    else:
        assert "::error::" in result.stdout
    if case == "unfinished":
        assert not (github / "assets" / "fivenines_setup.sh").exists()
        calls = (github / "calls").read_text()
        assert "release delete-asset v1.24.7 fivenines_setup.sh" in calls


# Value: protects=a release is published only complete, and its latest flag is the strict-tag decision; fails_when=a draft missing an asset, holding an extra or unfinished one, or one whose digest differs is published, the release is published without --latest, anything but the last step publishes it, or an edit that published the release but exited non-zero fails the step (the reruns would then refuse the published release and R2 would never be synced); why_new=the release used to be published by the upload action itself, with GitHub's legacy latest pick; seam=a fake gh; no_claim=GitHub's handling of make_latest
@_RUNS_BASH
@pytest.mark.parametrize(
    "case, accepted",
    [
        ("complete", True),
        ("not-latest", True),
        ("no-digest", True),
        ("missing", False),
        ("extra", False),
        ("unfinished", False),
        ("other-digest", False),
        ("published", False),
        ("no-decision", False),
        ("edit-fails-published", True),
        ("edit-fails-draft", False),
    ],
)
def test_publish_only_a_complete_draft(tmp_path, case, accepted):
    names = [name for name, _ in _steps(_job("release"))]
    assert names[-1] == "Publish the release"
    # The latest decision is taken right before the publication, never when
    # the job started: two overlapping tag runs must not publish an older
    # tag as the latest after a newer one.
    assert names[-2] == "Find the highest release tag"
    assert names.index("Attest build provenance") < names.index(
        "Upload the release as a draft"
    )
    job, workspace, runner, _ = _release_job(tmp_path)
    assets = {name: (data, "uploaded") for name, data in _tree(job / "release").items()}
    if case == "no-digest":
        assets["VERSION"] = (assets["VERSION"][0], "uploaded", None)
    elif case == "missing":
        del assets["VERSION"]
    elif case == "extra":
        assets["extra.sh"] = (b"#!/bin/sh\n", "uploaded")
    elif case == "unfinished":
        assets["VERSION"] = (assets["VERSION"][0], "starter")
    elif case == "other-digest":
        assets["VERSION"] = (assets["VERSION"][0], "uploaded", "sha256:" + "0" * 64)
    github = _github(tmp_path, case != "published", assets)
    if case == "edit-fails-published":
        (github / "edit_fails").write_text("after")
    elif case == "edit-fails-draft":
        (github / "edit_fails").write_text("before")
    latest = {"not-latest": "false", "no-decision": ""}.get(case, "true")
    result = _run_step(
        "release",
        "Publish the release",
        job,
        _gh_env(github, workspace, runner, LATEST=latest),
        _stub(tmp_path / "stubs", "gh", _FAKE_GH),
    )
    assert (result.returncode == 0) == accepted, result.stdout + result.stderr
    state = json.loads((github / "release.json").read_text())
    if accepted:
        assert state["isDraft"] is False
        assert state["latest"] == latest
        # An edit that published the release but exited non-zero is read
        # back: the release is published, and the step says the edit failed.
        assert ("::warning::" in result.stdout) == (case == "edit-fails-published")
    else:
        assert "::error::" in result.stdout
        assert "latest" not in state


# --- the agent tarballs ------------------------------------------------------


def _tarball_lines():
    return [
        line.strip()
        for line in _code(_workflow()).splitlines()
        if re.match(r"\s*tar\b", line) and re.search(r"\s-c\w*\b", line)
    ]


# Every image each binary is tested in. A new one goes in a group of the
# workflow and here.
_DISTRO_IMAGES = {
    "linux-amd64": """centos:7 debian:11 debian:12 debian:13 fedora:latest
        rockylinux:10 rockylinux:8 rockylinux:9 ubuntu:20.04 ubuntu:22.04
        ubuntu:24.04 ubuntu:26.04""",
    "linux-arm64": """centos:7 debian:12 debian:13 rockylinux:9 ubuntu:22.04
        ubuntu:24.04 ubuntu:26.04""",
    "alpine-amd64": "alpine:3.21",
    "alpine-arm64": "alpine:3.21",
}


def _needs(job):
    return re.search(r"(?m)^    needs: \[(.*)\]$", job).group(1).split(", ")


@pytest.mark.parametrize("binary", sorted(_DISTRO_IMAGES))
def test_the_distro_jobs_hold_every_image(binary):
    # Groups are written by hand: an image dropped from one would leave
    # without a red job, and so would a job no release waits for.
    name = "test-distro-" + binary
    job = _code(_job(name))
    groups = re.findall(r"(?m)^ +images: ([^$\n]+)$", job)
    images = sorted(" ".join(groups).split())
    assert images == sorted(_DISTRO_IMAGES[binary].split())
    assert "      binary: %s\n" % binary in job
    arm = "arm64" in binary
    assert (
        "      runner: %s\n" % ("ubuntu-24.04-arm" if arm else "ubuntu-latest") in job
    )
    assert _needs(job) == ["build-" + binary.replace("linux-", "")]
    for publisher in ("release", "pre-release"):
        assert name in _needs(_job(publisher))


def test_the_sudo_mail_parts_hold_every_image():
    # ci/test-sudo-mail.sh deals its images out to M parts: all M must run.
    job = _job("test-sudo-mail")
    parts = re.search(r"(?m)^        part: \[(.*)\]$", job).group(1).split(", ")
    assert parts == ['"%d/%d"' % (n + 1, len(parts)) for n in range(len(parts))]
    assert (
        'PART: ${{ matrix.part }}\n        run: sh ci/test-sudo-mail.sh "$PART"' in job
    )
    assert "test-sudo-mail" in _needs(_job("release"))


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="awk")
def test_the_sudo_mail_parts_deal_every_image_out_once():
    text = (REPO_ROOT / "ci/test-sudo-mail.sh").read_text(encoding="utf-8")
    cases = re.search(r'(?m)^CASES="([^"]+)"$', text).group(1).splitlines()
    deal = re.findall(r"(?m)^CASES=\$\(printf .*\)$", text)
    assert len(cases) == 11 and len(deal) == 1
    for parts in (1, 2, 3):
        dealt = []
        for part in range(1, parts + 1):
            done = subprocess.run(
                ["sh", "-c", deal[0] + "\nprintf '%s\\n' \"$CASES\""],
                capture_output=True,
                text=True,
                env={
                    "PATH": os.environ["PATH"],
                    "CASES": "\n".join(cases),
                    "PART": "%d/%d" % (part, parts),
                },
            )
            dealt += done.stdout.splitlines()
        assert sorted(dealt) == sorted(cases), parts


_QUICK = {"lint", "shellcheck-scripts", "test-linux", "kubernetes-image"}
_PUBLISHING = {
    "pre-release",
    "release",
    "windows-e2e",
    "sync-to-r2",
    "publish-kubernetes-image",
}


def _jobs():
    return re.findall(r"(?m)^  ([\w-]+):$", _workflow().split("\njobs:\n")[1])


def _whole():
    """The rule that says whether a run does everything, as one line."""
    text = re.findall(r"(?m)^    if: &whole >-\n((?: {6}.*\n)+)", _workflow())
    assert len(text) == 1
    rule = re.fullmatch(r"\$\{\{ (.*) \}\}", " ".join(text[0].split()))
    return rule.group(1)


def _value(rule, said):
    """What a workflow expression gives, its contexts read from `said`."""
    rule = re.sub(
        r"github[\w.]+|cancelled\(\)", lambda name: repr(said.get(name[0])), rule
    )
    rule = re.sub(r"!(?!=)", " not ", rule).replace("startsWith(", "str.startswith(")
    return eval(rule.replace("&&", "and").replace("||", "or"))


def test_a_pull_request_runs_everything_only_when_ready_and_read():
    # The builds push their image: a fork's code, or Dependabot's before a
    # person marked it ready, must not reach them, and a draft needs no build.
    assert _whole() == (
        "github.event_name != 'pull_request' || "
        "(!github.event.pull_request.draft && "
        "github.event.pull_request.head.repo.full_name == github.repository && "
        "(github.event.pull_request.user.login != 'dependabot[bot]' || "
        "github.event.action == 'ready_for_review'))"
    )
    head = _code(_workflow().split("\njobs:\n")[0])
    assert (
        "  pull_request:\n"
        "    types: [opened, synchronize, reopened, ready_for_review]\n" in head
    )
    assert "pull_request_target" not in _code(_workflow())


@pytest.mark.parametrize(
    "event, ref, draft, group, cancels",
    [
        ("pull_request", "refs/pull/1/merge", True, "refs/pull/1/merge-draft", True),
        ("pull_request", "refs/pull/1/merge", False, "refs/pull/1/merge", True),
        ("push", "refs/heads/main", None, "refs/heads/main", True),
        ("schedule", "refs/heads/main", None, "cold-build", True),
        ("workflow_dispatch", "refs/heads/ci-x", None, "refs/heads/ci-x", True),
        ("push", "refs/tags/v1.23.0", None, "refs/tags/v1.23.0", False),
    ],
)
def test_which_run_a_newer_one_cancels(event, ref, draft, group, cancels):
    # A draft made ready keeps its short run and its green check; a tag's run
    # is never cancelled, whatever comes after it.
    said = {
        "github.workflow": "Build and Release",
        "github.event_name": event,
        "github.ref": ref,
        "github.event.pull_request.draft": draft,
    }
    block = _workflow().split("\nconcurrency:\n")[1].split("\n\n")[0]
    lines = dict(line.strip().split(": ", 1) for line in block.splitlines())
    assert set(lines) == {"group", "cancel-in-progress"}
    name = re.sub(
        r"\$\{\{ (.*?) \}\}", lambda rule: _value(rule[1], said), lines["group"]
    )
    assert name == "Build and Release-" + group
    assert _value(lines["cancel-in-progress"][4:-3], said) is cancels


@pytest.mark.parametrize(
    "event, ref, writes",
    [
        ("push", "refs/heads/main", True),
        ("schedule", "refs/heads/main", True),
        ("workflow_dispatch", "refs/heads/main", True),
        ("pull_request", "refs/pull/1/merge", False),
        ("push", "refs/heads/feature/x", False),
        ("workflow_dispatch", "refs/heads/ci-x", False),
        ("push", "refs/tags/v1.23.0", False),
    ],
)
def test_only_main_writes_the_shared_cache(event, ref, writes):
    # A branch's layers would replace main's, unread, for every run after it.
    rules = re.findall(r"WRITE_CACHE: *(.*)", _code(_workflow()))
    assert len(rules) == 1
    rule = re.fullmatch(r"\$\{\{ (.*) \}\}", rules[0])
    said = {"github.event_name": event, "github.ref": ref}
    assert _value(rule[1], said) is writes


def test_every_build_leaves_the_shared_cache_to_main():
    # One more build, in any workflow, writes a cache by this rule or not at
    # all: no other line may name one.
    cache = "format('type=registry,ref={0}/{1}:buildcache%s', "
    cache += "env.REGISTRY, steps.image.outputs.name) || '' }}"
    reads = "cache-from: ${{ env.COLD_BUILD != 'true' && " + cache % ""
    writes = "cache-to: ${{ env.WRITE_CACHE == 'true' && " + cache % ",mode=max"
    words = r"(?i)cache-(to|from)|buildcache|type=registry"
    found = []
    for workflow in sorted(RELEASE_WORKFLOW.parent.glob("*.y*ml")):
        code = _code(workflow.read_text(encoding="utf-8"))
        named = [line.strip() for line in code.splitlines() if re.search(words, line)]
        assert set(named) <= {reads, writes}, workflow.name
        found += named
    builds = re.findall(r"(?m)^    +uses: docker/build-push-", _workflow())
    assert found == [reads, writes] * len(builds) and builds


def test_every_job_that_waits_for_none_says_when_it_runs():
    # One added without the rule would run on a draft, unseen. The jobs behind
    # them are skipped with them, unless a status function says otherwise.
    for name in _jobs():
        head = _code(_job(name)).split("\n    steps:")[0]
        if name == "linux-checks" or name in _PUBLISHING:
            continue
        rule = re.findall(r"(?m)^    if: (.*)$", head)
        if name in _QUICK or "\n    needs:" in head:
            assert rule == [], name
        else:
            assert rule in (["*whole"], ["&whole >-"]), name
    for name in _PUBLISHING:
        rule = _code(_job(name)).split("\n    if: ")[1].split("\n    steps:")[0]
        assert "refs/tags/v" in rule or "github.event_name == 'push' &&" in rule
        assert not re.search(r"always\(|cancelled\(|failure\(|\|\| true", rule)


def test_the_last_check_waits_for_every_job_and_names_the_run():
    job = _code(_job("linux-checks"))
    assert set(_needs(job)) == set(_jobs()) - _PUBLISHING - {"linux-checks"}
    assert "\n    permissions: {}\n" in job
    assert "          WHOLE: *whole\n" in job
    # The same rule chooses the name: only a pull request's whole run has the
    # required one. A draft's or a branch's green check stays on the commit.
    name = re.search(r"(?m)^    name: >-\n((?: {6}.*\n)+)", job).group(1)
    name = " ".join(name.split())
    assert "( %s ) && " % _whole() in name
    for event, draft, said in (
        ("pull_request", False, "Linux checks"),
        ("pull_request", True, "Linux checks (tests only)"),
        ("push", None, "Linux checks (no pull request)"),
        ("workflow_dispatch", None, "Linux checks (no pull request)"),
        ("schedule", None, "Linux checks (no pull request)"),
    ):
        run = {"github.event_name": event, "github.event.pull_request.draft": draft}
        assert _value(name.strip("${} "), run) == said


@pytest.mark.parametrize("cancelled", [False, True])
@pytest.mark.parametrize(
    "event, whole",
    [
        ({"event_name": "push"}, True),
        ({"event_name": "schedule"}, True),
        ({"event_name": "workflow_dispatch"}, True),
        ({}, True),
        ({"draft": True}, False),
        ({"draft": True, "login": "dependabot[bot]"}, False),
        ({"head": "someone/fork"}, False),
        ({"login": "dependabot[bot]"}, False),
        ({"login": "dependabot[bot]", "action": "ready_for_review"}, True),
    ],
)
def test_the_last_check_is_never_skipped_on_a_whole_run(event, whole, cancelled):
    # GitHub counts a skipped required check as passed. `if` reads no job's
    # result, and a status function keeps GitHub from adding success() to it:
    # whatever the jobs did, a whole run's check starts.
    text = re.findall(r"(?m)^    if: >-\n((?: {6}.*\n)+)", _code(_job("linux-checks")))
    assert len(text) == 1
    rule = " ".join(text[0].split())
    assert rule == "${{ !cancelled() || %s }}" % _whole()

    said = {
        "github.event_name": event.get("event_name", "pull_request"),
        "github.event.action": event.get("action", "synchronize"),
        "github.event.pull_request.draft": event.get("draft", False),
        "github.event.pull_request.head.repo.full_name": event.get("head", "us/agent"),
        "github.event.pull_request.user.login": event.get("login", "someone"),
        "github.repository": "us/agent",
        "cancelled()": cancelled,
    }
    assert _value(_whole(), said) is whole
    assert _value(rule.strip("${} "), said) is (whole or not cancelled)


@pytest.mark.parametrize(
    "whole, others, change, passed",
    [
        ("true", "success", {}, True),
        ("true", "success", {"build-amd64": "failure"}, False),
        ("true", "success", {"test-selinux-vm": "cancelled"}, False),
        ("true", "success", {"test-updater": "skipped"}, False),
        ("true", "success", {"lint": ""}, False),
        ("", "skipped", {}, False),
        ("false", "skipped", {}, True),
        ("false", "skipped", {"lint": "failure"}, False),
        ("false", "skipped", {"test-linux": "skipped"}, False),
        ("false", "skipped", {"build-amd64": "failure"}, False),
        ("false", "skipped", {"build-amd64": "success"}, False),
        ("true", None, {}, False),
    ],
)
def test_the_last_check_is_red_unless_every_job_passed(
    tmp_path, whole, others, change, passed
):
    job = _job("linux-checks")
    needs = {n: {"result": "success" if n in _QUICK else others} for n in _needs(job)}
    needs.update({n: {"result": result} for n, result in change.items()})
    done = subprocess.run(
        [
            sys.executable,
            "-c",
            _step_script(_step(job, "Every job must have passed")),
        ],
        capture_output=True,
        text=True,
        env={
            **os.environ,
            "WHOLE": whole,
            "NEEDS": json.dumps(needs) if others else "",
            "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
        },
    )
    assert (done.returncode == 0) is passed, done.stdout + done.stderr
    if passed:
        said = {
            "true": "Every job this run needed passed\n",
            "false": "draft: tests only\n",
        }[whole]
        assert done.stdout == said == (tmp_path / "summary").read_text()
    elif others:
        for name, result in change.items():
            assert "::error::%s: %s\n" % (name, result or "no result") in done.stdout


def test_no_build_waits_for_lint_and_both_releases_do():
    # The builds start at once; what they no longer wait for must still stop
    # a release.
    for name in re.findall(r"(?m)^  (build-[\w-]+):$", _workflow()):
        assert "lint" not in _code(_job(name)).split("    steps:")[0], name
    for publisher in ("release", "pre-release"):
        assert {"lint", "test-linux"} <= set(_needs(_job(publisher)))


def test_the_python_tests_on_linux_ask_for_full_coverage():
    job = _code(_job("test-linux"))
    beside, servers, main = [
        " ".join(c.split("\n            --junitxml")[0].replace("\\", " ").split())
        for c in job.split("poetry run pytest ")[1:]
    ]
    # What the last process leaves out, the two others run, and nothing else.
    assert beside == '"${scripts[@]}" -rs --no-cov'
    assert servers == '"${databases[@]}" -rs --no-cov'
    assert main.startswith(
        'tests/ "${scripts[@]/#/--ignore=}" "${databases[@]/#/--ignore=}" -rs '
    )
    # Job control: a background command would else ignore INT and QUIT.
    assert (
        '          set -m\n          read -ra scripts <<< "$SCRIPT_TESTS"\n'
        '          read -ra databases <<< "$DATABASE_TESTS"\n' in job
    )
    listed = {
        name: re.search(name + r": >-\n((?: {12}\S.*\n)+)", job).group(1).split()
        for name in ("SCRIPT_TESTS", "DATABASE_TESTS")
    }
    assert listed["SCRIPT_TESTS"]
    assert all((REPO_ROOT / name).is_file() for name in sum(listed.values(), []))
    # The two that need a real server get one, started before the installs.
    assert listed["DATABASE_TESTS"] == [
        "tests/test_mysql_integration.py",
        "tests/test_postgresql_integration.py",
    ]
    start = 'run: sh ci/test-databases.sh start "$RUNNER_TEMP/databases"\n'
    assert -1 < job.find(start) < job.find("pip install")
    assert 'sh ci/test-databases.sh run "$RUNNER_TEMP/databases" \\\n' in job
    assert "secrets." not in job and "docker login" not in job
    assert "--cov=fivenines_agent" in main and "--cov-fail-under=100" in main
    for command in (beside, servers, main):
        assert not re.search(r"\s-(?:n|k|m)\b|--deselect", command)
    # Any process failing fails the step.
    assert "--junitxml=test-results.xml || status=$?\n" in job
    assert 'wait "$beside" || status=1\n' in job and 'exit "$status"\n' in job
    assert 'wait "$servers" || status=1\n' in job
    assert "continue-on-error" not in job
    # A skip leaves pytest green: every one must be known.
    assert (
        "          python3 ci/check-skipped-tests.py\n          test-results.xml "
        "test-results-scripts.xml test-results-databases.xml\n" in job
    )


# Value: protects=the published agent tarballs own their files as root, whatever account built them; fails_when=a tarball is created without --owner=0 --group=0 --numeric-owner (it stores the runner's uid 1001, which a root tar -x restores); why_new=the published tarballs stored runner:runner; seam=GNU tar on the test host; no_claim=how the installers extract them
def test_agent_tarballs_store_root_ownership(tmp_path):
    lines = _tarball_lines()
    assert len(lines) == 4
    for line in lines:
        assert "--owner=0 --group=0 --numeric-owner" in line, line
    if (
        sys.platform == "win32"
        or "GNU tar"
        not in subprocess.run(
            ["tar", "--version"], capture_output=True, text=True
        ).stdout
    ):
        return
    tree = tmp_path / "fivenines-agent-linux-amd64"
    tree.mkdir()
    (tree / "fivenines-agent-linux-amd64").write_bytes(b"agent")
    subprocess.run(
        ["bash", "-ec", lines[0]], cwd=tmp_path, check=True, capture_output=True
    )
    with tarfile.open(tmp_path / "fivenines-agent-linux-amd64.tar.gz") as archive:
        members = archive.getmembers()
    assert members
    for member in members:
        assert (member.uid, member.gid, member.uname, member.gname) == (0, 0, "", "")


def _expected_lists(script, variable):
    """The number lists a CI script gives each of its parts."""
    text = (REPO_ROOT / "ci" / script).read_text(encoding="utf-8")
    found = re.findall(r'(?m)^ +([a-z-]+)\) %s="([0-9 ]+)" ;;$' % variable, text)
    return text, {part: numbers.split() for part, numbers in found}


def _numbered_calls(text, function):
    """The number each call of `function` gives, every call in one spelling."""
    calls = [
        line.strip()
        for line in _code(text).splitlines()
        if re.search(r"(?:^|[\s;&|(])%s\s+\S" % function, line)
    ]
    found = [re.match(r'%s ([0-9]+) "' % function, call) for call in calls]
    assert calls and all(found), calls
    return [match.group(1) for match in found]


def test_the_selinux_vms_hold_every_test():
    # The job's parts run side by side, each in its own VM, and each part only
    # answers for its own list: a test in none of them would never run.
    text, parts = _expected_lists("test-selinux-vm.sh", "TESTS_EXPECTED")
    job = _code(_job("test-selinux-vm"))
    matrix = re.search(r"(?m)^        part: \[(.*)\]$", job).group(1).split(", ")
    assert "bash ci/test-selinux-vm.sh ${{ matrix.part }}\n" in job
    assert sorted(matrix) == sorted(set(parts) - {"all"})
    named = _numbered_calls(text, "begin_test")
    assert named == parts["all"]
    assert {n for part in matrix for n in parts[part]} == set(named)


def test_the_real_updater_parts_hold_every_step():
    text, parts = _expected_lists("test-updater-real.sh", "STEPS_EXPECTED")
    named = _numbered_calls(text, "step")
    assert named == parts["all"] == parts["system"] + parts["user"]
    # The two jobs without a VM name no part: they run every step.
    for job in ("test-updater-real-systemd", "test-updater-real-openrc"):
        commands = re.findall(r"test-updater-real\.sh (.*)", _code(_job(job)))
        assert commands and all(c.endswith(".tar.gz") for c in commands), commands
    vm = (REPO_ROOT / "ci" / "test-selinux-vm.sh").read_text(encoding="utf-8")
    assert re.findall(r"(?m)^  run_updater_steps ([a-z]+) ", vm) == ["system", "user"]
