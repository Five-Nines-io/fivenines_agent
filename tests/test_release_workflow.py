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
import yaml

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
        for j in ("release", "sync-to-r2", "publish-kubernetes-manifest")
    ]
    assert len({_step_script(step) for step in steps}) == 1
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


_HIGHER = "Refuse a higher tag without a published release"

_HIGHER_CURL = """import os, sys
args = sys.argv[1:]
url = "https://api.github.com/repos/o/r/releases/tags/v2.0.0"
if args[-1] != url or args[0] != "-q":
    sys.exit("unexpected curl call: %r" % args)
with open(args[args.index("-o") + 1], "w") as answer:
    answer.write(os.environ["FAKE_ANSWER"])
sys.stdout.write(os.environ["FAKE_CODE"])
sys.exit(int(os.environ.get("FAKE_STATUS", "0")))
"""


def _release_answer(tag="v2.0.0", draft=False, prerelease=False):
    fields = {"tag_name": tag, "draft": draft, "prerelease": prerelease}
    return json.dumps({**fields, "body": '"prerelease": false, "draft": false'})


# Value: protects=every release after a stray higher tag becomes the latest or says why not; fails_when=a higher tag without a published release, or an answer that cannot be read, lets this one be published; why_new=only the tags were asked; seam=a fake curl; no_claim=what GitHub's API answers
@_RUNS_BASH
@pytest.mark.parametrize(
    "code, answer, status, said",
    [
        ("200", _release_answer(), 0, None),
        ("200", _release_answer(prerelease=True), 0, "Finish the release of v2.0.0"),
        ("200", _release_answer(draft=True), 0, "Finish the release of v2.0.0"),
        ("404", '{"message": "Not Found"}', 0, "Finish the release of v2.0.0"),
        ("200", _release_answer("v1.0.0"), 0, "Finish the release of v2.0.0"),
        ("403", '{"message": "rate limit"}', 0, "did not say whether"),
        ("000", "", 6, "did not say whether"),
    ],
    ids="published pre-release draft none another-tag refused no-answer".split(),
)
def test_a_higher_tag_needs_a_published_release(tmp_path, code, answer, status, said):
    work = tmp_path / "work"
    work.mkdir()
    result = _run_step(
        "release",
        _HIGHER,
        work,
        {
            "FAKE_CODE": code,
            "FAKE_ANSWER": answer,
            "FAKE_STATUS": str(status),
            "HIGHEST": "v2.0.0",
            "GITHUB_REF_NAME": "v1.25.2",
            "GITHUB_REPOSITORY": "o/r",
            "RUNNER_TEMP": str(tmp_path),
        },
        _stub(tmp_path / "stubs", "curl", _HIGHER_CURL),
    )
    if said is None:
        assert result.returncode == 0, result.stdout + result.stderr
        assert "::error::" not in result.stdout
    else:
        assert result.returncode == 1, result.stdout + result.stderr
        assert "::error::" in result.stdout and said in result.stdout


def test_a_higher_tag_is_asked_about_without_a_token():
    step = _step(_job("release"), _HIGHER)
    assert "if: steps.highest.outputs.latest == 'false'\n" in step
    assert "HIGHEST: ${{ steps.highest.outputs.tag }}\n" in step
    # Nor can it reach what the other steps of the job are given.
    assert re.findall(r"\$\{\{ (.*?) \}\}", step) == ["steps.highest.outputs.tag"]
    assert not re.search(r"\bgh\b|git |TOKEN|secrets", _code(step))
    # A 429 names its own wait, an hour for example: bounded for all tries.
    assert " --retry-max-time 120 --max-time 30 " in step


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
        opts.setdefault(a, []).append(sys.argv[i + 1])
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
def matches(name, option):
    # A pattern that starts with "/" is of the top directory alone, another one
    # of any.
    return any(fnmatch.fnmatch("/" + name, p) if p[0] == "/"
               else fnmatch.fnmatch(name.rpartition("/")[2], p)
               for p in opts[option])
def keep(name):
    if "--include" in opts:
        return matches(name, "--include")
    if "--exclude" in opts:
        return not matches(name, "--exclude")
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
    bad = [n for n in files(src) if keep(n) and (
           not os.path.isfile(os.path.join(dst, n))
           or not filecmp.cmp(os.path.join(src, n), os.path.join(dst, n), shallow=False))]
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
    return {
        p.relative_to(directory).as_posix(): p.read_bytes()
        for p in directory.rglob("*")
        if p.is_file()
    }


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
        ("manifest-there", True),
        ("manifest-there-and-extra", False),
        ("manifest-below", False),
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
    # The Kubernetes agent's, which its own job puts there; the sync still
    # takes away any other file it does not know.
    (latest / "kubernetes.yaml").write_text("older manifest of the agent\n")
    (latest / "gone.sh").write_text("#!/bin/sh\n")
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
    elif case.startswith("manifest-there"):
        # What publish-kubernetes-manifest left: the job runs again.
        shutil.copytree(release, prefix, dirs_exist_ok=True)
        (prefix / "kubernetes.yaml").write_text("the agent's manifest\n")
        if case.endswith("extra"):
            (prefix / "extra.sh").write_text("#!/bin/sh\n")
    elif case == "manifest-below":
        (prefix / "below").mkdir()
        (prefix / "below/kubernetes.yaml").write_text("somebody's\n")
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
    there = {name: before[name] for name in before if name == "kubernetes.yaml"}
    assert _tree(prefix) == published | there
    if case == "not-latest":
        assert _tree(latest) == old_latest
    else:
        kept = {"kubernetes.yaml": old_latest["kubernetes.yaml"]}
        assert _tree(latest) == published | kept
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
    assert names[-3:-1] == ["Find the highest release tag", _HIGHER]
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
    "package-kubernetes-install",
    "publish-kubernetes-chart",
    "publish-kubernetes-manifest",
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
        waits = set(_needs(head)) if "\n    needs:" in head else set()
        # What waits for jobs that a draft runs is not skipped with them.
        if name in _QUICK or waits - _QUICK:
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


def test_both_releases_wait_for_the_sessions_on_real_machines():
    for publisher in ("release", "pre-release"):
        assert "test-remote-shell-real" in _needs(_job(publisher))


_FAKE_GH_RELEASES = """
import os, sys
if sys.argv[1:3] == ["release", "list"]:
    assert "--exclude-drafts" in sys.argv
    print(os.environ["FAKE_RELEASES"])
    sys.exit(int(os.environ["FAKE_STATUS"]))
elif sys.argv[1:3] == ["release", "download"]:
    os.makedirs(sys.argv[sys.argv.index("--dir") + 1])
"""


@_RUNS_BASH
@pytest.mark.parametrize("published", ["", "v1.24.9", "v1.25.0\nv1.24.9"])
@pytest.mark.parametrize("status", [0, 1])
def test_a_tag_without_its_release_does_not_stop_the_next_one(
    tmp_path, published, status
):
    work, stubs = tmp_path / "work", tmp_path / "stubs"
    work.mkdir()
    _stub(stubs, "gh", _FAKE_GH_RELEASES)
    _stub(stubs, "python", 'print("v1.25.1\\nv1.25.0")')  # what the tags say
    env = {
        "FAKE_RELEASES": published,
        "FAKE_STATUS": str(status),
        "TARBALL": "artifacts/agent.tar.gz",
        "GITHUB_REPOSITORY": "us/agent",
    }
    step = "Get the releases that carry the shell"
    done = _run_step("test-remote-shell-real", step, work, env, stubs)
    # GitHub that does not answer is no answer.
    assert done.returncode == status, done.stderr
    got = [path.name for path in (work / "releases").iterdir()]
    assert got == (["v1.25.0"] if "v1.25.0" in published and not status else [])


def test_the_python_tests_on_linux_ask_for_full_coverage():
    job = _code(_job("test-linux"))
    beside, servers, main = [
        " ".join(c.split("\n            --junitxml")[0].replace("\\", " ").split())
        for c in job.split("poetry run pytest ")[1:]
    ]
    # What the last process leaves out, the two others run, and nothing else.
    stacks = "-o faulthandler_timeout=300"
    assert beside == f'"${{scripts[@]}}" -rs --no-cov {stacks}'
    assert servers == f'"${{databases[@]}}" -rs --no-cov {stacks}'
    assert main.startswith(
        'tests/ "${scripts[@]/#/--ignore=}" "${databases[@]/#/--ignore=}" -rs ' + stacks
    )
    # Cut at the job's limit, the logs of the two others are shown all the same.
    assert "    timeout-minutes: 30\n" in job
    assert (
        "        if: always()\n        run: tail -n +1 scripts.log databases.log || true\n"
        in job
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
    held = {n for part in matrix for n in parts[part]}
    assert held == set(named)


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


# Value: protects=the published release's own updater takes each build on both init systems, and the run by hand plays our mirrors; fails_when=one of the two init systems leaves the matrix, the job waits for no build, or a run by hand is given this run's build instead of the published release; why_new=the workflow is new; seam=the files, read as YAML; no_claim=what the trial finds (ci/test-updater-over-published.sh)
def test_a_published_release_is_updated_on_both_init_systems():
    called = _parsed()["updater-over-published"]
    assert called["needs"] == ["build-amd64", "build-alpine-amd64"]
    assert called["uses"] == "./.github/workflows/updater-over-published.yml"
    for publisher in ("release", "pre-release"):
        assert "updater-over-published" in _needs(_job(publisher))
    path = REPO_ROOT / ".github" / "workflows" / "updater-over-published.yml"
    workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
    # PyYAML reads the key "on" as true.
    assert workflow[True]["workflow_call"] is None
    asked = workflow[True]["workflow_dispatch"]["inputs"]
    assert asked["take"]["required"] and asked["published"]["required"]
    job = workflow["jobs"]["over-published"]
    assert job["strategy"]["matrix"] == {
        "init": ["systemd", "openrc"],
        "published": '${{ fromJSON(inputs.take && \'[""]\' || \'["", "1.24.16"]\') }}',
        "include": [
            {"init": "systemd", "agent": "fivenines-agent-linux-amd64"},
            {"init": "openrc", "agent": "fivenines-agent-alpine-amd64"},
        ],
    }
    steps = {step["name"]: step for step in job["steps"]}
    assert steps["Download this run's build"]["if"] == "${{ !inputs.take }}"
    update = steps["Update the published release"]
    assert "if" not in update and update["env"] == {
        "INIT": "${{ matrix.init }}",
        "AGENT": "${{ matrix.agent }}",
        "TAKE": "${{ inputs.take }}",
    }
    lines = [line.strip() for line in update["run"].splitlines()]
    assert lines == [
        'if [ -n "$TAKE" ]; then',
        'what=(published --take "$TAKE")',
        "else",
        'what=(published "artifacts/$AGENT.tar.gz")',
        "fi",
        'if [ "$INIT" = openrc ]; then',
        'docker exec -w /src openrc sh ci/test-updater-over-published.sh "${what[@]}"',
        "else",
        'sudo sh ci/test-updater-over-published.sh "${what[@]}"',
        "fi",
    ]
    script = (REPO_ROOT / "ci/test-updater-over-published.sh").read_text(
        encoding="utf-8"
    )
    assert set(re.findall(r'STEPS_EXPECTED="([0-9 ]+)"', script)) == {
        "1 2 3 4 5",
        "1 3 4 5",
    }
    assert _numbered_calls(script, "step") == "1 2 3 4 5".split()


# Value: protects=a run by hand with a version that cannot work says so at once; fails_when=a start from a release without MIN_VERSION, or a version the agent ignores, reaches a download; why_new=only the trial on GitHub played this step; seam=the step as written, a curl of this test's; no_claim=what the mirrors serve
@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="bash")
@pytest.mark.parametrize(
    "published, take, said",
    [
        ("1.24.12", "1.25.2", "a run by hand starts from 1.24.13 or later: 1.24.12"),
        ("1.9.30", "1.25.2", "a run by hand starts from 1.24.13 or later: 1.9.30"),
        ("1.25.1", "1.26.01", "not a version: 1.26.01"),
        ("1.25.1", "1.26.10000", "not a version: 1.26.10000"),
        ("1.25", "1.25.2", "not a version: 1.25"),
        ("1.24.13", "1.25.2", None),
        ("1.25.1", "1.25.2", None),
        ("2.0.0", "2.0.1", None),
        ("1.24.16", "", None),
    ],
)
def test_a_run_by_hand_refuses_a_version_before_any_download(
    tmp_path, published, take, said
):
    path = REPO_ROOT / ".github" / "workflows" / "updater-over-published.yml"
    steps = yaml.safe_load(path.read_text(encoding="utf-8"))
    (step,) = [
        step
        for step in steps["jobs"]["over-published"]["steps"]
        if step["name"] == "Download the published release"
    ]
    assert step["env"]["TAKE"] == "${{ inputs.take }}"
    curl = tmp_path / "curl"
    curl.write_text("#!/bin/sh\necho asked >> asked\nexit 22\n", encoding="utf-8")
    curl.chmod(0o755)
    done = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"]],
        cwd=tmp_path,
        env={
            "PATH": "%s:/usr/bin:/bin" % tmp_path,
            "PUBLISHED": published,
            "TAKE": take,
            "AGENT": "fivenines-agent-linux-amd64",
        },
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert done.returncode != 0  # without a mirror, no download ends well
    assert (tmp_path / "asked").exists() is (said is None)
    assert done.stdout.startswith("::error::%s" % said if said else "")
    assert ("::error::" in done.stdout) is (said is not None)


# Value: protects=a release is not held by one mirror that does not answer: the trial takes the published files from the other, as the updater does; fails_when=the second mirror is not asked, is asked although the first one served everything, or a file of each is mixed; why_new=the second mirror is new; seam=the step as written, a curl of this test's; no_claim=what the mirrors serve
@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="bash")
@pytest.mark.parametrize("published", ["", "1.24.16"])
@pytest.mark.parametrize("down", ["none", "first", "first, half-way", "both"])
def test_the_published_files_come_from_either_mirror(tmp_path, published, down):
    path = REPO_ROOT / ".github" / "workflows" / "updater-over-published.yml"
    steps = yaml.safe_load(path.read_text(encoding="utf-8"))
    (step,) = [
        step
        for step in steps["jobs"]["over-published"]["steps"]
        if step["name"] == "Download the published release"
    ]
    curl = tmp_path / "curl"
    curl.write_text(
        """#!/bin/sh
out=/dev/stdout
while [ $# -gt 1 ]; do
    [ "$1" = -o ] && out=$2
    shift
done
echo "$1" >> asked
case "$DOWN:$1" in
    both:* | first:https://releases.fivenines.io/*) exit 22 ;;
    "first, half-way:https://releases.fivenines.io/"*.tar.gz) exit 22 ;;
esac
case "$1" in
    */latest/*) echo 1.26.0 ;;
    */VERSION) basename "$(dirname "$1")" | tr -d v ;;
    *) echo "$1" ;;
esac > "$out"
""",
        encoding="utf-8",
    )
    curl.chmod(0o755)
    done = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"]],
        cwd=tmp_path,
        env={
            "PATH": "%s:/usr/bin:/bin" % tmp_path,
            "PUBLISHED": published,
            "TAKE": "",
            "AGENT": "fivenines-agent-linux-amd64",
            "DOWN": down,
        },
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert (done.returncode == 0) is (down != "both"), done.stdout + done.stderr
    first = "https://releases.fivenines.io/"
    second = "https://github.com/Five-Nines-io/fivenines_agent/releases/"
    asked = (tmp_path / "asked").read_text(encoding="utf-8").splitlines()
    assert any(url.startswith(second) for url in asked) is (down != "none")
    assert ("::warning::" in done.stdout) is (down != "none")
    if down == "both":
        return
    version = published or "1.26.0"
    taken = "%sv%s/" % (first if down == "none" else second + "download/", version)
    files = {f.name: f.read_text().strip() for f in (tmp_path / "published").iterdir()}
    assert files.pop("VERSION") == version
    assert len(files) == 9
    assert files == {name: taken + name for name in files}


# Value: protects=a version typed wrong ends the trial at once, not after the wait for its install; fails_when=the script takes a version the agent ignores; why_new=the script had its own wider grammar; seam=the script as it is, before it asks for root; no_claim=what follows a right version
@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="POSIX sh")
@pytest.mark.parametrize(
    "version",
    ["1.26.01", "1.26.10000", "1.26", "v1.26.0", "1.26.0\n", "1.26.0\nnotes"],
)
def test_the_trial_refuses_a_version_the_agent_ignores(tmp_path, version):
    script = REPO_ROOT / "ci/test-updater-over-published.sh"
    done = subprocess.run(
        ["sh", str(script), str(tmp_path), "--take", version],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert done.returncode == 2
    assert done.stdout.startswith("usage: ")


# Value: protects=the trial asks for the next release once the updater is at rest, also after a run that went back; fails_when=a unit that ended with 1 counts as running, one that runs as at rest, or a request that is still there is not looked at; why_new=only the trial on GitHub played this wait; seam=the function as written, a systemctl of this test's; no_claim=what systemd says after a real run
@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="POSIX sh")
@pytest.mark.parametrize(
    "state, asked, rests",
    [
        ("inactive", False, True),
        ("failed", False, True),
        ("activating", False, False),
        ("", False, False),
        ("inactive", True, False),
    ],
)
def test_the_trial_knows_an_updater_at_rest(tmp_path, state, asked, rests):
    script = (REPO_ROOT / "ci/test-updater-over-published.sh").read_text(
        encoding="utf-8"
    )
    function = re.search(r"(?ms)^updater_rests\(\) \{\n.*?^\}\n", script).group(0)
    request = "/etc/fivenines_agent/update_request"
    assert function.count(request) == 1
    if asked:
        (tmp_path / "update_request").write_text("version=1.26.0\n", encoding="utf-8")
    done = subprocess.run(
        [
            "sh",
            "-c",
            "INIT=systemd\nsleep() { :; }\n"
            f"systemctl() {{ echo 'ActiveState={state}'; }}\n"
            + function.replace(request, str(tmp_path / "update_request"))
            + "updater_rests",
        ],
        timeout=30,
    )
    assert (done.returncode == 0) is rests


# Value: protects=the trial's made-up releases are ones the updater takes, whatever the number of the release before; fails_when=a number goes over four digits, or the next version is not a higher one; why_new=a run of the trial only plays the numbers of its day; seam=the functions as written, the updater's own check of a version; no_claim=none
@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="POSIX sh")
@pytest.mark.parametrize(
    "version, following",
    [
        ("1.26.0", "1.26.1"),
        ("1.26.9", "1.26.10"),
        ("1.26.9998", "1.26.9999"),
        ("1.26.9999", "1.27.0"),
        ("1.9999.9999", "2.0.0"),
    ],
)
def test_the_version_after_another_is_one_the_updater_takes(version, following):
    trial, updater = (
        (REPO_ROOT / name).read_text(encoding="utf-8")
        for name in ("ci/test-updater-over-published.sh", "fivenines_updater.sh")
    )
    functions = "".join(
        re.search(r"(?ms)^%s\(\) \{\n.*?^\}\n" % name, text).group(0)
        for name, text in (
            ("after", trial),
            ("newer", trial),
            ("valid_version", updater),
        )
    )
    done = subprocess.run(
        [
            "sh",
            "-c",
            functions + 'next=$(after "$1")\necho "$next"\n'
            'valid_version "$next" && newer "$next" "$1"',
            "sh",
            version,
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert (done.returncode, done.stdout) == (0, following + "\n"), done.stderr


# Value: protects=the trial asks the updater for two versions it can answer for, and says at once which one is none; fails_when=an empty or malformed version is asked for, and waited for until the limit; why_new=the test of the version after another gives it good versions alone; seam=the lines as written, the version of the build and a wrong one after it made here, and no awk, which busybox has its own of; no_claim=what a build says of its version
@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="POSIX sh")
@pytest.mark.parametrize(
    "built, following, last",
    [
        ("1.27.0", None, "asks for 1.27.0 and 1.27.1"),
        ("1.26.0", None, "asks for 1.26.1 and 1.26.2"),
        ("1.26.0", "", "stopped: not a version: NEXT is ''"),
        ("1.27.0rc1", "1.27.1", "stopped: not a version: NEXT is '1.27.0rc1'"),
        ("1.27.0", "", "stopped: not a version: BAD is ''"),
        ("1.27.0", "1.27.10000", "stopped: not a version: BAD is '1.27.10000'"),
    ],
)
def test_the_trial_asks_for_no_version_that_is_none(tmp_path, built, following, last):
    script = (REPO_ROOT / "ci/test-updater-over-published.sh").read_text(
        encoding="utf-8"
    )
    functions = "".join(
        re.search(r"(?ms)^%s\(\) \{\n.*?^\}\n" % name, script).group(0)
        for name in ("after", "newer")
    )
    if following is not None:
        functions += f"after() {{ echo '{following}'; }}\n"
    start = script.index('    NEXT=$(version_in "$T/build/$BIN")\n')
    end = script.index('    make_release "$PUBLISHED/$BIN.tar.gz"')
    done = subprocess.run(
        [
            "sh",
            "-c",
            'set -u\nT="$1"\nBUILT="$2"\nBIN=agent\nFROM=1.26.0\n'
            'version_in() { echo "$BUILT"; }\nawk() { return 127; }\n'
            'stop() { echo "stopped: $1"; exit 1; }\n'
            + functions
            + script[start:end]
            + 'echo "asks for $NEXT and $BAD"',
            "sh",
            str(tmp_path),
            built,
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert done.stdout == last + "\n", done.stderr
    assert done.returncode == (1 if last.startswith("stopped: ") else 0)


# Value: protects=the trial starts from the files our release key signed, and from no others; fails_when=a manifest with another signature, or a file that differs or that it does not list once, is accepted; why_new=a good run of the trial shows good files alone; seam=the lines as written, a key of this test's; no_claim=what the mirrors serve
@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="POSIX sh")
@pytest.mark.parametrize(
    "change, said",
    [
        (":", "accepted 1.26.0"),
        ("echo >> published/SHA256SUMS", "the published manifest is not signed"),
        ("sign other", "the published manifest is not signed"),
        ("echo >> published/fivenines_setup.sh", "fivenines_setup.sh is not the one"),
        ("echo >> published/$BIN.tar.gz", "$BIN.tar.gz is not the one"),
        ("sed -i /MIN_/d published/SHA256SUMS; sign ours", "MIN_VERSION is not the"),
        ("sed -i /MIN_/p published/SHA256SUMS; sign ours", "MIN_VERSION is not the"),
        ("rm published/$BIN.tar.gz", "published holds no agent tarball"),
    ],
)
def test_the_trial_refuses_files_our_key_did_not_sign(tmp_path, change, said):
    script = (REPO_ROOT / "ci/test-updater-over-published.sh").read_text(
        encoding="utf-8"
    )
    start = script.index('BIN=""\n')
    end = script.index("\n", script.index('FROM=$(cat "$PUBLISHED/VERSION")'))
    done = subprocess.run(
        [
            "sh",
            "-c",
            'set -u\ncd "$1"\nmkdir src published\nBIN=fivenines-agent-linux-amd64\n'
            "for key in ours other; do\n"
            " openssl ecparam -name prime256v1 -genkey -noout -out $key.key\n"
            "done\n"
            "sign() { openssl dgst -sha256 -sign $1.key"
            " -out published/SHA256SUMS.sig published/SHA256SUMS; }\n"
            "openssl ec -in ours.key -pubout -out src/fivenines_setup.sh 2> /dev/null\n"
            "for f in MIN_VERSION fivenines-agent.service fivenines-agent.openrc"
            " fivenines_script.sh fivenines_setup.sh fivenines_uninstall.sh"
            " $BIN.tar.gz; do echo $f > published/$f; done\n"
            "echo 1.26.0 > published/VERSION\n"
            "(cd published && sha256sum * > ../sums && mv ../sums SHA256SUMS)\n"
            "sign ours\n"
            + change
            + '\nSRC="$1/src"\nPUBLISHED="$1/published"\nT="$1"\n'
            'stop() { echo "stopped: $1"; exit 1; }\n'
            + script[start:end]
            + '\necho "accepted $FROM"',
            "sh",
            str(tmp_path),
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    last = done.stdout.splitlines()[-1]
    said = said.replace("$BIN", "fivenines-agent-linux-amd64")
    assert said in last, done.stdout + done.stderr
    assert last.startswith("accepted " if change == ":" else "stopped: ")


# Value: protects=an agent counts as at work on its own record alone, and alone; fails_when=the record of an agent that ended, one of another version, or two agents pass; why_new=the test of the restart stands in for this look; seam=the functions as written, the agents and the record made here; no_claim=how the trial finds the agents in /proc
@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="POSIX sh")
@pytest.mark.parametrize(
    "agents, record, works",
    [
        ("34", "version=1.26.1\npid=34\n", True),
        ("34", "version=1.26.1\npid=12\n", False),
        ("34", "version=1.26.0\npid=34\n", False),
        ("34", "", False),
        ("", "version=1.26.1\npid=\n", False),
        ("12\n34", "version=1.26.1\npid=34\n", False),
    ],
)
def test_an_agent_at_work_wrote_the_last_record(tmp_path, agents, record, works):
    script = (REPO_ROOT / "ci/test-updater-over-published.sh").read_text(
        encoding="utf-8"
    )
    functions = "".join(
        re.search(r"(?ms)^%s\(\) \{\n.*?^\}\n" % name, script).group(0)
        for name in ("reported_version", "at_work")
    )
    path = "/etc/fivenines_agent/progress"
    assert functions.count(path) == 2
    (tmp_path / "progress").write_text(record, encoding="utf-8")
    done = subprocess.run(
        [
            "sh",
            "-c",
            'agents() { [ -z "$1" ] || echo "$1"; }\n'.replace("$1", agents)
            + functions.replace(path, str(tmp_path / "progress"))
            + "at_work 1.26.1",
        ],
        timeout=30,
    )
    assert (done.returncode == 0) is works


# Value: protects=the trial's restarted agent is one the server hears; fails_when=what the API received before the restart counts for it, or nothing is asked of the API; why_new=a good run of the trial shows an agent that is heard; seam=the step as written, the service and the API's record made here; no_claim=what the agent sends
@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="POSIX sh")
@pytest.mark.parametrize(
    "received, heard",
    [('{"version": "1.26.1"}', True), ('{"version": "1.26.0"}', False), ("", False)],
)
def test_the_restarted_agent_is_heard_by_the_server(tmp_path, received, heard):
    script = (REPO_ROOT / "ci/test-updater-over-published.sh").read_text(
        encoding="utf-8"
    )
    step = script.split('\nstep 4 "')[1].split('\nstep 5 "')[0]
    (tmp_path / "agent_update").write_text('{"version": "1.26.1"}', encoding="utf-8")
    done = subprocess.run(
        [
            "sh",
            "-c",
            'set -u\nAPI="$1"\nRECEIVED="$2"\nNEXT=1.26.1\npid=12\n'
            "step() { :; }\nagent_log() { :; }\nnever_two() { :; }\n"
            'agents() { echo "$pid"; }\nat_work() { [ -n "$pid" ]; }\n'
            'wait_for() { eval "$2"; }\n'
            'check() { if eval "$2"; then echo "ok"; else echo "red: $1"; fi; }\n'
            'service() { [ "$1" = stop ] && pid="" && return\n pid=34\n'
            ' [ -z "$RECEIVED" ] || echo "$RECEIVED" > "$API/agent_update"; }\n'
            'step 4 "' + step,
            "sh",
            str(tmp_path),
            received,
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    lines = [line for line in done.stdout.splitlines() if not line.startswith("  ")]
    red = [line for line in lines if line != "ok"]
    assert red == ([] if heard else ["red: the API receives its rounds"]), done.stderr
    assert len(lines) == 6


# Value: protects=the trial ends red when two agents ran at once, or when nothing looked for them until the end; fails_when=two agents at one look are not kept, one agent counts as two, or a look that never came or stopped long ago is taken for a good one; why_new=a good run of the trial shows one agent alone; seam=the functions as written, the agents of each look made here; no_claim=how the trial finds the agents in /proc
@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="POSIX sh")
@pytest.mark.parametrize(
    "looks, last, alone",
    [
        (["", "12", "34"], "", True),
        (["12", "12 34", "34"], "", False),
        ([], "", False),
        (["12"], 'echo $(($(date +%s) - 60)) > "$T/last-look"', False),
    ],
)
def test_the_trial_sees_two_agents_at_once(tmp_path, looks, last, alone):
    script = (REPO_ROOT / "ci/test-updater-over-published.sh").read_text(
        encoding="utf-8"
    )
    watch, never = (
        re.search(r"(?ms)^%s\(\) \{\n.*?^\}\n" % name, script).group(0)
        for name in ("watch_agents", "never_two")
    )
    for number, pids in enumerate(looks):
        lines = "".join(pid + "\n" for pid in pids.split())
        (tmp_path / ("agents.%d" % number)).write_text(lines, encoding="utf-8")
    done = subprocess.run(
        [
            "sh",
            "-c",
            # The watcher ends with the last look.
            'set -u\nT="$1"\nlook=0\nagents() { cat "$T/agents.$look"; }\n'
            'sleep() { look=$((look + 1)); [ -e "$T/agents.$look" ] || exit 0; }\n'
            + watch
            + never
            + ("(watch_agents)\n" if looks else "")
            + last
            + "\nnever_two",
            "sh",
            str(tmp_path),
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert (done.returncode == 0) is alone, done.stderr
    assert ("12 34" in done.stdout) is ("12 34" in looks)


# --- the Kubernetes agent: its image, then what installs it -------------------

_KUBERNETES = {
    "kubernetes-image",
    "kubernetes-install",
    "publish-kubernetes-image",
    "package-kubernetes-install",
    "publish-kubernetes-chart",
    "publish-kubernetes-manifest",
}
_ON_A_TAG = "startsWith(github.ref, 'refs/tags/v')"
_INSTALL = {
    "package-kubernetes-install",
    "publish-kubernetes-chart",
    "publish-kubernetes-manifest",
}
_PUBLISHED = "needs.publish-kubernetes-image.outputs.published == 'true'"


def _parsed():
    """The jobs as GitHub reads them."""
    return yaml.safe_load(_workflow())["jobs"]


def _reached(name):
    """Every job that `name` waits for, however far."""
    jobs, found, left = _parsed(), set(), [name]
    while left:
        needs = jobs[left.pop()].get("needs", [])
        assert isinstance(needs, list)
        left += set(needs) - found
        found |= set(needs)
    return found


def test_the_host_agents_release_waits_for_no_job_of_the_kubernetes_agent():
    assert _KUBERNETES == {name for name in _jobs() if "kubernetes" in name}
    for name in ("release", "sync-to-r2", "pre-release"):
        assert _reached(name) and not _reached(name) & _KUBERNETES, name


def test_nothing_that_installs_an_image_is_published_before_it():
    """A chart or a manifest whose image is not there, or that nobody can
    download, breaks every installation: the image's job ends with a download
    without an account (tests/test_kubernetes_image.py)."""
    jobs = _parsed()
    writes = {
        name
        for name in jobs
        if re.search(
            r"publish-chart|kubernetes-manifest\.sh install", _code(_job(name))
        )
    }
    assert writes == {"publish-kubernetes-chart", "publish-kubernetes-manifest"}
    image = jobs["publish-kubernetes-image"]
    assert image["uses"] == "./.github/workflows/kubernetes-image-publish.yml"
    for name in writes:
        assert "publish-kubernetes-image" in _reached(name)
        # On the way there, a job that failed or was skipped stops the next
        # one: no status function says otherwise.
        for each in (_reached(name) & _PUBLISHING & _KUBERNETES) | {name}:
            rule = f"{_ON_A_TAG} && {_PUBLISHED}" if each in _INSTALL else _ON_A_TAG
            assert jobs[each]["if"] == rule, each
            assert "continue-on-error" not in _job(each), each
    # And the clusters of this run have installed it.
    assert set(jobs["package-kubernetes-install"]["needs"]) == {
        "kubernetes-install",
        "publish-kubernetes-image",
    }
    # Nobody else writes that file to R2, nor takes it away.
    named = [
        line.split()[:2]
        for line in _code(_job("sync-to-r2")).splitlines()
        if "kubernetes" in line
    ]
    assert named == [["if", "!"], ["rclone", "sync"]]


def _install_jobs(published, **others):
    """How each of the three jobs ends after publish-kubernetes-image, given as
    (result, outputs). As GitHub decides (its documentation, "needs" and "status
    check functions"): a job whose `if` names no status function is skipped
    unless all that it needs went well, and an output that nobody set is empty."""
    jobs = _parsed()
    ended = {name: ("success", {}) for name in jobs if name not in _INSTALL}
    ended["publish-kubernetes-image"] = published
    ended.update({name: (result, {}) for name, result in others.items()})
    for name in sorted(_INSTALL):  # each after those of the three it needs
        job = jobs[name]
        needs = {each: ended[each] for each in job["needs"]}
        assert not re.search(r"(always|failure|cancelled|success)\(", job["if"])

        def output(found):
            return repr(needs[found[1]][1].get(found[2], ""))

        rule = re.sub(r"needs\.([\w-]+)\.outputs\.(\w+)", output, job["if"])
        runs = all(result == "success" for result, _outputs in needs.values())
        runs = runs and _value(rule, {"github.ref": "refs/tags/v1.2.3"})
        ended[name] = ("success" if runs else "skipped", {})
    return {ended[name][0] for name in _INSTALL}


_DIGEST = "sha256:" + "0" * 64


@pytest.mark.parametrize(
    "result, outputs",
    [
        # kubernetes/publish says no: its job is skipped, the workflow is green.
        ("success", {}),
        # The package is private, as GitHub makes the first: all is done but the
        # last step.
        ("failure", {"name": "it", "digest": _DIGEST}),
        # The job that reads kubernetes/publish failed itself.
        ("failure", {}),
        # The release failed.
        ("skipped", {}),
        # What GitHub never says, and what one of the two readings would let go.
        ("success", {"name": "it", "digest": _DIGEST}),
        ("failure", {"name": "it", "digest": _DIGEST, "published": "true"}),
    ],
)
def test_nothing_installs_an_image_that_was_not_published(result, outputs):
    assert _install_jobs((result, outputs)) == {"skipped"}


def test_a_published_image_is_followed_by_its_chart_and_its_manifest():
    published = ("success", {"name": "it", "digest": _DIGEST, "published": "true"})
    assert _install_jobs(published) == {"success"}
    # Unless a cluster could not install it.
    assert _install_jobs(published, **{"kubernetes-install": "failure"}) == {"skipped"}


def test_the_clusters_install_it_whatever_the_lock_says():
    """They publish on a registry of their own machine."""
    assert "publish-kubernetes-image" not in _reached("kubernetes-install")
    called = RELEASE_WORKFLOW.parent / "kubernetes-install.yml"
    text = _job("kubernetes-install") + called.read_text(encoding="utf-8")
    assert "outputs.published" not in text and "kubernetes/publish" not in text


@_RUNS_BASH
@pytest.mark.parametrize("digest", ["", "sha256:", _DIGEST + "\n"])
def test_no_chart_is_made_without_the_digest_of_an_image(tmp_path, digest):
    """`published` without one: refused, before Helm does anything."""
    (tmp_path / "ci").mkdir()
    chart = REPO_ROOT / "ci/kubernetes-chart.sh"
    (tmp_path / "ci/kubernetes-chart.sh").write_bytes(chart.read_bytes())
    (tmp_path / "ci/kubernetes-cluster.sh").write_text("exit 0\n")
    make = _parsed()["package-kubernetes-install"]["steps"][1]
    done = subprocess.run(
        ["bash", "-e", "-c", make["run"]],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        env={
            "PATH": os.environ["PATH"],
            "RUNNER_TEMP": str(tmp_path),
            "GITHUB_REF_NAME": "v1.2.3",
            "IMAGE": "ghcr.io/us/it",
            "DIGEST": digest,
        },
    )
    assert done.returncode == 1
    assert "is not the digest of an image" in done.stdout
    assert not (tmp_path / "install").exists()


def test_an_older_manifest_never_replaces_a_newer_one_in_latest():
    """The job is stopped before the run of a tag made since it looked for one
    gets here: at least 23 minutes measured, from the tag to the start of
    `release` alone, with v1.24.8 to v1.24.13. Should a release ever be faster
    than this limit, the job needs a concurrency group of its own, never
    r2-latest."""
    job = _parsed()["publish-kubernetes-manifest"]
    assert job["timeout-minutes"] <= 15 < 23
    assert "release" in _reached("publish-kubernetes-manifest")


@_RUNS_BASH
@pytest.mark.parametrize(
    "ref, git, status, said",
    [
        ("v1.24.7", 0, 0, ""),
        ("v1.24.6", 0, 1, "::error::v1.24.7 was tagged meanwhile. Once its run"),
        ("v1.24.7", 128, 128, ""),
    ],
)
def test_a_tag_made_while_latest_was_written_is_said(tmp_path, ref, git, status, said):
    (tmp_path / "ls-remote").write_text(_LS_REMOTE)
    work = tmp_path / "work"
    work.mkdir()
    done = _run_step(
        "publish-kubernetes-manifest",
        "Look again for a higher tag",
        work,
        {
            "FAKE_LS_REMOTE": str(tmp_path / "ls-remote"),
            "FAKE_GIT_STATUS": str(git),
            "GITHUB_REF_NAME": ref,
        },
        _stub(tmp_path / "stubs", "git", _FAKE_GIT),
    )
    assert done.returncode == status, done.stdout + done.stderr
    assert done.stdout.startswith(said) and bool(done.stdout) == bool(said)


def test_the_sync_to_latest_leaves_the_manifest_of_the_kubernetes_agent():
    # At the top alone, and written so: a pattern without its "/" would keep a
    # file of that name in any directory.
    script = _code(_step_script(_step(_job("sync-to-r2"), "Sync to R2")))
    [line] = [line for line in script.splitlines() if "rclone sync" in line]
    assert re.findall(r"--exclude '([^']*)'", line) == [
        "SHA256SUMS*",
        "/kubernetes.yaml",
    ]
    [line] = [line for line in script.splitlines() if "rclone check" in line]
    assert re.findall(r"--exclude '([^']*)'", line) == ["/kubernetes.yaml"]


def test_each_job_of_the_kubernetes_agent_has_the_rights_it_needs():
    jobs = _parsed()
    read = {"contents": "read"}
    ours = {
        **read,
        "packages": "write",
        "id-token": "write",
        "attestations": "write",
    }
    r2 = {
        "CLOUDFLARE_ACCOUNT_ID",
        "CLOUDFLARE_R2_ACCESS_KEY_ID",
        "CLOUDFLARE_R2_SECRET_ACCESS_KEY",
        "R2_BUCKET_NAME",
    }
    for name, rights, environment, secrets in (
        ("package-kubernetes-install", read, None, set()),
        ("publish-kubernetes-chart", ours, None, {"GITHUB_TOKEN"}),
        ("publish-kubernetes-manifest", read, "release", r2),
    ):
        job = jobs[name]
        assert job["permissions"] == rights, name
        assert job.get("environment", {}).get("name") == environment, name
        assert set(re.findall(r"secrets\.(\w+)", json.dumps(job))) == secrets, name
    # What the two publish is one artifact, which the first made: another run of
    # Helm would not give the same bytes.
    made = "actions/upload-artifact@"
    for name in ("publish-kubernetes-chart", "publish-kubernetes-manifest"):
        steps = jobs[name]["steps"]
        [taken] = [s for s in steps if "download-artifact@" in s.get("uses", "")]
        assert taken["with"] == {"name": "kubernetes-install", "path": "install"}
        assert "kubernetes-chart.sh" not in _job(name) and made not in _job(name)
    [kept] = [
        step
        for step in jobs["package-kubernetes-install"]["steps"]
        if made in step.get("uses", "")
    ]
    assert kept["with"]["name"] == "kubernetes-install"
    # It gives the same bytes when it runs again, so it may send them again. An
    # image built again has others.
    assert kept["with"]["overwrite"] is True
    image = RELEASE_WORKFLOW.parent / "kubernetes-image.yml"
    assert "overwrite" not in image.read_text(encoding="utf-8")
    # Of three tags at once, none is given up for the next.
    group = jobs["publish-kubernetes-chart"]["concurrency"]["group"]
    assert group == "kubernetes-chart-${{ github.ref }}"


def test_the_chart_and_the_manifest_name_the_image_that_was_published():
    jobs = _parsed()
    make = jobs["package-kubernetes-install"]["steps"][1]
    outputs = "${{ needs.publish-kubernetes-image.outputs.%s }}"
    assert make["env"] == {"IMAGE": outputs % "name", "DIGEST": outputs % "digest"}
    assert (
        'kubernetes-chart.sh release "$IMAGE" "${GITHUB_REF_NAME#v}" "$DIGEST" install\n'
        in make["run"]
    )
    path = RELEASE_WORKFLOW.parent / "kubernetes-image-publish.yml"
    called = yaml.safe_load(path.read_text(encoding="utf-8"))
    publish = called["jobs"]["publish"]
    # YAML reads the key "on" as true.
    assert set(called[True]) == {"workflow_call"}
    given = called[True]["workflow_call"]["outputs"]
    assert {name: it["value"] for name, it in given.items()} == {
        name: "${{ jobs.publish.outputs.%s }}" % name
        for name in ("published", "name", "digest")
    }
    assert publish["outputs"] == {
        "published": "${{ steps.anybody.outputs.published }}",
        "name": "${{ env.IMAGE }}",
        "digest": "${{ steps.publish.outputs.digest }}",
    }


def test_the_chart_is_published_as_the_image_is():
    steps = _parsed()["publish-kubernetes-chart"]["steps"]
    publish, attest, public = steps[-3:]
    assert publish["id"] == "publish"
    assert (
        'kubernetes_image.py publish-chart "$CHART" "$version" '
        '"install/fivenines-agent-$version.tgz"' in publish["run"]
    )
    digest = "${{ steps.publish.outputs.digest }}"
    assert attest["with"]["subject-digest"] == digest
    assert attest["with"]["subject-name"] == "${{ env.CHART }}"
    # Last, as somebody without an account.
    assert public["env"] == {"DIGEST": digest}
    assert public["run"] == 'python3 ci/kubernetes_image.py public "$CHART" "$DIGEST"'
    assert not any("if" in step for step in steps)


def test_the_manifest_goes_to_its_version_then_to_latest_when_it_is_the_highest():
    job = _parsed()["publish-kubernetes-manifest"]
    steps = job["steps"]
    # The version's directory is the release's first: sync-to-r2 refuses one
    # that holds a file it does not know.
    assert set(job["needs"]) == {
        "publish-kubernetes-image",
        "package-kubernetes-install",
        "sync-to-r2",
    }
    # One right after the other: what the job knows of the tags is a moment old.
    version, highest, latest, again = steps[-4:]
    script = "sh ci/kubernetes-manifest.sh install"
    assert version["run"] == script + ' "$GITHUB_REF_NAME"'
    # Asked when it writes, not when the release was made: this job can run
    # again when a newer one is there.
    assert highest["id"] == "highest" and "git ls-remote" in highest["run"]
    assert latest["run"] == script + " latest"
    assert latest["if"] == "steps.highest.outputs.latest == 'true'"
    assert again["name"] == "Look again for a higher tag"
    assert again["if"] == latest["if"]
    assert [step for step in steps if "if" in step] == [latest, again]
    # The rclone of sync-to-r2, with its digest.
    theirs = {step["name"]: step for step in _parsed()["sync-to-r2"]["steps"]}
    for step in steps:
        if "rclone" in step["name"]:
            assert step == theirs[step["name"]]
    assert sum("rclone" in step["name"] for step in steps) == 2


_FAKE_CURL = r"""import os, shutil, sys
out, url = sys.argv[sys.argv.index("-o") + 1], sys.argv[-1]
root, stale = os.environ["FAKE_R2"], os.path.join(os.environ["FAKE_R2"], "stale")
with open(os.path.join(root, "calls"), "a") as log:
    log.write("curl " + url + "\n")
assert "-u" not in sys.argv and "-H" not in sys.argv
start = "https://releases.fivenines.io/"
assert url.startswith(start)
left = int(open(stale).read()) if os.path.exists(stale) else 0
if left:
    open(stale, "w").write(str(left - 1))
    open(out, "w").write("what was there before\n")
else:
    shutil.copyfile(os.path.join(root, "bucket", url[len(start):]), out)
"""


def _publish_manifest(tmp_path, place, text="the manifest\n", stale=0):
    made = tmp_path / "install"
    made.mkdir(exist_ok=True)
    (made / "kubernetes.yaml").write_text(text)
    # The chart is in the same directory, and stays out of the bucket.
    (made / "fivenines-agent-1.24.7.tgz").write_text("the chart")
    r2 = tmp_path / "r2"
    r2.mkdir(exist_ok=True)
    (r2 / "stale").write_text(str(stale))
    stubs = _stub(tmp_path / "stubs", "rclone", _FAKE_RCLONE)
    _stub(stubs, "curl", _FAKE_CURL)
    done = subprocess.run(
        ["sh", str(REPO_ROOT / "ci/kubernetes-manifest.sh"), str(made), place],
        capture_output=True,
        text=True,
        env={
            "PATH": str(stubs) + os.pathsep + os.environ["PATH"],
            "FAKE_R2": str(r2),
            "BUCKET": "bucket",
            "PAUSES": "0 0",
        },
    )
    return done, _tree(r2 / "bucket" / place)


@_RUNS_BASH
def test_a_published_manifest_is_never_replaced_but_the_latest(tmp_path):
    first = {"kubernetes.yaml": b"the manifest\n"}
    for place in ("v1.24.7", "latest"):
        done, there = _publish_manifest(tmp_path, place)
        assert done.returncode == 0, done.stderr
        assert there == first
        # The job runs again, with the same artifact.
        done, there = _publish_manifest(tmp_path, place)
        assert done.returncode == 0 and there == first
    done, there = _publish_manifest(tmp_path, "v1.24.7", "another\n")
    assert done.returncode != 0 and there == first
    assert "immutable file modified" in done.stderr
    done, there = _publish_manifest(tmp_path, "latest", "another\n")
    assert done.returncode == 0 and there == {"kubernetes.yaml": b"another\n"}
    calls = (tmp_path / "r2/calls").read_text().splitlines()
    copies = [call for call in calls if call.startswith("copy")]
    # "rclone copyto --immutable" replaces the file (v1.75.1).
    assert all(call.startswith("copy ") for call in copies)
    for call in copies:
        latest = "/latest/" in call
        assert ("--immutable" in call) != latest
        assert ("no-cache, must-revalidate" in call) == latest


@_RUNS_BASH
@pytest.mark.parametrize("stale, passed", [(0, True), (2, True), (3, False)])
def test_a_manifest_that_is_not_what_was_published_fails(tmp_path, stale, passed):
    done, _there = _publish_manifest(tmp_path, "latest", stale=stale)
    assert (done.returncode == 0) is passed
    assert ("::error::" in done.stdout) is not passed
    calls = (tmp_path / "r2/calls").read_text().splitlines()
    read = "curl https://releases.fivenines.io/latest/kubernetes.yaml"
    assert calls.count(read) == min(stale + 1, 3)
