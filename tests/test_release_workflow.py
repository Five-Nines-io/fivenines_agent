"""Static and run checks on how a release is published.

One manifest per release: the release job builds SHA256SUMS once over every
file both mirrors serve, VERSION included, signs it once and hands that exact
set to sync-to-r2, which checks it and publishes it as is. A published version
is write-once on both mirrors, and R2's latest/ follows the highest v* tag
only. The installers (fivenines_common.sh, load_release_manifest) read that one
manifest per run and refuse one without a VERSION, so each of these is a rule
they rely on.
"""

import os
import re
import shutil
import subprocess
import sys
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
    ):
        assert script in prepare, script
    assert re.search(r"printf .*refs/tags/v.* > release/VERSION", prepare)


# Value: protects=R2 publishes the very bytes the release job signed; fails_when=the hand-over comes before the signature, after the GitHub release, under a name a build download pattern matches, or sync-to-r2 publishes anything but it; why_new=new hand-over; seam=none; no_claim=the artifact service itself
def test_the_signed_set_is_handed_to_sync_to_r2():
    names = [name for name, _ in _steps(_job("release"))]
    hand = names.index("Hand the signed release to sync-to-r2")
    assert names.index("Sign SHA256SUMS") < hand < names.index("Create GitHub Release")
    assert names.index("Refuse a tag already released") < names.index("Sign SHA256SUMS")
    step = _step(_job("release"), "Hand the signed release to sync-to-r2")
    assert "name: signed-release" in step
    assert "path: release/" in step
    assert not "signed-release".startswith("fivenines-agent-")
    sync = _job("sync-to-r2")
    download = _step(sync, "Download the signed release")
    assert "name: signed-release" in download
    publish = _step_script(_step(sync, "Sync to R2"))
    sources = re.findall(r"rclone (?:copy|sync) (\S+)", publish)
    assert sources and set(sources) == {"r2-upload/release/"}


# Value: protects=a published version is never rewritten, on either mirror; fails_when=the version prefix is written with rclone sync or without --immutable or the emptiness check, or the GitHub release may replace assets or run over an existing release; why_new=rclone sync rewrote v<tag>/ on any re-run; seam=none; no_claim=R2 object retention, which is a bucket setting
def test_published_versions_are_write_once():
    publish = _code(_step_script(_step(_job("sync-to-r2"), "Sync to R2")))
    versioned = [
        line
        for line in publish.splitlines()
        if "${VERSION}/" in line and "rclone" in line
    ]
    lsf = [line for line in versioned if "rclone lsf" in line]
    writes = [line for line in versioned if "rclone lsf" not in line]
    assert lsf and writes
    for line in writes:
        assert line.lstrip().startswith("rclone copy "), line
        assert "--immutable" in line, line
    assert publish.index(lsf[0]) < publish.index(writes[0])
    create = _step(_job("release"), "Create GitHub Release")
    assert "overwrite_files: false" in create
    assert "make_latest: legacy" in create
    refuse = _step_script(_step(_job("release"), "Refuse a tag already released"))
    assert 'gh release view "$GITHUB_REF_NAME"' in refuse
    assert "exit 1" in refuse


# Value: protects=latest/ follows the highest v* tag, and never pairs one release's manifest with another's files; fails_when=an older tag's run writes latest/, or the manifest lands before the files it lists; why_new=TODOS P2 (an older tag re-run rolled every install back); seam=none; no_claim=git ls-remote on the runner
def test_latest_follows_the_highest_tag_manifest_last():
    publish = _code(_step_script(_step(_job("sync-to-r2"), "Sync to R2")))
    highest = publish.index("sort -V")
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
