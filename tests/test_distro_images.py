"""ci/test-distro-images.sh, which runs ci/test-distro.sh in several images at
once, and distro-tests.yml, the workflow that calls it: a failing image must
neither stop nor hide the others, and one that gives no result must fail."""

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "ci/test-distro-images.sh"
SUDO_MAIL = REPO_ROOT / "ci/test-sudo-mail.sh"
WORKFLOW = REPO_ROOT / ".github/workflows/distro-tests.yml"

posix_sh = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="POSIX sh")

# Stands in for docker: `run` answers as the image's name says, writing what
# ci/test-distro.sh would. Like the real client, it does not end on a TERM.
FAKE_DOCKER = r"""#!/bin/sh
if [ "$1" = kill ]; then echo "$2" >> "$KILLED"; [ -z "${HUNG:-}" ] || sleep 12; exit 0; fi
trap '' TERM
while [ "$#" -gt 0 ]; do
  case "$1" in
    -v) case "$2" in *:/test-output) out=${2%:/test-output} ;; esac; shift ;;
    -e) [ "$2" = SKIP_LDD=1 ] && echo "ldd skipped"; shift ;;
    good | bad | silent | stuck) image=$1 ;;
  esac
  shift
done
[ "$image" = stuck ] && for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do sleep 1; done
[ "$image" = silent ] && exit 0
echo "checks of $image"
printf '| Test | Status | Detail |\n| dry-run | PASS | |\n' > "$out/test-results.md"
if [ "$image" = bad ]; then
  printf '| user-install | FAIL | exit code 1 |\n' >> "$out/test-results.md"
  printf '  PASS: 1\n  FAIL: 1\n  SKIP: 0\n'
  exit 1
fi
printf '  PASS: 2\n  FAIL: 0\n  SKIP: 1\n'
"""


def _run(tmp_path, *images, variant="linux-amd64", seconds=None, hung=""):
    """The run's exit code, its output, its step summary and what it killed."""
    root = tmp_path / "repo"
    (root / "ci").mkdir(parents=True)
    text = SCRIPT.read_text(encoding="utf-8")
    if seconds:
        assert text.count("\nIMAGE_TIMEOUT=900\n") == 1
        text = text.replace("\nIMAGE_TIMEOUT=900\n", "\nIMAGE_TIMEOUT=%d\n" % seconds)
        assert text.count("\nKILL_TIMEOUT=30\n") == 1
        text = text.replace("\nKILL_TIMEOUT=30\n", "\nKILL_TIMEOUT=1\n")
    (root / "ci" / SCRIPT.name).write_text(text, encoding="utf-8")
    fake = tmp_path / "bin" / "docker"
    fake.parent.mkdir()
    fake.write_text(FAKE_DOCKER, encoding="utf-8")
    fake.chmod(0o755)
    (tmp_path / "agent").mkdir()
    summary, killed = tmp_path / "summary", tmp_path / "killed"
    killed.touch()
    done = subprocess.run(
        ["sh", str(root / "ci" / SCRIPT.name), variant, "agent", "out", *images],
        capture_output=True,
        text=True,
        cwd=tmp_path,
        timeout=60,
        env={
            "PATH": "%s:%s" % (fake.parent, os.environ["PATH"]),
            "GITHUB_STEP_SUMMARY": str(summary),
            "KILLED": str(killed),
            "HUNG": hung,
        },
    )
    summary_text = summary.read_text() if summary.exists() else ""
    return done.returncode, done.stdout, summary_text, killed.read_text().split()


@posix_sh
def test_every_image_passes(tmp_path):
    code, out, summary, killed = _run(tmp_path, "good", "good")
    assert code == 0
    assert out.count("ok   good (pass 2, fail 0, skip 1)") == 2
    assert "Images: 2, with results: 2, failed: 0" in out
    assert "::error" not in out and "ldd skipped" not in out
    assert summary.count("| good | ok | 2 | 0 | 1 |") == 2
    assert killed == []


@posix_sh
def test_a_failing_image_hides_none_of_the_others(tmp_path):
    code, out, summary, _ = _run(tmp_path, "good", "bad", "good")
    assert code == 1
    assert out.count("ok   good") == 2
    assert out.count("::group::") == out.count("::endgroup::") == 3
    assert "FAIL bad (pass 1, fail 1, skip 0): exit code 1: user-install" in out
    assert "::error title=bad (linux-amd64)::exit code 1: user-install" in out
    assert "| bad | **FAILED** | 1 | 1 | 0 |" in summary
    assert "Images: 3, with results: 3, failed: 1" in out


@posix_sh
def test_an_image_without_results_fails_whatever_its_exit_code(tmp_path):
    code, out, _, _ = _run(tmp_path, "silent", "good")
    assert code == 1
    assert "::error title=silent (linux-amd64)::no test results" in out
    assert "1 results for 2 images" in out


@posix_sh
def test_a_stuck_image_is_stopped_and_the_others_reported(tmp_path):
    code, out, _, killed = _run(tmp_path, "stuck", "good", seconds=3)
    assert code == 1
    assert "Stopped after 3s" in out and "ok   good" in out
    assert re.search(r"::error title=stuck .*no test results", out)
    assert len(killed) == 1 and re.fullmatch(r"distro-[0-9]+-1", killed[0])


@posix_sh
def test_a_docker_that_no_longer_answers_hides_no_image(tmp_path):
    # The container of the stuck image cannot be stopped: said, not waited for.
    code, out, _, killed = _run(tmp_path, "stuck", "good", seconds=2, hung="yes")
    assert code == 1 and len(killed) == 1
    assert "Given up after 2s: its container could not be stopped" in out
    assert "ok   good" in out


@posix_sh
def test_only_alpine_skips_the_ldd_check(tmp_path):
    _, out, _, _ = _run(tmp_path, "good", variant="alpine-arm64")
    assert "ldd skipped" in out


@posix_sh
def test_no_image_is_a_usage_error(tmp_path):
    code, out, _, _ = _run(tmp_path)
    assert (code, out) == (2, "")


def test_the_workflow_only_reads_and_hands_every_image_over():
    text = WORKFLOW.read_text(encoding="utf-8")
    assert re.findall(r"(?m)^on:\n((?:  .*\n)+)", text)[0].startswith(
        "  workflow_call:"
    )
    assert re.findall(r"(?m)^ *permissions:\n((?: +.*\n)+)", text) == [
        "  contents: read\n"
    ]
    assert "secrets" not in text and "continue-on-error" not in text
    # The inputs reach the shell as variables, never as text of the script.
    scripts = re.findall(r"(?m)^        run: \|\n((?: {10}.*\n|\n)+)", text)
    assert scripts and not any("${{" in script for script in scripts)
    assert (
        'sh ci/test-distro-images.sh "$BINARY" agent test-output $IMAGES\n' in text
        and "IMAGES: ${{ inputs.images }}\n" in text
    )


@posix_sh
def test_an_image_that_hangs_in_the_sudo_mail_test_fails_alone(tmp_path):
    text = SUDO_MAIL.read_text(encoding="utf-8")
    assert text.count("\nCASE_TIMEOUT=600\n") == 1
    script = tmp_path / "ci" / SUDO_MAIL.name
    script.parent.mkdir()
    script.write_text(text.replace("\nCASE_TIMEOUT=600\n", "\nCASE_TIMEOUT=2\n"))
    calls, fake = tmp_path / "calls", tmp_path / "docker"
    # Like the real client, it does not end on a TERM.
    fake.write_text(
        "#!/bin/sh\n"
        'echo "$*" >> "$CALLS"\n'
        "trap '' TERM\n"
        'case "$*" in run*debian:trixie*) exec sleep 20 ;; pull*rocky*) exit 1 ;; esac\n'
    )
    fake.chmod(0o755)
    done = subprocess.run(
        ["sh", str(script), "2/2"],
        capture_output=True,
        text=True,
        timeout=30,
        env={"PATH": "%s:%s" % (tmp_path, os.environ["PATH"]), "CALLS": str(calls)},
    )
    assert done.returncode == 1, done.stdout + done.stderr
    assert re.search(
        r"== debian:trixie .*\n  \d+s docker pull\n(?:Killed\n)?  Stopped after 2s\n  FAIL debian:trixie \(exit (?:137|124)\)",
        done.stdout,
    )
    others = re.findall(r"(?m)^  ok   (\S+)$", done.stdout)
    assert len(others) == 4 and done.stdout.count("  FAIL ") == 1
    old = r"== rockylinux:9 .*\n  \(docker pull failed: .*\n  \d+s docker pull\n  ok   rockylinux:9"
    assert re.search(old, done.stdout) and done.stdout.count("pull failed") == 1
    ran = calls.read_text().splitlines()
    assert len([c for c in ran if c.startswith("pull ")]) == 5
    stuck = [c for c in ran if c.startswith("run ") and "debian:trixie" in c][0]
    name = re.search(r"--name (\S+)", stuck).group(1)
    assert [c for c in ran if c.startswith("kill ")] == ["kill " + name]
