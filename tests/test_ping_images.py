"""ci/test-ping-images.sh, which looks at the agent's ping in several images:
packages that did not come are asked for again, what the agent does is not."""

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "ci/test-ping-images.sh"

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="POSIX sh")

# Stands in for docker, and writes down what it is asked. A `run` with a volume
# looks at the agent, one without installs the packages, which goes as the
# image's name says. Like the real client, it does not end on a TERM.
FAKE_DOCKER = r"""#!/bin/sh
case "$1" in
  commit)
    [ "$(cat "$MADE/$2.image")" != unmade ] || { echo "no space left"; exit 1; }
    echo "$2" > "$MADE/$3"
    exit 0
    ;;
  rm) echo "removed $3" >> "$ASKED"; exit 0 ;;
  rmi) exit 0 ;;
esac
trap '' TERM
looks=
for last in "$@"; do
  case "$last" in
    ping-*-[123]) name=$last ;;
    good | late | stuck | never | broken | unmade) image=$last ;;
    *:/agent:ro) looks=yes ;;
  esac
done
if [ -z "$looks" ]; then
  echo "install $image" >> "$ASKED"
  echo "$image" > "$MADE/$name.image"
  case "$image $(grep -c "^install $image\$" "$ASKED")" in
    "late 1" | never*) echo "Curl error"; exit 1 ;;
    "stuck 1") for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do sleep 1; done ;;
  esac
  exit 0
fi
for made in "$MADE"/ping-*; do
  case " $* " in *" ${made##*/} "*) image=$(cat "$MADE/$(cat "$made").image") ;; esac
done
mode=${last##*test-ping.sh }
mode=${mode%% *}
echo "look $image $mode" >> "$ASKED"
[ "$image $mode" != "broken command" ] || { echo "FAIL: expected: passes"; exit 1; }
echo "ok: $image"
"""


def _run(tmp_path, *images):
    """The run's exit code, its output, and what docker was asked."""
    text = SCRIPT.read_text(encoding="utf-8")
    for name, seconds in (("INSTALL_TIMEOUT", 3), ("PAUSE", 0)):
        text, count = re.subn(rf"(?m)^{name}=\d+$", f"{name}={seconds}", text)
        assert count == 1, name
    for folder in ("ci", "bin", "agent", "made"):
        (tmp_path / folder).mkdir()
    (tmp_path / "ci" / SCRIPT.name).write_text(text, encoding="utf-8")
    fake, asked = tmp_path / "bin" / "docker", tmp_path / "asked"
    fake.write_text(FAKE_DOCKER, encoding="utf-8")
    fake.chmod(0o755)
    done = subprocess.run(
        ["sh", str(tmp_path / "ci" / SCRIPT.name), "linux-amd64", "agent", *images],
        capture_output=True,
        text=True,
        cwd=tmp_path,
        timeout=60,
        env={
            "PATH": f"{fake.parent}:{os.environ['PATH']}",
            "ASKED": str(asked),
            "MADE": str(tmp_path / "made"),
        },
    )
    return done.returncode, done.stdout, asked.read_text().splitlines()


def _asked_of(asked, image):
    """The installs of `image`, and the cases it was looked at for."""
    looks = [line.split()[2] for line in asked if line.startswith(f"look {image} ")]
    return asked.count(f"install {image}"), sorted(looks)


CASES = ["command", "passes", "unavailable"]


# Value: protects=a mirror that fails or hangs once does not fail the ping step;
# fails_when=the packages are asked for once, or a stuck container is left;
# why_new=the step installs from the distributions' mirrors; seam=the script with
# a stand-in for docker; no_claim=the real docker, the real mirrors.
def test_packages_that_did_not_come_are_asked_for_again(tmp_path):
    code, out, asked = _run(tmp_path, "good", "late", "stuck")

    assert code == 0, out
    assert "Images: 3, failed cases: 0" in out
    assert _asked_of(asked, "good") == (1, CASES)
    assert _asked_of(asked, "late") == (2, CASES)
    assert _asked_of(asked, "stuck") == (2, CASES)
    assert "=== late: packages asked for again\npackages, try 1: exit 1\nCurl" in out
    assert "=== good: packages" not in out
    # The one that hung is stopped by its name.
    assert any(re.fullmatch(r"removed ping-\d+-3-1", line) for line in asked)


# Value: protects=a ping that is missing or does not work fails the step;
# fails_when=a case is looked at twice, or one failed case is not a failure;
# why_new=the packages alone have a second try; seam=the script with a stand-in
# for docker; no_claim=the real docker, the real mirrors.
def test_a_ping_that_fails_is_looked_at_once_and_fails(tmp_path):
    code, out, asked = _run(tmp_path, "broken")

    assert code == 1
    assert "Images: 1, failed cases: 1" in out
    assert "::error title=Ping (broken)::range closed, ping command: exit 1" in out
    assert _asked_of(asked, "broken") == (1, CASES)


# Value: protects=an image nothing was looked at in fails the step;
# fails_when=it counts as a success, or docker's own failure is tried again;
# why_new=the cases start from an image the step makes; seam=the script with a
# stand-in for docker; no_claim=the real docker, the real mirrors.
@pytest.mark.parametrize(
    "image, installs, why",
    [
        ("never", 3, "its packages could not be installed, 3 tries"),
        ("unmade", 1, "docker commit: exit 1, no space left"),
    ],
)
def test_an_image_without_its_packages_fails_alone(tmp_path, image, installs, why):
    code, out, asked = _run(tmp_path, image, "good")

    assert code == 1
    assert "Images: 2, failed cases: 1" in out
    assert f"::error title=Ping ({image})::{why}\n" in out
    assert _asked_of(asked, image) == (installs, [])
    assert _asked_of(asked, "good") == (1, CASES)
