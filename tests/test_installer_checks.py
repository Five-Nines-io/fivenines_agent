"""What the Linux installers check before they change anything: the token's
characters, against the ones the agent accepts, and whether fivenines.io can be
reached."""

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from fivenines_agent.synchronizer import valid_token

ROOT = Path(__file__).resolve().parent.parent
SHELLS = [s for s in ("dash", "bash", "busybox") if shutil.which(s)]
pytestmark = [
    pytest.mark.skipif(sys.platform == "win32", reason="Linux installers"),
    pytest.mark.parametrize("shell", SHELLS),
]


def _function(name, script="fivenines_common.sh"):
    text = (ROOT / script).read_text()
    start = text.index(f"\n{name}() {{\n") + 1
    return text[start : text.index("\n}\n", start) + 3]


def _run(shell, script, *args):
    command = ["busybox", "sh"] if shell == "busybox" else [shell]
    return subprocess.run(
        [*command, "-c", script, "sh", *args],
        capture_output=True,
        text=True,
        check=True,
    )


# Value: protects=a host from an installation that ends well with a token the server can only refuse; fails_when=the installers accept a character the agent does not, or the documentation's placeholder; why_new=the Linux installers took any word; seam=none; no_claim=that the server knows the token
def test_the_installers_take_the_tokens_the_agent_takes(shell):
    tokens = [
        "00000000-0000-0000-0000-000000000002",
        "0123456789abcdef" * 4,
        "a.b_c-D",
        "-starts-with-a-dash",
        "x" * 256,
        "x" * 257,
        "",
        "two words",
        " token",
        "token\n",
        "token\r",
        "<token>",
        "'token'",
        "caf\u00e9",
        "a/b",
    ]
    script = _function("is_agent_token") + (
        'for t in "$@"; do is_agent_token "$t" && echo yes || echo no; done'
    )
    out = _run(shell, script, *tokens)
    assert out.stderr == ""
    answers = [answer == "yes" for answer in out.stdout.splitlines()]
    assert answers == [valid_token(token) for token in tokens]
    placeholders = _run(shell, script, "TOKEN", "YOUR_TOKEN").stdout.split()
    assert placeholders == ["no", "no"]


# Value: protects=an installation on a network that blocks ping, or without a ping command; fails_when=a ping alone decides again, or an unreachable API no longer stops it; why_new=it stopped there although the agent needs HTTPS only; seam=ping and server_get, stubbed; no_claim=the request itself
@pytest.mark.parametrize(
    "ping, https, reached, asked",
    [
        ("return 0", "return 0", True, ""),
        ("return 1", "return 0", True, "30 https://api.fivenines.io/up\n"),
        ("return 127", "return 0", True, "30 https://api.fivenines.io/up\n"),
        ("return 1", "return 4", False, "30 https://api.fivenines.io/up\n"),
    ],
)
def test_https_decides_where_no_ping_answers(
    tmp_path, shell, ping, https, reached, asked
):
    log = tmp_path / "asked"
    log.write_text("")
    script = _function("check_connectivity", "fivenines_setup.sh") + (
        'LOG="$1"; SERVER_GET_SECONDS=""\n'
        'print_success() { echo "ok: $1"; }\n'
        'print_warning() { echo "warning: $1"; }\n'
        f"ping() {{ {ping}; }}\n"
        'server_get() { echo "$SERVER_GET_SECONDS $1" >> "$LOG"; '
        f"{https}; }}\n"
        "check_connectivity && echo reached || echo unreachable\n"
        'echo "left: $SERVER_GET_SECONDS"\n'
    )
    lines = _run(shell, script, str(log)).stdout.splitlines()
    assert lines[-2:] == ["reached" if reached else "unreachable", "left: "]
    assert log.read_text() == asked
