"""The address the installers write in .env (server_url, --server) against the
one the agent reads there (parse_address): whatever the shell accepts, the
agent must accept, and mean the same server."""

import random
import shutil
import subprocess
from pathlib import Path

import pytest

from fivenines_agent.server_address import SettingError, parse_address

ROOT = Path(__file__).resolve().parent.parent
SHELLS = [s for s in ("dash", "bash", "busybox") if shutil.which(s)]
ACCEPTED = {
    "mon.corp": "https://mon.corp",
    "MON.Corp:8443": "https://mon.corp:8443",
    "https://mon.corp/": "https://mon.corp",
    "HTTPS://mon.corp:443": "https://mon.corp",
    "mon.corp.": "https://mon.corp",
    "a_b.corp": "https://a_b.corp",
    "xn--caf-dma.example": "https://xn--caf-dma.example",
    "10.0.0.5:0443": "https://10.0.0.5",
    "2001:DB8::5": "https://[2001:db8::5]",
    "[2001:db8::5]:8443": "https://[2001:db8::5]:8443",
    "https://[::1]": "https://[::1]",
    "http://[::1]:3000": "http://[::1]:3000",
    "http://127.0.0.1:3000": "http://127.0.0.1:3000",
    "localhost": "http://localhost",
    "localhost:3000": "http://localhost:3000",
    "https://localhost:8443": "https://localhost:8443",
}
REFUSED = [
    "",
    "https://",
    "/",
    ":443",
    "http://mon.corp",
    "ftp://mon.corp",
    "https://https://mon.corp",
    "mon.corp/path",
    "mon.corp//",
    "user:pass@mon.corp",
    "mon corp",
    " mon.corp",
    "mon.corp\nAPI_CA_FILE=/x",
    "mon.corp;id",
    "$(id)",
    "'mon.corp'",
    "caf\u00e9.example",
    "10.1",
    "010.0.0.5",
    "10.0.0.256",
    "host.0x1f",
    "-a.corp",
    "a-.corp",
    "a..corp",
    "a" * 64 + ".corp",
    "mon.corp:",
    "mon.corp:0",
    "mon.corp:65536",
    "mon.corp:8a",
    "[10.0.0.5]",
    "[mon.corp]",
    "[::1",
    "[::1]8443",
    "1:2:3",
    "1::2::3",
    ":::",
    "fe80::1%eth0",
    "--ca-file",
]


def _addresses(values, shell="sh"):
    """What server_url answers to each of *values*, None when it refuses it."""
    text = (ROOT / "fivenines_common.sh").read_text()
    start = text.index("server_url() {")
    function = text[start : text.index("\n}\n", start) + 3]
    script = function + 'for a in "$@"; do server_url "$a" || echo refused; done'
    command = ["busybox", "sh"] if shell == "busybox" else [shell]
    out = subprocess.run(
        [*command, "-c", script, "sh", *values],
        capture_output=True,
        text=True,
        check=True,
    )
    assert out.stderr == ""
    answers = out.stdout.splitlines()
    assert len(answers) == len(values)
    return [None if a == "refused" else a for a in answers]


@pytest.mark.parametrize("shell", SHELLS)
def test_the_addresses_a_server_can_have(shell):
    assert _addresses(list(ACCEPTED), shell) == list(ACCEPTED.values())
    assert _addresses(REFUSED, shell) == [None] * len(REFUSED)


def test_the_agent_accepts_what_the_installers_write():
    pick = random.Random(502)
    pieces = (
        "http:// https:// HTTPS:// localhost mon corp a_b 10 0 5 127 256 0x1f 2001"
        " db8 ffff :: : . / - [ ] :443 :8443 :80 :0 .. ::1 1.2.3.4 @ xn--a"
    ).split()
    values = list(ACCEPTED) + REFUSED
    values += ["".join(pick.choices(pieces, k=pick.randint(1, 6))) for _ in range(4000)]
    accepted = 0
    for value, url in zip(values, _addresses(values), strict=True):
        if url is None:
            continue
        accepted += 1
        # The same server, whether the agent reads what was typed or the URL
        # written for it; and that URL is its own spelling.
        assert parse_address(url) == parse_address(value.lower())
        assert str(parse_address(url)) in (url, f"{url}:443", f"{url}:80")
    assert accepted > 200


def test_the_agent_refuses_what_is_no_address_too():
    """The list above holds real mistakes, not addresses the shell cannot
    read; an international name is the one the installers ask in xn-- form."""
    known = {" mon.corp", "caf\u00e9.example"}
    for value in set(REFUSED) - known:
        with pytest.raises(SettingError):
            parse_address(value)
