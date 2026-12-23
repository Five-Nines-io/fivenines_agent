"""The address the installers write in .env (server_url, --server) against the
one the agent reads there (parse_address): whatever the shell accepts, the
agent must accept, and mean the same server."""

import json
import random
import shutil
import subprocess
from pathlib import Path

import pytest

from fivenines_agent.server_address import SettingError, parse_address

ROOT = Path(__file__).resolve().parent.parent
SHELLS = [s for s in ("dash", "bash", "busybox") if shutil.which(s)]
CASES = json.loads((ROOT / "tests/fixtures/server_addresses.json").read_text())
# "windows": what ConvertTo-ServerUrl answers where it is not what server_url
# does (https only), which ci/windows-own-server.ps1 checks.
ACCEPTED = CASES["accepted"]
REFUSED = CASES["refused"]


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


# Value: protects=a host with a server of your own from fivenines.io's mirrors, whoever asks for a file of a release, an update or not; fails_when=the updater downloads before it read the record, prints a word beside a download's answer, or takes the server from the environment; why_new=ci/test-own-server.sh runs whole updates only, which read the record first; seam=fetch_url and log, stubbed; no_claim=the download itself
@pytest.mark.parametrize("shell", [s for s in SHELLS if s != "busybox"])
@pytest.mark.parametrize(
    "record, asked",
    [
        ("server=https://mon.corp\n", ["https://mon.corp/agent/latest/VERSION"]),
        ("server=not an address\n", []),
        (
            "enabled=1\n",
            [
                "https://releases.fivenines.io/latest/VERSION",
                "https://github.com/Five-Nines-io/fivenines_agent/releases/latest"
                "/download/VERSION",
            ],
        ),
    ],
)
def test_the_updater_reads_the_record_before_any_download(
    tmp_path, shell, record, asked
):
    text = (ROOT / "fivenines_updater.sh").read_text()
    parts = [
        line + "\n"
        for line in text.splitlines()
        if line.startswith(("R2_URL=", "GITHUB_URL=", "SOURCE_READ=", "SERVER_REFUSED="))
    ]
    for name in (
        "server_url",
        "make_server_bundle",
        "read_server_record",
        "release_urls",
        "fetch_from_release",
        "read_release_source",
    ):
        start = text.index(f"\n{name}() {{\n") + 1
        parts.append(text[start : text.index("\n}\n", start) + 3])
    conf = tmp_path / "updater.conf"
    conf.write_text(record)
    conf.chmod(0o644)
    script = "".join(parts) + (
        'log() { echo "log: $1"; }\n'
        'fetch_url() { echo "$1" >> "$ASKED"; return 1; }\n'
        'UPDATER_CONF="$1"; STATE_DIR="$2"; OWNER_UID=$(id -u)\n'
        'echo "unread: $(release_urls latest VERSION)"\n'
        "fetch_from_release latest VERSION out 64 || :\n"
    )
    log = tmp_path / "asked"
    log.write_text("")
    out = subprocess.run(
        [shell, "-c", script, "sh", str(conf), str(tmp_path)],
        capture_output=True,
        text=True,
        check=True,
        env={
            "PATH": "/usr/bin:/bin",
            "ASKED": str(log),
            "SOURCE_READ": "1",
            "SERVER_URL": "https://elsewhere.example",
        },
    )
    assert out.stdout == "unread: \n"
    assert log.read_text().splitlines() == asked
