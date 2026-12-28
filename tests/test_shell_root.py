"""Root's files: what is read, and what is refused with a reason for root."""

import base64
import os
import re
import sys

import pytest

if sys.platform != "linux":
    pytest.skip("the remote shell is for Linux", allow_module_level=True)

from fivenines_agent.shell import settings
from fivenines_agent.shell.files import (
    FILE_MAX,
    Unusable,
    open_directory,
    read_file,
    read_mark,
)
from fivenines_agent.shell.forms import point_of
from fivenines_agent.shell.settings import (
    read_identity,
    read_people,
    read_settings,
    why_not,
    write_identity,
)
from tests import remote_shell_reference as reference
from tests.shell_machine import MARKS, RECORDING_KEY, FakeMachine

KEY = base64.b64encode(reference.point(reference.PASSKEY)).decode()


@pytest.fixture
def fake(tmp_path):
    return FakeMachine(tmp_path)


def read(fake, name="config"):
    return fake.machine.read(name)


def test_a_plain_file_is_read_and_one_that_is_absent_is_none(fake):
    assert read(fake) == fake.config().encode()
    assert read(fake, "absent") is None
    os.rename(fake.path("etc/shell"), fake.path("etc/moved"))
    assert read(fake) is None


@pytest.mark.parametrize("who", [0o020, 0o002])
@pytest.mark.parametrize("name", ["etc/shell/config", "etc/shell", "etc", ""])
def test_a_file_or_a_directory_above_it_that_others_can_write(fake, name, who):
    path = fake.path(name).rstrip("/")
    os.chmod(path, os.stat(path).st_mode | who)
    with pytest.raises(Unusable) as refused:
        read(fake)
    assert str(refused.value) == f"{path} can be written by others (chmod go-w {path})"


def test_what_belongs_to_another_account_is_refused(fake):
    with pytest.raises(Unusable, match="does not belong to root"):
        read_file(fake.path("etc/shell/config"), fake.top, os.getuid() + 1)


def test_a_link_is_never_followed(fake):
    os.rename(fake.path("etc/shell/config"), fake.path("etc/real"))
    os.symlink(fake.path("etc/real"), fake.path("etc/shell/config"))
    with pytest.raises(Unusable, match="config cannot be opened"):
        read(fake)
    os.rename(fake.path("etc/shell"), fake.path("etc/real-directory"))
    os.symlink(fake.path("etc/real-directory"), fake.path("etc/shell"))
    with pytest.raises(Unusable, match="is not a directory, or a link"):
        read(fake)


def test_what_is_no_plain_file_is_refused_and_never_waited_for(fake):
    os.unlink(fake.path("etc/shell/config"))
    os.mkfifo(fake.path("etc/shell/config"), 0o600)
    with pytest.raises(Unusable, match="not a plain file"):
        read(fake)
    os.unlink(fake.path("etc/shell/config"))
    os.mkdir(fake.path("etc/shell/config"), 0o700)
    with pytest.raises(Unusable, match="not a plain file"):
        read(fake)


def test_a_file_is_read_up_to_its_limit_and_no_further(fake):
    fake.write("etc/shell/config", b"#" * FILE_MAX)
    assert len(read(fake)) == FILE_MAX
    fake.write("etc/shell/config", b"#" * (FILE_MAX + 1))
    with pytest.raises(Unusable, match="is over 65536 bytes"):
        read(fake)


def test_a_disk_that_fails_is_said(fake, monkeypatch):
    def fails(*_):
        raise OSError(5, "Input/output error")

    monkeypatch.setattr("fivenines_agent.shell.files._read", fails)
    with pytest.raises(Unusable, match=r"config cannot be read \(Input/output error"):
        read(fake)
    with pytest.raises(Unusable, match="machine-id cannot be read"):
        fake.machine.marks()


def test_no_descriptor_is_left_behind(fake):
    before = len(os.listdir("/proc/self/fd"))
    read(fake)
    read(fake, "absent")
    fake.machine.marks()
    assert open_directory(fake.path("absent/below"), fake.top, os.getuid()) is None
    os.chmod(fake.path("etc/shell"), 0o777)
    with pytest.raises(Unusable):
        read(fake)
    assert len(os.listdir("/proc/self/fd")) == before


# --- config ---------------------------------------------------------------------


def test_the_usual_settings(fake):
    found = read_settings(fake.machine)
    assert (found.name, found.max_minutes, found.idle_minutes) == ("web-1", 60, 15)
    assert found.max_sessions == 3
    assert (found.site.rp_id, found.site.origin) == (reference.RP_ID, reference.ORIGIN)
    assert point_of(found.recipient) == reference.point(reference.RECIPIENT)


def test_what_root_writes_is_what_counts(fake):
    text = "# ours\n\n  name   db_1.example \nmax_minutes 1440\r\nidle_minutes 1\n"
    fake.write("etc/shell/config", text + fake.config(max_sessions=10))
    found = read_settings(fake.machine)
    assert (found.name, found.max_minutes) == ("db_1.example", 1440)
    assert (found.idle_minutes, found.max_sessions) == (1, 10)


def test_the_site_is_ours_unless_root_names_another(fake):
    fake.write("etc/shell/config", fake.config(rp_id=None, origin=None))
    site = read_settings(fake.machine).site
    assert site.rp_id == "shell.fivenines.io"
    assert site.origin == "https://shell.fivenines.io"
    more = {"rp_id": "example.test", "origin": "https://shell.example.test:8443"}
    fake.write("etc/shell/config", fake.config(**more))
    assert read_settings(fake.machine).site.origin == more["origin"]


@pytest.mark.parametrize(
    "wrong, said",
    [
        ({"max_minutes": "0"}, "max_minutes must be a number from 1 to 1440"),
        ({"max_minutes": "1441"}, "max_minutes must be a number from 1 to 1440"),
        ({"max_minutes": "= 10"}, "max_minutes must be"),
        ({"max_minutes": "060"}, "max_minutes must be"),
        ({"idle_minutes": "-1"}, "idle_minutes must be a number from 1 to 1440"),
        ({"max_sessions": "11"}, "max_sessions must be a number from 1 to 10"),
        ({"max_sessions": ""}, "max_sessions must be"),
        ({"name": "Web-1"}, "`name` must be"),
        ({"name": "web-1."}, "`name` must be"),
        ({"name": "x" * 65}, "`name` must be"),
        ({"rp_id": None}, "rp_id and origin go together"),
        ({"origin": None}, "rp_id and origin go together"),
        ({"origin": "http://shell.example.test"}, "rp_id and origin"),
        ({"origin": "https://shell.example.test/"}, "rp_id and origin"),
        ({"origin": "https://notshell.example.test"}, "rp_id and origin"),
        ({"origin": "shell.example.test"}, "rp_id and origin"),
        ({"origin": "https://a/b.shell.example.test"}, "rp_id and origin"),
        ({"rp_id": "test"}, "rp_id and origin"),
        ({"recording_key": RECORDING_KEY[:-4]}, "recording_key must be"),
        ({"recording_key": RECORDING_KEY + " x"}, "recording_key must be"),
        ({"recording_key": "p384:AAAA"}, "recording_key must be"),
        ({"max_minutes": "60\nmax_minutes 60"}, "max_minutes is there twice"),
        ({"max_minute": "5"}, "'max_minute' is not a setting this release knows"),
        ({"Max_minutes": "5"}, "'Max_minutes' is not a setting"),
        ({"recording_keys": RECORDING_KEY}, "'recording_keys' is not a setting"),
        ({"name": b"caf\xc3\xa9".decode()}, "something else than plain ASCII"),
    ],
)
def test_a_wrong_setting_opens_nothing_and_says_which(fake, wrong, said):
    text = "# ours\n\n" + fake.config(**wrong)
    fake.write("etc/shell/config", text)
    with pytest.raises(Unusable) as refused:
        read_settings(fake.machine)
    assert said in str(refused.value)
    place, rows = fake.path("etc/shell/config"), text.split("\n")
    if "ASCII" in said:
        assert str(refused.value).startswith(f"{place} holds")
        return
    # The last of its lines, and of the two that go together `origin`.
    name = next(iter(wrong))
    if "together" in said or "rp_id and" in said:
        name = "rp_id" if wrong == {"origin": None} else "origin"
    line = max(n for n, row in enumerate(rows, 1) if row.split(" ")[0] == name)
    assert str(refused.value).startswith(f"{place}, line {line}: ")


def test_a_host_name_that_cannot_be_shown_asks_for_a_name(fake):
    object.__setattr__(fake.machine, "host_name", lambda: "-web")
    with pytest.raises(Unusable, match="host name is used"):
        read_settings(fake.machine)


def test_the_release_has_a_recording_key_that_is_not_one_of_the_tests(fake):
    os.unlink(fake.path("etc/shell/config"))
    own = point_of(read_settings(fake.machine).recipient)
    known = [v for v in vars(reference).values() if hasattr(v, "private_numbers")]
    assert len(known) > 3  # they are found
    assert own not in [reference.point(v) for v in known]


def test_without_a_recording_key_nothing_opens(fake, monkeypatch):
    monkeypatch.setattr(settings, "RELEASE_RECORDING_KEY", "")
    fake.write("etc/shell/config", fake.config(recording_key=None))
    with pytest.raises(Unusable, match="nobody could read the recording"):
        read_settings(fake.machine)
    os.unlink(fake.path("etc/shell/config"))
    with pytest.raises(Unusable, match="nobody could read the recording"):
        read_settings(fake.machine)
    # Once it has one, root's own still comes first.
    monkeypatch.setattr(settings, "RELEASE_RECORDING_KEY", RECORDING_KEY)
    recipient = read_settings(fake.machine).recipient
    assert point_of(recipient) == reference.point(reference.RECIPIENT)
    fake.write("etc/shell/config", fake.config(recording_key="p256:" + KEY))
    recipient = read_settings(fake.machine).recipient
    assert point_of(recipient) == reference.point(reference.PASSKEY)


# --- the machine's key ----------------------------------------------------------


def write_key(fake, marks):
    key = write_identity(reference.IDENTITY, marks)
    fake.write("etc/shell/machine_key", key, 0o600)


def test_the_key_comes_back_as_it_was_written(fake):
    key, changed = read_identity(fake.machine)
    assert key.private_numbers() == reference.IDENTITY.private_numbers()
    assert changed is None


@pytest.mark.parametrize(
    "path, name",
    [("etc/machine-id", "machine_id"), ("sys/product_uuid", "product_uuid")],
)
def test_a_copied_machine_is_seen(fake, path, name):
    fake.write(path, "another\n")
    assert read_identity(fake.machine)[1] == name
    os.unlink(fake.path(path))
    assert read_identity(fake.machine)[1] == name


def test_a_mark_the_machine_never_had_cannot_change(fake):
    write_key(fake, {})
    assert read_identity(fake.machine)[1] is None
    write_key(fake, {"machine_id": MARKS["machine_id"]})
    fake.write("sys/product_uuid", "another\n")
    assert read_identity(fake.machine)[1] is None


def test_a_mark_is_one_word_in_small_letters_or_none(fake):
    path = fake.path("etc/machine-id")
    for text, mark in (("ABC\n", "abc"), ("", None), ("uninitialized\n", None)):
        fake.write("etc/machine-id", text)
        assert read_mark(path) == mark
    assert read_mark(path + "/below") is None
    os.unlink(path)
    os.symlink(path, path)
    with pytest.raises(Unusable, match="machine-id cannot be opened"):
        read_mark(path)


def test_a_key_that_others_can_read_is_refused(fake):
    os.chmod(fake.path("etc/shell/machine_key"), 0o640)
    with pytest.raises(Unusable, match="can be read by others"):
        read_identity(fake.machine)


def test_a_key_that_cannot_be_used_is_never_quoted(fake):
    short = base64.b64encode(b"s" * 31).decode()
    zero = base64.b64encode(bytes(32)).decode()
    good = base64.b64encode(bytes(31) + b"\1").decode()
    for text in (
        f"key p256:{short}",
        f"key p256:{zero}",
        f"key p384:{good}",
        "key p256:%",
        "key x",
        "",
    ):
        fake.write("etc/shell/machine_key", text, 0o600)
        with pytest.raises(Unusable) as refused:
            read_identity(fake.machine)
        assert str(refused.value) == (
            fake.path("etc/shell/machine_key")
            + " holds no key that can be used: put back the one it had, or "
            "take the file away and turn the shell on again, for a new key"
        )
    os.unlink(fake.path("etc/shell/machine_key"))
    with pytest.raises(Unusable, match="has no key yet"):
        read_identity(fake.machine)


# --- the people -----------------------------------------------------------------


def test_each_key_has_its_account_and_what_root_gave_it(fake):
    people, notes = read_people(fake.machine)
    assert [(one.point, one.user, one.sudo) for one in people] == [
        (reference.point(reference.PASSKEY), "shell-seb", False),
        (reference.point(reference.OTHER_PASSKEY), "shell-ada", True),
    ]
    assert notes == []


def test_a_hostile_label_is_not_used_and_not_quoted(fake):
    for label in ("seb';id #", "../root", "$(id)", "root\x1b[2J", "-seb", "Seb"):
        fake.write("etc/shell/authorized_keys", f"# ours\np256:{KEY} {label}\n")
        people, notes = read_people(fake.machine)
        assert people == [] and len(notes) == 1, label
        assert "line 2 is not used" in notes[0] and label not in notes[0]


def test_an_account_that_can_be_opened(fake):
    assert why_not(fake.machine, "shell-seb") is None
    assert why_not(fake.machine, "shell-ada") is None


def test_an_account_without_its_line_of_shadow(fake):
    """`shell allow` makes an account with its line. Without one, whether it has
    expired is not known."""
    path = fake.path("etc/shadow")
    for rows in ("", "root:!:19000::::::\n", "shell-seb2:!:1:0:99999:7:::\n"):
        fake.write("etc/shadow", rows)
        why = why_not(fake.machine, "shell-seb")
        assert why == f"the account shell-seb has no line in {path}", rows
    os.unlink(path)
    why = why_not(fake.machine, "shell-seb")
    assert why == f"the account shell-seb has no line in {path}"


@pytest.mark.parametrize(
    "rows",
    [
        "shell-ada\nshell-ada sudo\n",
        "shell-ada sudo\nshell-ada\n",
        "shell-seb\nshell-ada\nshell-ada\n",
    ],
)
def test_an_account_that_is_there_twice(fake, rows):
    """Which of its lines says who has sudo is not guessed: nobody comes in."""
    fake.write("etc/shell/accounts", rows, 0o600)
    where = f"{fake.path('etc/shell/accounts')}, line {rows.count(chr(10))}"
    said = re.escape(f"{where}: shell-ada is there twice")
    for look in (read_people, lambda m: why_not(m, "shell-ada")):
        with pytest.raises(Unusable, match=said):
            look(fake.machine)


def test_an_account_that_allow_did_not_make(fake):
    fake.write("etc/shell/accounts", "shell-seb2\nroot sudo\n", 0o600)
    assert "`shell allow` made" in why_not(fake.machine, "shell-seb")
    assert "`shell allow` made" in why_not(fake.machine, "root")
    os.unlink(fake.path("etc/shell/accounts"))
    assert "`shell allow` made" in why_not(fake.machine, "shell-seb")


def test_an_account_that_is_gone_or_is_root(fake):
    del fake.accounts["shell-seb"]
    assert "no account on this machine any more" in why_not(fake.machine, "shell-seb")
    fake.accounts["shell-seb"] = 0
    assert "the number of root" in why_not(fake.machine, "shell-seb")


def test_a_line_of_shadow_without_a_date(fake):
    for line in ("shell-seb", "shell-seb:!:1:0:99999:7:", "shell-seb:!:1:0:99999:7::"):
        fake.write("etc/shadow", line + "\n")
        assert why_not(fake.machine, "shell-seb") is None


@pytest.mark.parametrize(
    "date, expired",
    [("20001", False), ("20000", True), ("1", True), ("0", True), ("x", True)],
)
def test_an_account_that_has_expired(fake, date, expired):
    fake.write("etc/shadow", f"root:!::::::1:\nshell-seb:!:1:0:99999:7::{date}:\n")
    assert ("has expired" in (why_not(fake.machine, "shell-seb") or "")) == expired
