"""Unit tests for fivenines_agent/apk_state.py.

The end-to-end payloads are pinned by tests/test_apk_state_contract.py, which
replays recorded apk output through the reader; these cover each rule on its
own. What a line of `repositories` gives is what apk 2.14.13 and 3.0.12 did
with that very line on a real root."""

import io
import os
import sys
import tarfile

import pytest

from fivenines_agent import apk_state, apt_state, dnf_state, package_state
from fivenines_agent.apt_state import AptStateError
from tests import apk_state_replay

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="apk_state reads Alpine hosts"
)

NOW = 1_800_000_000
M = "https://dl.example.org/v3.25"
MAIN = f"{M}/main"
COMMUNITY = f"{M}/community"


@pytest.fixture
def root(tmp_path, monkeypatch):
    monkeypatch.setattr(apt_state, "_ROOT", str(tmp_path))
    return tmp_path


def put(root, path, content="", mtime=NOW):
    target = root / path.lstrip("/")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content if isinstance(content, bytes) else content.encode())
    os.utime(target, (mtime, mtime))
    return target


def read(root, major, text):
    put(root, "/etc/apk/repositories", text)
    found, unread, unopened = apk_state.read_repositories(major, "x86_64")
    return [(r.tag, r.index_url("x86_64")) for r in found], unread + unopened


def index(url, name="APKINDEX.tar.gz"):
    return f"{url}/x86_64/{name}"


# --- Repositories -------------------------------------------------------------


@pytest.mark.parametrize(
    "text, apk2, apk3",
    [
        ("# a comment\n\n" + MAIN, [(None, index(MAIN))], [(None, index(MAIN))]),
        (f"{MAIN}/\n", [(None, index(MAIN))], [(None, index(MAIN))]),
        (f"@x\t{MAIN}\n", [("x", index(MAIN))], [("x", index(MAIN))]),
        (f"@x    {MAIN}\n", [("x", index(MAIN))], [("x", index(MAIN))]),
        ("/srv/a\n", [(None, "/srv/a/x86_64/APKINDEX.tar.gz")], None),
        ("file:///srv/a\n", [(None, "file:///srv/a/x86_64/APKINDEX.tar.gz")], None),
        ("ftp://h/a\n", [(None, index("ftp://h/a"))], None),
        # The rest of the line is the address on 2.14, components on 3.
        (
            f"{M} main community\n",
            [(None, index(f"{M} main community"))],
            [(None, index(MAIN)), (None, index(COMMUNITY))],
        ),
        (f"{MAIN}  \n", [(None, index(f"{MAIN}  "))], [(None, index(MAIN))]),
        (f"{MAIN}\r\n", [(None, index(f"{MAIN}\r"))], None),
    ],
)
def test_a_line_both_read(root, text, apk2, apk3):
    assert read(root, 2, text) == (apk2, 0)
    assert read(root, 3, text) == (apk2 if apk3 is None else apk3, 0)


@pytest.mark.parametrize(
    "text, apk3, refused",
    [
        (f"v2 {M} main\n", (None, index(MAIN)), 1),
        (f"v2 @x {M}/ main\n", ("x", index(MAIN)), 1),
        (f"v3 {M} main\n", (None, index(MAIN, "Packages.adb")), 1),
        (f"ndx {index(MAIN)}\n", (None, index(MAIN)), 1),
        (f"{index(MAIN)}\n", (None, index(MAIN)), 0),
        (f"ndx {MAIN}/${{APK_ARCH}}/APKINDEX.tar.gz\n", (None, index(MAIN)), 1),
        (f"set m={M}\n${{m}}/main\n", (None, index(MAIN)), 2),
        (
            f"set -default m={M}\nset -default m=/no\n${{m}}/main\n",
            (None, index(MAIN)),
            3,
        ),
        (f"set m=/no\nset m={M}\n${{m}}/main\n", (None, index(MAIN)), 3),
        (f"set a=\n{MAIN}${{a}} ${{a}}\n", (None, index(MAIN)), 1),
    ],
)
def test_a_line_apk_3_alone_reads(root, text, apk3, refused):
    assert read(root, 3, text) == ([apk3], 0)
    assert read(root, 2, text)[1] == refused


@pytest.mark.parametrize(
    "line",
    [
        "  ",
        "  # an indented comment",
        f"  {MAIN}",
        "@bad",
        f"deb {M} main",
        "srv/local",
        "${zz}/main",
        "$m/main",
        "set",
        "set APK_X=1",
        "set 1a=1",
        "set a=${zz}",
        "set -default",
    ],
)
def test_a_refused_line_ends_the_file_on_3_and_only_itself_on_2(root, line):
    """apk 3 stops there, often without a word: what follows is not read."""
    text = f"{MAIN}\n{line}\n{COMMUNITY}\n# end\n"
    assert read(root, 3, text) == ([(None, index(MAIN))], 2)
    both = [(None, index(MAIN)), (None, index(COMMUNITY))]
    assert read(root, 2, text) == (both, 1)


def test_the_folders(root):
    put(root, "/etc/apk/repositories.d/b.list", "/srv/b\n")
    put(root, "/etc/apk/repositories.d/c.txt", "/srv/c\n")
    put(root, "/etc/apk/repositories.d/.d.list", "/srv/d\n")
    put(root, "/lib/apk/repositories.d/a.list", "/srv/a\n")
    put(root, "/lib/apk/repositories.d/b.list", "/srv/hidden\n")

    def paths(major):
        found, unreadable = read(root, major, "/srv/z\n")
        assert unreadable == 0
        return [url.split("/")[2] for _tag, url in found]

    assert paths(2) == ["z", "d", "b"]
    assert paths(3) == ["z", "b", "a"]


def test_a_variable_goes_from_a_file_to_the_next(root):
    put(root, "/etc/apk/repositories.d/00.list", f"set m={M}\n")
    put(root, "/lib/apk/repositories.d/x.list", "set -default m=/no\n${m}/main\n")
    assert read(root, 3, "") == ([(None, index(MAIN))], 0)


def test_what_cannot_be_opened_is_counted(root, monkeypatch):
    put(root, "/etc/apk/repositories.d/b.list", "/srv/b\n")
    monkeypatch.setattr(dnf_state, "_absent", lambda path: False)
    monkeypatch.setattr(apt_state, "_read_file", lambda path, limit: None)
    # Two files, and /lib's folder.
    assert apk_state.read_repositories(3, "x86_64") == ([], 0, 3)


def test_without_any_file(root):
    assert apk_state.read_repositories(3, None) == ([], 0, 0)


@pytest.mark.parametrize(
    "url, host, scheme, branch, name, asked",
    [
        (MAIN, "dl.example.org", "https", "v3.25", "main", True),
        ("https://H.example.org/edge/testing", "h.example.org", *("https", "edge"))
        + ("testing", True),
        (
            "http://h.example.org/latest-stable/main",
            "h.example.org",
            "http",
            "latest-stable",
            "main",
        )
        + (False,),
        # Somebody's own.
        (
            "https://h.example.org/v3.25/acme",
            "h.example.org",
            "https",
            None,
            None,
            True,
        ),
        (
            "https://h.example.org/alpine/main",
            "h.example.org",
            "https",
            None,
            None,
            True,
        ),
        (
            "https://u:p@h.example.org/edge/main",
            "h.example.org",
            "https",
            "edge",
            "main",
            False,
        ),
        (
            "https://u@h.example.org/edge/main",
            "h.example.org",
            "https",
            "edge",
            "main",
            False,
        ),
        (
            "https://h.example.org/edge/main?k=v",
            "h.example.org",
            "https",
            "edge",
            "main",
            False,
        ),
        (
            "https://h.example.org/edge/main?",
            "h.example.org",
            "https",
            "edge",
            "main",
            False,
        ),
        (
            "https://h.example.org/edge/main#k",
            "h.example.org",
            "https",
            "edge",
            "main",
            False,
        ),
        ("https:///edge/main", "https", "https", "edge", "main", False),
        ("https://[h/edge/main", "https", "https", "edge", "main", False),
        (
            "ftp://h.example.org/edge/main",
            "h.example.org",
            "ftp",
            "edge",
            "main",
            False,
        ),
        ("/srv/v3.25/main", "file", "file", "v3.25", "main", False),
        ("file:///srv/own", "file", "file", None, None, False),
    ],
)
def test_what_is_sent_of_an_address(url, host, scheme, branch, name, asked):
    r = apk_state._Repository(None, url)
    sent = (r.host, r.scheme, r.branch, r.name, not r.skip)
    assert sent == (host, scheme, branch, name, asked)


def test_a_key_is_the_address_without_scheme_user_nor_query():
    key = apk_state._Repository(None, MAIN).key
    for same in (
        f"{MAIN}/",
        "http://dl.example.org/v3.25/main",
        "https://u:p@DL.example.org/v3.25/main?token=t#f",
    ):
        assert apk_state._Repository(None, same).key == key
    assert apk_state._Repository("edge", MAIN).key != key
    assert (
        apk_state._Repository(None, "/srv/a").key
        == apk_state._Repository(None, "file:///srv/a/").key
    )


@pytest.mark.parametrize(
    "tag, url, printed",
    [
        (None, f"{MAIN}/", f"    {MAIN}/"),
        ("x", MAIN, f"    @x {MAIN}"),
        (None, "https://u:p@h.example.org/a", "    https://u:p@h.example.org/a"),
        (None, "https://u:p@h.example.org/a", "    https://u:*@h.example.org/a"),
        (None, "/srv/a", "    /srv/a"),
        (None, "file:///srv/a", "    file:///srv/a"),
    ],
)
def test_a_line_is_found_again_in_what_policy_prints(tag, url, printed):
    table = apk_state.parse_policy(f"zlib policy:\n  1.4-r0:\n{printed}\n")
    assert table == {"zlib": {"1.4-r0": [(tag, apk_state._Repository(tag, url).key)]}}


def test_the_name_of_a_cached_index():
    """Alpine 3.25's own two, as they are on its disk."""
    base = "https://cdn.alpinelinux.org/v3.25/main"
    r = apk_state._Repository(None, base)
    assert r.index_path("x86_64", "/c") == "/c/APKINDEX.65472242.tar.gz"
    v3 = apk_state._Repository(None, base, f"{base}/x86_64/Packages.adb")
    assert v3.index_path("x86_64", "/c") == "/c/APKINDEX.43b601b1.tar.gz"
    assert r.index_path(None, "/c") is None
    for local in ("/srv/a", "file:///srv/a"):
        path = apk_state._Repository(None, local).index_path("x86_64", "/c")
        assert path == "/srv/a/x86_64/APKINDEX.tar.gz"


def test_the_cache_folder(root):
    assert apk_state._cache_dir() == "/var/cache/apk"
    (root / "etc/apk").mkdir(parents=True)
    link = root / "etc/apk/cache"
    # A link that leads nowhere: apk goes on with its own folder.
    link.symlink_to(root / "none")
    assert apk_state._cache_dir() == "/var/cache/apk"
    (root / "none").mkdir()
    assert apk_state._cache_dir() == "/etc/apk/cache"


# --- apk 3's own configuration ------------------------------------------------


@pytest.mark.parametrize(
    "text, changes",
    [
        ("", False),
        ("timeout 120\n# no-network\n", False),
        ("no-network\n", True),
        ("timeout 9\n--no-cache\n", True),
        ("cache-dir=/x\n", True),
        ("repositories-file /x\n", True),
    ],
)
def test_apk_3_configuration(root, text, changes):
    """`no-network` there makes --simulate say that nothing is pending."""
    put(root, "/etc/apk/config", text)
    put(root, "/lib/apk/config", "no-network\n")
    assert apk_state._configuration_changes_read(3) is changes
    assert apk_state._configuration_changes_read(2) is False


def test_apk_3_configuration_absent_or_unreadable(root, monkeypatch):
    assert apk_state._configuration_changes_read(3) is False
    monkeypatch.setattr(dnf_state, "_absent", lambda path: False)
    assert apk_state._configuration_changes_read(3) is True


def test_no_list_is_asked_under_a_configuration_that_changes_it(tmp_path):
    def configured(inputs):
        inputs["files"]["/etc/apk/config"] = {
            "content": "no-network\n",
            "mtime_ns": NOW * 10**9,
        }

    seen = []
    payload = apk_state_replay.collect("apk3_container", tmp_path, seen, configured)
    assert seen == ["apk --version"]
    assert payload["upgrade"] is None and payload["policy"] is None
    assert payload["unreadable_sources"] == 1


# --- An index's head ----------------------------------------------------------


def archive(*members, mode="w:gz"):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode=mode) as tar:
        for name, content, kind in members:
            info = tarfile.TarInfo(name)
            info.size, info.mtime, info.type = len(content), 5, kind
            tar.addfile(info, io.BytesIO(content))
    return raw.getvalue()


FILE = tarfile.REGTYPE


@pytest.mark.parametrize(
    "content, head",
    [
        (archive((".SIGN", b"s", FILE), ("DESCRIPTION", b"v1\n", FILE)), (5, "v1")),
        (archive(("DESCRIPTION", b"", tarfile.DIRTYPE)), (5, "")),
        (archive(("x", b"", FILE)), (None, None)),
        (archive(*[("x", b"", FILE)] * 9, ("DESCRIPTION", b"v", FILE)), (None, None)),
        (archive(("x", b"0" * 70000, FILE), ("DESCRIPTION", b"v", FILE)), (None, None)),
        # apk 3's own format, an empty file, one cut at its first bytes.
        (b"ADBd\xa4]\r|K", (None, None)),
        (b"", (None, None)),
        (archive(("DESCRIPTION", b"v1", FILE))[:20], (None, None)),
    ],
)
def test_the_head_of_an_index(root, content, head):
    put(root, "/i", content)
    assert apk_state._index_head("/i") == head


def test_an_index_that_cannot_be_opened(root):
    assert apk_state._index_head("/none") == (None, None)


# --- Packages -----------------------------------------------------------------


def test_installed(root):
    put(
        root,
        "/lib/apk/db/installed",
        "C:Q1x=\nP:zlib\nV:1.4-r0\nA:x86_64\nS:1\nF:lib\nR:libz.so\na:0:0:755\n"
        "Z:Q1\n\nP:.build-deps\nV:20261226.1\nA:noarch\n\n\nP:last\nV:1-r0\n\n",
    )
    assert apk_state.read_installed() == {
        "zlib": ("1.4-r0", "x86_64"),
        ".build-deps": ("20261226.1", "noarch"),
        "last": ("1-r0", None),
    }


@pytest.mark.parametrize(
    "text",
    [
        "",
        "\n",
        "P:a\n\nP:b\nV:1-r0\n\n",
        "V:1-r0\nA:x\n\n",
        "P:a\nV:\n\n",
        # The empty line between two records is lost.
        "P:a\nV:1-r0\nP:b\nV:1-r0\n\n",
        # Cut before a name, within a name, within a version, before its last
        # line's end.
        "P:a\nV:1-r0\n\nC:Q1x=\n",
        "P:a\nV:1-r0\n\nP:busybox",
        "P:a\nV:1-r0\n\nP:b\nV:1",
        "P:a\nV:1-r0\nA:x\n",
    ],
)
def test_a_damaged_list_is_not_read(root, text):
    """What is left of it would say that the rest was removed."""
    put(root, "/lib/apk/db/installed", text)
    with pytest.raises(AptStateError, match="apk_failed"):
        apk_state.read_installed()


def test_world(root):
    assert apk_state.read_world() is None
    put(
        root,
        "/etc/apk/world",
        "busybox=1.37.0-r20\nzlib@edge=1.4-r0\njq@edge\nmusl>1.2\na~1\n!nano\n"
        "b><Q1x=\nso:libz.so.1\n/bin/sh\n",
    )
    assert apk_state.read_world() == {
        "busybox": (None, "=1.37.0-r20"),
        "zlib": ("edge", "=1.4-r0"),
        "jq": ("edge", None),
        "musl": (None, ">1.2"),
        "a": (None, "~1"),
        "b": (None, "><Q1x="),
        "so:libz.so.1": (None, None),
        "/bin/sh": (None, None),
    }


RELIABLE = "WARNING: This simulation is not reliable as apk-tools upgrade is available."
PREUPGRADE = "WARNING: This simulation might not reliable as a preupgrade is available."


def test_simulation_rows():
    text = (
        "( 1/12) Upgrading musl (1.2.5-r13 -> 1.2.6-r7)\n"
        "( 2/12) Upgrading jq@edge (1.7-r0 -> 1.8-r0)\n"
        "( 3/12) Installing oniguruma (6.9.10-r0)\n"
        "( 4/12) Purging tree (2.2-r0)\n"
        "( 5/12) Replacing xz-libs (5.8.5-r0 -> 5.8.5-r0)\n"
        "( 6/12) Reinstalling a (1-r0)\n"
        "( 7/12) Downgrading b (2-r0 -> 1-r0)\n"
        "( 8/12) Updating pinning zlib@edge (1.4-r0)\n"
        "\n"
        "OK: 24.6 MiB in 31 packages\n"
    )
    rows, leaving = apk_state.parse_simulation(text, f"{RELIABLE}\n{PREUPGRADE}\n")
    assert leaving == {"tree"}
    assert rows == [
        ("musl", "1.2.5-r13", "1.2.6-r7", None),
        ("jq", "1.7-r0", "1.8-r0", "edge"),
        ("oniguruma", None, "6.9.10-r0", None),
    ]


@pytest.mark.parametrize(
    "stdout, stderr",
    [
        ("OK: 7 MiB in 16 packages\n", "WARNING: opening /srv/a: No such file\n"),
        ("OK: 7 MiB in 16 packages\nsomething else\n", ""),
        # Cut before its end, or silent (`quiet` in apk 3's configuration).
        ("(1/2) Purging tree (2.2-r0)\n", ""),
        ("", ""),
    ],
)
def test_a_simulation_half_understood_is_no_list(stdout, stderr):
    assert apk_state.parse_simulation(stdout, stderr) is None


def test_newer():
    packages = {"a-b": ("1-r0", "x"), "c": ("2-r0", "x")}
    head = "Installed:                 Available:\n"
    text = f"{head}a-b-1-r0      < 2-r0 \nc-2-r0  < 3-r0 @edge\n\n"
    assert apk_state.parse_newer(text, packages) == {
        "a-b": ("2-r0", None),
        "c": ("3-r0", "edge"),
    }
    assert apk_state.parse_newer(head, packages) == {}
    assert apk_state.parse_newer("d-1-r0 < 2-r0\n", packages) is None
    assert apk_state.parse_newer("what\n", packages) is None


@pytest.mark.parametrize(
    "text", ["what\n", "  1-r0:\n", "    /srv/a\n", "a policy:\n    /srv/a\n"]
)
def test_a_policy_not_understood(text):
    assert apk_state.parse_policy(text) is None


def test_policy_lists_a_version_twice():
    """apk 2.14, one version in two repositories."""
    text = "a policy:\n  1-r0:\n    /srv/a\n  1-r0:\n    @x /srv/b\n"
    assert [t for t, _k in apk_state.parse_policy(text)["a"]["1-r0"]] == [None, "x"]


class FakeReader:
    def __init__(self, *answers):
        self.answers, self.seen = list(answers), []

    def run(self, argv):
        self.seen.append(argv)
        return self.answers.pop(0)


def test_policy_names():
    text, state = "a policy:\n", apk_state._State()
    warned = "WARNING: opening /srv/a: No such file or directory\n"
    reader = FakeReader((0, text, "\n"), (0, text, ""), (0, text, warned))
    assert apk_state._read_policy(reader, state, []) == {}
    assert apk_state._read_policy(reader, state, ["-x"]) is None
    assert reader.seen == []
    assert apk_state._read_policy(reader, state, ["a"]) == {"a": {}}
    # A name apk said nothing of.
    assert apk_state._read_policy(reader, state, ["a", "b"]) is None
    # A repository it could not read: its packages would be said to have none.
    assert apk_state._read_policy(reader, state, ["a"]) is None
    assert reader.answers == []


def state_of(packages, *repositories):
    state = apk_state._State()
    state.arch, state.packages = "x86_64", packages
    state.repositories = list(repositories)
    return state


def test_a_tagged_repository_counts_only_for_what_is_taken_by_its_tag(root):
    main = apk_state._Repository(None, MAIN)
    edge = apk_state._Repository("edge", MAIN)
    put(root, "/etc/apk/world", "a\nb@edge\n")
    offers = f"  2-r0:\n    {MAIN}\n    @edge {MAIN}\n"
    reader = FakeReader(
        (0, "a-1-r0 < 2-r0\nb-1-r0 < 2-r0\n", ""),
        (
            0,
            "(1/3) Upgrading a (1-r0 -> 2-r0)\n(2/3) Upgrading b@edge (1-r0 -> 2-r0)\n"
            "(3/3) Installing dep@edge (2-r0)\nOK: 1 MiB in 3 packages\n",
            "",
        ),
        (
            0,
            f"a policy:\n{offers}b policy:\n{offers}dep policy:\n  2-r0:\n"
            f"    @edge {MAIN}\nold policy:\n",
            "",
        ),
    )
    packages = {n: ("1-r0", "noarch") for n in ("a", "b", "old")}
    state = state_of(packages, main, edge)
    apk_state._read_pending(reader, state)
    rows = {r["name"]: r for r in state.upgrade["install"]}
    assert rows["a"]["keys"] == [main.key]
    assert rows["b"]["keys"] == sorted([main.key, edge.key])
    # Not installed yet: its architecture is the machine's. World does not name
    # it: it is taken by the tag of what asks for it.
    assert rows["dep"] == {
        "name": "dep",
        "arch": "x86_64",
        "from": None,
        "to": "2-r0",
        "keys": [edge.key],
    }
    assert rows["a"]["arch"] == "noarch"
    held = {r["name"]: r for r in state.policy["rows"]}
    assert sorted(held) == ["a", "b", "old"]
    assert [held[n]["no_repository"] for n in sorted(held)] == [False, False, True]
    assert [held[n]["candidate"] for n in sorted(held)] == ["2-r0", "2-r0", "1-r0"]
    assert reader.seen[-1] == ["apk", "policy", "a", "b", "dep", "old"]


def test_held_back(root):
    """What the upgrade removes is not held back; a tag that world does not name
    is the one `apk version` prints."""
    edge = apk_state._Repository("edge", MAIN)
    put(root, "/etc/apk/world", "other@edge\n")
    reader = FakeReader(
        (0, "dep-1-r0 < 2-r0 @edge\ngone-1-r0 < 2-r0\n", ""),
        (0, "(1/1) Purging gone (1-r0)\nOK: 1 MiB in 1 packages\n", ""),
        (0, f"dep policy:\n  2-r0:\n    @edge {MAIN}\ngone policy:\n", ""),
    )
    state = state_of({n: ("1-r0", "x") for n in ("dep", "gone")}, edge)
    apk_state._read_pending(reader, state)
    held = {r["name"]: r["keys"] for r in state.upgrade["kept_back"]}
    assert held == {"dep": [edge.key]}
    assert state.upgrade["install"] == []


def test_the_message_keeps_under_the_body_s_budget(tmp_path, monkeypatch):
    monkeypatch.setattr(dnf_state, "BODY_BUDGET_BYTES", 4000)
    payload = apk_state_replay.collect(apk_state_replay.BASE, tmp_path)
    whole = apk_state_replay.load_contract()["scenarios"][apk_state_replay.BASE]
    rows = whole["payload"]["policy"]["rows"]
    policy = payload["policy"]
    assert 0 < len(policy["rows"]) < len(rows) and policy["truncated"] is True
    assert policy["rows"] == rows[: len(policy["rows"])]
    cut = {k: v for k, v in policy.items() if k != "hash"}
    assert policy["hash"] == apt_state.section_hash(cut)


def test_without_a_readable_world_no_upgrade(root):
    """A pin that cannot be read would say "it only follows another"."""
    reader = FakeReader(
        (0, "", ""), (0, "OK: 1 MiB in 1 packages\n", ""), (0, "a policy:\n", "")
    )
    state = state_of({"a": ("1-r0", "x")}, apk_state._Repository(None, MAIN))
    apk_state._read_pending(reader, state)
    assert state.upgrade is None
    assert state.policy["rows"][0]["candidate"] is None


def test_caps(root, monkeypatch):
    for name in ("MAX_UPGRADE", "MAX_KEPT_BACK", "MAX_POLICY", "MAX_REPOSITORIES"):
        monkeypatch.setattr(apk_state, name, 1)
    packages = {n: ("1-r0", "x") for n in "abcd"}
    repositories = [apk_state._Repository(None, u) for u in (MAIN, MAIN, COMMUNITY)]
    state = state_of(packages, *repositories)
    install = [("a", "1-r0", "2-r0", None), ("b", "1-r0", "2-r0", None)]
    newer = dict.fromkeys("abcd", ("2-r0", None))
    upgrade = apk_state._upgrade_section(state, install, newer, None, {}, set())
    assert [r["name"] for r in upgrade["install"]] == ["a"]
    assert [r["name"] for r in upgrade["kept_back"]] == ["c"]
    assert upgrade["truncated"] == {"install": True, "kept_back": True}
    policy = apk_state._policy_section(state, install, dict.fromkeys("abcd", {}))
    assert (len(policy["rows"]), policy["truncated"]) == (1, True)
    assert apk_state._sent(repositories) == repositories[:1]


# --- The read -----------------------------------------------------------------


@pytest.mark.parametrize(
    "text, known",
    [
        ("apk-tools 2.14.13, compiled for x86_64.\n", ("2.14.13", 2)),
        ("apk-tools 3.0.12-r0, compiled for x86_64.\n", ("3.0.12-r0", 3)),
        ("apk-tools 2.12.7, compiled for x86_64.\n", None),
        ("apk-tools 4.0.0, compiled for x86_64.\n", None),
    ],
)
def test_the_version(text, known):
    assert apk_state.read_version(FakeReader((0, text, ""))) == known


@pytest.mark.parametrize("code, text", [(1, "apk-tools 3.0.1, x"), (0, "apk\n")])
def test_a_version_not_understood(code, text):
    with pytest.raises(AptStateError, match="parse_failed"):
        apk_state.read_version(FakeReader((code, text, "")))


def test_the_architecture(root):
    assert apk_state._read_arch() is None
    put(root, "/etc/apk/arch", "\n")
    assert apk_state._read_arch() is None
    put(root, "/etc/apk/arch", "aarch64\nx86_64\n")
    assert apk_state._read_arch() == "aarch64"


def reads(monkeypatch, *outcomes):
    left = list(outcomes)

    def once(reader, version):
        outcome = left.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    monkeypatch.setattr(apk_state, "_read_once", once)
    return left


@pytest.mark.parametrize(
    "outcomes, reason",
    [
        ([("s", False)], None),
        ([("moved", True), ("s", False)], None),
        ([AptStateError("apk_failed"), ("s", False)], None),
        ([AptStateError("busy"), ("s", False)], None),
        ([AptStateError("busy"), AptStateError("busy")], "busy"),
        ([("moved", True), ("moved", True)], "busy"),
        ([AptStateError("apk_failed"), AptStateError("apk_failed")], "apk_failed"),
        ([AptStateError("timeout")], "timeout"),
    ],
)
def test_one_moment(monkeypatch, outcomes, reason):
    left = reads(monkeypatch, *outcomes)
    if reason is None:
        assert apk_state._consistent_read(None, None) == "s"
    else:
        with pytest.raises(AptStateError, match=reason):
            apk_state._consistent_read(None, None)
    assert left == []


def test_what_moves_a_read(root):
    put(root, "/i", "x")
    before = apk_state._snapshot(["/i", None])
    assert apk_state._snapshot(["/i", None]) == before
    put(root, "/i", "x", NOW + 1)
    assert apk_state._snapshot(["/i", None]) != before
    assert apk_state._regular("/etc") is None


EDITED = [
    "/etc/apk/cache",
    "/etc/apk/repositories",
    "/etc/apk/repositories.d/own.list",
    "/etc/apk/config",
    "/etc/apk/world",
]


@pytest.mark.parametrize(
    "moment, path",
    [
        *[("read_repositories", path) for path in EDITED],
        *[("read_installed", path) for path in EDITED],
        ("read_installed", apk_state_replay.COMMUNITY),
        # After the last command.
        ("_read_reboot", "/etc/apk/world"),
        ("_read_reboot", apk_state_replay.COMMUNITY),
    ],
)
def test_a_file_edited_during_the_read(tmp_path, monkeypatch, moment, path):
    """From before the first file is read; in place, its folder says nothing."""
    listed = tmp_path / "etc/apk/repositories.d/own.list"
    real, times = getattr(apk_state, moment), [NOW]

    def edited(*args):
        found = real(*args)
        times.append(times[-1] + 1)
        put(tmp_path, path, "# edited\n" * len(times), times[-1])
        return found

    def with_a_list(inputs):
        spec = {"content": "# mine\n", "mtime_ns": NOW * 10**9}
        inputs["files"]["/etc/apk/repositories.d/own.list"] = spec

    monkeypatch.setattr(apk_state, moment, edited)
    message = apk_state_replay.collect(
        apk_state_replay.BASE, tmp_path, change=with_a_list
    )
    assert listed.exists() and len(times) == 3
    assert message == {"status": "error", "reason": "busy", "manager": "apk"}


def test_an_index_gone_before_a_command(tmp_path, monkeypatch):
    """apk 3 would fetch it: nothing is asked."""
    real, seen = apk_state.read_installed, []

    def cleaned():
        (tmp_path / apk_state_replay.COMMUNITY.lstrip("/")).unlink(missing_ok=True)
        return real()

    monkeypatch.setattr(apk_state, "read_installed", cleaned)
    payload = apk_state_replay.collect(apk_state_replay.BASE, tmp_path, seen)
    assert seen == ["apk --version"]
    assert payload["status"] == "ok"
    assert payload["upgrade"] is None and payload["policy"] is None


def test_a_repository_file_that_cannot_be_opened(tmp_path, monkeypatch):
    """It may name the repository of any package: none is said without one."""
    real, seen = apt_state._read_file, []

    def read_file(path, limit):
        return None if path.endswith("/etc/apk/repositories") else real(path, limit)

    monkeypatch.setattr(apt_state, "_read_file", read_file)
    payload = apk_state_replay.collect(apk_state_replay.BASE, tmp_path, seen)
    assert seen == ["apk --version"]
    assert payload["status"] == "ok" and payload["unreadable_sources"] == 1
    assert payload["upgrade"] is None and payload["policy"] is None


def test_a_warning_of_apk_version_makes_no_upgrade(root):
    """A repository it could not read: a package held back would be missing."""
    warned = "WARNING: opening /srv/a: temporary error\n"
    reader = FakeReader(
        (0, "", warned), (0, "OK: 1 MiB in 1 packages\n", ""), (0, "a policy:\n", "")
    )
    put(root, "/etc/apk/world", "a\n")
    state = state_of({"a": ("1-r0", "x")}, apk_state._Repository(None, MAIN))
    apk_state._read_pending(reader, state)
    assert state.upgrade is None
    assert state.policy["rows"][0]["candidate"] is None


def test_a_repository_added_before_a_command(tmp_path, monkeypatch):
    """Its index is not there, apk 3 would fetch it: nothing is asked."""
    real, seen = apk_state.read_installed, []

    def added():
        put(tmp_path, "/etc/apk/repositories.d/new.list", f"{COMMUNITY}\n")
        return real()

    monkeypatch.setattr(apk_state, "read_installed", added)
    payload = apk_state_replay.collect(apk_state_replay.BASE, tmp_path, seen)
    assert seen == ["apk --version"]
    assert payload["upgrade"] is None and payload["policy"] is None


@pytest.mark.parametrize(
    "path", ["/etc/apk/repositories", "/etc/apk/config", "/etc/apk/world"]
)
def test_a_configuration_over_the_limit_ends_the_read(tmp_path, monkeypatch, path):
    """apk goes by the lines past the cut."""

    def long(inputs):
        spec = {"content": "#" * 300, "mtime_ns": NOW * 10**9}
        inputs["files"][path] = spec

    seen = []
    monkeypatch.setattr(apk_state, "CONFIG_MAX_BYTES", 299)
    message = apk_state_replay.collect(
        apk_state_replay.BASE, tmp_path, seen, change=long
    )
    assert message == {"status": "error", "reason": "parse_failed", "manager": "apk"}
    assert seen == ["apk --version"]


def test_the_kernel_is_the_read_s_own(tmp_path, monkeypatch):
    """The checks last up to ten minutes: a kernel installed meanwhile is the
    next read's."""
    seen = []
    monkeypatch.setattr(
        apk_state,
        "_read_reboot",
        lambda packages: seen.append("kernel") or (None, None),
    )
    real = apk_state.RepositoryChecks.run

    def run(self, *args):
        seen.append("checks")
        return real(self, *args)

    monkeypatch.setattr(apk_state.RepositoryChecks, "run", run)
    apk_state_replay.collect(apk_state_replay.BASE, tmp_path)
    assert seen == ["kernel", "checks"]


# --- Reboot -------------------------------------------------------------------


@pytest.fixture
def kernel(root, monkeypatch):
    monkeypatch.setattr(apt_state, "_container", lambda: None)
    monkeypatch.setattr(apt_state, "_running_release", lambda: "6.12.1-0-virt")
    put(root, "/usr/share/kernel/virt/kernel.release", "7.3.11-0-virt\n")
    return root


def reboot(*packages):
    identities = {}
    state = apk_state._State()
    state.reboot = apk_state._read_reboot({p: ("7.3.11-r0", "x") for p in packages})
    return apk_state._reboot(state, NOW + 60, identities), identities


def test_the_kernel(kernel):
    (kernel / "lib/modules/7.3.11-0-virt").mkdir(parents=True)
    os.utime(kernel / "lib/modules/7.3.11-0-virt", (NOW, NOW))
    assert reboot("linux-virt") == (
        {
            "kernel": {
                "running": "6.12.1-0-virt",
                "flavor": "virt",
                "installed": "7.3.11-0-virt",
                "package": "linux-virt",
                "version": "7.3.11-r0",
                "installed_age_s": 60,
            }
        },
        {"kernel": NOW},
    )


def test_the_kernel_without_its_modules(kernel):
    found, identities = reboot("linux-virt")
    assert found["kernel"]["installed"] == "7.3.11-0-virt"
    assert found["kernel"]["installed_age_s"] is None and identities == {}


def test_another_flavor_installed(kernel, monkeypatch):
    monkeypatch.setattr(apt_state, "_running_release", lambda: "6.12.1-0-lts")
    assert reboot("linux-virt")[0]["kernel"] == {
        "running": "6.12.1-0-lts",
        "flavor": "lts",
        "installed": None,
        "package": None,
        "version": None,
        "installed_age_s": None,
    }


def test_no_kernel_to_speak_of(kernel, monkeypatch):
    # A folder without its package.
    assert reboot("zlib") == ({"kernel": None}, {})
    monkeypatch.setattr(apt_state, "_container", lambda: "docker")
    assert reboot("linux-virt") == ({"kernel": None}, {})


def test_a_kernel_that_cannot_be_read(kernel, monkeypatch):
    put(kernel, "/usr/share/kernel/virt/kernel.release", "\n")
    assert reboot("linux-virt")[0] is None
    monkeypatch.setattr(apk_state, "KERNELS", "/none")
    assert reboot("linux-virt")[0] == {"kernel": None}
    monkeypatch.setattr(dnf_state, "_absent", lambda path: False)
    assert reboot("linux-virt")[0] is None


# --- The repository checks ----------------------------------------------------

URL = index(MAIN)
DATE = "Thu, 24 Dec 2026 10:00:00 GMT"


@pytest.fixture
def clock(monkeypatch):
    moment = [1000.0]
    monkeypatch.setattr(apt_state.time, "monotonic", lambda: moment[0])
    monkeypatch.setattr(apt_state, "_ca_bundle", lambda settings: "/ca")
    return moment


def answers(monkeypatch, *steps):
    left, asked = list(steps), []

    def fetch(url, headers, proxy, timeout, verify, key=None, method="GET"):
        asked.append((method, url, proxy, timeout, verify, key))
        step = left.pop(0)
        if callable(step):
            step = step()
        if isinstance(step, Exception):
            raise step
        status, answered = step
        return status, answered, b"", True

    monkeypatch.setattr(apt_state, "_bounded_fetch", fetch)
    return asked


def check(deadline=5000.0):
    return apk_state.check_repository(URL, "then", NOW, deadline, "k")


def result(outcome, status=None, remote=None, reason=None):
    return {
        "outcome": outcome,
        "status": status,
        "remote_date": remote,
        "compared_date": "then",
        "reason": reason,
    }


def test_a_check_is_one_head(clock, monkeypatch):
    asked = answers(monkeypatch, (200, {"last-modified": DATE}))
    assert check() == result("answered", 200, "2026-12-24T10:00:00Z")
    assert asked == [("HEAD", URL, None, 10.0, "/ca", "k")]


@pytest.mark.parametrize(
    "step, found",
    [
        ((404, {}), result("http_error", 404)),
        ((200, {}), result("rejected", 200, reason="no_date")),
        ((200, {"last-modified": "x"}), result("rejected", 200, reason="no_date")),
        (
            (200, {"last-modified": "Sat, 01 Jan 2050 00:00:00 GMT"}),
            result("rejected", 200, reason="future_date"),
        ),
        (apt_state.FetchStalled(), result("skipped", reason="stalled")),
        (apt_state.CheckFailure("dns"), result("error", reason="dns")),
        (apt_state.CheckFailure("timeout"), result("error", reason="timeout")),
        # A redirect without an address is an answer like another.
        ((302, {}), result("http_error", 302)),
    ],
)
def test_what_a_check_gives(clock, monkeypatch, step, found):
    answers(monkeypatch, step)
    assert check() == found


@pytest.mark.parametrize(
    "location",
    [
        "http://dl.example.org/x",
        "https://other.example.org/x",
        "https://u@dl.example.org/x",
        "https://u:p@dl.example.org/x",
        "https://dl.example.org/x?token=t",
    ],
)
def test_a_redirect_elsewhere_is_not_followed(clock, monkeypatch, location):
    asked = answers(monkeypatch, (301, {"location": location}))
    assert check() == result("error", 301, reason="redirect")
    assert len(asked) == 1


def test_a_redirect_on_the_same_host(clock, monkeypatch):
    asked = answers(
        monkeypatch, (302, {"location": "/y#f"}), (200, {"last-modified": DATE})
    )
    assert check()["outcome"] == "answered"
    assert asked[1][1] == "https://dl.example.org/y"


def test_redirects_without_end(clock, monkeypatch):
    asked = answers(monkeypatch, *[(302, {"location": "/y"})] * 9)
    assert check() == result("error", 302, reason="redirect")
    assert len(asked) == apt_state.MAX_REDIRECTS + 1


def test_the_end_of_the_run_is_not_the_mirror_s(clock, monkeypatch):
    answers(monkeypatch, apt_state.CheckFailure("timeout"))
    assert check(1003.0) == result("skipped", reason="budget")

    def slow():
        clock[0] += 20
        return 302, {"location": "/y"}

    answers(monkeypatch, slow)
    assert check() == result("error", reason="timeout")


def target(key="k", url=URL):
    return {"key": key, "url": url, "compared": "then"}


def test_a_run(clock, monkeypatch):
    monkeypatch.setattr(apt_state, "_new_run_id", lambda: "run")
    answers(monkeypatch, (404, {}), (404, {}))
    checks = apk_state.RepositoryChecks()
    targets = [target(), target("local", None)]
    assert checks.due(targets)
    checks.run(targets)
    assert checks.results == {
        "k": result("http_error", 404),
        "local": result("skipped", reason="not_checkable"),
    }
    assert (checks.run_id, checks.due(targets)) == ("run", False)
    assert checks.due([target("new")])
    checks.run([target()], budget=0)
    assert checks.results == {"k": result("skipped", reason="budget")}


def test_a_check_that_breaks_ends_itself_alone(clock, monkeypatch):
    answers(monkeypatch, RuntimeError("x"))
    checks = apk_state.RepositoryChecks()
    checks.run([target()])
    assert checks.results == {"k": result("error", reason="protocol")}


def test_an_index_in_apk_3_s_format_is_not_asked():
    v3 = apk_state._Repository(None, MAIN, f"{MAIN}/x86_64/Packages.adb")
    main = apk_state._Repository(None, COMMUNITY)
    state = state_of({}, v3, main)
    state.indexes = [(None, None, None), (None, 5, "v")]
    targets = apk_state._check_targets(state)
    assert [t["url"] for t in targets] == [None, index(COMMUNITY)]
    assert [t["compared"] for t in targets] == [None, "1970-01-01T00:00:05Z"]
    state.arch = None
    assert [t["url"] for t in apk_state._check_targets(state)] == [None, None]


# --- The payload --------------------------------------------------------------


@pytest.mark.parametrize(
    "text, sent",
    [
        ("v3.22.8-176-gc975fdd547f", "v3.22.8-176-gc975fdd547f"),
        ("v3.26.0_alpha20261225-204-gbd7d485db86",) * 2,
        ("Example's packages v3.22.8", None),
        ("", None),
        (None, None),
    ],
)
def test_a_description_is_alpine_s_or_not_sent(text, sent):
    assert apk_state._description(text) == sent


def test_checks_turned_off(tmp_path, monkeypatch):
    monkeypatch.setenv("APT_REPOSITORY_CHECKS", "off")
    seen = []
    with apk_state_replay.replayed("apk3_container", tmp_path, seen):
        payload = apk_state.collect(apk_state.RepositoryChecks())
    assert payload["checks"] == {"enabled": False, "run_id": None, "age_s": None}
    assert [r["check"] for r in payload["repositories"]] == [None, None]


def test_an_os_release_that_cannot_be_read_any_more(tmp_path):
    payload = apk_state_replay.collect(
        "apk3_container",
        tmp_path,
        change=lambda inputs: inputs["files"].pop("/etc/os-release"),
    )
    assert payload["status"] == "ok" and payload["os"] is None


def test_the_hash_moves_with_a_time_and_not_with_an_age(tmp_path):
    def payload(name, change=None):
        folder = tmp_path / name
        folder.mkdir()
        return apk_state_replay.collect("apk3_container", folder, change=change)

    def later(inputs):
        inputs["now"] += 100

    def asked_again(inputs):
        inputs["files"][apk_state_replay.COMMUNITY]["mtime_ns"] += 10**9

    first = payload("first")
    grown = payload("grown", later)
    assert grown["repositories"] != first["repositories"]
    assert grown["hash"] == first["hash"]
    assert payload("again", asked_again)["hash"] != first["hash"]


# --- The dispatcher -----------------------------------------------------------

ALPINE = {"ID": "alpine", "VERSION_ID": "3.25.1"}
DEBIAN = {"ID": "debian"}
KEYS = {"apt": True, "dnf": True, "yum": True}
APK = {**KEYS, "apk": True}
NONE = ("unavailable", {"manager": "apk"})
UNREAD = ("error", {"manager": "apk"})


@pytest.fixture
def host(monkeypatch):
    state = {"osr": ALPINE, "apk": True, "apt": False}
    monkeypatch.setattr(dnf_state, "read_os_release", lambda: state["osr"])
    monkeypatch.setattr(apt_state, "apt_available", lambda: state["apt"])
    monkeypatch.setattr(dnf_state, "_which", lambda name: None)
    monkeypatch.setattr(
        apk_state.shutil,
        "which",
        lambda name, path=None: "/sbin/apk" if state["apk"] else None,
    )
    return state


@pytest.mark.parametrize(
    "osr, apk, apt, config, choice",
    [
        (ALPINE, True, False, APK, ("apk", None)),
        (ALPINE, True, False, {"apk": True}, ("apk", None)),
        # Alpine by its name, whatever is installed beside.
        (ALPINE, True, True, APK, ("apk", None)),
        (ALPINE, False, False, APK, NONE),
        # Without the key, what the agent answered before the reader.
        (ALPINE, True, False, KEYS, ("unavailable", None)),
        (ALPINE, True, False, {"yum": True}, None),
        # Another system: the key changes nothing, apk on its PATH or not.
        (DEBIAN, True, True, APK, ("apt", None)),
        (DEBIAN, True, False, APK, ("unavailable", None)),
        (DEBIAN, True, False, {"apk": True}, None),
        ({"ID": "wolfi", "ID_LIKE": "alpine"}, True, False, APK)
        + (("unavailable", None),),
        ({}, True, False, APK, ("unavailable", None)),
        # A system that cannot be named, apk there: never an unavailable.
        (None, True, False, APK, UNREAD),
        (None, False, True, APK, ("apt", None)),
    ],
)
def test_choose(host, osr, apk, apt, config, choice):
    host.update(osr=osr, apk=apk, apt=apt)
    assert package_state.choose(config) == choice


def test_requested():
    assert package_state.requested({"apk": True})
    assert not apk_state.apk_requested({"apk": False})
    assert not apk_state.apk_requested(None)


def worker(sent):
    return package_state.PackageStateWorker(lambda message: sent.append(message) or {})


def test_the_four_messages(host, monkeypatch):
    full = {"hash": "h", "status": "ok", "manager": "apk", "upgrade": None}
    payloads = [dict(full), dict(full), {"status": "unavailable", "manager": "apk"}]
    calls = []

    def collect(checks, version):
        calls.append((checks, version))
        return payloads.pop(0)

    monkeypatch.setattr(apk_state, "collect", collect)
    sent = []
    w = worker(sent)
    w.update(APK, False)
    assert w.message(APK, False) == full
    stored = {**APK, "apt_state_hash": "h"}
    assert w.message(stored, False) == {
        "hash": "h",
        "unchanged": True,
        "manager": "apk",
    }
    # One schedule of checks for every read.
    assert calls[0][0] is calls[1][0]
    # An apk of another generation: once a day.
    payloads.append({"status": "unavailable", "manager": "apk"})
    w.cycle(APK, False)
    w.cycle(APK, False)
    assert sent == [{"status": "unavailable", "manager": "apk"}]
    host["osr"] = None
    error = {"status": "error", "reason": "command_failed", "manager": "apk"}
    assert w.message(APK, False) == error


def test_no_apk_is_said_once_a_day_and_not_once_the_key_is_gone(host):
    host["apk"] = False
    sent = []
    w = worker(sent)
    w.update(APK, False)
    w.cycle(APK, False)
    w.cycle(APK, False)
    assert sent == [{"status": "unavailable", "manager": "apk"}]
    # The key alone is enough.
    alone = worker([])
    alone.update({"apk": True}, False)
    assert alone.message({"apk": True}, False) == sent[0]
    late = worker([])
    late.update(KEYS, False)
    assert late.message(APK, False) is None


@pytest.mark.parametrize("osr, woken", [(ALPINE, True), (DEBIAN, False)])
def test_the_key_wakes_the_host_it_reads(host, osr, woken):
    host["osr"] = osr
    w = worker([])
    w.update(KEYS, False)
    w._wake.clear()
    w.update(APK, False)
    assert w._wake.is_set() is woken
    w._wake.clear()
    w.update(APK, False)
    assert not w._wake.is_set()


def test_an_alpine_without_apk_is_woken_too(host):
    host["apk"] = False
    w = worker([])
    w.update(KEYS, False)
    w._wake.clear()
    w.update(APK, False)
    assert w._wake.is_set()


def test_the_dry_run(host, tmp_path):
    with apk_state_replay.replayed("apk3_container", tmp_path):
        payload = package_state.dry_run_payload(False, APK)
    assert (payload["status"], payload["manager"]) == ("ok", "apk")
    host["apk"] = False
    assert package_state.dry_run_payload(False, APK) == {
        "status": "unavailable",
        "manager": "apk",
    }
