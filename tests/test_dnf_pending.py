"""Unit tests for dnf_state's step 2 (DNF.5): `upgrade` and `policy`.

The end-to-end payloads are pinned by tests/test_rpm_pending_contract.py,
which replays recorded dnf output through the reader; these tests cover each
rule and failure path on its own.
"""

import json
import sys
import threading

import pytest

from fivenines_agent import apt_state, dnf_state

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="dnf_state reads Red Hat-family hosts"
)


@pytest.fixture
def root(tmp_path, monkeypatch):
    monkeypatch.setattr(apt_state, "_ROOT", str(tmp_path))
    return tmp_path


class Reader:
    """A _Reader answering by argv: a (rc, stdout, stderr) tuple or an
    exception; anything else fails (command_failed)."""

    def __init__(self, answers):
        self.answers = answers
        self.calls = []

    def run(self, argv, pending=False):
        key = " ".join(argv)
        self.calls.append((key, pending))
        answer = self.answers.get(key, dnf_state.DnfStateError("command_failed"))
        if isinstance(answer, Exception):
            raise answer
        return answer


def argvs(version, cache_dir="/var/cache/dnf"):
    return {
        k: " ".join(v) for k, v in dnf_state._step2_argvs(version, cache_dir).items()
    }


def repo(repo_id="r", source="https://h.example/r/", loaded=True):
    r = dnf_state._Repo(repo_id, "R")
    r.baseurls = [source]
    r.loaded = loaded
    r.has_metadata = loaded
    return r


def key(repo_id="r", source="https://h.example/r/"):
    return dnf_state.repository_key(repo_id, source)


def state(packages, repos=None, main=None, repo_options=None):
    s = dnf_state._State()
    s.repos = [repo()] if repos is None else repos
    options = repo_options or {r.id: {} for r in s.repos}
    s.config = dnf_state._Config(main or {}, options, {}, True)
    s.packages = packages
    # The version lock on disk, as the consistent read captures it.
    s.locked = dnf_state._versionlock(4)
    return s


PACKAGES = [
    ("a", "x86_64", "1.0-1", 100),
    ("a", "x86_64", "1.1-1", 200),
    ("b", "noarch", "2:3.0-1", 50),
    ("c", "x86_64", "1.0-1", 10),
    ("extra", "noarch", "1.0-1", 10),
    ("held", "noarch", "1.0-1", 10),
    ("gpg-pubkey", "(none)", "abc-def", 1),
]

CHECK_UPDATE = "\n" "a.x86_64      1.2-1      r\n" "b.noarch      2:3.1-1    r\n"
UPDATEINFO = (
    "RLSA-1  Important/Sec. a-1.2-1.x86_64\n"
    "RLBA-1  bugfix         a-1.2-1.x86_64\n"
    "RLEA-1  enhancement    b-2:3.1-1.noarch\n"
)
EXTRAS = "Extra Packages\nextra.noarch  1.0-1  @System\nheld.noarch  1.0-1  @System\n"
LIFTED = CHECK_UPDATE + "held.noarch   2.0-1      r\n"
UPDATEINFO_LIFTED = UPDATEINFO + "RLSA-2  Low/Sec.  held-2.0-1.noarch\n"


def dnf4_answers(**changes):
    a = argvs(4)
    answers = {
        a["upgrade"]: (100, CHECK_UPDATE, ""),
        a["advisories"]: (0, UPDATEINFO, ""),
        a["extras"]: (0, EXTRAS, ""),
        a["upgrade_lifted"]: (100, LIFTED, ""),
        a["advisories_lifted"]: (0, UPDATEINFO_LIFTED, ""),
    }
    for name, answer in changes.items():
        answers[a[name]] = answer
    return answers


def locked(root, names=("held",)):
    """dnf 4's version lock naming names."""
    conf = root / "etc/dnf/plugins"
    conf.mkdir(parents=True, exist_ok=True)
    (conf / "versionlock.conf").write_text("[main]\nenabled=1\n")
    (conf / "versionlock.list").write_text("".join(f"{n}-0:1.0-1.*\n" for n in names))


# --- gate ---------------------------------------------------------------------


def test_pending_requested():
    assert dnf_state.pending_requested({"dnf_pending": True})
    assert not dnf_state.pending_requested({"dnf_pending": False})
    assert not dnf_state.pending_requested({"dnf": True})
    assert not dnf_state.pending_requested(None)


# --- parsers ------------------------------------------------------------------


def test_parse_check_update():
    rows, obsoleting = dnf_state.parse_check_update(CHECK_UPDATE)
    assert rows == [("a", "x86_64", "1.2-1", "r"), ("b", "noarch", "2:3.1-1", "r")]
    assert obsoleting == frozenset()
    assert dnf_state.parse_check_update("") == ([], frozenset())


def test_check_update_turns_the_running_kernel_check_off():
    """p1 red-team#1/2#1: dnf 4's check-update prints two Security lines after
    its rows when an installed security kernel is newer than the running
    one. The argv turns that check off; the parser stays strict."""
    a = dnf_state._step2_argvs(4, "/x")
    for read in ("upgrade", "upgrade_lifted"):
        argv = a[read]
        assert argv.index(dnf_state.NO_KERNEL_CHECK) < argv.index("check-update")
    for read in ("advisories", "extras", "advisories_lifted"):
        assert dnf_state.NO_KERNEL_CHECK not in a[read]
    rows = (
        "\nkernel.x86_64       5.14.0-2.el9       baseos\n"
        "a.x86_64            1.1-1              r\n"
    )
    kernel = (
        "Security: kernel-core-5.14.0-2.el9.x86_64 is an installed security update\n"
        "Security: kernel-core-5.14.0-1.el9.x86_64 is the currently running version\n"
    )
    assert dnf_state.parse_check_update(rows + kernel) is None
    assert dnf_state.parse_check_update(rows) == (
        [
            ("kernel", "x86_64", "5.14.0-2.el9", "baseos"),
            ("a", "x86_64", "1.1-1", "r"),
        ],
        frozenset(),
    )


def test_parse_check_update_joins_a_wrapped_row():
    text = "\nsome-very-long-name.noarch\n    1.0-1    repo\nx.noarch 1 r\n"
    rows, _ = dnf_state.parse_check_update(text)
    assert rows == [
        ("some-very-long-name", "noarch", "1.0-1", "repo"),
        ("x", "noarch", "1", "r"),
    ]


def test_parse_check_update_obsoleting_block():
    text = (
        "a.noarch 2-1 r\n"
        "Obsoleting Packages\n"
        "new.noarch    1.0-1   r\n"
        "    old.noarch    1.0-1   @System\n"
    )
    assert dnf_state.parse_check_update(text) == (
        [("a", "noarch", "2-1", "r")],
        frozenset({"new.noarch 1.0-1 r", "old.noarch 1.0-1 @System"}),
    )
    assert dnf_state.parse_check_update("Obsoleting Packages\n\n") == ([], frozenset())


@pytest.mark.parametrize(
    "text",
    [
        "a.noarch 1 r extra\n",
        "a.noarch 1\n",
        "a.noarch\n\n1 r\n",
        "noarch 1 r\n",
        ".noarch 1 r\n",
        "a. 1 r\n",
    ],
)
def test_parse_check_update_refuses_what_it_does_not_know(text):
    assert dnf_state.parse_check_update(text) is None


def test_parse_extras_dnf4():
    assert dnf_state.parse_extras_dnf4(EXTRAS) == {
        ("extra", "noarch"): {"1.0-1"},
        ("held", "noarch"): {"1.0-1"},
    }
    assert dnf_state.parse_extras_dnf4("") == {}
    assert dnf_state.parse_extras_dnf4("Extra Packages\n") == {}
    two = "Extra Packages\nk.x 1 @System\nk.x 2 @System\n"
    assert dnf_state.parse_extras_dnf4(two) == {("k", "x"): {"1", "2"}}


@pytest.mark.parametrize(
    "text",
    [
        "k.x 1 @System\n",
        "Extra Packages\nk.x 1\n",
        "Extra Packages\nx 1 @System\n",
    ],
)
def test_parse_extras_dnf4_refuses(text):
    assert dnf_state.parse_extras_dnf4(text) is None


def test_dnf5_json_reads():
    upgrades = (
        '{"upgrades":[{"name":"a","arch":"x86_64","evr":"1.2-1","repository":"r"},'
        '{"name":"b","arch":"noarch","evr":"2:3-1"}]}'
    )
    assert dnf_state.parse_check_upgrade(upgrades) == [
        ("a", "x86_64", "1.2-1", "r"),
        ("b", "noarch", "2:3-1", ""),
    ]
    assert dnf_state.parse_check_upgrade("{}") == []
    extras = '{"extra_packages":[{"name":"e","arch":"noarch","evr":"1-1","repository":"<unknown>"}]}'
    assert dnf_state.parse_extras_dnf5(extras) == {("e", "noarch"): {"1-1"}}
    assert dnf_state.parse_extras_dnf5("{}") == {}
    assert dnf_state.parse_obsoletes_dnf5(
        '{"obsoleting_packages":[{"name":"n","arch":"noarch","evr":"1-1"},{"name":"m","arch":1}]}'
    ) == frozenset({("n", "noarch", "1-1"), ("m", None, None)})
    assert dnf_state.parse_obsoletes_dnf5("{}") == frozenset()


@pytest.mark.parametrize(
    "text",
    [
        "not json",
        "[]",
        '{"upgrades": {}}',
        '{"upgrades": ["a"]}',
        '{"upgrades": [{"name": "a", "arch": "x"}]}',
        '{"upgrades": [{"name": "", "arch": "x", "evr": "1"}]}',
    ],
)
def test_dnf5_json_reads_refuse(text):
    assert dnf_state.parse_check_upgrade(text) is None
    key_text = text.replace("upgrades", "extra_packages")
    assert dnf_state.parse_extras_dnf5(key_text) is None


def test_parse_obsoletes_dnf5_refuses():
    assert dnf_state.parse_obsoletes_dnf5("x") is None
    assert dnf_state.parse_obsoletes_dnf5('{"obsoleting_packages": 1}') is None
    assert dnf_state.parse_obsoletes_dnf5('{"obsoleting_packages": [1]}') is None


@pytest.mark.parametrize("text", ['{"packages": [{}]}', '{"upgrades": null}', "null"])
def test_dnf5_json_reads_refuse_another_schema(text):
    """p2 outside-voice#5: only exactly `{}` reads as none; an object without
    the key is another schema, never an empty answer."""
    assert dnf_state.parse_check_upgrade(text) is None
    assert dnf_state.parse_extras_dnf5(text) is None
    assert dnf_state.parse_obsoletes_dnf5(text) is None


def test_split_nevra():
    assert dnf_state._split_nevra("a-b-1.0-1.el9.x86_64") == ("a-b", "x86_64")
    assert dnf_state._split_nevra("a-2:1.0-1.noarch") == ("a", "noarch")
    assert dnf_state._split_nevra("a-1.0-1") is None
    assert dnf_state._split_nevra("nodot") is None
    assert dnf_state._split_nevra("a-1.noarch") is None
    assert dnf_state._split_nevra("-1-1.noarch") is None


@pytest.mark.parametrize(
    "value,severity",
    [
        ("", None),
        ("None", None),
        ("none", None),
        ("Unknown", None),
        (None, None),
        ("Important", "Important"),
        (" Low ", "Low"),
        ("x" * 100, "x" * dnf_state.NAME_MAX),
    ],
)
def test_severity(value, severity):
    assert dnf_state._severity(value) == severity


def test_advisory_type():
    assert dnf_state._advisory_type("Security") == "security"
    assert dnf_state._advisory_type("newpackage") == "newpackage"
    assert dnf_state._advisory_type("unspecified") == "unspecified"
    assert dnf_state._advisory_type(3) is None


def test_parse_updateinfo():
    text = (
        "\n"
        "A-1  Important/Sec. a-1.0-1.x86_64\n"
        "A-2  Unknown/Sec.   a-1.0-1.x86_64\n"
        "A-3  bugfix         a-1.0-1.x86_64\n"
        "A-4  enhancement    a-1.0-1.x86_64\n"
        "A-5  newpackage     a-1.0-1.x86_64\n"
        "A-6  other          a-1.0-1.x86_64\n"
    )
    rows = dnf_state.parse_updateinfo(text)
    package = ("a", "x86_64")
    assert rows == [
        (package, {"id": "A-1", "type": "security", "severity": "Important"}),
        (package, {"id": "A-2", "type": "security", "severity": None}),
        (package, {"id": "A-3", "type": "bugfix", "severity": None}),
        (package, {"id": "A-4", "type": "enhancement", "severity": None}),
        (package, {"id": "A-5", "type": "newpackage", "severity": None}),
        (package, {"id": "A-6", "type": "other", "severity": None}),
    ]
    assert dnf_state.parse_updateinfo("A-1 bugfix\n") is None
    assert dnf_state.parse_updateinfo("A-1 bugfix nonevra\n") is None


def test_parse_advisories_dnf5():
    text = (
        '[{"name":"F-1","type":"security","severity":"Important","nevra":"a-1-1.x86_64"},'
        '{"name":"F-2","type":"unspecified","severity":"None","nevra":"a-1-1.x86_64"},'
        '{"name":"F-3","type":"bugfix","severity":"","nevra":"a-1-1.x86_64"}]'
    )
    package = ("a", "x86_64")
    assert dnf_state.parse_advisories_dnf5(text) == [
        (package, {"id": "F-1", "type": "security", "severity": "Important"}),
        (package, {"id": "F-2", "type": "unspecified", "severity": None}),
        (package, {"id": "F-3", "type": "bugfix", "severity": None}),
    ]
    assert dnf_state.parse_advisories_dnf5("[]") == []


@pytest.mark.parametrize(
    "text",
    [
        "x",
        "{}",
        "[1]",
        '[{"nevra": "a-1-1.x"}]',
        '[{"name": "", "nevra": "a-1-1.x"}]',
        '[{"name": "F", "nevra": 3}]',
        '[{"name": "F", "nevra": "bad"}]',
    ],
)
def test_parse_advisories_dnf5_refuses(text):
    assert dnf_state.parse_advisories_dnf5(text) is None


def test_by_package_orders_and_dedups():
    package = ("a", "x")

    def adv(ident, severity):
        return (package, {"id": ident, "type": "security", "severity": severity})

    table = dnf_state._by_package(
        [
            adv("B", "Low"),
            adv("A", "low"),
            adv("C", "Medium"),
            adv("D", "critical"),
            adv("B", "Important"),
            adv("B", "Low"),
            adv("E", None),
        ]
    )
    assert [(a["id"], a["severity"]) for a in table[package]] == [
        ("D", "critical"),
        ("B", "Important"),
        ("C", "Medium"),
        ("A", "low"),
        ("E", None),
    ]


def test_severity_rank():
    assert dnf_state._severity_rank("MODERATE") == dnf_state._severity_rank("Medium")
    assert dnf_state._severity_rank(None) == 0
    assert dnf_state._severity_rank("weird") == 0


# --- withheld_by (E34) --------------------------------------------------------


def test_spec_forms():
    assert dnf_state._spec_forms("a", "noarch", "2:1.0-1") == {
        "a",
        "a.noarch",
        "a-1.0",
        "a-2:1.0",
        "a-1.0-1",
        "a-2:1.0-1",
        "a-1.0-1.noarch",
        "a-2:1.0-1.noarch",
    }
    assert "a-1.0-1.x" in dnf_state._spec_forms("a", "x", "1.0-1")
    # p2 specialist-batched#1: no epoch is epoch 0, which dnf also matches
    # spelled `0:`.
    assert {"a-0:1.0", "a-0:1.0-1", "a-0:1.0-1.x"} <= dnf_state._spec_forms(
        "a", "x", "1.0-1"
    )


def test_an_epoch_0_exclude_spec_matches_an_extras_row(root):
    packages = [("zero", "noarch", "0:1.0-1", 10), ("plain", "noarch", "1.0-1", 10)]
    extras = "Extra Packages\nzero.noarch 1.0-1 @System\nplain.noarch 1.0-1 @System\n"
    s = state(packages, main={"exclude": "zero-0:1.0-1 plain-0:*"})
    pending = dnf_state.read_pending(Reader(dnf4_answers(extras=(0, extras, ""))), 4, s)
    rows = {r["name"]: r for r in pending.policy["rows"]}
    assert rows["zero"]["no_repository"] is None
    assert rows["plain"]["no_repository"] is None
    assert (
        dnf_state.withheld_by(
            "plain", "noarch", "2.0-1", "k", [("exclude", "", "plain-0:*")]
        )
        == "exclude"
    )


@pytest.mark.parametrize(
    "rows,kind",
    [
        ([("exclude", "", "a*")], "exclude"),
        ([("exclude", "k", "a.noarch")], "exclude"),
        ([("exclude", "other", "a")], "unknown"),
        ([("versionlock", "", "a")], "versionlock"),
        ([("exclude", "", "a-2:1.0*"), ("versionlock", "", "a")], "unknown"),
        ([("exclude", "", "b")], "unknown"),
        ([], "unknown"),
        (None, "unknown"),
    ],
)
def test_withheld_by(rows, kind):
    assert dnf_state.withheld_by("a", "noarch", "2:1.0-1", "k", rows) == kind


def test_matches_exclusion():
    rows = [("versionlock", "", "a"), ("exclude", "k", "b-1.0-1")]
    assert dnf_state._matches_exclusion("a", "x", ["1-1"], rows)
    assert dnf_state._matches_exclusion("b", "x", ["2-1", "1.0-1"], rows)
    assert not dnf_state._matches_exclusion("c", "x", ["1-1"], rows)


def test_newest_installed_ties_take_the_larger_string():
    assert dnf_state._newest_installed([("1-1", 5), ("2-1", 4)]) == "1-1"
    assert dnf_state._newest_installed([("1-1", 5), ("2-1", 5)]) == "2-1"


def test_an_explicit_epoch_0_reads_as_dnf_spells_it(root):
    """F4 (p1 red-team#1/2#2): rpm prints `0:` for a package whose Epoch tag
    is 0, which dnf's reads leave out; step 2 compares and ships dnf's
    spelling, so such a package listed as extra has no candidate."""
    packages = [
        ("zero", "noarch", "0:1.0-1", 10),
        ("up", "noarch", "0:1.0-1", 10),
        ("two", "noarch", "0:1.0-1", 10),
        ("two", "noarch", "0:1.1-1", 20),
        ("kept", "noarch", "2:1.0-1", 10),
    ]
    check_update = "\nup.noarch      1.1-1      r\n"
    extras = "Extra Packages\nzero.noarch  1.0-1  @System\n"
    answers = dnf4_answers(upgrade=(100, check_update, ""), extras=(0, extras, ""))
    pending = dnf_state.read_pending(Reader(answers), 4, state(packages))
    row = pending.upgrade["install"][0]
    assert (row["name"], row["from"], row["to"]) == ("up", "1.0-1", "1.1-1")
    rows = {r["name"]: r for r in pending.policy["rows"]}
    assert rows["zero"]["installed"] == "1.0-1"
    assert rows["zero"]["candidate"] is None
    assert rows["zero"]["no_repository"] is True
    assert rows["two"]["installed"] == "1.1-1"
    assert rows["two"]["installed_all"] == ["1.0-1", "1.1-1"]
    # Any other epoch is dnf's own spelling too.
    assert rows["kept"]["installed"] == "2:1.0-1"
    assert rows["kept"]["candidate"] == "2:1.0-1"


# --- dnf 4's version lock plugin (F2) ------------------------------------------

PYLIB = "usr/lib/python3.9/site-packages"


def dnf4_python(root, lib=PYLIB, module=True):
    """A dnf 4 installed under lib, its versionlock module there or not."""
    (root / lib / "dnf").mkdir(parents=True, exist_ok=True)
    (root / lib / "dnf/const.py").write_text("")
    if module:
        (root / lib / "dnf-plugins").mkdir(parents=True, exist_ok=True)
        (root / lib / "dnf-plugins/versionlock.py").write_text("")


def plugin(root, main=None, readable=True):
    config = dnf_state._Config(main or {}, {}, {}, readable)
    return dnf_state._versionlock_plugin_dnf4(config)


def test_versionlock_plugin_keys_on_the_module_never_its_conf(root):
    """p1 specialist-batched#1/2#1: dnf 4 warns on stderr for a disable
    pattern no module of its pluginpath matches, whatever the plugin's
    configuration says."""
    locked(root)
    dnf4_python(root, module=False)
    assert plugin(root) is False
    for path in (root / "etc/dnf/plugins").iterdir():
        path.unlink()
    dnf4_python(root)
    assert plugin(root) is True
    # A dangling link is listed by dnf's glob: present.
    (root / PYLIB / "dnf-plugins/versionlock.py").unlink()
    (root / PYLIB / "dnf-plugins/versionlock.py").symlink_to(root / "gone")
    assert plugin(root) is True


def test_versionlock_plugin_follows_dnf_conf_pluginpath(root):
    dnf4_python(root)
    (root / "opt/plugins").mkdir(parents=True)
    main = {"pluginpath": "/opt/plugins, /nowhere"}
    assert plugin(root, main) is False
    (root / "opt/plugins/versionlock.py").write_text("")
    assert plugin(root, main) is True
    assert plugin(root, {"pluginpath": ""}) is False


def test_versionlock_plugin_unknown_keeps_the_option(root):
    dnf4_python(root, module=False)
    assert plugin(root, readable=False) is True
    assert plugin(root, {"pluginpath": "plugins"}) is True
    assert plugin(root, {"pluginpath": "/opt/$basearch"}) is True
    assert plugin(root, {"pluginpath": "/opt", "pluginpath+": "/x"}) is True
    # A second python holding dnf: which one /usr/bin/dnf runs is not read.
    dnf4_python(root, "usr/lib/python3.12/site-packages", module=False)
    assert plugin(root) is True


def test_versionlock_plugin_without_usr_lib_keeps_the_option(root):
    assert plugin(root) is True
    (root / "usr/lib/python3.9").mkdir(parents=True)
    assert plugin(root) is True


def test_read_pending_lifts_no_lock_without_its_plugin(root):
    dnf4_python(root, module=False)
    s = state(PACKAGES, main={"exclude": "held"})
    plain = argvs(4)
    lifted = {k: " ".join(v) for k, v in dnf_state._step2_argvs(4, "/x", False).items()}
    assert lifted["upgrade_lifted"] == plain["upgrade_lifted"].replace(
        " --disableplugin=versionlock", ""
    )
    answers = dnf4_answers()
    answers[lifted["upgrade_lifted"]] = answers.pop(plain["upgrade_lifted"])
    answers[lifted["advisories_lifted"]] = answers.pop(plain["advisories_lifted"])
    reader = Reader(answers)
    pending = dnf_state.read_pending(reader, 4, s)
    assert lifted["upgrade_lifted"] in [k for k, _ in reader.calls]
    assert pending.upgrade["complete"] is True
    assert [r["name"] for r in pending.upgrade["excluded"]] == ["held"]


# --- read_pending (dnf 4) -----------------------------------------------------


def test_read_pending_dnf4(root):
    locked(root)
    reader = Reader(dnf4_answers())
    s = state(PACKAGES)
    pending = dnf_state.read_pending(reader, 4, s)
    assert all(p for _k, p in reader.calls)
    a = argvs(4)
    assert [k for k, _p in reader.calls] == [
        a["upgrade"],
        a["advisories"],
        a["extras"],
        a["upgrade_lifted"],
        a["advisories_lifted"],
    ]
    k = key()
    assert pending.upgrade == {
        "complete": True,
        "install": [
            {
                "name": "a",
                "arch": "x86_64",
                "from": "1.1-1",
                "to": "1.2-1",
                "key": k,
                "advisories": [
                    {"id": "RLSA-1", "type": "security", "severity": "Important"},
                    {"id": "RLBA-1", "type": "bugfix", "severity": None},
                ],
            },
            {
                "name": "b",
                "arch": "noarch",
                "from": "2:3.0-1",
                "to": "2:3.1-1",
                "key": k,
                "advisories": [
                    {"id": "RLEA-1", "type": "enhancement", "severity": None}
                ],
            },
        ],
        "excluded": [
            {
                "name": "held",
                "arch": "noarch",
                "from": "1.0-1",
                "to": "2.0-1",
                "key": k,
                "advisories": [{"id": "RLSA-2", "type": "security", "severity": "Low"}],
                "withheld_by": "versionlock",
            }
        ],
        "truncated": {"install": False, "excluded": False, "advisories": False},
    }
    rows = {r["name"]: r for r in pending.policy["rows"]}
    assert pending.policy["complete"] is True
    assert pending.policy["truncated"] is False
    assert "gpg-pubkey" not in rows
    assert rows["a"] == {
        "name": "a",
        "arch": "x86_64",
        "installed": "1.1-1",
        "candidate": "1.2-1",
        "versions": [],
        "installed_all": ["1.0-1", "1.1-1"],
        "no_repository": False,
    }
    # Offered by a repository, nothing newer: its candidate is itself.
    assert rows["c"]["candidate"] == "1.0-1"
    assert rows["c"]["no_repository"] is False
    # Extra: no candidate, no repository.
    assert rows["extra"]["candidate"] is None
    assert rows["extra"]["no_repository"] is True
    # Extra but locked (dnf5 lists a locked package so): unknown.
    assert rows["held"]["candidate"] is None
    assert rows["held"]["no_repository"] is None
    assert "installed_all" not in rows["c"]


def test_read_pending_without_excludes_runs_no_lifted_read(root):
    reader = Reader(dnf4_answers())
    pending = dnf_state.read_pending(reader, 4, state(PACKAGES))
    assert pending.upgrade["excluded"] == []
    assert len(reader.calls) == 3
    reader = Reader(dnf4_answers())
    unknown = state(PACKAGES, main={"exclude": "x=y"})
    pending = dnf_state.read_pending(reader, 4, unknown)
    assert pending.upgrade["excluded"] is None
    assert len(reader.calls) == 3
    # install and complete are untouched by an unknown exclude list (R3).
    assert pending.upgrade["complete"] is True
    assert [r["name"] for r in pending.upgrade["install"]] == ["a", "b"]


def test_read_pending_unknown_exclusions_make_every_extra_unknown(root):
    s = state(PACKAGES, main={"exclude": "x=y"})
    pending = dnf_state.read_pending(Reader(dnf4_answers()), 4, s)
    rows = {r["name"]: r for r in pending.policy["rows"]}
    assert rows["extra"]["no_repository"] is None
    assert rows["c"]["no_repository"] is False


def test_lifted_read_failures(root):
    locked(root)
    answers = dnf4_answers(upgrade_lifted=(1, "", "boom"))
    pending = dnf_state.read_pending(Reader(answers), 4, state(PACKAGES))
    assert pending.upgrade["excluded"] is None
    assert pending.upgrade["complete"] is True
    answers = dnf4_answers(advisories_lifted=(1, "", ""))
    pending = dnf_state.read_pending(Reader(answers), 4, state(PACKAGES))
    assert pending.upgrade["excluded"][0]["advisories"] is None
    assert pending.upgrade["install"][0]["advisories"] is not None
    # A lifted read writing on stderr: incomplete.
    answers = dnf4_answers(upgrade_lifted=(100, LIFTED, "warning\n"))
    pending = dnf_state.read_pending(Reader(answers), 4, state(PACKAGES))
    assert pending.upgrade["complete"] is False
    answers = dnf4_answers(advisories_lifted=(0, UPDATEINFO_LIFTED, "w\n"))
    pending = dnf_state.read_pending(Reader(answers), 4, state(PACKAGES))
    assert pending.upgrade["complete"] is False


def test_plain_advisories_failing_alone(root):
    answers = dnf4_answers(advisories=(1, "", ""))
    pending = dnf_state.read_pending(Reader(answers), 4, state(PACKAGES))
    assert [r["advisories"] for r in pending.upgrade["install"]] == [None, None]
    assert pending.upgrade["complete"] is True
    answers = dnf4_answers(advisories=(0, "garbage\n", ""))
    pending = dnf_state.read_pending(Reader(answers), 4, state(PACKAGES))
    assert pending.upgrade["install"][0]["advisories"] is None
    answers = dnf4_answers(advisories=(0, UPDATEINFO, "noise\n"))
    pending = dnf_state.read_pending(Reader(answers), 4, state(PACKAGES))
    assert pending.upgrade["complete"] is False


def test_obsoleting_or_noise_makes_upgrade_incomplete(root):
    obsoleting = CHECK_UPDATE + "Obsoleting Packages\nn.x 1 r\n    o.x 1 @System\n"
    answers = dnf4_answers(upgrade=(100, obsoleting, ""))
    pending = dnf_state.read_pending(Reader(answers), 4, state(PACKAGES))
    assert pending.upgrade["complete"] is False
    assert len(pending.upgrade["install"]) == 2
    # R5: an incomplete plain read gives no installed version as candidate.
    rows = {r["name"]: r for r in pending.policy["rows"]}
    assert rows["c"]["candidate"] is None
    assert rows["a"]["candidate"] == "1.2-1"
    answers = dnf4_answers(upgrade=(100, CHECK_UPDATE, "Something\n"))
    pending = dnf_state.read_pending(Reader(answers), 4, state(PACKAGES))
    assert pending.upgrade["complete"] is False


@pytest.mark.parametrize(
    "plain, lifted, cut",
    [
        # p2 outside-voice#4: a line only the lifted block lists is an
        # obsoleter the excludes withhold, and no excluded row shows it.
        ("", "Obsoleting Packages\nn.x 1 r\n    o.x 1 @System\n", True),
        (
            "Obsoleting Packages\nn.x 1 r\n    o.x 1 @System\n",
            "Obsoleting Packages\nn.x      1    r\n        o.x  1  @System\n",
            False,
        ),
        ("Obsoleting Packages\nn.x 1 r\n    o.x 1 @System\n", "", False),
        ("", "", False),
    ],
)
def test_dnf4_a_withheld_obsoleter_cuts_the_excluded_list(root, plain, lifted, cut):
    locked(root)
    answers = dnf4_answers(
        upgrade=(100, CHECK_UPDATE + plain, ""),
        upgrade_lifted=(100, LIFTED + lifted, ""),
    )
    pending = dnf_state.read_pending(Reader(answers), 4, state(PACKAGES))
    assert pending.upgrade["truncated"]["excluded"] is cut
    assert [r["name"] for r in pending.upgrade["excluded"]] == ["held"]


def test_skipped_repositories_make_both_incomplete(root):
    s = state(PACKAGES, repos=[repo(), repo("dead", loaded=False)])
    pending = dnf_state.read_pending(Reader(dnf4_answers()), 4, s)
    assert pending.upgrade["complete"] is False
    assert pending.policy["complete"] is False
    assert all("no_repository" not in r for r in pending.policy["rows"])
    for flag in ("unknown_stderr", "unread_files"):
        s = state(PACKAGES)
        setattr(s, flag, True)
        pending = dnf_state.read_pending(Reader(dnf4_answers()), 4, s)
        assert pending.upgrade["complete"] is False


def test_check_update_failing_nulls_upgrade_and_every_candidate(root):
    for answer in [
        (1, "", "Error"),
        (0, "a.x 1\n", ""),
        dnf_state.DnfStateError("timeout"),
    ]:
        answers = dnf4_answers(upgrade=answer)
        reader = Reader(answers)
        pending = dnf_state.read_pending(reader, 4, state(PACKAGES))
        assert pending.upgrade is None
        assert {r["candidate"] for r in pending.policy["rows"]} == {None}
        # No advisory or lifted read for an upgrade section not read.
        assert [k for k, _ in reader.calls] == [argvs(4)["upgrade"], argvs(4)["extras"]]


def test_check_update_with_nothing_to_install(root):
    answers = dnf4_answers(upgrade=(0, "", ""))
    pending = dnf_state.read_pending(Reader(answers), 4, state(PACKAGES))
    assert pending.upgrade["install"] == []
    rows = {r["name"]: r for r in pending.policy["rows"]}
    assert rows["a"]["candidate"] == "1.1-1"


def test_extras_failures(root):
    for answer in [(1, "", "Error: other"), (0, "junk\n", "")]:
        pending = dnf_state.read_pending(
            Reader(dnf4_answers(extras=answer)), 4, state(PACKAGES)
        )
        assert pending.policy["complete"] is False
        rows = {r["name"]: r for r in pending.policy["rows"]}
        assert "no_repository" not in rows["c"]
        assert rows["c"]["candidate"] is None
        assert rows["a"]["candidate"] == "1.2-1"
    pending = dnf_state.read_pending(
        Reader(dnf4_answers(extras=(0, EXTRAS, "noise\n"))), 4, state(PACKAGES)
    )
    assert pending.policy["complete"] is False
    # p2 outside-voice#6: an extras read that wrote on stderr may have left
    # a package out, so no installed release reads as its candidate.
    rows = {r["name"]: r for r in pending.policy["rows"]}
    assert pending.upgrade["complete"] is True
    assert rows["c"]["candidate"] is None
    assert rows["a"]["candidate"] == "1.2-1"
    pending = dnf_state.read_pending(Reader(dnf4_answers()), 4, state(PACKAGES))
    assert {r["name"]: r for r in pending.policy["rows"]}["c"]["candidate"] == "1.0-1"


def test_dnf4_extras_with_none(root):
    answers = dnf4_answers(extras=(1, "", dnf_state._NO_MATCH + "\n"))
    pending = dnf_state.read_pending(Reader(answers), 4, state(PACKAGES))
    assert pending.policy["complete"] is True
    assert {r["no_repository"] for r in pending.policy["rows"]} == {False}


def test_no_rpm_read_nulls_both(root):
    pending = dnf_state.read_pending(Reader(dnf4_answers()), 4, state(None))
    assert pending.upgrade is None and pending.policy is None


def test_an_upgrade_of_a_package_not_installed(root):
    answers = dnf4_answers(upgrade=(100, "new.noarch 1-1 elsewhere\n", ""))
    pending = dnf_state.read_pending(Reader(answers), 4, state(PACKAGES))
    row = pending.upgrade["install"][0]
    assert row["from"] is None and row["key"] is None


def test_caps(root, monkeypatch):
    locked(root)
    monkeypatch.setattr(dnf_state, "MAX_UPGRADE", 1)
    monkeypatch.setattr(dnf_state, "MAX_POLICY", 2)
    monkeypatch.setattr(dnf_state, "MAX_ADVISORIES", 1)
    lifted = LIFTED + "c.x86_64 2-1 r\n"
    answers = dnf4_answers(upgrade_lifted=(100, lifted, ""))
    pending = dnf_state.read_pending(Reader(answers), 4, state(PACKAGES))
    assert len(pending.upgrade["install"]) == 1
    assert len(pending.upgrade["excluded"]) == 1
    assert pending.upgrade["truncated"] == {
        "install": True,
        "excluded": True,
        "advisories": True,
    }
    assert len(pending.upgrade["install"][0]["advisories"]) == 1
    assert len(pending.policy["rows"]) == 2
    assert pending.policy["truncated"] is True


def test_advisories_cut_on_an_excluded_row_alone(root, monkeypatch):
    locked(root)
    monkeypatch.setattr(dnf_state, "MAX_ADVISORIES", 1)
    lifted_info = UPDATEINFO_LIFTED + "RLSA-3  Low/Sec.  held-2.0-1.noarch\n"
    answers = dnf4_answers(
        advisories=(0, "", ""), advisories_lifted=(0, lifted_info, "")
    )
    pending = dnf_state.read_pending(Reader(answers), 4, state(PACKAGES))
    assert pending.upgrade["truncated"]["advisories"] is True


def test_repository_exclude_names_its_repository(root):
    repos = [repo(), repo("other", "https://o.example/")]
    options = {"r": {"exclude": "held"}, "other": {}}
    s = state(PACKAGES, repos=repos, repo_options=options)
    pending = dnf_state.read_pending(Reader(dnf4_answers()), 4, s)
    assert pending.upgrade["excluded"][0]["withheld_by"] == "exclude"


@pytest.mark.parametrize(
    "main, options",
    [
        ({"includepkgs": "a b"}, {"r": {}}),
        ({"include": "a"}, {"r": {}}),
        ({}, {"r": {"includepkgs": "a*"}}),
        ({"exclude": "held"}, {"r": {"includepkgs": "a*"}}),
    ],
)
def test_an_include_list_makes_the_exclusions_unknown(root, main, options):
    """p2 targeted#1/2#1: the lifted reads lift the include lists too, so an
    include list makes step 2's exclusions unknown: excluded null, no lifted
    read, every extras row unknown. Step 1's `excluded` is unchanged."""
    s = state(PACKAGES, main=main, repo_options=options)
    reader = Reader(dnf4_answers())
    pending = dnf_state.read_pending(reader, 4, s)
    assert pending.upgrade["excluded"] is None
    assert argvs(4)["upgrade_lifted"] not in [k for k, _p in reader.calls]
    assert [r["name"] for r in pending.upgrade["install"]] == ["a", "b"]
    rows = {r["name"]: r for r in pending.policy["rows"]}
    assert rows["extra"]["no_repository"] is None
    assert rows["extra"]["candidate"] is None
    assert rows["c"]["no_repository"] is False
    step1 = dnf_state._excluded(s.config, s.repos, {"r": key()}, 4, s.locked)
    expected = [{"kind": "exclude", "key": None, "pattern": "held"}]
    assert step1[0] == (expected if "exclude" in main else [])


def test_an_empty_include_list_changes_nothing(root):
    s = state(
        PACKAGES, main={"includepkgs": " "}, repo_options={"r": {"includepkgs": ""}}
    )
    pending = dnf_state.read_pending(Reader(dnf4_answers()), 4, s)
    assert pending.upgrade["excluded"] == []


def test_a_dnf5_include_list_makes_the_exclusions_unknown(root):
    s = dnf5_state(root)
    s.repos[0].includes = ["a*"]
    reader = Reader(dnf5_answers())
    pending = dnf_state.read_pending(reader, 5, s)
    assert pending.upgrade["excluded"] is None
    assert argvs(5, CACHE5)["upgrade_lifted"] not in [k for k, _p in reader.calls]
    s = dnf5_state(root)
    s.config.main["includepkgs"] = "a"
    pending = dnf_state.read_pending(Reader(dnf5_answers()), 5, s)
    assert pending.upgrade["excluded"] is None
    s = dnf5_state(root)
    pending = dnf_state.read_pending(Reader(dnf5_answers()), 5, s)
    assert pending.upgrade["excluded"] is not None


def test_dnf5_listing_reads_include_pkgs(root):
    rows = [
        {"id": "a", "include_pkgs": []},
        {"id": "b", "include_pkgs": ["x", 3, ""]},
        {"id": "c", "include_pkgs": "x"},
        {"id": "d"},
    ]
    reader = Reader(
        {" ".join(dnf_state.dnf5_listing_argv(CACHE5)): (0, json.dumps(rows), "")}
    )
    repos, _unknown = dnf_state.read_dnf5_listing(reader, CACHE5)
    assert {r.id: r.includes for r in repos} == {
        "a": [],
        "b": ["x"],
        "c": [""],
        "d": [],
    }


def test_an_exclude_past_the_repository_cut_still_runs_the_lifted_reads(root):
    """F3 (p1 targeted#1/2#1): the lifted reads are decided from the
    exclusions over every repository; the 64-repository cut bounds the
    payload, it never says nothing is withheld."""
    ids = [f"r{i:03d}" for i in range(dnf_state.MAX_REPOSITORIES + 1)]
    repos = [repo(i, f"https://h.example/{i}/") for i in ids]
    options = {i: {} for i in ids}
    options[ids[-1]] = {"exclude": "held"}
    s = state(PACKAGES, repos=repos, repo_options=options)
    shown = dnf_state._shown(repos)
    assert ids[-1] not in {r.id for r in shown}
    shown_keys = {r.id: key(r.id, f"https://h.example/{r.id}/") for r in shown}
    assert dnf_state._excluded(s.config, shown, shown_keys, 4, s.locked)[0] == []
    answers = dnf4_answers(
        upgrade_lifted=(100, CHECK_UPDATE + f"held.noarch   2.0-1      {ids[-1]}\n", "")
    )
    reader = Reader(answers)
    pending = dnf_state.read_pending(reader, 4, s)
    assert argvs(4)["upgrade_lifted"] in [k for k, _p in reader.calls]
    row = pending.upgrade["excluded"][0]
    assert (row["name"], row["withheld_by"]) == ("held", "exclude")
    assert row["key"] == key(ids[-1], f"https://h.example/{ids[-1]}/")


# --- read_pending (dnf5) ------------------------------------------------------

CACHE5 = "/var/cache/libdnf5"


def dnf5_answers(**changes):
    a = argvs(5, CACHE5)
    upgrades = (
        '{"upgrades":[{"name":"a","arch":"x86_64","evr":"1.2-1","repository":"r"}]}'
    )
    answers = {
        a["upgrade"]: (0, upgrades, ""),
        a["obsoletes"]: (0, "{}", ""),
        a["advisories"]: (
            0,
            '[{"name":"F","type":"security","severity":"Low","nevra":"a-1.2-1.x86_64"}]',
            "",
        ),
        a["extras"]: (
            0,
            '{"extra_packages":[{"name":"held","arch":"noarch","evr":"1.0-1"}]}',
            "",
        ),
        a["upgrade_lifted"]: (
            0,
            upgrades[:-2]
            + ',{"name":"held","arch":"noarch","evr":"2.0-1","repository":"r"}]}',
            "",
        ),
        a["advisories_lifted"]: (0, "[]", ""),
        a["obsoletes_lifted"]: (0, "{}", ""),
    }
    for name, answer in changes.items():
        answers[a[name]] = answer
    return answers


def dnf5_state(root):
    (root / "etc/dnf").mkdir(parents=True, exist_ok=True)
    (root / "etc/dnf/versionlock.toml").write_text(
        'version = "1.0"\n[[packages]]\nname = "held"\n'
    )
    s = state(PACKAGES)
    s.locked = dnf_state._versionlock(5)
    s.config.main["system_cachedir"] = CACHE5
    return s


def test_read_pending_dnf5(root):
    reader = Reader(dnf5_answers())
    pending = dnf_state.read_pending(reader, 5, dnf5_state(root))
    a = argvs(5, CACHE5)
    assert [k for k, _ in reader.calls] == [
        a["upgrade"],
        a["obsoletes"],
        a["advisories"],
        a["extras"],
        a["upgrade_lifted"],
        a["advisories_lifted"],
        a["obsoletes_lifted"],
    ]
    assert "--setopt=cachedir=/var/cache/libdnf5" in a["upgrade"]
    assert "--setopt=disable_excludes=*" in a["upgrade_lifted"].split()
    assert a["obsoletes_lifted"].split() == (
        a["obsoletes"].split()[:-3]
        + ["--setopt=disable_excludes=*", "list", "--obsoletes", "--json"]
    )
    assert pending.upgrade["complete"] is True
    assert pending.upgrade["truncated"]["excluded"] is False
    assert pending.upgrade["install"][0]["advisories"] == [
        {"id": "F", "type": "security", "severity": "Low"}
    ]
    assert pending.upgrade["excluded"][0]["withheld_by"] == "versionlock"
    assert pending.upgrade["excluded"][0]["advisories"] == []
    rows = {r["name"]: r for r in pending.policy["rows"]}
    assert rows["held"]["no_repository"] is None
    assert rows["held"]["candidate"] is None


@pytest.mark.parametrize(
    "answer",
    [
        (0, '{"obsoleting_packages":[{"name":"n"}]}', ""),
        (1, "", ""),
        (0, "garbage", ""),
        (0, "{}", "noise\n"),
    ],
)
def test_dnf5_obsoletes_make_upgrade_incomplete(root, answer):
    reader = Reader(dnf5_answers(obsoletes=answer))
    pending = dnf_state.read_pending(reader, 5, dnf5_state(root))
    assert pending.upgrade["complete"] is False
    assert len(pending.upgrade["install"]) == 1


OBSOLETING = '{"obsoleting_packages":[{"name":"n","arch":"noarch","evr":"1-1"}]}'


@pytest.mark.parametrize(
    "changes, cut",
    [
        # p2 outside-voice#4: an obsoleter only the lifted read lists is
        # withheld, and no excluded row shows it.
        ({"obsoletes_lifted": (0, OBSOLETING, "")}, True),
        ({"obsoletes_lifted": (1, "", "")}, True),
        ({"obsoletes_lifted": (0, "garbage", "")}, True),
        ({"obsoletes_lifted": (0, "{}", "noise\n")}, True),
        ({"obsoletes": (1, "", "")}, True),
        (
            {
                "obsoletes": (0, OBSOLETING, ""),
                "obsoletes_lifted": (0, OBSOLETING, ""),
            },
            False,
        ),
        ({"obsoletes": (0, OBSOLETING, "")}, False),
    ],
)
def test_dnf5_a_withheld_obsoleter_cuts_the_excluded_list(root, changes, cut):
    reader = Reader(dnf5_answers(**changes))
    pending = dnf_state.read_pending(reader, 5, dnf5_state(root))
    assert pending.upgrade["truncated"]["excluded"] is cut
    assert [r["name"] for r in pending.upgrade["excluded"]] == ["held"]


def test_dnf5_no_lifted_obsoletes_read_without_the_lifted_rows(root):
    reader = Reader(dnf5_answers(upgrade_lifted=(1, "", "")))
    pending = dnf_state.read_pending(reader, 5, dnf5_state(root))
    assert pending.upgrade["excluded"] is None
    assert pending.upgrade["truncated"]["excluded"] is False
    lifted = argvs(5, CACHE5)["obsoletes_lifted"]
    assert lifted not in [k for k, _ in reader.calls]


def test_dnf5_check_upgrade_needs_exit_0(root):
    reader = Reader(dnf5_answers(upgrade=(100, "{}", "")))
    pending = dnf_state.read_pending(reader, 5, dnf5_state(root))
    assert pending.upgrade is None
    # No obsoletes read for an upgrade section not read.
    assert argvs(5, CACHE5)["obsoletes"] not in [k for k, _ in reader.calls]


def test_dnf5_extras_answer_needs_exit_0(root):
    reader = Reader(dnf5_answers(extras=(1, "", dnf_state._NO_MATCH)))
    pending = dnf_state.read_pending(reader, 5, dnf5_state(root))
    assert pending.policy["complete"] is False


# --- the step 2 command runner -------------------------------------------------


def test_run_step2_logs_a_failure_once(monkeypatch):
    lines = []
    monkeypatch.setattr(dnf_state, "log", lambda m, level: lines.append((m, level)))
    reader = Reader({"x": (1, "", "")})
    assert dnf_state._run_step2(reader, ["x"], "label").stdout is None
    assert dnf_state._run_step2(reader, ["x"], "label").stdout is None
    assert lines == [
        ("dnf_state: label not read: exit status 1", "error"),
        ("dnf_state: label not read: exit status 1", "debug"),
    ]
    reader.answers["x"] = dnf_state.DnfStateError("timeout")
    dnf_state._run_step2(reader, ["x"], "label")
    assert lines[-1] == ("dnf_state: label not read: timeout", "error")
    reader.answers["x"] = (0, "out", "")
    answer = dnf_state._run_step2(reader, ["x"], "label")
    assert (answer.stdout, answer.stderr) == ("out", False)
    # An answer is not a read: the failure is forgotten once it parsed.
    assert "label" in dnf_state._pending_failures
    dnf_state._parsed("label", [])
    assert "label" not in dnf_state._pending_failures
    reader.answers["x"] = (1, "", "")
    dnf_state._run_step2(reader, ["x"], "label")
    assert lines[-1][1] == "error"
    # The quiet answer.
    reader.answers["x"] = (1, "", " nothing \n")
    answer = dnf_state._run_step2(reader, ["x"], "label", quiet=(1, "nothing"))
    assert (answer.stdout, answer.stderr) == ("", False)


def test_parsed_logs_once(monkeypatch):
    lines = []
    monkeypatch.setattr(dnf_state, "log", lambda m, level: lines.append(level))
    dnf_state._parsed("x", None)
    dnf_state._parsed("x", None)
    assert lines == ["error", "debug"]
    dnf_state._parsed("x", {})
    dnf_state._parsed("x", None)
    assert lines == ["error", "debug", "error"]


@pytest.mark.parametrize(
    "version, read, garbage",
    [
        (4, "upgrade", (100, "a.noarch 1\n", "")),
        (4, "advisories", (0, "garbage\n", "")),
        (4, "extras", (0, "Extra Packages\nx\n", "")),
        (5, "obsoletes", (0, "[]", "")),
    ],
)
def test_a_parse_failure_repeated_logs_at_debug(
    root, monkeypatch, version, read, garbage
):
    """p2 outside-voice#8: a command that answers on both reads with output
    that does not parse logs at error once, then at debug."""
    lines = []
    monkeypatch.setattr(dnf_state, "log", lambda m, level: lines.append((m, level)))
    if version == 4:
        answers, s = dnf4_answers(**{read: garbage}), state(PACKAGES)
    else:
        answers, s = dnf5_answers(**{read: garbage}), dnf5_state(root)
    for _ in range(2):
        dnf_state.read_pending(Reader(answers), version, s)
    mine = [
        level
        for m, level in lines
        if m == f"dnf_state: {read} not read: output not understood"
    ]
    assert mine == ["error", "debug"]


def test_step2_commands_have_their_own_stall_slot(monkeypatch):
    """A step 2 command still running holds back step 2's next commands,
    never step 1's, and a stalled step 1 command never holds back step 2."""
    release = threading.Event()
    stuck = threading.Thread(target=release.wait, daemon=True)
    stuck.start()
    calls = []

    def run(argv, **kwargs):
        calls.append(argv)
        return dnf_state.subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr(dnf_state.subprocess, "run", run)
    reader = dnf_state._Reader()
    monkeypatch.setattr(dnf_state, "_stalled_pending", stuck)
    with pytest.raises(dnf_state.DnfStateError):
        reader.run(["two"], pending=True)
    assert reader.run(["one"]) == (0, "", "")
    monkeypatch.setattr(dnf_state, "_stalled_pending", None)
    monkeypatch.setattr(dnf_state, "_stalled_command", stuck)
    with pytest.raises(dnf_state.DnfStateError):
        reader.run(["one"])
    assert reader.run(["two"], pending=True) == (0, "", "")
    assert calls == [["one"], ["two"]]
    release.set()
    stuck.join(5)


def test_a_stalled_step2_command_takes_the_step2_slot(monkeypatch):
    class Stuck:
        def is_alive(self):
            return True

    stuck = Stuck()

    def bounded(fn, timeout, name=None):
        raise dnf_state.WorkerTimeout(stuck, timeout)

    monkeypatch.setattr(dnf_state, "call_bounded", bounded)
    with pytest.raises(dnf_state.DnfStateError):
        dnf_state._Reader().run(["x"], pending=True)
    assert dnf_state._stalled_pending is stuck
    assert dnf_state._stalled_command is None


def test_survivor_reads_medium_as_moderate_whatever_the_case():
    """R7: dnf5's Medium ranks as Moderate, any case; above Low, under
    Important; ties go to the lowest id."""
    pick = dnf_state._survivor
    low = {"id": "A", "type": "bugfix", "severity": "Low"}
    medium = {"id": "B", "type": "bugfix", "severity": "MEDIUM"}
    moderate = {"id": "C", "type": "bugfix", "severity": "moderate"}
    important = {"id": "D", "type": "security", "severity": "important"}
    assert pick([low, medium]) == medium
    assert pick([moderate, medium]) == medium
    assert pick([medium, important]) == important
    assert pick([{"id": "E", "severity": None}, low]) == low


def test_fit_budget_reads_the_budget_at_the_call(monkeypatch):
    payload = {"policy": {"rows": [{"name": "a", "arch": "x"}], "truncated": False}}
    monkeypatch.setattr(dnf_state, "BODY_BUDGET_BYTES", 1)
    dnf_state.fit_budget(payload)
    assert payload["policy"] == {"rows": [], "truncated": True}


def test_an_unknown_extras_row_has_no_candidate_even_when_offered():
    """Ruling 3: a row `list --extras` lists that a step 1 pattern matches
    reads no_repository null AND candidate null, whatever the plain read
    offers (outputs from two moments can disagree)."""
    installed = {("p", "noarch"): [("1.0-1", 1)]}
    rows = [("p", "noarch", "2.0-1", "r")]
    extras = {("p", "noarch"): {"1.0-1"}}
    locked = [("versionlock", "", "p")]
    policy = dnf_state._policy(installed, rows, True, extras, False, True, locked)
    assert policy["rows"] == [
        {
            "name": "p",
            "arch": "noarch",
            "installed": "1.0-1",
            "candidate": None,
            "versions": [],
            "no_repository": None,
        }
    ]
    # No pattern matches: the offer stands, and the row reads extra.
    policy = dnf_state._policy(installed, rows, True, extras, False, True, [])
    assert policy["rows"][0]["candidate"] == "2.0-1"
    assert policy["rows"][0]["no_repository"] is True


# p3 outside-voice#2 (targeted#1/2#1 folded, red-team#1/2#1): exit 100 is
# dnf's "updates exist", read only with an upgrade row or an obsoleting line.

OBSOLETING_ONLY = "\nObsoleting Packages\nn.x 1 r\n    o.x 1 @System\n"


def test_dnf4_exit_100_with_nothing_read_fails_the_section(root):
    dnf_state._pending_failures.clear()
    for out in ("", "\n"):
        answers = dnf4_answers(upgrade=(100, out, ""))
        pending = dnf_state.read_pending(Reader(answers), 4, state(PACKAGES))
        assert pending.upgrade is None
        rows = {r["name"]: r for r in pending.policy["rows"]}
        assert all(r["candidate"] is None for r in rows.values())
    assert dnf_state._pending_failures["upgrade"] == (
        "dnf_state: upgrade not read: exit status 100 with no upgrade read"
    )
    # An obsoleting line alone is an answer: the section reads, incomplete.
    answers = dnf4_answers(upgrade=(100, OBSOLETING_ONLY, ""))
    pending = dnf_state.read_pending(Reader(answers), 4, state(PACKAGES))
    assert pending.upgrade["install"] == [] and pending.upgrade["complete"] is False
    assert "upgrade" not in dnf_state._pending_failures
    # Exit 0 with nothing is "nothing to upgrade", as before.
    pending = dnf_state.read_pending(
        Reader(dnf4_answers(upgrade=(0, "", ""))), 4, state(PACKAGES)
    )
    assert pending.upgrade["install"] == [] and pending.upgrade["complete"] is True


def test_dnf4_lifted_exit_100_with_nothing_read_is_unknown(root):
    locked(root)
    answers = dnf4_answers(upgrade_lifted=(100, "", ""))
    pending = dnf_state.read_pending(Reader(answers), 4, state(PACKAGES))
    assert pending.upgrade["excluded"] is None
    assert [r["name"] for r in pending.upgrade["install"]] == ["a", "b"]


def test_dnf5_check_upgrade_exit_100_reads_only_with_an_upgrade(root):
    a = dnf5_answers()
    upgrades = a[argvs(5, CACHE5)["upgrade"]][1]
    pending = dnf_state.read_pending(
        Reader(dnf5_answers(upgrade=(100, upgrades, ""))), 5, dnf5_state(root)
    )
    assert [r["name"] for r in pending.upgrade["install"]] == ["a"]
    for out in ("{}", '{"upgrades":[]}'):
        pending = dnf_state.read_pending(
            Reader(dnf5_answers(upgrade=(100, out, ""))), 5, dnf5_state(root)
        )
        assert pending.upgrade is None
        pending = dnf_state.read_pending(
            Reader(dnf5_answers(upgrade=(0, out, ""))), 5, dnf5_state(root)
        )
        assert pending.upgrade["install"] == []
    pending = dnf_state.read_pending(
        Reader(dnf5_answers(upgrade=(1, upgrades, ""))), 5, dnf5_state(root)
    )
    assert pending.upgrade is None
    # The lifted read under the same rule: exit 100 naming nothing is unknown.
    pending = dnf_state.read_pending(
        Reader(dnf5_answers(upgrade_lifted=(100, "{}", ""))), 5, dnf5_state(root)
    )
    assert pending.upgrade["excluded"] is None


def test_a_recursion_error_in_a_json_parse_nulls_both_sections(root):
    """p3 outside-voice#4: deeply nested JSON raises RecursionError, which
    no parser catches; the boundary makes both sections null."""
    deep = "[" * 200000 + "]" * 200000
    reader = Reader(dnf5_answers(upgrade=(0, deep, "")))
    with pytest.raises(RecursionError):
        dnf_state.read_pending(reader, 5, dnf5_state(root))
    pending = dnf_state._read_pending_isolated(
        Reader(dnf5_answers(upgrade=(0, deep, ""))), 5, dnf5_state(root)
    )
    assert pending.upgrade is None and pending.policy is None


@pytest.mark.parametrize(
    "change",
    [
        {"obsoletes": (0, "{}", "warning\n")},
        {"obsoletes": (1, "", "")},
        {"obsoletes_lifted": (0, "{}", "warning\n")},
        {"obsoletes_lifted": (1, "", "")},
    ],
)
def test_a_dnf5_obsoletes_read_unknown_is_incomplete_and_cuts_excluded(root, change):
    """p3 outside-voice#5: a dnf5 obsoletes read, plain or lifted, that
    fails or writes stderr makes upgrade.complete false and, where the
    lifted reads run, truncated.excluded true (the withheld set is
    unknown)."""
    pending = dnf_state.read_pending(
        Reader(dnf5_answers(**change)), 5, dnf5_state(root)
    )
    assert pending.upgrade["complete"] is False
    assert pending.upgrade["truncated"]["excluded"] is True
    assert [r["name"] for r in pending.upgrade["excluded"]] == ["held"]
    # Both answered whole and empty: complete, nothing cut.
    pending = dnf_state.read_pending(Reader(dnf5_answers()), 5, dnf5_state(root))
    assert pending.upgrade["complete"] is True
    assert pending.upgrade["truncated"]["excluded"] is False
