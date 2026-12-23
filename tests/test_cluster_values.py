"""How Kubernetes' values and texts become the contract's."""

import random
import string
import sys
import time
from itertools import product
from urllib.parse import quote

import pytest

from fivenines_agent.cluster import texts, values
from fivenines_agent.cluster.texts import config_message, image_name, message

DIGEST = "sha256:" + "0123456789abcdef" * 4
COMMIT = "0123456789abcdef0123456789abcdef01234567"


@pytest.mark.parametrize(
    "value, expected",
    [
        ("shop", "shop"),
        ("a\x00b\nc\x7fd\x9be", "a b c d e"),
        ("x" * 256, "x" * 255),
        ("\u00e9" * 256, "\u00e9" * 255),
        ("half \ud83d pair", "half ? pair"),
        ("", None),
        (" \n", None),
        (None, None),
        (3, None),
        (["shop"], None),
    ],
)
def test_string(value, expected):
    assert values.string(value) == expected


@pytest.mark.parametrize(
    "value, expected",
    [
        ("01234567-89AB-cdef-0123-456789abcdef",) * 2,
        ("01234567-89ab-cdef-0123-456789abcdef\n", None),
        ("shop-1", None),
        (None, None),
    ],
)
def test_uuid(value, expected):
    assert values.uuid(value) == (expected and expected.lower())


def test_a_counter_left_out_is_0_and_a_bad_one_unknown():
    assert values.counter(None) == 0
    assert values.count(None) is None
    for known in (0, 7, 2**31 - 1):
        assert values.counter(known) == values.count(known) == known
    for bad in (-1, 2**31, True, 1.5, "3"):
        assert values.counter(bad) is None
    assert values.total([1, 2]) == 3
    assert values.total([]) == 0
    assert values.total([1, None]) is None
    assert values.total([2**31 - 1, 1]) is None


def test_an_exit_code_may_be_negative():
    assert values.exit_code(-1073741510) == -1073741510
    assert values.exit_code(2**31) is None
    assert values.exit_code(None) is None


def test_a_flag_left_out_is_false_and_a_bad_one_unknown():
    assert [values.flag(v) for v in (None, False, True, "yes")] == [
        False,
        False,
        True,
        None,
    ]


@pytest.mark.parametrize(
    "value, expected",
    [
        ("2026-12-23T10:00:00Z", "2026-12-23T10:00:00Z"),
        ("2026-12-23T10:00:00.999999Z", "2026-12-23T10:00:00Z"),
        ("2026-02-30T10:00:00Z", None),
        ("2026-12-23T10:00:00+01:00", None),
        ("2026-12-23T10:00:00Z\n", None),
        ("0001-01-01T00:00:00Z", None),
        ("1970-01-01T00:00:00Z", None),
        ("yesterday", None),
        (None, None),
    ],
)
def test_time(value, expected):
    assert values.time(value) == expected


@pytest.mark.parametrize(
    "value, millis, size",
    [
        ("100m", 100, 1),
        ("2", 2000, 2),
        ("0", 0, 0),
        ("1.5", 1500, 2),
        (".5", 500, 1),
        ("1.", 1000, 1),
        ("1n", 1, 1),
        ("1500u", 2, 1),
        ("128Mi", 134217728000, 134217728),
        ("1G", None, 10**9),
        ("8127468Ki", None, 8322527232),
        ("1E", None, 10**18),
        ("1e3", 1000000, 1000),
        ("1E-3", 1, 1),
        ("7Ei", None, 7 * 2**60),
        ("8Ei", None, None),
        ("9e99", None, None),
        ("-1", None, None),
        ("1 Gi", None, None),
        ("1ki", None, None),
        ("", None, None),
        ("1" * 65, None, None),
        (None, None, None),
        (2, None, None),
    ],
)
def test_quantities(value, millis, size):
    in_range = millis is not None and millis < 2**31
    assert values.cpu_millis(value) == (millis if in_range else None)
    assert values.bytes_of(value) == size


def test_quantities_are_added_up_then_rounded_up():
    assert values.cpu_millis("100u", "100u") == 1
    assert values.cpu_millis("0.5m", "0.6m") == 2
    assert values.bytes_of("1Gi", "500m", "500m") == 2**30 + 1
    assert values.bytes_of("1Gi", None) is None
    assert values.bytes_of() == 0
    assert values.quantity_count("110") == 110


@pytest.mark.parametrize(
    "value, expected",
    [
        ("192.0.2.11", "192.0.2.11"),
        ("2001:DB8::1", "2001:db8::1"),
        ("fe80::1%eth0", None),
        ("192.0.2.11:80", None),
        ("shop-1", None),
        (None, None),
        (3221225995, None),
    ],
)
def test_ip(value, expected):
    assert values.ip(value) == expected


def test_only_objects_come_out_of_a_list():
    assert values.objects([{"a": 1}, 2, None]) == [{"a": 1}]
    assert values.objects(None) == values.objects({"a": 1}) == []
    assert values.obj([1]) == {}


@pytest.mark.parametrize(
    "text, expected",
    [
        ("0/3 nodes are available", "0/3 nodes are available"),
        (
            'Head "https://shop:planted@registry.example.com:5000/v2/a?sig=planted#b":'
            " dial tcp",
            'Head "https://registry.example.com:5000/v2/a": dial tcp',
        ),
        ("(https://example.com), then", "(https://example.com), then"),
        ("https://[2001:db8::1]:443/x?planted", "https://[2001:db8::1]:443/x"),
        ("https://a:pla/nted@example.com/x", "https://[REDACTED]"),
        ("https://a:pla?nted@example.com/x", "https://[REDACTED]"),
        ("https://planted:x", "https://[REDACTED]"),
        ("planted@https://x@example.com", "[REDACTED]"),
        ("image:https://a:planted@example.com/x", "[REDACTED]"),
        ('image "a:planted@reg/x:1" bad', 'image "[REDACTED]@reg/x:1" bad'),
        ("token=planted-value-7f3a end", "token=[REDACTED] end"),
        # Without a scheme, or with a quote or another URL in the query.
        ("pull reg/x:1?sig=planted now", "pull reg/x:1 now"),
        ("https://example.com/x?a='planted' y", "https://example.com/x y"),
        ("reg/x?next=https://planted", "reg/x"),
        ("('https://example.com:443')", "('https://example.com:443')"),
        ("<https://example.com:443>", "<https://example.com:443>"),
        # A blank or a quote inside what stands between quotes.
        ('image "a:pla nted@reg/x:1" bad', 'image "[REDACTED]@reg/x:1" bad'),
        (r'image "a:pla\"nted@reg/x:1" bad', 'image "[REDACTED]@reg/x:1" bad'),
        ('image "a:pla ?nted@reg/x:1" bad', 'image "[REDACTED]" bad'),
        ('image "reg/x?sig=pla nted" bad', 'image "reg/x" bad'),
        ('image "a:pla nted@reg/x:1', 'image "[REDACTED]@reg/x:1'),
        ('said "no such host" twice', 'said "no such host" twice'),
        # Said again without the rest of the address.
        (
            'Failed to apply default image tag "app:v1?sig=planted": bad',
            'Failed to apply default image tag "app:v1": bad',
        ),
        (
            "couldn't parse: repository name (app?a=b planted) must be lowercase",
            "couldn't parse: repository name ([REDACTED]) must be lowercase",
        ),
        (
            'image "a:b/Planted:x@reg/x": repository name (Planted) must be canonical',
            'image "[REDACTED]@reg/x": repository name ([REDACTED]) must be canonical',
        ),
        (
            'parse "https://bob:planted#x@h.example": invalid port ":planted" after',
            'parse "https://[REDACTED]": invalid port "[REDACTED]" after',
        ),
        (
            r"parse \"https://bob:x%zz@h\": invalid URL escape \"%zz\"",
            r"parse \"[REDACTED]@h\": invalid URL escape \"[REDACTED]\"",
        ),
        (
            'Get "https://planted:1234#x@h.example/v2/": dial tcp: lookup planted: no',
            'Get "https://[REDACTED]": dial tcp: lookup [REDACTED]: no',
        ),
        (
            'format of disk "/dev/b" failed: options:("rw,user=a%planted") '
            "errcode:(exit status 1) output:(mke2fs)",
            'format of disk "/dev/b" failed: options:([REDACTED]) '
            "errcode:(exit status 1) output:(mke2fs)",
        ),
        ('failed: options:("rw,planted', "failed: options:([REDACTED])"),
        ("a\nb", "a b"),
        ("a" * 64 + " " + "y z " * 100, ("[REDACTED_BLOB] " + "y z " * 100)[:300]),
        ("", None),
        (None, None),
    ],
)
def test_message(text, expected):
    assert message(text) == (expected and expected.strip())


RUN = "0a1B2c3D4e5F6g7H8i9J" * 2  # 40 characters
TOKENS = [
    f"ghp_{RUN[:36]}",
    f"github_pat_{RUN[:22]}_{RUN}",
    f"glpat-{RUN[:20]}",
    f"glagent-{RUN[:24]}-{RUN[:24]}_",
    f"dckr_pat_{RUN[:27]}",
    f"xoxb-{RUN[:12]}-{RUN[:24]}",
    f"xapp-1-A0{RUN[:11].upper()}-1234567890123-{'0a1b2c3d' * 8}",
    f"npm_{RUN[:36]}",
    f"pypi-AgEIcHlwaS5vcmc{RUN}",
    f"sk_live_{RUN[:24]}",
    f"sk-proj-{RUN[:36]}",
    f"hf_{RUN[:34]}",
    f"hvs.{RUN[:24]}",
    f"dop_v1_{'0a1b2c3d' * 8}",
    f"shpat_{'0a1b2c3d' * 4}",
    f"glsa_{RUN[:32]}_0a1b2c3d",
    f"AIza{RUN[:35]}",
    f"ya29.{RUN[:30]}",
    "AKIA" + "0A1B2C3D" * 2,
    f"SG.{RUN[:22]}.{RUN}",
]


@pytest.mark.parametrize("token", TOKENS, ids=lambda token: token[:4])
def test_a_token_that_says_what_it_is_goes(token):
    for around in ("token %s expired", "refused (%s)", "reg/x:%s", "got '%s'"):
        found = message(around % token)
        assert token[4:16] not in found and "REDACTED" in found
        assert found.startswith(around.partition("%s")[0])
    assert token[4:16] not in image_name(f"reg.example/shop/app:{token}")
    assert token[4:16] not in image_name(f"reg.example/{token}/app:1")


@pytest.mark.parametrize(
    "image",
    [
        "reg.example/sk-learn-serving-with-a-long-name-here:1",
        "reg.example/ops/glagent-kubernetes-controller:1",
        "reg.example/shop/api:glagent-kubernetes-controller-RC1",
        f"reg.example/shop/api:glagent-kubernetes-controller-RC1-{COMMIT}",
        f"reg.example/shop/api:glagent-collector-{COMMIT}",
        f"reg.example/ops/glagent-kubernetes-controller:{COMMIT}",
        "reg.example/glance-api-ubuntu-jammy-with-a-long-tag:2026.1",
        "reg.example/hf_transformers_text_generation_inference:3",
        "reg.example/npm_proxy_cache_of_the_whole_company_x86:1",
        "reg.example/team/gho_st-writer:release-2026-12-23-build-1234567",
        "ghcr.io/example/xapp:1",
        "reg.example/xapp-controller:1",
        "reg.example/xoxo-frontend-service:1",
        "reg.example/shop/api:xapp-2026-12-23",
        "reg.example/shop/api:xapp-2026-12-23-build-1234567",
        f"reg.example/shop/api:xapp-2026-12-23-{COMMIT}",
        f"reg.example/shop/api:xapp-2026-12-23-build-{COMMIT}",
        f"reg.example/shop/api:xapp-2026-12-23-build-{COMMIT}{COMMIT[:24]}",
    ],
)
def test_the_name_of_an_image_is_no_token(image):
    assert image_name(image) == image


@pytest.mark.parametrize(
    "text, left",
    [
        # As it was written before it went into the address, and after.
        (
            'pull "bob:pl&nted$x@reg/a": sent pl%26nted%24x',
            'pull "[REDACTED]@reg/a": sent [REDACTED]',
        ),
        (
            "bob:pl;nted%25@reg/a sent as pl;nted%25 and as pl%3Bnted%25",
            "[REDACTED]@reg/a sent as [REDACTED] and as [REDACTED]",
        ),
        # Whole, though one of its parts is another word of the text.
        (
            "https://bob:not/planted@reg/a: not/planted is not it",
            "https://[REDACTED] [REDACTED] is [REDACTED] it",
        ),
        # A token in the place of the user, a file that is named by one.
        ("https://pl%2Fnted@reg/a: ./pl/nted.txt", "https://reg/a: ./[REDACTED].txt"),
        ("https://bob:!pl!@h.example/a: a!pl!b", "https://h.example/a: a[REDACTED]b"),
        # The letters of an escape, in one case or the other.
        (
            "https://bob:not%2Fplanted@h.example/a: not%2fplanted refused",
            "https://h.example/a: [REDACTED] refused",
        ),
        (
            "https://bob:pl%c3%a9nted@h.example/a: pl%C3%a9nted refused",
            "https://h.example/a: [REDACTED] refused",
        ),
        ("https://bob:ab@h.example/a: ab is short", "https://h.example/a: ab is short"),
    ],
)
def test_a_password_goes_however_the_text_says_it_again(text, left):
    assert message(text) == left


@pytest.mark.parametrize("mark", ["?", "#"])
def test_a_password_that_reads_as_a_query_hides_no_query(mark):
    address = f"https://bob:{quote(mark)}sig@h.example/a{mark}sig=planted"
    assert message(address) == "https://h.example/a[REDACTED]"
    assert "planted" not in message(f'cannot get "{address} two" now')


@pytest.mark.parametrize("mark", ["@", "&"])
def test_a_password_goes_as_it_was_and_as_an_address_writes_it(mark):
    """Go keeps "&" as it is in an address, and not "/"."""
    letters = ["".join(random.choices(string.ascii_lowercase, k=8)) for _ in "123"]
    password = f"{letters[0]}{mark}{letters[1]}/{letters[2]}"
    address = f"https://bob:{quote(password, '')}@h.example/v2"
    for said in (password, quote(password, ""), quote(password, "&")):
        left = message(f"Get {address}: {said} refused")
        assert left == "Get https://h.example/v2: [REDACTED] refused"


def test_a_long_text_loses_the_word_it_was_cut_in():
    text = "Back-off " + "a b " * 495 + "planted" * 10
    assert len(text) > texts._READ_MAX
    assert message(text) == text[:300].strip()
    assert message("p" * 3000) is None
    # Nor what stands before a cut inside quotes: its "@" went with the rest.
    text = 'pull "a:planted ' + "x " * 1000 + '@reg.example/x"'
    assert message(text) == "pull"


def test_a_long_text_takes_no_time():
    begun = time.monotonic()
    for piece in ("/", ".", "a://", "://,", "a@", "password=", "options:(", " '", '"'):
        text = piece * (1_000_000 // len(piece))
        message(text)
        assert image_name(text) == "[REDACTED]"
        message(text[:1999])
        image_name(text[:1999])
    # Many addresses, each with another user and another password.
    message(" ".join(f"u%{n:02x}n{n}:p%{n:02x}{n}@h" for n in range(16, 116)))
    assert time.monotonic() - begun < 10


@pytest.mark.parametrize(
    "piece",
    ["a", "a b ", "a.-", "pass", "-pass", "token-", "x-token.", "token= "]
    + ["pass='a' ", 'pass="a" ', "secret -v ", "--password x ", "pass    "],
)
def test_what_a_text_costs_follows_its_length(piece):
    """A push can have 10,000 of them, and a read has 45 seconds. Four times
    the length may cost some four times more, not sixteen; both lengths are read
    whole."""
    # This process's own time, whatever else the machine does; Windows counts it
    # in steps longer than what is measured.
    clock = time.perf_counter if sys.platform == "win32" else time.process_time

    def cost(length):
        text = (piece * length)[:length]
        begun = clock()
        message(text)
        return clock() - begun

    assert 4 * 480 < texts._READ_MAX
    costs = [(cost(480), cost(4 * 480)) for _ in range(12)]
    short, long = map(min, zip(*costs))
    assert long < 8 * short


@pytest.mark.parametrize("label", ["bad secret", "invalid credentials"])
@pytest.mark.parametrize(
    "said",
    ['"auth": "planted words"', '"password" : \\"planted\\"', '"planted"']
    + ['"planted": refused', '"a": "planted": "planted"'],
)
def test_what_is_quoted_after_a_label_goes_a_key_and_its_value(label, said):
    left = message(f"{label}: {said} is not valid")
    assert "planted" not in left and "words" not in left
    # Behind a key, nothing tells where its value ends.
    assert left.endswith(("[REDACTED]", "is not valid"))


@pytest.mark.parametrize(
    "text",
    [
        'msg="invalid credentials: " --password "planted" x',
        'msg="cannot refresh token: " password="planted two" x',
        "msg='no token: ' password='planted two' x",
        'secret: ""auth": "planted"',
        'secret: "x password="planted two" x',
        'secret: "x password="$planted two" x',
        """'password: "'planted' x""",
        '"--secret=\'a b\' --my-token "$planted two"" x',
        'credentials={"token":"a","userKey":"planted"} x',
        'credentials: {"user": "a", "key": "planted"} x',
        "secret=map[a:b key:planted] x",
        'invalid credentials: "--password", "planted" x',
        """token='login --password' 'planted two' x""",
    ],
)
def test_all_that_is_left_goes_when_nothing_tells_which_quote_opens(text):
    left = message(text)
    assert "planted" not in left and "two" not in left
    assert left.endswith("[REDACTED]")


VALUES = "planted", "$planted", "Bearer planted"


def test_two_secrets_side_by_side_go_however_they_are_written():
    labels = "password", "db-token", "--my-secret"
    quotes = '"', "'", '\\"', ""
    assigned = [
        (label + sign + mark, mark)
        for label, sign, mark in product(labels, ("=", ": ", " = "), quotes)
    ]
    left = []
    for (first, end), (second, last) in product(assigned, repeat=2):
        for value, between in product(VALUES, (" ", ",", ";", ", ")):
            blank = " planted" if last else ""
            text = f"{first}{value}{end}{between}{second}{value}{blank}{last}"
            for said in (text, f"'{text}'", f'"{text}" x'):
                if "planted" in message(said):
                    left.append(said)
    assert left == []


def test_a_text_with_very_long_names_goes_whole():
    # Python keeps the patterns made of them, written as an address writes them.
    long = "\U0001f600" * 60
    assert message(f"Get https://bob$:pl{long}@h.example/a: refused") == "[REDACTED]"
    text = f"Get https://bob$:{'planted-' * 20}@h.example/a: refused"
    assert message(text) == "Get https://h.example/a: refused"


def test_a_text_without_an_address_is_not_searched_for_names(monkeypatch):
    # 10,000 texts can come in one reading.
    monkeypatch.setattr(texts, "unquote", None)
    text = 'pull "a b" of c: not found'
    assert message(text) == text


def test_a_token_in_three_parts_goes_whole():
    parts = "eyJ" + RUN, "eyJ" + RUN[::-1], f"{RUN[:9]}_{RUN[:20]}-{RUN[20:]}"
    token = "ghs_123456_" + ".".join(parts)
    assert message(f"token {token} refused") == "token [REDACTED] refused"
    assert message(f"Bearer {token}, refused") == "Bearer [REDACTED], refused"


def test_half_a_character_in_an_address_costs_no_section():
    text = "Get https://worker\ud800@reg.example/a: worker\ud800 is not known"
    assert message(text) == "Get https://reg.example/a: [REDACTED] is not known"


def test_a_text_with_too_many_users_goes_whole():
    """Each is looked for in all of it."""
    few, many = (" ".join(f"u{n}n:p{n}w@h" for n in range(m)) for m in (4, 100))
    assert message(f"{few} u3n") == f"{'[REDACTED]@h ' * 4}[REDACTED]"
    begun = time.process_time()
    assert message(many) == "[REDACTED]"
    assert time.process_time() - begun < 0.1


@pytest.mark.parametrize("sign", ["=", " = ", " =", " : ", " :"])
def test_a_password_after_a_flag_goes_however_it_is_assigned(sign):
    left = message(f'run --db-password{sign}"planted words" now')
    assert left == "run --db-password=[REDACTED] now"


MOUNT = 'MountVolume.SetUp failed for volume "media" : '


@pytest.mark.parametrize(
    "text, left",
    [
        (
            "mount failed: exit status 32\nMounting command: mount\n"
            "Mounting arguments: -t cifs -o password=planted //192.0.2.40/a /b\n"
            "Output: mount error(13): Permission denied\n",
            "mount failed: exit status 32 Output: mount error(13): Permission denied",
        ),
        (
            "unmount failed: exit status 32\nUnmounting arguments: /planted\n"
            "Output: umount: /b: target is busy.\n",
            "unmount failed: exit status 32 Output: umount: /b: target is busy.",
        ),
        # The arguments hold an "Output:", or none follows them.
        ("Mounting arguments: -o Output: planted\nOutput: no\n", "Output: no"),
        ("failed: Mounting arguments: -o x planted", "failed:"),
        ("failed: Mounting command: planted " + "x" * 3000, "failed:"),
        # A second one, cut before its own output.
        (
            "Mounting arguments: planted\nOutput: no\nMounting arguments: my planted",
            "Output: no",
        ),
        # What is a blank once cleaned.
        ("x Mounting\narguments: -o planted\nOutput: no", "x Output: no"),
    ],
)
def test_a_failed_mount_loses_its_command(text, left):
    assert message(MOUNT + text) == MOUNT + left


@pytest.mark.parametrize(
    "text, expected",
    [
        ("mkvol --password planted --size 3", "mkvol --password [REDACTED] --size 3"),
        ("mkvol -db-secret-key planted", "mkvol -db-secret-key [REDACTED]"),
        (
            'exec ["mkvol" "--token" "planted planted" "--size"] failed',
            'exec ["mkvol" "--token" [REDACTED] "--size"] failed',
        ),
        ("exec ['--token','planted'] failed", "exec ['--token',[REDACTED]] failed"),
        (
            'run "mkvol --password planted planted": no',
            'run "mkvol --password [REDACTED]": no',
        ),
        (
            "-o update -n node.session.auth.password -v planted failed",
            "-o update -n node.session.auth.password -v [REDACTED] failed",
        ),
        (
            '["-n" "node.session.auth.password_in" "--value" "planted"]',
            '["-n" "node.session.auth.password_in" "--value" [REDACTED]]',
        ),
        (
            "node.session.auth.password --value=planted",
            "node.session.auth.password --value=[REDACTED]",
        ),
    ],
)
def test_a_password_after_a_flag_goes(text, expected):
    assert message(text) == expected


@pytest.mark.parametrize("key", ["password", "auth", "identitytoken", "registrytoken"])
@pytest.mark.parametrize("quote", ['"', '\\"', '\\\\"', '\\\\\\"'])
def test_a_password_in_a_json_text_goes(key, quote):
    text = "body {'user': 'shop', '%s': 'a, planted planted`', 'size': 3} refused" % key
    # What is quoted in the value is behind one more backslash, and doubles its own.
    inner = "\\" * (2 * quote.count("\\") + 1) + '"'
    found = message(text.replace("'", quote).replace("`", inner + "planted"))
    assert "planted" not in found
    assert found.startswith("body {") and found.endswith("size%s: 3} refused" % quote)


@pytest.mark.parametrize(
    "text",
    [
        'MountVolume.SetUp failed for volume "db-secret" : secret "db-secret" not found',
        "couldn't find key token in Secret shop/api-token",
        "volume my-secret is not there",
        'reading "db-password": permission denied',
        'the "auth" file is not there, authorization failed: no basic auth credentials',
    ],
)
def test_a_text_that_only_names_a_secret_stays_whole(text):
    assert message(text) == text


@pytest.mark.parametrize(
    "text, left",
    [
        ("vers=3,password=planted,planted x", "vers=3,password=[REDACTED] x"),
        ("pass=planted", "pass=[REDACTED]"),
        ("password2 = planted", "password2 = [REDACTED]"),
        ("passphrase=pl@nted/planted", "[REDACTED]=[REDACTED]"),
        # What says how a credential is written is not the credential.
        (
            "invalid credentials: Bearer planted x",
            "invalid credentials: [REDACTED] x",
        ),
        ("token=basic planted x", "token=[REDACTED] x"),
        ("a-token=/a,Authorization: NTLM planted x", "a-token=[REDACTED] x"),
        ("run --password basic --size 3", "run --password [REDACTED] 3"),
        ("token: Bearer 'planted two' x", "token=[REDACTED] x"),
        # Another label in the value of the first.
        ('token-file=/a,password="planted two" x', "token-file=[REDACTED] x"),
        ("--api-key-file=/a;--password planted x", "--api-key-file=[REDACTED] x"),
        ("--db-password token='a',planted x", "--db-password [REDACTED] x"),
        ("secret: 'a';token: planted x", "secret=[REDACTED] [REDACTED] x"),
        ("token-file=/a;my-token: planted x", "token-file=[REDACTED] x"),
        ("token=a,pass=planted x pass=b", "token=[REDACTED] x pass=[REDACTED]"),
        # What a removed address held, once more.
        (
            'bad secret: "bob:planted@h/a": planted x',
            "bad secret=[REDACTED] [REDACTED] x",
        ),
        # A password that reads as a label, up to its "@".
        ("planted:my-pass-word=@reg/a:1 x", "[REDACTED][REDACTED] x"),
        ("password='planted two' x", "password=[REDACTED] x"),
        ('API_KEY="planted two', "API_KEY=[REDACTED]"),
        ("https://a:password=pl@nted/b", "https://[REDACTED]"),
        ("the password is wrong", "the password is wrong"),
        ('password: "planted two" x', "password=[REDACTED] x"),
        (r"api_key : \'planted two\' x", "api_key=[REDACTED] x"),
        ('db-secret.key = "planted two" x', "db-secret.key=[REDACTED] x"),
        (
            'loading "a secret: \\"planted two\\" x": no',
            'loading "a secret=[REDACTED]": no',
        ),
        # A quote inside the value, and a value inside quotes.
        (r'password="a\"b planted" x', "password=[REDACTED] x"),
        (r"failed: \"password=\"a planted\"\" x", r"failed: \"password=[REDACTED]"),
        ('run ("user=a,pass=b planted") x', 'run ("user=a,pass=[REDACTED]") x'),
        ('run ("pass=b planted', 'run ("pass=[REDACTED]'),
        (r'run ("a,pass=b\"planted") x', 'run ("a,pass=[REDACTED]") x'),
        (r'run ("a,pass=\"planted") x', 'run ("a,pass=[REDACTED]") x'),
        ("run ('user=a,pass=b planted') x", "run ('user=a,pass=[REDACTED]') x"),
        (r"\"a,pass=b planted\" x", r"\"a,pass=[REDACTED]\" x"),
        ("couldn't use pass=planted now", "couldn't use pass=[REDACTED] now"),
        ('"a" and pass=planted "b"', '"a" and pass=[REDACTED] "b"'),
    ],
)
def test_what_is_assigned_to_a_password_goes(text, left):
    assert message(text) == left


@pytest.mark.parametrize(
    "text",
    [
        'secret "shop-settings" not found',
        'configmap "shop-settings" not found',
        "couldn't find key URL in Secret shop/shop-settings",
        "couldn't find key URL in ConfigMap shop/shop-settings",
        "container has runAsNonRoot and image will run as root",
        'secrets "shop-settings" not found',
        'container\'s runAsUser breaks non-root policy (pod: "checkout-1")',
    ],
)
def test_a_config_text_that_names_an_object_leaves(text):
    assert config_message(text) == text


@pytest.mark.parametrize(
    "text",
    [
        "failed to prepare subPath for volumeMount /data/planted",
        'the secret "shop-settings" not found',
        "secret planted",
        # No longer says "not found" once cut.
        f'secret "{"a.b" * 120}" not found',
        None,
    ],
)
def test_any_other_config_text_stays(text):
    assert config_message(text) is None


@pytest.mark.parametrize(
    "image, expected",
    [
        ("postgres:18.1",) * 2,
        ("registry.example.com:5000/shop/api:1.4.2",) * 2,
        (f"registry.example.com/shop/api@{DIGEST}",) * 2,
        (
            "https://shop:planted@registry.example.com/api:1?planted",
            "https://registry.example.com/api:1",
        ),
        (
            "shop:planted@registry.example.com/api",
            "[REDACTED]@registry.example.com/api",
        ),
        ("shop:pla'n ted@reg.example/x", "[REDACTED]@reg.example/x"),
        ("shop:planted@sha256:5000/x", "[REDACTED]@sha256:5000/x"),
        ("shop:pla?nted@reg.example/x", "[REDACTED]"),
        ("reg.example/x?sig=planted", "reg.example/x"),
        ("x#planted", "x"),
        # A commit's id is no token; any other long run may be one.
        (f"reg.example/x:main-{COMMIT}",) * 2,
        ("reg.example/x:" + "aB3" * 20, "reg.example/x:[REDACTED_BLOB]"),
        (f"reg.example/{COMMIT}:1", "reg.[REDACTED_BLOB]:1"),
        (f"reg.example:5000/{COMMIT}/x:1", "reg.example:[REDACTED_BLOB]:1"),
        (f"{COMMIT}/x:{COMMIT}", "[REDACTED_BLOB]:[REDACTED_BLOB]"),
        # A password can hold what ends a scheme.
        ("shop:planted://x@reg.example/x", "[REDACTED]"),
        ("app?sig=planted", "app"),
        ("a/" * 200, "[REDACTED_BLOB]"),
        ("", None),
        (None, None),
    ],
)
def test_image_name(image, expected):
    assert image_name(image) == expected


@pytest.mark.parametrize(
    "reason, text, expected",
    [
        ("FailedScheduling", "0/3 nodes", "0/3 nodes"),
        ("FailedMount", "", None),
        ("Failed", 'Failed to pull image "a": b', 'Failed to pull image "a": b'),
        ("Failed", 'Error: exec: "planted": not found', None),
        ("Failed", "Failed to pull image ", None),
        ("BackOff", "Back-off planted", None),
        ("FailedMount", None, None),
    ],
)
def test_warning_message(reason, text, expected):
    assert texts.warning_message(reason, text) == expected
