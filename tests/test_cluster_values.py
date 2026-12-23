"""How Kubernetes' values and texts become the contract's."""

import time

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
    assert time.monotonic() - begun < 10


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
        ("passphrase=pl@nted/planted", "passphrase=[REDACTED]"),
        ("password='planted two' x", "password=[REDACTED] x"),
        ('API_KEY="planted two', "API_KEY=[REDACTED]"),
        ("https://a:password=pl@nted/b", "https://[REDACTED]"),
        ("the password is wrong", "the password is wrong"),
        # A quote inside the value, and a value inside quotes.
        (r'password="a\"b planted" x', "password=[REDACTED] x"),
        (r"failed: \"password=\"a planted\"\" x", r'failed: \"password=[REDACTED]" x'),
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
