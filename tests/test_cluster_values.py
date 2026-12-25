"""How Kubernetes' values and texts become the contract's."""

import re
import string
import sys
import time
from itertools import product

import pytest

from fivenines_agent.cluster import texts, values
from fivenines_agent.cluster.texts import config_message, image_name, message
from tests.linear_time import CEILING, LIMIT, growth

DIGEST = "sha256:" + "0123456789abcdef" * 4
COMMIT = "0123456789abcdef0123456789abcdef01234567"
REFRESH = "Failed to refresh the Token for request to h.example"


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
        ("token=planted-value-7f3a end", "token=[REDACTED]"),
        ("the password is wrong", "the password is wrong"),
        # A query takes the rest of the text with it...
        ("pull reg/x:1?sig=planted now", "pull reg/x:1[REDACTED]"),
        ("(https://h.example/a?b=c), then", "(https://h.example/a[REDACTED]"),
        (r"\"https://h.example/a?b=c\" x", r"\"https://h.example/a[REDACTED]"),
        ("is it there? no", "is it there[REDACTED]"),
        ("is it there?", "is it there[REDACTED]"),
        # ... but in the few forms that say where it ends.
        (
            'Head "https://h.example:5000/v2/a?sig=planted": dial tcp',
            'Head "https://h.example:5000/v2/a": dial tcp',
        ),
        (
            r"Get \"https://h.example/a%2Fb?ns=x\": dial tcp",
            r"Get \"https://h.example/a%2Fb\": dial tcp",
        ),
        (
            "GET https://h.example/a?scope=b&service=h:80: 401",
            "GET https://h.example/a 401",
        ),
        ("desc = volume(shop#data#share) refused", "desc = volume(shop) refused"),
        (f"(azure.BearerAuthorizer#WithAuthorization: {REFRESH}",) * 2,
        (f"https://h.example/a azure.BearerAuthorizer#WithAuthorization: {REFRESH}",)
        * 2,
        (
            "https://h.example/azure.BearerAuthorizer#planted: no",
            "https://h.example/azure.BearerAuthorizer[REDACTED]",
        ),
        # "?token=" goes with its query, unless its value is elsewhere.
        ('Get "https://h.example/a?token=planted": x', 'Get "https://h.example/a": x'),
        ("https://h.example/a?token= planted", "https://h.example/a[REDACTED]"),
        # An address that is none: a part of a password can be in it.
        ("reading https://planted:x now", "reading https://[REDACTED]"),
        (
            "https://[2001:db8::1]:443/x?planted",
            "https://[2001:db8::1]:443/x[REDACTED]",
        ),
        ("https://planted'x:y now", "https://[REDACTED]"),
        (
            'Get "https://[2001:db8::1]/v2/": refused (see https://[2001:db8::1]).',
            'Get "https://[2001:db8::1]/v2/": refused (see https://[2001:db8::1]).',
        ),
        (r"{\"https://h.example:443\"}",) * 2,
        ("('https://h.example:443')", "('https://h.example:443')"),
        ("<https://h.example:443>", "<https://h.example:443>"),
        ("see `https://h.example:443`", "see `https://h.example:443`"),
        ("x https://h.example: refused", "x https://h.example: refused"),
        ('said "no such host" twice', 'said "no such host" twice'),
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


PULL = 'Failed to pull image "reg.example/shop/api:1": '
VOLUME = 'AttachVolume.Attach failed for volume "data" : rpc error: code = '
AUTH = "failed to authorize: failed to fetch"

# As programs write them, with other names; where each one was reported.
REAL = {
    "containerd/containerd#7321": PULL
    + 'failed to do request: Head "https://reg.example/v2/api/manifests/1?ns=docker.io": '
    "dial tcp 192.0.2.7:443: connect: connection refused",
    "containerd/containerd#4950": PULL
    + f"{AUTH} oauth token: unexpected status: 401 Unauthorized",
    "Azure/AKS#4052": PULL
    + f"{AUTH} anonymous token: unexpected status from GET request to "
    "https://reg.example/oauth2/token?scope=a%3Apull: 401 Unauthorized",
    "rancher/k3os#463": PULL
    + f"{AUTH} anonymous token: Get https://auth.example/token?scope=a%3Apull: dial tcp: lookup "
    "auth.example: Try again",
    "k8ssandra/cass-operator#558": PULL
    + "rpc error: code = Unknown desc = unable to retrieve auth token: invalid "
    "username/password: unauthorized: Please login to the registry",
    "airbytehq/airbyte#27722": PULL
    + "Requesting bearer token: invalid status code from registry 403 (Forbidden)",
    "kubernetes/kubernetes#29120": PULL
    + "Get https://reg.example/v2/shop/api/manifests/1: no basic auth credentials",
    "kubernetes/kubernetes#132984": PULL + "docker.io/library/java:8-jre: not found",
    "kubernetes/kubernetes#23298": PULL
    + 'Error: Status 403: "Your Authorization Token has expired."',
    "goharbor/harbor#18087": f'Failed to pull image "reg.example/x@{DIGEST}": '
    'storing blob to file "/var/tmp/storage1/1": unexpected EOF',
    "kubernetes/kubernetes#106464": "MountVolume.SetUp failed for volume "
    '"kube-api-access-1" : failed to fetch token: Post "https://192.0.2.1:6443/api/v1'
    '/api/token": dial tcp: connection refused',
    "kubernetes/kubernetes#129935": "MountVolume.SetUp failed for volume "
    '"kube-api-access-1" : failed to fetch token: serviceaccounts "api" is forbidden',
    "kubernetes/kubernetes#110158": "Unable to attach or mount volumes: unmounted "
    "volumes=[data], unattached volumes=[default-token-1 api-secret data]: timed out",
    "kubernetes-sigs/aws-ebs-csi-driver#714": "failed to provision volume with "
    'StorageClass "fast": rpc error: code = Internal desc = NoCredentialProviders: no '
    "valid providers in chain",
    "kubernetes-sigs/aws-ebs-csi-driver#2263": VOLUME
    + "Internal desc = failed to get rate limit token, retry quota exceeded",
    "kubernetes-sigs/gcp-compute-persistent-disk-csi-driver#1314": VOLUME
    + "Internal desc = googleapi: Error 403: Required 'compute.disks.get' permission "
    "for 'projects/shop/zones/a/disks/data', forbidden",
    "Azure/aks-engine#1146": VOLUME
    + "Unknown desc = (azure.BearerAuthorizer#WithAuthorization: Failed to refresh the "
    "Token for request to https://azure.example/a: StatusCode=400",
    "Azure/secrets-store-csi-driver-provider-azure#743": VOLUME
    + "Unknown desc = azure.BearerAuthorizer#WithAuthorization: Failed to refresh the "
    "Token for request to https://azure.example/a/?api-version=2016-10-01: StatusCode=400",
    "kubernetes-sigs/azurefile-csi-driver#2870": VOLUME
    + "Internal desc = volume(shop#data#share) mount //data.example/share failed",
    "kubernetes-csi/csi-driver-smb#852": VOLUME
    + 'Internal desc = volume(smb.example/a#pvc-1##) mount "//smb.example/a" failed',
    "kubernetes-sigs/azurefile-csi-driver#1390": VOLUME
    + "Internal desc = storage.FileSharesClient#Create: Failure responding to request: "
    "StatusCode=400",
    "ceph/ceph-csi#3746": VOLUME
    + "InvalidArgument desc = failed to get connection: connecting failed: rados: "
    "ret=-13, Permission denied",
    "longhorn/longhorn#12095": VOLUME
    + "Aborted desc = volume data is not ready for workloads",
    "aws/secrets-store-csi-driver-provider-aws#537": VOLUME
    + 'Unknown desc = Get "http://192.0.2.23/v1/credentials": context deadline exceeded',
    "hashicorp/vault-csi-provider#186": VOLUME
    + 'Unknown desc = couldn\'t read secret "db-password": Error making API request',
    "kubernetes-sigs/aws-fsx-csi-driver#243": VOLUME
    + 'Internal desc = Could not mount "fs-0a1.fsx.eu-west-1.amazonaws.com@tcp:/a1"',
    # "BEGIN" between dashes, and no PEM block.
    "sustainable-computing-io/kepler#790": "libbpf: prog 'kepler_trace': -- BEGIN "
    "PROG LOAD LOG --",
}


# What goes from them: queries, and what follows the first "#" of a volume's name.
NAMED = (
    "?scope=a%3Apull:",
    "?ns=docker.io",
    "?api-version=2016-10-01:",
    "#data#share",
    "#pvc-1##",
)


@pytest.mark.parametrize("report", REAL)
def test_a_text_that_holds_no_secret_says_the_same(report):
    text = REAL[report].replace(DIGEST, "sha256:[REDACTED_BLOB]")
    for name in NAMED:
        text = text.replace(name, "")
    assert message(REAL[report]) == text


@pytest.mark.parametrize(
    "text",
    [
        # Nearly a form that says where a query ends.
        'Get "https://h.example/a?b=c" planted',
        'Get "https://h.example/a?b=c":planted',
        'Get "https://h.example/a?b=c d": planted',
        r'Get "https://h.example/a?b=c\": planted',
        r'Get \"https://h.example/a?b=c": planted',
        'Get "https://h.example/a?b#c": planted',
        'Get "https://h.example/a#c": planted',
        'Get "https://h.example/a%3Fb?c": planted',
        'Get "https://h.example/a%23b?c": planted',
        # What cannot be read before a query stops the text first.
        "https://planted$x/a?b",
        'Get "ftp://h.example/a?b=c": planted',
        'at "https://h.example/a?b=c": planted',
        'budget "https://h.example/a?b=c": planted',
        "Get https://h.example/a?scope=b planted",
        "Get https://h.example/a?scope=b:planted",
        "Get https://h.example/a?scope=b&sig=c: planted",
        "Get https://h.example/a?sig=c&scope=b: planted",
        'Get https://h.example/a?scope="b: planted',
        "at https://h.example/a?scope=b: planted",
        "volume(a#b#c) planted",
        "desc = volume(a#b c) planted",
        "desc = volume(a#b?c) planted",
        "desc = volume(a#b#c): planted",
        "x/a.Client#Get: planted",
        "a.client#Get: planted",
        "a.Client#get: planted",
        "a.Client#Get planted",
        # One that says it does not vouch for the next one.
        'Get "https://h.example/a?b=c": see https://h.example/a?b=c: planted',
        "Get https://h.example/a?scope=b: is it there? planted",
    ],
)
def test_a_query_takes_the_rest_of_the_text(text):
    left = message(text)
    assert left.endswith("[REDACTED]") and "planted" not in left


def test_what_can_be_no_secret_is_no_way_out():
    for text in (
        "password: unauthorized: planted",
        "token: unexpected planted",
        "bearer token: planted",
        "token: unexpected status password=planted",
        'token: Get "https://h.example/a?sig=pla nted planted"',
        'token: Get "https://bob:planted@h.example/a"',
    ):
        assert "planted" not in message(text)


FAILED_VOLUME = 'MountVolume.SetUp failed for volume "media" : '


@pytest.mark.parametrize(
    "text, left",
    [
        ('Failed to pull image "bob:planted@reg/x": no', "Failed to pull image "),
        (FAILED_VOLUME + "bob:planted@h.example: no", FAILED_VOLUME),
        (
            'failed to provision volume with StorageClass "fast": u:planted@h/a',
            'failed to provision volume with StorageClass "fast": ',
        ),
        ('secret "db" not found, bob:planted@h', 'secret "db" not found'),
        # The beginning can hold it too.
        ("couldn't find key a:planted@h in Secret shop/db", ""),
        ("cannot reach https://bob:planted@h.example/a: planted", ""),
        ('"bob:pla nted@h.example" is no image', ""),
        ("refused for bob:planted@h.example", ""),
        ("//planted@h.example/share", ""),
        (
            f'MountVolume.SetUp failed for volume "{COMMIT}" : u:planted@h/a',
            'MountVolume.SetUp failed for volume "[REDACTED_BLOB]" : ',
        ),
        ("planted@sha256:5000/x", ""),
        # An account alone, too: nothing tells it from the end of a password.
        ("User 'app@shop.example' cannot get disks", ""),
        (FAILED_VOLUME + "no role for app@shop.example, denied", FAILED_VOLUME),
        ('user "app@shop.example" is denied', ""),
    ],
)
def test_a_text_with_a_user_or_a_password_keeps_its_beginning_only(text, left):
    assert message(text) == left + "[REDACTED]"


@pytest.mark.parametrize(
    "text, left",
    [
        (
            f'image "reg/x@{DIGEST}" is gone',
            'image "reg/x@sha256:[REDACTED_BLOB]" is gone',
        ),
        ("mounting 192.0.2.7@tcp:/share: no", "mounting 192.0.2.7@tcp:/share: no"),
    ],
)
def test_an_at_sign_that_no_user_comes_before_takes_nothing(text, left):
    assert message(text) == left


LEAKS = [
    'Failed to apply default image tag "reg/x(1)?filter=(a) sig=planted": couldn\'t '
    'parse image name "reg/x(1)?filter=(a) sig=planted": invalid reference format',
    "(https://files.example/resource?filter=(active)&sig=planted)",
    '"https://files.example/x? sig=planted"',
    '"https://files.example/Client#planted"',
    'Head "https://shop:planted@registry.example.com:5000/v2/a?sig=planted#b": dial tcp',
    'Failed to apply default image tag "bob:planted two@h.example ": invalid',
    'image "bob:planted two@h.example, x" bad',
    'image "planted two@h.example ',
    r"image \"bob:planted two@h.example \" bad",
    r'image "x\"bob:planted two@h.example, x\"" bad',
    "image 'bob:planted two@h.example ' bad",
    "image `bob:planted two@h.example, x` bad",
    "repository name (bob:planted two@h.example ) must be lowercase",
    "x}`bob:planted two@h.example, x",
    "https://h.example'bob:planted two@h.example, x",
    r"image \"x 'y' bob:planted two@h.example \" bad",
    "image \"x 'y' bob:planted two@h.example \" bad",
    "image ' bob:planted two@h.example ' bad",
    r"\"x \" bob:planted two@h.example now",
    "(so: bob:planted two@h.example ) bad",
    "repository name (planted two@h.example ) must be lowercase",
    r"\"\"bob:planted two@h.example, x",
    "http://h.example:80'bob:planted two@h.example, x",
    "https://[2001:db8::1]:443/x?planted",
    "https://a:pla/nted@example.com/x",
    "https://a:pla?nted@example.com/x",
    "https://planted:x",
    "planted@https://x@example.com",
    "image:https://a:planted@example.com/x",
    'image "a:planted@reg/x:1" bad',
    "token=planted-value-7f3a end",
    "pull reg/x:1?sig=planted now",
    "https://example.com/x?a='planted' y",
    "reg/x?next=https://planted",
    'image "a:pla nted@reg/x:1" bad',
    'image "a:pla\\"nted@reg/x:1" bad',
    'image "a:pla ?nted@reg/x:1" bad',
    'image "reg/x?sig=pla nted" bad',
    'Failed to apply default image tag "reg/x? sig=planted": invalid reference format',
    'image "reg/x? X-Amz-Signature=planted" bad',
    'image "reg y? sig=planted" bad',
    'image "reg y?sig=pla nted" bad',
    r"image \"reg y?sig=pla nted\" bad",
    "repository name (reg y?sig=pla nted) must be lowercase",
    "x) (reg y?sig=pla nted) must be lowercase",
    "(x (y) reg y?sig=pla nted) must be lowercase",
    "image 'reg y?sig=pla nted' bad",
    "image \"x 'y' reg/x?sig=pla nted\" bad",
    r"image \"x 'y' reg/x?sig=pla nted\" bad",
    "`reg y?sig=pla nted` bad",
    '"no such host?Get pla nted"',
    "Get reg/x?a=b& X-Amz-Signature=planted x",
    'Get "https://h.example/a?password="b" planted" x',
    "reg/x# planted",
    "Get https://h.example/x%3Fsig=planted now",
    'image "reg/x%3fsig=planted" bad',
    'image "reg/x%23planted" bad',
    'image "x" and " reg/x?a=b c=planted now',
    r"image \"x\" and \" reg/x?a=b c=planted now",
    r"\"\"invalid reg/x?a=b c=planted now",
    "x token :planted two",
    "x509--password planted two",
    "bob@h.example.password: planted two",
    "bob@h.example.Authorization: Basic planted",
    "a.Client# planted",
    "a.Client#sig=planted: no",
    'invalid port "my-planted [x y" after host',
    'invalid URL escape "%pl planted" x',
    'invalid character "$" in host name planted',
    "reading https://planted$x now",
    "reading [https://planted] now",
    'image "a:pla nted@reg/x:1',
    'Failed to apply default image tag "app:v1?sig=planted": bad',
    'image "a:b/Planted:x@reg/x": repository name (Planted) must be canonical',
    'parse "https://bob:planted#x@h.example": invalid port ":planted" after',
    'Get "https://planted:1234#x@h.example/v2/": dial tcp: lookup planted: no',
    'format of disk "/dev/b" failed: options:("rw,user=a%planted") errcode:(exit status 1) output:(mke2fs)',
    'failed: options:("rw,planted',
    'pull "bob:pl&nted$x@reg/a": sent pl%26nted%24x',
    "bob:pl;nted%25@reg/a sent as pl;nted%25 and as pl%3Bnted%25",
    "https://bob:not/planted@reg/a: not/planted is not it",
    "https://pl%2Fnted@reg/a: ./pl/nted.txt",
    "https://bob:!pl!@h.example/a: a!pl!b",
    "https://bob:not%2Fplanted@h.example/a: not%2fplanted refused",
    "https://bob:pl%c3%a9nted@h.example/a: pl%C3%a9nted refused",
    "https://bob:ab@h.example/a: ab is short",
    "mkvol --password planted --size 3",
    "mkvol -db-secret-key planted",
    'exec ["mkvol" "--token" "planted planted" "--size"] failed',
    "exec ['--token','planted'] failed",
    'run "mkvol --password planted planted": no',
    "-o update -n node.session.auth.password -v planted failed",
    '["-n" "node.session.auth.password_in" "--value" "planted"]',
    "node.session.auth.password --value=planted",
    "vers=3,password=planted,planted x",
    "pass=planted",
    "password2 = planted",
    "passphrase=pl@nted/planted",
    "invalid credentials: Bearer planted x",
    "token=basic planted x",
    "a-token=/a,Authorization: NTLM planted x",
    "run --password basic --size 3",
    "token: Bearer 'planted two' x",
    'token-file=/a,password="planted two" x',
    "--api-key-file=/a;--password planted x",
    "--db-password token='a',planted x",
    "secret: 'a';token: planted x",
    "token-file=/a;my-token: planted x",
    "token=a,pass=planted x pass=b",
    'bad secret: "bob:planted@h/a": planted x',
    "planted:my-pass-word=@reg/a:1 x",
    "password='planted two' x",
    'API_KEY="planted two',
    "https://a:password=pl@nted/b",
    'password: "planted two" x',
    "api_key : \\'planted two\\' x",
    "failed: DefaultEndpointsProtocol=https;AccountKey=planted;x planted",
    'db-secret.key = "planted two" x',
    'loading "a secret: \\"planted two\\" x": no',
    'password="a\\"b planted" x',
    'failed: \\"password=\\"a planted\\"\\" x',
    'run ("user=a,pass=b planted") x',
    'run ("pass=b planted',
    'run ("a,pass=b\\"planted") x',
    'run ("a,pass=\\"planted") x',
    "run ('user=a,pass=b planted') x",
    '\\"a,pass=b planted\\" x',
    "couldn't use pass=planted now",
    '"a" and pass=planted "b"',
    'msg="invalid credentials: " --password "planted" x',
    'msg="cannot refresh token: " password="planted two" x',
    "msg='no token: ' password='planted two' x",
    'secret: ""auth": "planted"',
    'secret: "x password="planted two" x',
    'secret: "x password="$planted two" x',
    "'password: \"'planted' x",
    '"--secret=\'a b\' --my-token "$planted two"" x',
    'credentials={"token":"a","userKey":"planted"} x',
    'credentials: {"user": "a", "key": "planted"} x',
    "secret=map[a:b key:planted] x",
    'invalid credentials: "--password", "planted" x',
    "token='login --password' 'planted two' x",
    'invalid credentials: "node.session.auth.password" "-v" "planted" x',
    "token: (Bearer planted) x",
    "Authorization: <Bearer planted> x",
    "authorization: header:Bearer planted x",
    "https://bob:%3Fsig@h.example/a?sig=planted",
    'cannot get "https://bob:%23sig@h.example/a#sig=planted two" now',
    "Get https://h.example/a?password= planted x",
    '"app?password": "planted" x',
    'Get "https://h.example/a?sig=pla nted" x',
    'Get https://h.example/a?sig=pla"nted" x',
    'Get https://h.example/a?sig=pla\\"nted x',
    'image "a:pla nted@h.example" x',
    "parse https://bob:planted: refused",
    "bob:planted@192.0.2.7:/a x",
    "https://bob:planted@fs.h.example/a: planted",
    "couldn't parse: repository name (app?a=b planted) must be lowercase",
]


@pytest.mark.parametrize("text", LEAKS)
def test_a_secret_that_got_out_once_stays_in(text):
    left = message(text) or ""
    for shown in ("planted", "Planted", "nted", "two", "zz"):
        assert shown not in left
    for around in (f"Failed to pull image {text}", f"cannot: {text} refused"):
        assert "planted" not in message(around)


RUN = "0a1B2c3D4e5F6g7H8i9J" * 2  # 40 characters
TOKENS = [
    f"ghp_{RUN[:36]}",
    f"github_pat_{RUN[:22]}_{RUN}",
    f"glpat-{RUN[:20]}",
    f"glpat-{RUN[:20]}-{COMMIT}",
    f"glptt-{COMMIT}",
    f"glagent-{RUN[:24]}-{RUN[:24]}_",
    f"dckr_pat_{RUN[:27]}",
    f"xoxb-{RUN[:12]}-{RUN[:24]}",
    f"xoxo-123456-234567-345678-{COMMIT[:16]}",
    f"xoxo-123456-234567-345678-{COMMIT[:20]}",
    f"xapp-1-A0{RUN[:11].upper()}-1234567890123-{'0a1b2c3d' * 8}",
    f"npm_{RUN[:36]}",
    f"npm_{COMMIT[:36]}",
    f"npm_{COMMIT}{COMMIT[:24]}",
    f"pypi-AgEIcHlwaS5vcmc{RUN}",
    f"sk_live_{RUN[:24]}",
    f"sk-proj-{RUN[:36]}",
    f"hf_{RUN[:34]}",
    f"hf_{COMMIT[:34]}",
    f"hvs.{RUN[:24]}",
    f"dop_v1_{'0a1b2c3d' * 8}",
    f"shpat_{'0a1b2c3d' * 4}",
    f"whsec_{RUN[:9]}/{RUN[9:20]}+{RUN[20:30]}=",
    f"glsa_{RUN[:32]}_0a1b2c3d",
    f"glc_{RUN[:9]}/{RUN[9:40]}",
    f"AIza{RUN[:35]}",
    f"ya29.{RUN[:30]}",
    "AKIA" + "0A1B2C3D" * 2,
    f"SG.{RUN[:22]}.{RUN}",
]


@pytest.mark.parametrize("token", TOKENS, ids=lambda token: token[:4])
def test_a_token_that_says_what_it_is_goes(token):
    for around in ("token %s expired", "refused (%s)", "reg/x:%s", "got '%s'"):
        found = message(around % token)
        assert token[4:12] not in found and "REDACTED" in found
        assert found.startswith(around.partition("%s")[0])
    assert token[4:12] not in image_name(f"reg.example/shop/app:{token}")
    assert token[4:12] not in image_name(f"reg.example/{token}/app:1")


def test_what_only_looks_like_words_is_a_token():
    for token in (
        "glpat-Kubernetes-controller-x",
        "glpat-kubernetes-1controller-x",
        "glpat-kubernetes--controller-x",
        "glpat-kubernetes-c0ntroller-xy",
        # Slack's old ones can end with ten digits.
        "xoxo-123456-234567-345678-0123456789",
        # GitLab's for incoming mail have no capital.
        "glimt-" + "abcdefghijklmnopqrstuvwx9",
    ):
        assert message(f"{token} refused") == "[REDACTED] refused"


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
        # Made of words, whatever they begin with.
        f"reg.example/glpat-kubernetes-controller:{COMMIT}",
        f"reg.example/glpat-kubernetes-controller:{COMMIT[::-1]}",
        f"reg.example/hvs.release-controller-of-shop:v1.2@{DIGEST}",
        "reg.example/shop/api:glpat-kubernetes-amd64-rc1",
        f"reg.example/shop/api:hvs.release-of-the-shop-2026-12-23-{COMMIT}",
        "reg.example/hf_transformers_text_generation_inference:3",
        "reg.example/npm_proxy_cache_of_the_whole_company_x86:1",
        # Two images of one workload, and of a prefix whose tokens can hold a "/".
        "reg.example/whsec_router/production/api:1",
        "reg.example/whsec_router/production/worker:1",
        "reg.example/glsa_reports/production/europe_west/shop/api:1",
        "reg.example/glc_reports/production/europe_west/shop/api:1",
        "reg.example/team/gho_st-writer:release-2026-12-23-build-1234567",
        "ghcr.io/example/xapp:1",
        "reg.example/xapp-controller:1",
        "reg.example/xoxo-frontend-service:1",
        f"reg.example/shop/api:xoxo-2026-12-23-{COMMIT}",
        "reg.example/shop/api:xapp-2026-12-23",
        "reg.example/shop/api:xapp-2026-12-23-build-1234567",
        f"reg.example/shop/api:xapp-2026-12-23-{COMMIT}",
        f"reg.example/shop/api:xapp-2026-12-23-build-{COMMIT}",
        f"reg.example/shop/api:xapp-2026-12-23-build-{COMMIT}{COMMIT[:24]}",
        f"reg.example/shop/api:npm_{COMMIT}_amd64",
        f"reg.example/shop/api:glpat-2026-12-23-{COMMIT}",
        f"reg.example/shop/api:glpat-2026-12-23-{COMMIT[::-1]}",
    ]
    + [
        f"reg.example/shop/api:{prefix}{words}{COMMIT}"
        for prefix in ("npm_", "hf_", "ghp_", "glpat-", "dop_v1_", "hvs.", "sk-ant-")
        for words in ("", "rotator-")
    ],
)
def test_the_name_of_an_image_is_no_token(image):
    assert image_name(image) == image


def test_a_long_text_loses_the_word_it_was_cut_in():
    text = "Back-off " + "a b " * 495 + "planted" * 10
    assert len(text) > texts._READ_MAX
    assert message(text) == text[:300].strip()
    assert message("p" * 3000) is None
    # What comes after the cut can say that a password stands before it.
    text = 'pull "a:planted ' + "x " * 1000 + '@reg.example/x"'
    assert message(text) == "[REDACTED]"


BLOCK = "-----BEGIN %s-----\n" + (RUN + RUN[:24] + "\n") * 2 + "planted7Zq\n-----END"


@pytest.mark.parametrize("line_break", ["\n", "\r\n", "\\n", "\\\\n", " ", ""])
@pytest.mark.parametrize(
    "kind", ["PRIVATE KEY", "RSA PRIVATE KEY", "CERTIFICATE", "PGP MESSAGE"]
)
def test_all_that_follows_the_start_of_a_pem_block_goes(kind, line_break):
    block = (BLOCK % kind).replace("\n", line_break)
    for before in ("cannot read ", "cannot: '", "a " * 120, "a " * 200):
        left = f"{before}-----BEGIN[REDACTED]"
        assert message(before + block + " planted") == left[:300].strip()
        # Without its end, its body, or the end of its first line.
        for length in (len(block) // 2, len("-----BEGIN") + 6):
            assert message(before + block[:length] + " planted") == left[:300].strip()
    # Cut at what is read of a text: in its first line, then in its last one.
    for before, blocks in ((f"ghp_{RUN * 49} ", 1), (f"ghp_{RUN * 47} ", 3)):
        text = before + block * blocks
        assert len(before) < texts._READ_MAX < len(text)
        assert message(text) == "[REDACTED] -----BEGIN[REDACTED]"


def test_a_pem_block_goes_wherever_it_stands():
    block = BLOCK % "PRIVATE KEY"
    assert config_message(f'secret "{block}" not found') is None
    assert message(f'secret "{block}" not found, bob@h.example') == "[REDACTED]"
    assert image_name(f"reg.example/{block}") == "reg.example/-----BEGIN[REDACTED]"
    # Without a blank, it reads as the name of an image.
    image = "reg.example/a:-----BEGINPRIVATEKEY-----planted7Zq"
    assert image_name(image) == "reg.example/a:-----BEGIN[REDACTED]"
    # In a query: what follows the query goes too.
    query = 'Get "https://h.example/a?x=-----BEGINx": planted'
    assert message(query) == 'Get "https://h.example/a[REDACTED]'
    # Before an address that cannot be read, a query or a label: the first wins.
    for after in ("https://planted$x now", "reg/x?planted", "password=planted"):
        assert message(f"a -----BEGIN planted {after}") == "a -----BEGIN[REDACTED]"
    for before, then in (("https://", "$"), ("reg/x", "?"), ("password=", "")):
        text = f"a {before}{then}planted -----BEGIN planted"
        assert message(text) == f"a {before}[REDACTED]"


@pytest.mark.parametrize("ending", ['": x', ": x", '=x"', '"x": y', '" y', " y", ""])
@pytest.mark.parametrize(
    "header",
    ["-----BEGIN PRIVATE KEY-----", "-----BEGINPRIVATEKEY-----"]
    + ["-----BEGIN_RSA_PRIVATE_KEY-----", "-----begin-private-key-----"]
    + ["x-----BEGINPRIVATEKEY-----", "secret-----BEGIN-----", "-----BEGINTOKEN-----"]
    + ["\\n-----BEGINPRIVATEKEY-----"],
)
def test_the_start_of_a_pem_block_cuts_a_word_that_also_holds_a_label(header, ending):
    start = re.match("(?i).*?-----begin", header)[0]
    said = f"{header}planted7Zq{ending}"
    pull = f'{PULL.partition(":1")[0]}:'
    assert message(f"cannot read {said}") == f"cannot read {start}[REDACTED]"
    assert texts.warning_message("Failed", pull + said) == f"{pull}{start}[REDACTED]"
    known = "container has runAsNonRoot and "
    assert config_message(f"{known}image {said}") == f"{known}image {start}[REDACTED]"
    image = "reg.example/a:"
    assert image_name(image + said) == f"{image}{start}[REDACTED]"
    # Where nothing but a beginning it knows is kept, and that one quotes it.
    quoted = f"couldn't find key {header.replace(' ', '')}planted7Zq in Secret x"
    assert message(f"{quoted}, bob@h.example") == "[REDACTED]"
    assert config_message(quoted) is None


HEADER = "-----BEGIN CERTIFICATE-----"
REMOVED = {
    "args": ("mount args: [", "-o a=%s", "] stderr: "),
    "rbd": ("rbd args: [", "--id %s", "], rbd error output: "),
    "options": ("failed: options:(", '"rw,%s"', ") errcode:("),
    "command": ("", "Mounting command: mount %s\n", "Output: "),
    "arguments": ("", "Mounting arguments: -o a=%s\n", "Output: "),
    "unmount": ("", "Unmounting arguments: %s\n", "Output: "),
}


@pytest.mark.parametrize("piece", REMOVED)
@pytest.mark.parametrize(
    "inside, behind",
    [
        (HEADER, "planted"),
        (HEADER.lower(), "planted"),
        ("-----BEGINx", "planted"),
        # Its body behind, on one line and on several.
        (HEADER, BLOCK.partition("\n")[2]),
        (HEADER, BLOCK.partition("\n")[2].replace("\n", " ")),
        # All of it inside, the same.
        (BLOCK % "CERTIFICATE", "planted"),
        ((BLOCK % "CERTIFICATE").replace("\n", "\\n"), "planted"),
        ((BLOCK % "CERTIFICATE").replace("\n", " "), "planted"),
        # Another one behind, or another piece.
        (HEADER, f"planted {BLOCK % 'CERTIFICATE'} planted"),
        (HEADER, "planted args: [x] stderr: planted options:(x) errcode:(planted"),
        (HEADER, "planted Mounting command: x Output: planted"),
        # In its body, what ends the piece.
        (f"{HEADER} ] stderr: planted ], rbd error output: planted", "planted"),
        (f"{HEADER} errcode:(planted Output: planted", "planted"),
    ],
)
def test_a_block_in_what_is_taken_out_takes_what_follows(piece, inside, behind):
    opening, held, closing = REMOVED[piece]
    said = f"{opening}{held % inside}{closing}{behind}"
    start = opening + inside[:10] + "[REDACTED]"
    assert message(f"cannot {said}") == f"cannot {start}"
    for reason, before in (("Failed", PULL), ("FailedMount", "MountVolume ")):
        assert texts.warning_message(reason, f"{before} {said}") == f"{before} {start}"
    known = "container has runAsNonRoot and "
    assert config_message(known + said) == known + start
    assert image_name(f"reg.example/a {said}") == f"reg.example/a {start}"
    # A mail address or a password behind it still takes the whole text.
    assert message(f"cannot {said} bob@h.example") == "[REDACTED]"
    # Without a block, what follows stays.
    assert "] refused" in message(f"cannot {opening}{held % 'x'}{closing}[a] refused")


def test_a_long_text_takes_no_time():
    """What runs before a text is cut reads it whole, whatever it repeats, and
    costs what its length does: both lengths are past the cut."""
    any_piece = *string.printable, '\\"', "a@", "a.", "a ", '"a', "@a.", "args: ["
    pieces = "/", ".", "a://", "://,", "a@", "password=", "options:(", " '", '"', "-"

    def read(length):
        for piece in any_piece:
            text = piece * (length // len(piece))
            message(text)
            message("Mounting command: " + text)
            texts.config_message(text)
            image_name(text)
        for piece in pieces:
            text = piece * (5 * length // len(piece))
            message(text)
            assert image_name(text) == "[REDACTED]"

    assert texts._READ_MAX < 50_000
    assert growth(read, 50_000, 200_000) < LIMIT
    begun = time.process_time()
    for piece in pieces:
        message((piece * 1999)[:1999])
        image_name((piece * 1999)[:1999])
    # Many addresses, each with another user and another password.
    message(" ".join(f"u%{n:02x}n{n}:p%{n:02x}{n}@h" for n in range(16, 116)))
    assert time.process_time() - begun < CEILING


@pytest.mark.parametrize(
    "piece",
    ["\\", '\\"', "a@", "#a ", 'Get "https://h?', "Get https://h?scope=a&"]
    + ["desc = volume(a#", "a.Client#A: ", COMMIT + " ", '://h"']
    + ["a", "a b ", "a.-", "pass", "-pass", "token-", "x-token.", "token= "]
    + ["pass='a' ", 'pass="a" ', "secret -v ", "--password x ", "pass    "]
    + [
        "-",
        "-----",
        "-----BEGI ",
        '"x?a" ',
        "(x?a=b) ",
        "x?a ",
        'x"?',
        "://a ",
        "a-",
        "'x' y?a ",
        "%3F",
        "'a",
        "(a:b",
        "a@b.c ",
    ],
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
def test_what_is_quoted_after_a_label_goes(label, said):
    left = message(f"{label}: {said} is not valid")
    assert left.startswith(label) and left.endswith("[REDACTED]")
    assert "planted" not in left and "words" not in left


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


def test_a_token_in_three_parts_goes_whole():
    parts = "eyJ" + RUN, "eyJ" + RUN[::-1], f"{RUN[:9]}_{RUN[:20]}-{RUN[20:]}"
    token = "ghs_123456_" + ".".join(parts)
    assert message(f"token {token} refused") == "token [REDACTED] refused"
    assert message(f"Bearer {token}, refused") == "Bearer [REDACTED], refused"


@pytest.mark.parametrize("sign", ["=", " = ", " =", " : ", " :"])
def test_a_password_after_a_flag_goes_however_it_is_assigned(sign):
    left = message(f'run --db-password{sign}"planted words" now')
    assert left.startswith("run --db-password") and left.endswith("[REDACTED]")
    assert "planted" not in left and "words" not in left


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
        # As the Ceph driver writes it; its arguments can hold the same words.
        (
            "running mount args: [-t ceph u.1@id.a=/b -o secretfile=/planted] "
            "stderr: planted] stderr: mount error: no mds",
            "running mount args: [[REDACTED]] stderr: mount error: no mds",
        ),
        (
            "running rbd args: [--id planted], rbd error output: no",
            "running rbd args: [[REDACTED]], rbd error output: no",
        ),
        ("running mount args: [-o planted", "running mount args: [[REDACTED]"),
    ],
)
def test_a_failed_mount_loses_its_command(text, left):
    assert message(FAILED_VOLUME + text) == FAILED_VOLUME + left


@pytest.mark.parametrize("key", ["password", "auth", "identitytoken", "registrytoken"])
@pytest.mark.parametrize("quote", ['"', '\\"', '\\\\"', '\\\\\\"'])
def test_a_password_in_a_json_text_goes(key, quote):
    text = "body {'user': 'shop', '%s': 'a, planted planted', 'size': 3} refused" % key
    left = message(text.replace("'", quote))
    assert left.startswith("body {") and left.endswith("[REDACTED]")
    assert "planted" not in left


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
        ("vers=3,password=planted,planted x", "vers=3,password=[REDACTED]"),
        ("password2 = planted", "password2 =[REDACTED]"),
        ("mkvol --password planted --size 3", "mkvol --password [REDACTED]"),
        ("mkvol -db-secret-key planted", "mkvol -db-secret-key [REDACTED]"),
        ("--auth.password -v planted no", "--auth.password [REDACTED]"),
        ("node.auth.password --value=planted", "node.auth.password --value=[REDACTED]"),
        ('{"user": "a", "auth": "planted"}', '{"user": "a", "auth": [REDACTED]'),
    ],
)
def test_all_that_follows_a_word_that_announces_a_secret_goes(text, left):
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
            "https://registry.example.com/api:1?planted",
            "https://registry.example.com/api:1",
        ),
        ("https://shop:planted@registry.example.com/api:1", "[REDACTED]"),
        ("shop:planted@registry.example.com/api", "[REDACTED]"),
        ("shop:pla'n ted@reg.example/x", "[REDACTED]"),
        ("shop:planted@sha256:5000/x", "[REDACTED]"),
        ("planted@registry.example.com", "[REDACTED]"),
        ("shop:planted words@registry.example.com", "[REDACTED]"),
        ("shop:pla?nted@reg.example/x", "[REDACTED]"),
        ("reg.example/x?sig=planted", "reg.example/x"),
        ("x#planted", "x"),
        # A commit's id is no token; any other long run may be one.
        (f"reg.example/x:main-{COMMIT}",) * 2,
        ("reg.example/x:" + "aB3" * 20, "reg.example/x:[REDACTED_BLOB]"),
        (f"reg.example/{COMMIT}:1", "reg.example/[REDACTED_BLOB]:1"),
        (f"reg.example:5000/{COMMIT}/x:1", "reg.example:5000/[REDACTED_BLOB]/x:1"),
        # What tells two versions apart stays, whatever goes from the name.
        (f"{COMMIT}/x:{COMMIT}", f"[REDACTED_BLOB]/x:{COMMIT}"),
        (
            f"reg/glpat-{RUN[:20]}:a-{COMMIT}{COMMIT[:24]}-{COMMIT}",
            f"reg/[REDACTED]:a-{COMMIT}{COMMIT[:24]}-{COMMIT}",
        ),
        (f"reg/glpat-{RUN[:20]}@{DIGEST}", f"reg/[REDACTED]@{DIGEST}"),
        (f"reg/x:glpat-{RUN[:20]}-{COMMIT}", f"reg/x:[REDACTED]{COMMIT}"),
        (f"reg/x:{COMMIT}-{RUN}", f"reg/x:{COMMIT}-[REDACTED_BLOB]"),
        (f"reg/{RUN}/{RUN}:1", "reg/[REDACTED_BLOB]/[REDACTED_BLOB]:1"),
        # GitLab's trigger tokens have the length of a commit's id.
        (f"reg/x:glptt-{COMMIT}", "reg/x:[REDACTED]"),
        (f"reg/x:glptt-{COMMIT}-{COMMIT}", f"reg/x:[REDACTED]{COMMIT}"),
        (f"reg/x:shop-glptt-{COMMIT}", "reg/x:shop-[REDACTED]"),
        (f"reg/x:shopglptt-{COMMIT}", "reg/x:shopglptt-[REDACTED_BLOB]"),
        (f"reg/x:build-{COMMIT}", f"reg/x:build-{COMMIT}"),
        (f"reg/glptt-{COMMIT}:{COMMIT}", f"reg/[REDACTED]:{COMMIT}"),
        (f"glptt-{COMMIT}/x:{COMMIT}@{DIGEST}", f"[REDACTED]/x:{COMMIT}@{DIGEST}"),
        (f"reg/x:v{COMMIT}", "reg/x:[REDACTED_BLOB]"),
        (f"reg/x:{COMMIT}v", "reg/x:[REDACTED_BLOB]"),
        # After a word that announces a secret, nothing does.
        ("secret:5000/shop/x:1", "secret=[REDACTED]"),
        ("reg/password:planted", "reg/password=[REDACTED]"),
        ("password:planted/planted:1", "password=[REDACTED]"),
        (f"password:planted/x:{COMMIT}", "password=[REDACTED]"),
        # A password can hold what ends a scheme.
        ("shop:planted://x@reg.example/x", "[REDACTED]"),
        ("app?sig=planted", "app"),
        ("a/" * 200, "[REDACTED_BLOB]"),
        ("a/" * 200 + "x:1", "[REDACTED_BLOB]:1"),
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
