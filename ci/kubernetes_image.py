#!/usr/bin/env python3
"""Checks and publishes the image of the Kubernetes agent (kubernetes/image/),
and publishes its chart (kubernetes/chart/).

    kubernetes_image.py check ARCHIVE ARCH
        what an image's OCI archive holds and how it starts; exits 1 with each
        thing that should not be there, or is missing
    kubernetes_image.py components FILE
        that its list of components (SPDX JSON) names those that matter
    kubernetes_image.py publish NAME VERSION ARCHIVE ARCHIVE
        puts one archive per architecture under NAME:VERSION, with skopeo
    kubernetes_image.py publish-chart NAME VERSION FILE
        puts the chart that Helm packaged in FILE under NAME:VERSION
    kubernetes_image.py public NAME DIGEST
        that anybody can download it, without an account

A version is published once: the very same bytes again are fine, so a job that
stopped half-way can run again, and any others are refused. A version is absent
when the registry's list does not name it and the registry, asked for it over
HTTP, answers 404 and MANIFEST_UNKNOWN, and both say so again a minute later;
never because of anything else. What a program writes about its failure decides
nothing here: it is only repeated.

Standard library only: the release publishes with the runner's own Python.
"""

import ast
import contextlib
import hashlib
import http.client
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import zlib
from pathlib import Path, PurePosixPath
from urllib.parse import urlencode, urlsplit


REPO = Path(__file__).resolve().parent.parent
SOURCE = "https://github.com/Five-Nines-io/fivenines_agent"
ARCHITECTURES = ("amd64", "arm64")
# What the pod runs: the agent, and its liveness probe.
PROGRAMS = ("fivenines_agent.cluster.__main__", "fivenines_agent.cluster.alive")
PACKAGES = {
    "certifi",
    "charset_normalizer",
    "dotenv",
    "idna",
    "requests",
    "urllib3",
}
SITE = "usr/local/lib/python3.11/site-packages/"
PYTHON = "usr/local/bin/python3.11"
# Of what others wrote in Python: their licences ask that they go with it.
NOTICES = "usr/share/doc/python3.11/copyright"

INDEX = "application/vnd.oci.image.index.v1+json"
LABEL = "org.opencontainers.image."


# What the program loads


def _file_of(module):
    path = REPO / module.replace(".", "/")
    if path.is_dir():
        path = path / "__init__"
    path = path.with_suffix(".py")
    return path if path.is_file() else None


def _imported(path):
    """Every name a module imports, inside its functions too."""
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            yield from (alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                raise ValueError(f"{path}: a relative import is not followed")
            yield node.module
            yield from (f"{node.module}.{alias.name}" for alias in node.names)


def loaded():
    """(files of this repository, other packages) that PROGRAMS import."""
    files, others, seen = set(), set(), set()
    left = list(PROGRAMS)
    while left:
        module = left.pop()
        if module in seen:
            continue
        seen.add(module)
        top = module.partition(".")[0]
        if top != "fivenines_agent":
            if top not in sys.stdlib_module_names:
                others.add(top)
            continue
        # Importing a module runs the package around it.
        left.append(module.rpartition(".")[0] or top)
        path = _file_of(module)
        if path:
            files.add(path.relative_to(REPO).as_posix())
            left += _imported(path)
    return files, others


def version():
    project = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))
    return project["tool"]["poetry"]["version"]


# What others wrote


def _has(value, shape):
    """`shape` is a type, [the shape of each], or {key: shape} of the keys that
    have to be there."""
    if isinstance(shape, dict):
        return type(value) is dict and all(
            key in value and _has(value[key], its) for key, its in shape.items()
        )
    if isinstance(shape, list):
        return type(value) is list and all(_has(each, *shape) for each in value)
    return type(value) is shape  # True is no number


def _parsed(data, shape):
    """The JSON in `data`, None when it is not of that shape."""
    try:
        value = json.loads(data)
    except (ValueError, RecursionError):
        return None
    return value if _has(value, shape) else None


class Refused(Exception):
    """The version was not pushed, or a step of it failed. The text says why, is
    never empty, and holds no part of our account."""


class Unproven(Refused):
    """Its push was tried: it may be there, and was not proven whole."""


class Damaged(Refused, ValueError):
    """An archive that is not one image, whole."""


# An image, from its archive

BLOB = {"mediaType": str, "digest": str, "size": int}


class Archive:
    """An OCI archive of one image, as buildx writes it."""

    def __init__(self, path):
        self.path = path
        index = self._json("index.json", self._read("index.json"), manifests=[BLOB])
        if len(index["manifests"]) != 1:
            raise Damaged(f"{path} does not hold one image")
        (self.entry,) = index["manifests"]
        digest = self.entry["digest"]
        manifest = self.blob(self.entry)
        if "config" not in self._json(digest, manifest):
            raise Damaged(f"{path} holds more than one image")
        self.manifest = self._json(digest, manifest, config=BLOB, layers=[BLOB])
        config = self.manifest["config"]
        shape = {"architecture": str, "os": str, "config": {}}
        self.config = self._json(config["digest"], self.blob(config), **shape)
        self.settings = self.config["config"]
        self.labels = self.settings.get("Labels") or {}
        if not _has(self.labels, {}):
            raise Damaged(f"{path}: its labels are {self.labels}")
        self.arch = self.config["architecture"]
        self.version = self.labels.get(LABEL + "version")

    def _json(self, name, data, **shape):
        value = _parsed(data, shape)
        if value is None:
            raise Damaged(f"{self.path}: {name} does not say what it should")
        return value

    def _read(self, name):
        try:
            with tarfile.open(self.path) as tar:
                return tar.extractfile(name).read()
        # AttributeError: it is there, and no file.
        except (KeyError, AttributeError, tarfile.TarError):
            raise Damaged(f"{self.path}: {name} cannot be read") from None

    def blob(self, descriptor):
        """All that is read from it goes through here, but index.json, whose
        digest and size nothing says."""
        digest, size = descriptor["digest"], descriptor["size"]
        data = self._read("blobs/" + digest.replace(":", "/"))
        if "sha256:" + hashlib.sha256(data).hexdigest() != digest:
            raise Damaged(f"{self.path}: {digest} is not what it says")
        if len(data) != size:
            raise Damaged(f"{self.path}: {digest} is {len(data)} bytes, not {size}")
        return data

    def blobs(self):
        """(name, bytes) of all it holds, one at a time."""
        manifest = self.manifest
        for descriptor in (self.entry, manifest["config"], *manifest["layers"]):
            yield descriptor["digest"], self.blob(descriptor)

    def files(self):
        """(path, tar entry, first bytes) of every entry of every layer: what a
        later layer hides can still be pulled."""
        for layer in self.manifest["layers"]:
            packed = io.BytesIO(self.blob(layer))
            try:
                with tarfile.open(fileobj=packed, mode="r:*") as tar:
                    for entry in tar:
                        data = tar.extractfile(entry).read() if entry.isfile() else b""
                        yield str(PurePosixPath("/", entry.name))[1:], entry, data
            except (tarfile.TarError, EOFError, OSError, zlib.error) as e:
                what = f"{layer['digest']} cannot be read: {type(e).__name__}"
                raise Damaged(f"{self.path}: {what}") from None

    def size(self):
        """Bytes to download."""
        return sum(layer["size"] for layer in self.manifest["layers"])


# Shapes of credentials, and files that hold some.
_SECRET = re.compile(
    rb"-----BEGIN [A-Z ]*PRIVATE KEY-----\s+[A-Za-z0-9+/=]{16}"
    rb"|\bgh[pousr]_[A-Za-z0-9]{36}|\bgithub_pat_[A-Za-z0-9_]{36}"
    rb"|\bAKIA[A-Z0-9]{16}\b"
)
_SECRET_FILE = re.compile(
    r"(^|/)(\.env|\.netrc|\.npmrc|\.pypirc|\.git|\.docker|\.ssh|TOKEN|MACHINE_ID"
    r"|id_[a-z0-9]+|[^/]*\.key)(/|$)"
)
# What tools leave behind, and the tools that install others.
_LEFT_BEHIND = re.compile(
    r"(^|/)(\.cache|pip|setuptools|wheel|ensurepip|apt|gcc|cc1)(/|$)"
    r"|^(tmp|root|build|var/cache|var/lib/apt|var/log)/."
)


def _faults_of_files(archive):
    ours, packages, faults = set(), set(), []
    notices = False
    for path, entry, data in archive.files():
        if entry.mode & 0o6000:
            faults.append(f"{path} runs as its owner")
        if entry.isdir():
            continue
        if _SECRET_FILE.search(path) or _SECRET.search(data):
            faults.append(f"{path} looks like a secret")
        if _LEFT_BEHIND.search(path):
            faults.append(f"{path} was left behind")
        in_bin = PurePosixPath(path).parent.name in ("bin", "sbin", "libexec")
        program = data.startswith(b"\x7fELF") and ".so" not in path
        if (in_bin or program) and path != PYTHON:
            faults.append(f"{path} is a program")
        if path == NOTICES:
            notices = bool(data.strip())
        if path.startswith(SITE):
            name = path.removeprefix(SITE)
            top = name.partition("/")[0]
            if not top.endswith(".dist-info"):
                packages.add(top)
            if top == "fivenines_agent" and "/__pycache__/" not in path:
                ours.add(name)
    wanted, _others = loaded()
    faults += [f"{path} is in the image" for path in sorted(ours - wanted)]
    faults += [f"{path} is not in the image" for path in sorted(wanted - ours)]
    if packages != PACKAGES | {"fivenines_agent"}:
        faults.append(f"its packages are {', '.join(sorted(packages))}")
    if not notices:
        faults.append(f"{NOTICES} is not in the image, or empty")
    return faults


def _faults_of_settings(archive, arch):
    settings = archive.settings
    wanted = {
        "User": "65532:65532",
        "Entrypoint": [f"/{PYTHON}", "-m", "fivenines_agent.cluster"],
        "Cmd": None,
        "ExposedPorts": None,
        "Volumes": None,
    }
    for name, value in wanted.items():
        if (settings.get(name) or None) != value:
            yield f"{name} is {settings.get(name)}"
    # Both come with the base image.
    env = settings.get("Env") or []
    if not _has(env, [str]):
        raise Damaged(f"{archive.path}: its environment is {env}")
    names = {each.partition("=")[0] for each in env}
    if names != {"PATH", "SSL_CERT_FILE"}:
        yield f"it sets {', '.join(sorted(names))}"
    if archive.arch != arch:
        yield f"it is for {archive.arch}"
    if archive.version != version():
        yield f"its version is {archive.version}, the agent's {version()}"
    if archive.labels.get(LABEL + "source") != SOURCE:
        yield "it does not name its repository"


def check(path, arch):
    try:
        archive = Archive(path)
        faults = [*_faults_of_settings(archive, arch), *_faults_of_files(archive)]
    except Damaged as e:
        faults = [e]
    for fault in faults:
        print(f"::error::The {arch} image: {fault}")
    if not faults:
        print(f"{arch}: {archive.size() / 1e6:.1f} MB to download")
    return 1 if faults else 0


# Of the base images, of pip and of ours: where a hole is looked for.
LISTED = {
    "certifi",
    "fivenines_agent",
    "idna",
    "libc6",
    "libssl3t64",
    "python",
    "requests",
    "urllib3",
}


def components(path):
    listed = _parsed(Path(path).read_bytes(), {"packages": [{"name": str}]})
    if listed is None:
        print(f"::error::{path} is no list of components")
        return 1
    listed = listed["packages"]
    # The same name is spelled with either.
    names = {each["name"].replace("-", "_") for each in listed}
    missing = sorted(LISTED - names)
    if missing:
        print(f"::error::{path} does not list {', '.join(missing)}: {sorted(names)}")
        return 1
    print(f"{len(listed)} components")
    return 0


# Publishing

TRIES, PAUSE = 4, 15
# Seconds before a version that is absent is looked for again.
LATER = 60
# A tag that is no version (_versions).
MARKER = "not-a-version"
# Seconds for each wait on the registry, and the most bytes of an answer: an
# index of ours has less than 2 KB.
TIMEOUT, BODY_MAX = 30, 4 * 1024 * 1024
# A registry can say that a tag is unknown when it is there with another type.
MANIFESTS = ", ".join(
    (
        INDEX,
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    )
)


def _again(once, *args):
    """What once(*args) returns, tried again as long as it raises Refused."""
    for left in reversed(range(TRIES)):
        try:
            return once(*args)
        except Refused as e:
            print(e, file=sys.stderr)
            if not left:
                raise
        time.sleep(PAUSE)


def _skopeo(*args):
    """What it answers, once it ends well."""
    done = subprocess.run(
        ["skopeo", "--command-timeout", "10m", *args], capture_output=True, check=False
    )
    if done.returncode:
        said = done.stderr.decode("utf-8", "replace").strip() or "without a word"
        raise Refused(f"skopeo {args[0]} ended with {done.returncode}, {said}")
    return done.stdout


def _is_here(name):
    """A registry of this machine has no certificate."""
    return name.startswith("localhost:")


def _plain(name, option):
    return [f"--{option}=false"] * _is_here(name)


def _push(name, tag, directory):
    try:
        _skopeo(
            "copy",
            "--all",
            "--preserve-digests",
            f"--retry-times={TRIES - 1}",
            *_plain(name, "dest-tls-verify"),
            f"oci:{directory}",
            f"docker://{name}:{tag}",
        )
    except Refused as e:
        raise Refused(f"the push of {name}:{tag} failed: {e}") from None


def _tags(name, *wanted):
    """The registry's list, which has to name what is `wanted`. Without a tag,
    skopeo writes [], never null."""
    said = _skopeo("list-tags", *_plain(name, "tls-verify"), f"docker://{name}")
    answer = _parsed(said, {"Tags": [str]})
    if answer is None:
        raise Refused("skopeo list-tags did not answer with a list")
    for tag in wanted:
        if tag not in answer["Tags"]:
            raise Refused(f"the list does not name {tag}")
    return answer["Tags"]


def _versions(name):
    """The tags of `name`, from the registry's list, which can be an old one: a
    version it does not name may be there. That there is a list proves that the
    package is. A package nobody made yet has none, and neither has a registry
    that is out of order. A push tells them apart: of the marker, the same few
    bytes each time under a tag of its own, so it makes the package or changes
    nothing. The list that comes next has to name it."""
    try:
        return _again(_tags, name)
    except Refused:
        with tempfile.TemporaryDirectory() as directory:
            _marker(Path(directory))
            _push(name, MARKER, directory)
    try:
        return _again(_tags, name, MARKER)
    except Refused as e:
        raise Refused(f"the versions of {name} cannot be listed: {e}") from None


# What a tag holds, asked of the registry itself


def _get(url, **headers):
    """(status, headers, whole body). A redirection is an answer like any other:
    to follow it could give our account to another host."""
    try:
        parts = urlsplit(url)
        kind = http.client.HTTPSConnection
        if parts.scheme == "http":
            kind = http.client.HTTPConnection
        connection = kind(parts.netloc, timeout=TIMEOUT)
        try:
            path = parts.path + (f"?{parts.query}" if parts.query else "")
            connection.request("GET", path, headers=headers)
            answer = connection.getresponse()
            body = answer.read(BODY_MAX + 1)
        finally:
            connection.close()
    except (OSError, http.client.HTTPException, ValueError) as e:
        # Its text can quote a header, so our account.
        raise Refused(f"the registry gave no answer: {type(e).__name__}") from None
    # http.client says nothing of a body that ends before its length.
    if answer.length or len(body) > BODY_MAX:
        raise Refused(f"the registry answered {answer.status}, not whole or too long")
    return answer.status, answer.headers, body


def _json(status, body):
    try:
        return json.loads(body)
    except (ValueError, RecursionError):
        raise Refused(f"the registry answered {status}, and no JSON") from None


def _account(host):
    """The one the job logged in with, which skopeo pushes with too."""
    config = None
    with contextlib.suppress(OSError):
        said = (Path.home() / ".docker/config.json").read_bytes()
        config = _parsed(said, {"auths": {host: {"auth": str}}})
    if not config or not (account := config["auths"][host]["auth"]):
        raise Refused(f"docker is not logged in to {host}")
    return account


def _token(name, challenge):
    """What our account is worth to read `name`. It goes to the registry's own
    host, over TLS, or nowhere."""
    host, _, path = name.partition("/")
    kind, _, rest = challenge.partition(" ")
    said = dict(re.findall(r'(\w+)="([^"]*)"', rest))
    realm = said.get("realm", "")
    if kind.lower() != "bearer" or not realm.startswith(f"https://{host}/"):
        raise Refused("the registry wants our account sent elsewhere")
    query = {"service": said.get("service", host), "scope": f"repository:{path}:pull"}
    status, _headers, body = _get(
        f"{realm}?{urlencode(query)}", Authorization=f"Basic {_account(host)}"
    )
    match status, _json(status, body):
        case 200, {"token": str(token)} if token:
            return token
    raise Refused(f"the registry gave no token: {status}")


def _read(name, tag):
    """The digest behind NAME:TAG; None when the registry says that it has no
    such tag, in the one way it has to say it."""
    host, _, path = name.partition("/")
    scheme = "http" if _is_here(name) else "https"
    url = f"{scheme}://{host}/v2/{path}/manifests/{tag}"
    status, headers, body = _get(url, Accept=MANIFESTS)
    if status == 401:
        token = _token(name, headers.get("WWW-Authenticate", ""))
        status, _headers, body = _get(
            url, Accept=MANIFESTS, Authorization=f"Bearer {token}"
        )
    match status, _json(status, body):
        case 200, {"schemaVersion": 2}:
            return "sha256:" + hashlib.sha256(body).hexdigest()
        case 404, {"errors": [{"code": "MANIFEST_UNKNOWN"}]}:
            return None
    raise Refused(f"the registry answered {status}, which says nothing of {tag}")


def _read_listed(name, tag):
    digest = _read(name, tag)
    if digest is None:
        raise Refused(f"the registry answered that it has no {tag}")
    return digest


def _digest(name, tag, listed=True):
    """The digest behind NAME:TAG. None when the list does not name it either,
    and the registry says that it has no such tag."""
    try:
        return _again(_read_listed if listed else _read, name, tag)
    except Refused as e:
        there = "is" if listed else "may be"
        raise Refused(f"{name}:{tag} {there} there, and cannot be read: {e}") from None


def _download(name, digest, *options):
    """The whole of NAME@DIGEST, thrown away: skopeo compares each manifest,
    configuration and layer with its digest."""

    def once():
        with tempfile.TemporaryDirectory() as directory:
            _skopeo(
                "copy",
                "--all",
                "--preserve-digests",
                *_plain(name, "src-tls-verify"),
                *options,
                f"docker://{name}@{digest}",
                f"dir:{directory}/image",
            )

    try:
        _again(once)
    except Refused as e:
        raise Refused(f"{name}@{digest} cannot be downloaded whole: {e}") from None


def _write(directory, blobs, kind):
    """An OCI layout of `blobs`, of which the last, a `kind`, names the others;
    its digest."""
    here = directory / "blobs/sha256"
    here.mkdir(parents=True)
    for data in blobs:
        (here / hashlib.sha256(data).hexdigest()).write_bytes(data)
    entry = _descriptor(blobs[-1], kind)
    top = {"schemaVersion": 2, "manifests": [entry]}
    (directory / "index.json").write_text(json.dumps(top))
    (directory / "oci-layout").write_text('{"imageLayoutVersion": "1.0.0"}')
    return entry["digest"]


def _descriptor(data, kind):
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    return {"mediaType": kind, "digest": digest, "size": len(data)}


def _marker(directory):
    """An image of nothing; its label ties the package to this repository."""
    layer = bytes(1024)  # an empty tar
    config = {
        "architecture": "amd64",
        "os": "linux",
        "config": {"Labels": {LABEL + "source": SOURCE}},
        "rootfs": {"type": "layers", "diff_ids": [_descriptor(layer, "")["digest"]]},
    }
    config = json.dumps(config, sort_keys=True).encode("ascii")
    image = "application/vnd.oci.image."
    manifest = {
        "schemaVersion": 2,
        "mediaType": image + "manifest.v1+json",
        "config": _descriptor(config, image + "config.v1+json"),
        "layers": [_descriptor(layer, image + "layer.v1.tar")],
    }
    data = json.dumps(manifest, sort_keys=True).encode("ascii")
    return _write(directory, [layer, config, data], manifest["mediaType"])


def layout(archives, directory):
    """The images as one, in the OCI layout `directory`; its digest."""
    blobs, entries = [], []
    for archive in archives:
        blobs += [data for _digest, data in archive.blobs()]
        entry = {key: archive.entry[key] for key in ("mediaType", "digest", "size")}
        platform = {"architecture": archive.arch, "os": archive.config["os"]}
        entries.append({**entry, "platform": platform})
    index = {
        "schemaVersion": 2,
        "mediaType": INDEX,
        "manifests": entries,
        "annotations": {
            LABEL + "source": SOURCE,
            LABEL + "version": archives[0].version,
        },
    }
    blobs.append(json.dumps(index, sort_keys=True).encode("ascii"))
    return _write(directory, blobs, INDEX)


def _published(name, wanted):
    """The digest behind NAME:VERSION, None when it is absent. The list and the
    registry have to say so twice: one wrong answer of each is not enough."""
    there = _digest(name, wanted, listed=wanted in _versions(name))
    if there is None:
        time.sleep(LATER)
        now = _digest(name, wanted, listed=wanted in _again(_tags, name))
        if now is not None:
            raise Refused(f"{name}:{wanted} was absent, then there, as {now}")
    return there


def _publish(name, wanted, directory, digest):
    """Puts the layout `directory` under NAME:VERSION, unless other bytes are
    there."""
    there = _published(name, wanted)
    if there == digest:
        try:
            return _download(name, digest)
        except Refused:
            pass  # said already; the registry gets the same bytes again
    elif there is None:
        print(f"The registry answered that it has no {wanted}", file=sys.stderr)
    else:
        raise Refused(f"{name}:{wanted} is already published, as {there}")
    try:
        _push(name, wanted, directory)
        if (now := _digest(name, wanted)) != digest:
            raise Refused(f"{name}:{wanted} is {now} after the push of {digest}")
        _download(name, digest)
    except Refused as e:
        raise Unproven(e) from None


def publish(name, wanted, *paths):
    """The digest of NAME:VERSION, and of the image of each architecture.

    A version has one image because a run has one: kubernetes-image.yml keeps
    the image that the run already has, and `release` refuses the same tag in
    another run. What the registry answers here is only the second barrier: it
    has no push "only if absent"."""
    archives = sorted(map(Archive, paths), key=lambda archive: archive.arch)
    if tuple(archive.arch for archive in archives) != ARCHITECTURES:
        raise Refused(f"one image for each of {' and '.join(ARCHITECTURES)}")
    for archive in archives:
        if archive.version != wanted:
            raise Refused(f"{archive.path} is version {archive.version}, not {wanted}")
    with tempfile.TemporaryDirectory() as directory:
        digest = layout(archives, Path(directory))
        _publish(name, wanted, directory, digest)
    return {"digest": digest, **{it.arch: it.entry["digest"] for it in archives}}


CHART = "application/vnd.cncf.helm."


def publish_chart(name, wanted, path):
    """The digest of the chart NAME:VERSION, stored as `helm push` stores one:
    Helm itself writes the date in it, so no two pushes are the same."""
    chart = name.rpartition("/")[2]
    try:
        with tarfile.open(path, "r:gz") as tar:
            text = tar.extractfile(f"{chart}/Chart.yaml").read().decode("utf-8")
        said = dict(re.findall(r'(?m)^(\w+): "?([^"\n]*)"?$', text))
        keys = ("apiVersion", "appVersion", "name", "version")
        config = {key: said[key] for key in keys}
    # AttributeError: it is there, and no file.
    except (LookupError, AttributeError, ValueError, tarfile.TarError, EOFError) as e:
        raise Damaged(f"{path} is no chart: {type(e).__name__}") from None
    if (said["name"], said["version"]) != (chart, wanted):
        raise Refused(f"{path} is {said['name']} {said['version']}, not {wanted}")
    config = json.dumps(config).encode("ascii")
    data = Path(path).read_bytes()
    kind = "application/vnd.oci.image.manifest.v1+json"
    manifest = {
        "schemaVersion": 2,
        "mediaType": kind,
        "config": _descriptor(config, CHART + "config.v1+json"),
        "layers": [_descriptor(data, CHART + "chart.content.v1.tar+gzip")],
        "annotations": {LABEL + "source": SOURCE, LABEL + "version": wanted},
    }
    manifest = json.dumps(manifest).encode("ascii")
    with tempfile.TemporaryDirectory() as directory:
        digest = _write(Path(directory), [data, config, manifest], kind)
        _publish(name, wanted, directory, digest)
    return {"digest": digest}


def public(name, digest):
    try:
        _download(name, digest, "--src-no-creds")
    except Refused as e:
        print(
            f"::error::It is published, and nobody can download it without an "
            f"account: {e}. A new package is private: make it public in its "
            'settings on GitHub, once, then "Re-run failed jobs".'
        )
        return 1
    print(f"Anybody can download {name}@{digest}")
    return 0


def main(what, *args):
    if what == "check":
        return check(*args)
    if what == "components":
        return components(*args)
    if what == "public":
        return public(*args)
    publishes = {"publish": publish, "publish-chart": publish_chart}
    if what not in publishes:
        print(__doc__.partition("\n\nA version")[0], file=sys.stderr)
        return 2
    try:
        digests = publishes[what](*args)
    except Refused as e:
        known = "This version was not pushed"
        if isinstance(e, Unproven):
            known = "This version may be published, and was not proven whole"
        print(
            f'::error::{known}: {e}. For a release, "Re-run '
            'failed jobs" tries again; "Re-run all jobs" cannot, since the '
            "release is already out."
        )
        return 1
    lines = "".join(f"{key}={value}\n" for key, value in digests.items())
    print(lines, end="")
    if output := os.environ.get("GITHUB_OUTPUT"):
        with open(output, "a", encoding="ascii") as f:
            f.write(lines)
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
