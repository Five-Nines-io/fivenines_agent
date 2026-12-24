#!/usr/bin/env python3
"""Checks and publishes the image of the Kubernetes agent (kubernetes/image/).

    kubernetes_image.py check ARCHIVE ARCH
        what an image's OCI archive holds and how it starts; exits 1 with each
        thing that should not be there, or is missing
    kubernetes_image.py components FILE
        that its list of components (SPDX JSON) names those that matter
    kubernetes_image.py publish NAME VERSION ARCHIVE ARCHIVE
        puts one archive per architecture under NAME:VERSION, with skopeo
    kubernetes_image.py public NAME DIGEST
        that anybody can download it, without an account

A version is published once: the very same bytes again are fine, so a job that
stopped half-way can run again, and any others are refused. A version is absent
when the registry's list does not name it and the registry, asked for it, says
that it knows no such thing; never because of another error (publish).

Standard library only: the release publishes with the runner's own Python.
"""

import ast
import hashlib
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
from pathlib import Path, PurePosixPath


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


# An image, from its archive


class Archive:
    """An OCI archive of one image, as buildx writes it."""

    def __init__(self, path):
        self.path = path
        self._tar = tarfile.open(path)
        (self.entry,) = json.load(self._tar.extractfile("index.json"))["manifests"]
        self.manifest = json.loads(self.blob(self.entry["digest"]))
        if "config" not in self.manifest:
            raise ValueError(f"{path} holds more than one image")
        self.config = json.loads(self.blob(self.manifest["config"]["digest"]))
        self.arch = self.config["architecture"]
        self.version = self.settings.get("Labels", {}).get(LABEL + "version")

    @property
    def settings(self):
        return self.config["config"]

    def _open(self, digest):
        return self._tar.extractfile("blobs/" + digest.replace(":", "/"))

    def blob(self, digest):
        data = self._open(digest).read()
        if "sha256:" + hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f"{self.path}: {digest} is not what it says")
        return data

    def blobs(self):
        """(name, bytes) of all it holds, one at a time."""
        digests = [self.entry["digest"], self.manifest["config"]["digest"]]
        digests += [layer["digest"] for layer in self.manifest["layers"]]
        for digest in digests:
            yield digest, self.blob(digest)

    def files(self):
        """(path, tar entry, first bytes) of every entry of every layer: what a
        later layer hides can still be pulled."""
        for layer in self.manifest["layers"]:
            with tarfile.open(fileobj=self._open(layer["digest"]), mode="r:*") as tar:
                for entry in tar:
                    data = tar.extractfile(entry).read() if entry.isfile() else b""
                    yield str(PurePosixPath("/", entry.name))[1:], entry, data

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
    names = {each.partition("=")[0] for each in settings.get("Env") or ()}
    if names != {"PATH", "SSL_CERT_FILE"}:
        yield f"it sets {', '.join(sorted(names))}"
    if archive.arch != arch:
        yield f"it is for {archive.arch}"
    if archive.version != version():
        yield f"its version is {archive.version}, the agent's {version()}"
    if settings.get("Labels", {}).get(LABEL + "source") != SOURCE:
        yield "it does not name its repository"


def check(path, arch):
    archive = Archive(path)
    faults = [*_faults_of_settings(archive, arch), *_faults_of_files(archive)]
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
    listed = json.loads(Path(path).read_text(encoding="utf-8"))["packages"]
    # The same name is spelled with either.
    names = {each["name"].replace("-", "_") for each in listed}
    missing = sorted(LISTED - names)
    if missing:
        print(f"::error::{path} does not list {', '.join(missing)}: {sorted(names)}")
        return 1
    print(f"{len(listed)} components")
    return 0


# Publishing


class Refused(Exception):
    """The version was not pushed. The text says why."""


class Unproven(Refused):
    """Its push was tried: it may be there, and was not proven whole."""


TRIES, PAUSE = 4, 15
# A tag that is no version (_versions).
MARKER = "not-a-version"
# How skopeo ends when a package is there and has no such tag. Not the same words
# in the page of a proxy, which it quotes after a status and a comma.
_UNKNOWN = re.compile(r': manifest unknown"?$')


def _skopeo(*args):
    """(exit status, stdout, stderr)."""
    done = subprocess.run(
        ["skopeo", "--command-timeout", "10m", *args], capture_output=True, check=False
    )
    return done.returncode, done.stdout, done.stderr.decode("utf-8", "replace").strip()


def _ask(*args, holds=b"", ends=None):
    """(stdout, None), or (None, what skopeo said last): tried again until it
    answers, with `holds` in the answer, or fails with what `ends` matches."""
    for left in reversed(range(TRIES)):
        status, out, said = _skopeo(*args)
        if status == 0 and holds in out:
            return out, None
        if status == 0:  # a warning is no reason
            said = f"{holds.decode()} is not in the answer"
        print(f"skopeo {args[0]}: {said}", file=sys.stderr)
        if ends and ends.search(said):
            break
        if left:
            time.sleep(PAUSE)
    return None, said


def _plain(name, option):
    """A registry of this machine has no certificate."""
    return [f"--{option}=false"] * name.startswith("localhost:")


def _push(name, tag, directory):
    status, _out, said = _skopeo(
        "copy",
        "--all",
        "--preserve-digests",
        f"--retry-times={TRIES - 1}",
        *_plain(name, "dest-tls-verify"),
        f"oci:{directory}",
        f"docker://{name}:{tag}",
    )
    if status:
        raise Refused(f"the push of {name}:{tag} failed: {said}")


def _versions(name):
    """The tags of `name`, from the registry's list, which can be an old one: a
    version it does not name may be there. That there is a list proves that the
    package is. A package nobody made yet has none, and neither has a registry
    that is out of order. A push tells them apart: of the marker, the same few
    bytes each time under a tag of its own, so it makes the package or changes
    nothing. The list that comes next has to name it."""
    ask = ["list-tags", *_plain(name, "tls-verify"), f"docker://{name}"]
    listed, _said = _ask(*ask)
    if listed is None:
        with tempfile.TemporaryDirectory() as directory:
            _marker(Path(directory))
            _push(name, MARKER, directory)
        listed, said = _ask(*ask, holds=f'"{MARKER}"'.encode("ascii"))
        if listed is None:
            raise Refused(f"the versions of {name} cannot be listed: {said}")
    return json.loads(listed)["Tags"] or ()


def _digest(name, tag, listed=True):
    """The digest behind NAME:TAG. None when the list does not name it either,
    and the registry says that it has no such tag."""
    ask = ["inspect", "--raw", *_plain(name, "tls-verify"), f"docker://{name}:{tag}"]
    raw, said = _ask(*ask, holds=b"{", ends=None if listed else _UNKNOWN)
    if raw is None:
        if not listed and _UNKNOWN.search(said):
            return None
        there = "is" if listed else "may be"
        raise Refused(f"{name}:{tag} {there} there, and cannot be read: {said}")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _unreadable(name, digest, *options):
    """Why the whole of NAME@DIGEST cannot be downloaded, None when it can.
    skopeo compares each manifest, configuration and layer with its digest."""
    with tempfile.TemporaryDirectory() as directory:
        _out, said = _ask(
            "copy",
            "--all",
            "--preserve-digests",
            *_plain(name, "src-tls-verify"),
            *options,
            f"docker://{name}@{digest}",
            f"dir:{directory}/image",
        )
    return said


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


def publish(name, wanted, *paths):
    """The digest of NAME:VERSION, and of the image of each architecture."""
    archives = sorted(map(Archive, paths), key=lambda archive: archive.arch)
    if tuple(archive.arch for archive in archives) != ARCHITECTURES:
        raise Refused(f"one image for each of {' and '.join(ARCHITECTURES)}")
    for archive in archives:
        if archive.version != wanted:
            raise Refused(f"{archive.path} is version {archive.version}, not {wanted}")
    with tempfile.TemporaryDirectory() as directory:
        digest = layout(archives, Path(directory))
        there = _digest(name, wanted, listed=wanted in _versions(name))
        if there not in (None, digest):
            raise Refused(f"{name}:{wanted} is already published, as {there}")
        if there is None or _unreadable(name, digest):
            try:
                _push(name, wanted, directory)
                if (now := _digest(name, wanted)) != digest:
                    raise Refused(
                        f"{name}:{wanted} is {now} after the push of {digest}"
                    )
                if said := _unreadable(name, digest):
                    raise Refused(f"{name}:{wanted} cannot be downloaded whole: {said}")
            except Refused as e:
                raise Unproven(e) from None
    return {"digest": digest, **{it.arch: it.entry["digest"] for it in archives}}


def public(name, digest):
    if said := _unreadable(name, digest, "--src-no-creds"):
        print(
            f"::error::{name} is published, and nobody can download it without an "
            f"account ({said}). A new package is private: make it public in its "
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
    try:
        digests = publish(*args)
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
