#!/usr/bin/env python3
"""Checks and publishes the image of the Kubernetes agent (kubernetes/image/).

    kubernetes_image.py check ARCHIVE ARCH
        what an image's OCI archive holds and how it starts; exits 1 with each
        thing that should not be there, or is missing
    kubernetes_image.py components FILE
        that its list of components (SPDX JSON) names those that matter
    kubernetes_image.py publish NAME VERSION ARCHIVE ARCHIVE
        puts one archive per architecture under NAME:VERSION, with skopeo

A version is published once: the very same bytes again are fine, so a job that
stopped half-way can run again, and any others are refused. An error of the
registry is never taken for the absence of a version (_prove_absent).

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
    """Nothing was published. The text says why."""


TRIES, PAUSE = 4, 15

WORKFLOW = ".github/workflows/kubernetes-image-publish.yml"
# Versions that have WORKFLOW and never published anything, because what they
# publish with is at fault: to run their job again runs the same program. The
# pull request that repairs it adds them here, or no version could ever make
# the package.
NEVER_PUBLISHED = ()


def _skopeo(*args):
    """(exit status, stdout, stderr)."""
    done = subprocess.run(
        ["skopeo", "--command-timeout", "10m", *args], capture_output=True, check=False
    )
    return done.returncode, done.stdout, done.stderr.decode("utf-8", "replace").strip()


def _ask(*args):
    """(stdout, None), or (None, what the registry said last): an error never
    tells what the registry has."""
    for left in reversed(range(TRIES)):
        status, out, said = _skopeo(*args)
        if status == 0:
            return out, None
        print(f"skopeo {args[0]}: {said}", file=sys.stderr)
        if left:
            time.sleep(PAUSE)
    return None, said


def published(reference, *options):
    """The digest behind `reference`, None when it cannot be read."""
    raw, _said = _ask("inspect", "--raw", *options, reference)
    return None if raw is None else "sha256:" + hashlib.sha256(raw).hexdigest()


def _git(*args):
    done = subprocess.run(
        ["git", "-C", str(REPO), *args], capture_output=True, check=False
    )
    if done.returncode:
        said = done.stderr.decode("utf-8", "replace").strip()
        raise Refused(f"git {args[0]} failed: {said}")
    return done.stdout.decode("utf-8", "replace").splitlines()


def _numbers(version):
    return tuple(map(int, version.split(".")))


def _elders(version):
    """The older versions that may have made the package, the oldest first."""
    tags = [
        tag[1:]
        for tag in _git("tag")
        if re.fullmatch(r"v[0-9]+[.][0-9]+[.][0-9]+", tag)
    ]
    older = [tag for tag in tags if _numbers(tag) < _numbers(version)]
    if not older:
        raise Refused("no older version's tag in this copy of the repository")
    return [
        tag
        for tag in sorted(older, key=_numbers)
        if tag not in NEVER_PUBLISHED
        and _git("ls-tree", "--name-only", f"refs/tags/v{tag}", "--", WORKFLOW)
    ]


def _prove_absent(name, version, *options):
    """Refuses unless NAME:VERSION, which could not be read, is not there. The
    list of the versions says so. A package nobody made yet has no list: then
    git says that this version is the first to publish.

    Without a list, the first version, or a fix of an older line tagged later,
    writes its own tag alone, which was never published: `release` refuses a
    version that is out. Its failed jobs run again after a push that went well
    write the same bytes: the files are those of the first try."""
    listed, said = _ask("list-tags", *options, f"docker://{name}")
    if listed is not None:
        if version in (json.loads(listed)["Tags"] or ()):
            raise Refused(f"{name}:{version} is there, and cannot be read")
        return
    if elders := _elders(version):
        raise Refused(
            f"cannot tell whether {name}:{version} is there: neither it nor the "
            f"list of the versions can be read ({said}). If none was ever "
            f"published, run the failed jobs of v{elders[0]} again, or have the "
            f"pull request that repairs them add it to NEVER_PUBLISHED in "
            f"ci/kubernetes_image.py"
        )


def layout(archives, directory):
    """The images as one, in the OCI layout `directory`; its digest."""
    blobs = directory / "blobs/sha256"
    blobs.mkdir(parents=True)
    entries = []
    for archive in archives:
        for digest, data in archive.blobs():
            (blobs / digest.partition(":")[2]).write_bytes(data)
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
    data = json.dumps(index, sort_keys=True).encode("ascii")
    digest = hashlib.sha256(data).hexdigest()
    (blobs / digest).write_bytes(data)
    entry = {"mediaType": INDEX, "digest": f"sha256:{digest}", "size": len(data)}
    top = {"schemaVersion": 2, "manifests": [entry]}
    (directory / "index.json").write_text(json.dumps(top))
    (directory / "oci-layout").write_text('{"imageLayoutVersion": "1.0.0"}')
    return entry["digest"]


def _missing(name, archives, *options):
    """The architectures whose image the registry does not give: it may well
    have the index that names them."""
    missing = []
    for archive in archives:
        digest = archive.entry["digest"]
        there = published(f"docker://{name}@{digest}", *options)
        if there is None:
            missing.append(archive.arch)
        elif there != digest:  # skopeo does not look
            raise Refused(f"{name} answers {there} when asked for {digest}")
    return missing


def publish(name, wanted, *paths):
    """The digest of NAME:VERSION, and of the image of each architecture."""
    archives = sorted(map(Archive, paths), key=lambda archive: archive.arch)
    if tuple(archive.arch for archive in archives) != ARCHITECTURES:
        raise Refused(f"one image for each of {' and '.join(ARCHITECTURES)}")
    for archive in archives:
        if archive.version != wanted:
            raise Refused(f"{archive.path} is version {archive.version}, not {wanted}")
    reference = f"docker://{name}:{wanted}"
    local = name.startswith("localhost:")
    options = ["--tls-verify=false"] * local
    with tempfile.TemporaryDirectory() as directory:
        digest = layout(archives, Path(directory))
        there = published(reference, *options)
        if there is None:
            _prove_absent(name, wanted, *options)
        elif there != digest:
            raise Refused(f"{name}:{wanted} is already published, as {there}")
        if there is None or _missing(name, archives, *options):
            status, _out, said = _skopeo(
                "copy",
                "--all",
                "--preserve-digests",
                f"--retry-times={TRIES - 1}",
                *["--dest-tls-verify=false"] * local,
                f"oci:{directory}",
                reference,
            )
            if status:
                raise Refused(f"the push failed: {said}")
    now = published(reference, *options)
    if now != digest:
        raise Refused(f"{name}:{wanted} is {now} after the push of {digest}")
    if missing := _missing(name, archives, *options):
        raise Refused(f"{name}:{wanted} has no image for {' and '.join(missing)}")
    return {"digest": digest, **{it.arch: it.entry["digest"] for it in archives}}


def main(what, *args):
    if what == "check":
        return check(*args)
    if what == "components":
        return components(*args)
    try:
        digests = publish(*args)
    except Refused as e:
        print(
            f'::error::The image is not published: {e}. For a release, "Re-run '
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
