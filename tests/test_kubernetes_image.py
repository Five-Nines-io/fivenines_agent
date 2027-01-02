"""The image of the Kubernetes agent (kubernetes/image/) and what goes around
it, all of it without Docker: what goes in, the script that checks an image,
the one that publishes it, the workflows that run both, and the liveness probe.

GitHub alone builds the image; tests/kubernetes_image.py starts it there.
"""

import base64
import functools
import gzip
import hashlib
import http.server
import importlib.util
import io
import json
import os
import re
import runpy
import stat
import subprocess
import sys
import tarfile
import textwrap
import threading
import time
import tomllib
import urllib.parse
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from fivenines_agent import cli
from fivenines_agent.cluster import alive, loop, settings
from tests import kubernetes_api, kubernetes_image, test_kubernetes_loop


ROOT = Path(__file__).resolve().parent.parent
IMAGE = ROOT / "kubernetes/image"
WORKFLOWS = ROOT / ".github/workflows"
SCRIPT = ROOT / "ci/kubernetes-image.sh"
posix = pytest.mark.skipif(sys.platform == "win32", reason="runs shell scripts")

OTHER = test_kubernetes_loop.OTHER
environ = test_kubernetes_loop.environ  # two fixtures
world = test_kubernetes_loop.world


def _module(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


images = _module(ROOT / "ci/kubernetes_image.py")
prepare = _module(IMAGE / "prepare.py")


# What goes in


def _dockerfile():
    text = (IMAGE / "Dockerfile").read_text(encoding="utf-8")
    lines = [line for line in text.splitlines() if not line.startswith("#")]
    return "\n".join(lines).replace("\\\n", " ")


def test_the_image_takes_what_the_program_loads_and_nothing_else():
    copied = set()
    for line in re.findall(r"(?m)^COPY (fivenines_agent/.*)$", _dockerfile()):
        *sources, _to = line.split()
        for source in sources:
            found = sorted(ROOT.glob(source))
            assert found, source
            copied |= {path.relative_to(ROOT).as_posix() for path in found}
    ours, packages = images.loaded()
    assert copied == ours
    assert len(ours) > 25 and "fivenines_agent/agent.py" not in ours
    # Asked for by name, or brought by one that is.
    assert packages == {"certifi", "dotenv", "requests", "urllib3"}
    modules = {{"python-dotenv": "dotenv"}.get(name, name) for name in prepare.DIRECT}
    assert modules == packages < images.PACKAGES


def test_a_relative_import_is_not_missed(tmp_path):
    (tmp_path / "it.py").write_text("from . import other\n")
    with pytest.raises(ValueError, match="relative"):
        list(images._imported(tmp_path / "it.py"))


def test_the_packages_are_those_of_the_lock_with_their_hashes():
    lock = tomllib.loads((ROOT / "poetry.lock").read_text(encoding="utf-8"))
    pins = prepare.requirements(lock).splitlines()
    names = {line.partition("==")[0].replace("-", "_") for line in pins}
    assert {"dotenv" if n == "python_dotenv" else n for n in names} == images.PACKAGES
    locked = {each["name"]: each for each in lock["package"]}
    for line in pins:
        pin, *hashes = line.split()
        name, _, version = pin.partition("==")
        assert version == locked[name]["version"]
        wanted = {f"--hash={file['hash']}" for file in locked[name]["files"]}
        assert set(hashes) == wanted and len(hashes) > 1


def test_every_download_of_the_build_is_pinned():
    text = _dockerfile()
    froms = re.findall(r"(?m)^FROM (\S+)", text)
    assert len(froms) == 2
    assert all(re.search(r"@sha256:[0-9a-f]{64}$", image) for image in froms)
    # One Debian for both: Python runs on the second one's OpenSSL and libc.
    assert re.match(r"python:3\.11\.\d+-slim-trixie@", froms[0])
    assert froms[1].startswith("gcr.io/distroless/base-debian13:nonroot@")
    installs = re.findall(r"pip install .*", text)
    assert len(installs) == 1
    for option in ("--require-hashes", "--no-deps", "--only-binary :all:"):
        assert option in installs[0]
    assert not re.search(r"curl|wget|apt|ADD |https?://(?!github\.com/Five)", text)
    # The script's own, and the same BuildKit as the other builds.
    script = SCRIPT.read_text(encoding="utf-8")
    pins = dict(re.findall(r"(?m)^(BUILDKIT|SYFT|REGISTRY)=(\S+)$", script))
    assert len(pins) == 3
    assert all(re.search(r":[\w.]+@sha256:[0-9a-f]{64}$", pin) for pin in pins.values())
    build = (WORKFLOWS / "build-release.yml").read_text(encoding="utf-8")
    assert f"BUILDKIT_IMAGE: '{pins['BUILDKIT']}'" in build


def test_dependabot_sees_the_base_images():
    text = (ROOT / ".github/dependabot.yml").read_text(encoding="utf-8")
    entry = text.split("package-ecosystem: docker\n")[1].split("package-ecosystem")[0]
    assert "directory: /kubernetes/image\n" in entry
    assert "dependency-name: python\n" in entry and "semver-minor" in entry


def test_the_notices_are_those_of_the_python_of_the_image():
    """Another Python: its source is read again before this is green."""
    text = _dockerfile()
    python = re.search(r"(?m)^FROM python:(3\.11\.\d+)-", text)[1]
    notices = (IMAGE / "PYTHON_NOTICES").read_text(encoding="utf-8")
    first = notices.partition("\n")[0]
    assert first == f"THE NOTICES OF WHAT OTHERS WROTE IN PYTHON {python}"
    copied = f"COPY kubernetes/image/PYTHON_NOTICES /{images.NOTICES}"
    # Of the last stage, the one that is published.
    assert copied in text.split("\nFROM ")[1].splitlines()


def test_the_agent_gets_its_version(tmp_path, monkeypatch):
    app = tmp_path / "app"
    (app / "bin").mkdir(parents=True)
    (app / "bin/idna").write_text("a command")
    (app / "module.py").write_text("print()\n")
    prepare.main("app", ROOT / "pyproject.toml", app)
    assert not (app / "bin").exists()
    assert len(list((app / "__pycache__").glob("module.*.pyc"))) == 1
    found = subprocess.run(
        # Without the packages of this machine, where the agent has a version too.
        [sys.executable, "-I", "-S", "-c", "import importlib.metadata as m, sys;"
         "sys.path.insert(0, sys.argv[1]);"
         "print(m.version('fivenines_agent'))", app],
        capture_output=True, text=True, cwd=tmp_path,
    )  # fmt: skip
    assert found.stdout.strip() == images.version()
    (app / "broken.py").write_text("print(\n")
    with pytest.raises(SystemExit, match="does not compile"):
        prepare.compiled(app)


def test_python_goes_in_without_what_the_agent_never_loads(tmp_path):
    prefix, out = tmp_path / "usr", tmp_path / "out"
    kept = ["os.py", "test/__init__.py", "json/__init__.py", "lib-dynload/_ssl.so"]
    left = ["ensurepip/__init__.py", "lib-dynload/_sqlite3.cpython-311.so"]
    left += ["site-packages/pip/__init__.py", "config-3.11-x86_64/libpython3.11.a"]
    top = prefix / "lib/python3.11"
    for name in ["json/tool.py", *kept, *left]:
        (top / name).parent.mkdir(parents=True, exist_ok=True)
        (top / name).write_text("")
    # Only at the top: a package may hold a directory of the same name.
    (top / "test/__init__.py").rename(top / "json/test.py")
    (top / "test").rmdir()
    (prefix / "bin").mkdir()
    (prefix / "bin/python3.11").write_text("")
    (prefix / "bin/pip").write_text("")
    (prefix / "lib/libpython3.11.so.1.0").write_text("")
    prepare.main("python", prefix, out)
    found = {path.relative_to(out).as_posix() for path in out.rglob("*.*")}
    found -= {name for name in found if "__pycache__" in name}
    assert found == {
        "bin/python3.11",
        "lib/libpython3.11.so.1.0",
        "lib/python3.11",
        "lib/python3.11/os.py",
        "lib/python3.11/json/__init__.py",
        "lib/python3.11/json/test.py",
        "lib/python3.11/json/tool.py",
        "lib/python3.11/lib-dynload/_ssl.so",
    }
    # With its bytecode, never compared with the source: flag 1.
    (bytecode,) = (out / "lib/python3.11/__pycache__").glob("os.*.pyc")
    assert bytecode.read_bytes()[4:8] == b"\1\0\0\0"


def test_the_pins_are_printed_for_pip(capsys):
    prepare.main("requirements", ROOT / "poetry.lock")
    assert "\nrequests==" in capsys.readouterr().out


# The check of an image


def _layer(files):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as tar:
        for name, content in files.items():
            entry = tarfile.TarInfo(name)
            content, entry.mode = content if isinstance(content, tuple) else (content, 0o644)  # fmt: skip
            entry.size = len(content)
            tar.addfile(entry, io.BytesIO(content))
    return data.getvalue()


def _put(tree, where, value):
    """`tree`, with `value` at the path `where`."""
    if not where:
        return value
    here = tree
    for key in where[:-1]:
        here = here[key]
    here[where[-1]] = value
    return tree


def _archive(
    path,
    arch="amd64",
    version=None,
    hidden=None,
    omit=(),
    altered=(None, (), None),
    layer=None,
    notices=b"What others wrote",
    **changes,
):
    """An OCI archive that is right, but for the changes. `altered` is (which of
    its three texts, where in it, the value put there), `layer` the bytes of one
    more layer, `notices` those of NOTICES (None: no such file)."""
    altered, where, value = altered

    def written(what, tree):
        return json.dumps(_put(tree, where, value) if what == altered else tree)

    ours, _packages = images.loaded()
    files = {images.PYTHON: b"\x7fELF", "usr/lib/libc.so.6": b"\x7fELF"}
    files["etc/passwd"] = b"nonroot:x:65532:65532::/home/nonroot:/sbin/nologin\n"
    for name in {*ours, *(f"{name}/__init__.py" for name in images.PACKAGES)}:
        files[images.SITE + name] = b""
    files[images.SITE + "idna-3.15.dist-info/METADATA"] = b""
    files[images.SITE + "fivenines_agent/__pycache__/cli.cpython-311.pyc"] = b""
    for name in omit:
        del files[images.SITE + name]
    if notices is not None:
        files[images.NOTICES] = notices
    blobs = {}

    def descriptor(data, kind):
        digest = hashlib.sha256(data).hexdigest()
        blobs[digest] = data
        return {
            "mediaType": f"application/vnd.oci.image.{kind}",
            "digest": f"sha256:{digest}",
            "size": len(data),
        }

    config = {
        "User": "65532:65532",
        "Env": ["PATH=/usr/local/bin", "SSL_CERT_FILE=/etc/ssl/certs/it.crt"],
        "Entrypoint": ["/usr/local/bin/python3.11", "-m", "fivenines_agent.cluster"],
        "Labels": {
            "org.opencontainers.image.source": images.SOURCE,
            "org.opencontainers.image.version": version or images.version(),
        },
        **changes,
    }
    layers = [_layer(hidden or {}), _layer(files), *([layer] if layer else [])]
    config = {"architecture": arch, "os": "linux", "config": config}
    config = written("config", config).encode()
    manifest = {
        "schemaVersion": 2,
        "config": descriptor(config, "config.v1+json"),
        "layers": [descriptor(layer, "layer.v1.tar+gzip") for layer in layers],
    }
    manifest = written("manifest", manifest).encode()
    entry = descriptor(manifest, "manifest.v1+json")
    with tarfile.open(path, "w") as tar:
        parts = {f"blobs/sha256/{digest}": data for digest, data in blobs.items()}
        parts["index.json"] = written("index", {"manifests": [entry]}).encode()
        for name, data in parts.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return path


def test_a_right_image_passes(tmp_path, capsys):
    assert images.main("check", _archive(tmp_path / "it.tar"), "amd64") == 0
    assert "MB to download" in capsys.readouterr().out


SITE = images.SITE
KEY = ec.generate_private_key(ec.SECP256R1()).private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption(),
)


@pytest.mark.parametrize(
    "changes, said",
    [
        ({"hidden": {SITE + "fivenines_agent/docker.py": b""}}, "docker.py is in"),
        ({"hidden": {SITE + "psutil/__init__.py": b""}}, "psutil"),
        ({"omit": ["fivenines_agent/cluster/alive.py"]}, "alive.py is not in"),
        ({"omit": ["idna/__init__.py"]}, "its packages are"),
        ({"hidden": {"usr/bin/sh": b"\x7fELF"}}, "usr/bin/sh is a program"),
        ({"hidden": {"usr/local/bin/pip": b"#!"}}, "bin/pip is a program"),
        ({"hidden": {"usr/lib/gcc/x86_64/cc1": b"\x7fELF"}}, "cc1 is a program"),
        ({"hidden": {"opt/tool": b"\x7fELF"}}, "opt/tool is a program"),
        ({"hidden": {images.PYTHON: (b"\x7fELF", 0o4755)}}, "runs as its owner"),
        ({"hidden": {"var/cache/apt/pkgcache": b""}}, "left behind"),
        ({"hidden": {"root/.cache/pip/http/1": b""}}, "left behind"),
        ({"hidden": {"tmp/requirements.txt": b""}}, "left behind"),
        ({"hidden": {"./tmp/it": b""}}, "left behind"),
        ({"hidden": {"etc/fivenines_agent/TOKEN": b"x"}}, "like a secret"),
        ({"hidden": {SITE + "notes": b"x\n" + KEY}}, "like a secret"),
        ({"hidden": {"etc/it": b"ghp_" + b"a1" * 18}}, "like a secret"),
        ({"notices": None}, "python3.11/copyright is not in the image"),
        ({"notices": b"\n"}, "python3.11/copyright is not in the image"),
        ({"User": "nonroot"}, "User is nonroot"),
        ({"User": ""}, "User is"),
        ({"Entrypoint": ["python3.11"]}, "Entrypoint is"),
        ({"Cmd": ["--debug"]}, "Cmd is"),
        ({"ExposedPorts": {"8080/tcp": {}}}, "ExposedPorts is"),
        ({"Volumes": {"/data": {}}}, "Volumes is"),
        ({"Env": ["PATH=/", "SSL_CERT_FILE=/x", "TOKEN=x"]}, "it sets"),
        ({"arch": "arm64"}, "it is for arm64"),
        ({"version": "1.0.0"}, "its version is 1.0.0"),
        ({"Labels": {}}, "does not name its repository"),
    ],
)
def test_an_image_with_anything_else_is_refused(tmp_path, capsys, changes, said):
    archive = _archive(tmp_path / "it.tar", **changes)
    assert images.main("check", archive, "amd64") == 1
    lines = capsys.readouterr().out.splitlines()
    assert any(line.startswith("::error::") and said in line for line in lines), lines


@pytest.fixture
def loaded(monkeypatch):
    """Worked out once, for the tests that make many archives."""
    monkeypatch.setattr(images, "loaded", functools.cache(images.loaded))


def _said(capsys, *args):
    """What a command says of what it refuses."""
    assert images.main(*args) == 1
    lines = capsys.readouterr().out.splitlines()
    assert lines and all(line.startswith("::error::") for line in lines), lines
    return "\n".join(lines)


def test_the_file_of_an_archive_is_closed(tmp_path, monkeypatch):
    whole, empty = _archive(tmp_path / "it.tar"), tmp_path / "none.tar"
    empty.write_bytes(_layer({"else": b""}))
    opened, real = [], tarfile.open

    def kept(*args, **kwargs):
        opened.append(real(*args, **kwargs))
        return opened[-1]

    monkeypatch.setattr(tarfile, "open", kept)
    assert images.Archive(whole).size()
    with pytest.raises(images.Damaged):
        images.Archive(empty)
    assert {Path(tar.name) for tar in opened} == {Path(whole), empty}
    assert all(tar.closed for tar in opened)


@pytest.mark.parametrize("which", ["manifest", "config", "layer"])
def test_one_byte_changed_is_seen(tmp_path, capsys, which):
    path = Path(_archive(tmp_path / "it.tar"))
    archive = images.Archive(path)
    descriptor = {
        "manifest": archive.entry,
        "config": archive.manifest["config"],
        "layer": archive.manifest["layers"][-1],
    }[which]
    digest, blob = descriptor["digest"], archive.blob(descriptor)
    data = path.read_bytes()
    assert data.count(blob) == 1
    # The last byte, which in a layer is padding: tar itself sees nothing.
    last = data.index(blob) + len(blob) - 1
    with path.open("r+b") as file:
        file.seek(last)
        file.write(bytes([data[last] ^ 1]))
    assert f"{digest} is not what it says" in _said(capsys, "check", path, "amd64")


@pytest.mark.parametrize(
    "altered, where",
    [
        ("index", ("manifests", 0, "size")),
        ("manifest", ("config", "size")),
        ("manifest", ("layers", 0, "size")),
        ("manifest", ("layers", 1, "size")),
    ],
)
@pytest.mark.parametrize("size", [0, 1, -1, 10**9])
def test_a_size_that_is_not_the_blobs_is_refused(
    tmp_path, capsys, loaded, altered, where, size
):
    amd64, arm64 = [
        _archive(tmp_path / arch, arch, "1.2.3", altered=(altered, where, size))
        for arch in ("amd64", "arm64")
    ]
    assert f" bytes, not {size}" in _said(capsys, "check", amd64, "amd64")
    # Before anything is asked of the registry.
    said = _said(capsys, "publish", "localhost:1/us/it", "1.2.3", amd64, arm64)
    assert "This version was not pushed: " in said and f" bytes, not {size}" in said


WRONG = {
    "number": 7,
    "text": "x",
    "list": [7],
    "object": {"x": 7},
    "null": None,
    "true": True,
}


PLACES = [
    ("index", ()),
    ("index", ("manifests",)),
    ("index", ("manifests", 0)),
    ("index", ("manifests", 0, "digest")),
    ("index", ("manifests", 0, "mediaType")),
    ("index", ("manifests", 0, "size")),
    ("manifest", ()),
    ("manifest", ("config",)),
    ("manifest", ("config", "digest")),
    ("manifest", ("config", "size")),
    ("manifest", ("layers",)),
    ("manifest", ("layers", 0)),
    ("manifest", ("layers", 0, "digest")),
    ("manifest", ("layers", 0, "size")),
    ("config", ()),
    ("config", ("architecture",)),
    ("config", ("os",)),
    ("config", ("config",)),
    ("config", ("config", "Env")),
    ("config", ("config", "Env", 0)),
    ("config", ("config", "Labels")),
    ("config", ("config", "Labels", images.LABEL + "version")),
    ("config", ("config", "Labels", images.LABEL + "source")),
]
# Of the type they have to be, and nothing more is asked of them here.
RIGHT = {("mediaType", "text"), ("os", "text")}


@pytest.mark.parametrize(
    "altered, where, value",
    [
        (altered, where, value)
        for altered, where in PLACES
        for value in WRONG
        if (*where[-1:], value) not in RIGHT
    ],
)
def test_a_value_of_another_type_is_refused(
    tmp_path, capsys, loaded, altered, where, value
):
    archive = _archive(tmp_path / "it.tar", altered=(altered, where, WRONG[value]))
    _said(capsys, "check", archive, "amd64")
    assert "This version was not pushed: " in _said(
        capsys, "publish", "localhost:1/us/it", "1.2.3", archive, archive
    )


def test_an_archive_that_does_not_hold_one_image(tmp_path, capsys):
    def said(name):
        return _said(capsys, "check", tmp_path / name, "amd64")

    entries = [images._descriptor(b"{}", "an index")] * 2
    for number, held in ((0, "one image"), (1, "more than one image"), (2, "one")):
        path = tmp_path / f"{number}.tar"
        index = json.dumps({"manifests": entries[:number]}).encode()
        blob = f"blobs/{entries[0]['digest'].replace(':', '/')}"
        path.write_bytes(_layer({"index.json": index, blob: b"{}"}))
        assert held in said(path.name)
    (tmp_path / "none.tar").write_bytes(_layer({"else": b""}))
    assert "index.json cannot be read" in said("none.tar")
    (tmp_path / "deep.tar").write_bytes(_layer({"index.json": b"[" * 200_000}))
    assert "index.json does not say what it should" in said("deep.tar")
    (tmp_path / "text.tar").write_bytes(b"an error page")
    assert "text.tar: index.json cannot be read" in said("text.tar")
    # A directory where a file has to be.
    with tarfile.open(tmp_path / "directory.tar", "w") as tar:
        info = tarfile.TarInfo("index.json")
        info.type = tarfile.DIRTYPE
        tar.addfile(info)
    assert "index.json cannot be read" in said("directory.tar")


def test_a_layer_that_cannot_be_read(tmp_path, capsys):
    # Without the zeros at its end, so that it is read to its last byte.
    # What it holds does not shrink, so that the damage is far from its start.
    held = b"".join(hashlib.sha256(b"%d" % it).digest() for it in range(3200))
    tar = _layer({"it": held})[: 512 + len(held)]
    packed = gzip.compress(tar)
    layers = (
        b"no tar",
        packed[:-400],
        packed[:-8] + bytes(8),
        packed[:50_000] + b"\xff" * 50_000,
    )
    assert (
        images.main("check", _archive(tmp_path / "it.tar", layer=packed), "amd64") == 0
    )
    capsys.readouterr()
    for number, layer in enumerate(layers):
        archive = _archive(tmp_path / f"{number}.tar", layer=layer)
        assert " cannot be read: " in _said(capsys, "check", archive, "amd64")


def test_a_list_of_components_names_those_that_matter(tmp_path, capsys):
    listed = [{"name": name.replace("_", "-")} for name in sorted(images.LISTED)]
    file = tmp_path / "it.json"
    file.write_text(json.dumps({"packages": listed}))
    assert images.main("components", file) == 0
    file.write_text(json.dumps({"packages": listed[1:]}))
    assert images.main("components", file) == 1
    assert "does not list certifi" in capsys.readouterr().out
    for wrong in (None, [], {}, {"packages": None}, {"packages": {"name": "x"}}):
        file.write_text(json.dumps(wrong))
        assert "is no list of components" in _said(capsys, "components", file)
    for name in WRONG.values():
        if name != "x":
            file.write_text(json.dumps({"packages": [*listed, {"name": name}]}))
            assert "is no list of components" in _said(capsys, "components", file)
    file.write_bytes(b"\xff an error page")
    assert "is no list of components" in _said(capsys, "components", file)


# Publishing it


SKOPEO = """# A registry in a directory: a file for each tag, and one for each blob. What is
# in fail-WHAT is said that many times instead of doing WHAT; with "killed", it
# says nothing.
import hashlib, json, os, pathlib, sys
here = pathlib.Path(os.environ["REGISTRY"])
args = [arg for arg in sys.argv[1:] if not arg.startswith("--") and arg != "10m"]
what = "pull" if args[-1].startswith("dir:") else args[0]
with open(here / "calls", "a") as calls:
    calls.write(what + " " + " ".join(sys.argv[1:]) + "\\n")
fail = here / f"fail-{what}"
if fail.exists():
    said, _, times = fail.read_text().partition("|")
    if int(times or 1) > 1:
        fail.write_text(f"{said}|{int(times) - 1}")
    else:
        fail.unlink()
    if said == "killed":
        os.kill(os.getpid(), 9)
    sys.exit(said)
def blob(digest):
    return here / digest.replace(":", "-")
def read(digest):
    if not blob(digest).exists():
        sys.exit("blob unknown")
    data = blob(digest).read_bytes()
    if hashlib.sha256(data).hexdigest() != digest[7:]:
        sys.exit("Digest did not match")
    return data
def tag_of(reference):
    return here / reference.rpartition("/")[2]
if what == "list-tags":
    if (here / "garbled").exists():
        print((here / "garbled").read_text())
        sys.exit()
    tags = [each.name.partition(":")[2] for each in here.glob("it:*")]
    if not tags:
        sys.exit("fetching tags list: name unknown")
    late = here / "late"
    if late.exists():
        late.write_text(late.read_text()[1:])
        if not late.read_text():
            late.unlink()
        tags = ["0.0.1"]
    if (here / "stale").exists():
        tags.remove("1.2.3")
    print(json.dumps({"Repository": "it", "Tags": tags}, indent=4))
elif what == "pull":
    if (here / "private").exists() and "--src-no-creds" in sys.argv:
        sys.exit("requested access to the resource is denied")
    for image in json.loads(read(args[1].partition("@")[2]))["manifests"]:
        manifest = json.loads(read(image["digest"]))
        for each in [manifest["config"], *manifest["layers"]]:
            read(each["digest"])
else:
    layout = pathlib.Path(args[1].removeprefix("oci:"))
    for each in (layout / "blobs/sha256").iterdir():
        blob("sha256:" + each.name).write_bytes(each.read_bytes())
    (entry,) = json.loads((layout / "index.json").read_text())["manifests"]
    top = read(entry["digest"])
    tag_of(args[2]).write_bytes(top)
    if "manifests" in json.loads(top):
        damage = here / "damage"
        if damage.exists():
            part, how = damage.read_text().split()
            image = json.loads(top)["manifests"][1]
            manifest = json.loads(read(image["digest"]))
            manifest.update(manifest=image, layer=manifest["layers"][-1])
            file = blob(manifest[part]["digest"])
            file.unlink() if how == "lost" else file.write_bytes(b"other")
"""


TAGS = "/v2/us/it/manifests/"
ACCOUNT = base64.b64encode(b"us:example-password").decode("ascii")
TOKEN = "example-token"
UNKNOWN = {"code": "MANIFEST_UNKNOWN", "message": "manifest unknown"}
ABSENT = json.dumps({"errors": [UNKNOWN]}).encode("ascii")


class _Answers(http.server.BaseHTTPRequestHandler):
    """The same registry, asked for what is behind a tag. As ghcr.io does, it
    wants a token first, which it gives for an account."""

    def do_GET(self):
        it = self.server.registry
        path, _, query = self.path.partition("?")
        given = self.headers["Authorization"]
        if path == "/token":
            it.exchanges.append((given, dict(urllib.parse.parse_qsl(query))))
            return self._say(*it.token)
        it.reads.append((path, given))
        challenge = f'Bearer realm="{it.realm}",service="us",scope="any"'
        if it.scheme == "https" and given != f"Bearer {TOKEN}":
            return self._say(401, b"", {"WWW-Authenticate": challenge})
        if it.instead:
            answer = it.instead.pop(0)
            if isinstance(answer, tuple):
                self._say(*answer)
            elif answer:
                answer.wait(20)
            return None  # and closes
        tag = it.path / f"it:{path.removeprefix(TAGS)}"
        if tag.exists() and not it.late:
            held = tag.read_bytes()
            # One of another type than those it was asked for is not there.
            if json.loads(held)["mediaType"] in self.headers["Accept"].split(", "):
                return self._say(200, held)
        it.late -= it.late > 0 and tag.exists()
        return self._say(404, ABSENT)

    def _say(self, status, body, headers=(), more=0):
        """`more` bytes are announced and never come."""
        self.send_response(status)
        self.send_header("Content-Length", str(len(body) + more))
        for name, value in dict(headers).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


class Registry:
    """A context manager."""

    def __init__(self, path, certificate=None):
        self.path = path
        self.reads = []  # (path, Authorization) of each request for a tag
        self.exchanges = []  # (Authorization, query) of each one for a token
        self.instead = []  # what it answers first to who has a token
        self.late = 0  # times it does not know a tag that is there
        self.token = 200, json.dumps({"token": TOKEN}).encode("ascii")
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Answers)
        self.server.registry = self
        self.server.handle_error = lambda *_args: None  # a client that left
        self.scheme, host = "http", "localhost"
        if certificate:
            self.scheme, host = "https", "127.0.0.1"
            kubernetes_api.over_tls(self.server, certificate)
        self.host = f"{host}:{self.server.server_port}"
        self.name = f"{self.host}/us/it"
        self.realm = f"{self.scheme}://{self.host}/token"

    def __truediv__(self, name):
        return self.path / name

    def __enter__(self):
        self._thread = threading.Thread(target=self.server.serve_forever, args=(0.01,))
        self._thread.start()
        return self

    def __exit__(self, *_exc):
        self.server.shutdown()
        self._thread.join()
        self.server.server_close()

    def asked(self):
        """The tags it was asked for with a token."""
        return [
            path.removeprefix(TAGS)
            for path, given in self.reads
            if given == f"Bearer {TOKEN}"
        ]


@pytest.fixture(scope="module")
def certificate(tmp_path_factory):
    directory = tmp_path_factory.mktemp("certificate")
    kubernetes_api.certificates(directory)
    return directory


@pytest.fixture
def registry(tmp_path, monkeypatch, certificate):
    directory = tmp_path / "registry"
    directory.mkdir()
    (directory / "it:0.0.1").write_text("another version")
    skopeo = tmp_path / "bin/skopeo"
    skopeo.parent.mkdir()
    # Not after a #!, where a space would cut the path of this Python.
    skopeo.write_text('#!/bin/sh\nexec "$PYTHON" "$0.py" "$@"\n')
    skopeo.chmod(0o755)
    (tmp_path / "bin/skopeo.py").write_text(SKOPEO)
    monkeypatch.setenv("PYTHON", sys.executable)
    monkeypatch.setenv("PATH", f"{skopeo.parent}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("REGISTRY", str(directory))
    monkeypatch.setenv("SSL_CERT_FILE", str(certificate / "ca.crt"))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    monkeypatch.setattr(images, "PAUSE", 0)
    monkeypatch.setattr(images, "LATER", 0)
    with Registry(directory, certificate / "server.pem") as registry:
        _log_in(tmp_path, {registry.host: {"auth": ACCOUNT}})
        yield registry


def _log_in(home, auths):
    (home / ".docker").mkdir(exist_ok=True)
    (home / ".docker/config.json").write_text(json.dumps({"auths": auths}))


def _publish(registry, version="1.2.3", **changes):
    paths = [
        _archive(registry.path.parent / f"{arch}.tar", arch, "1.2.3", **changes)
        for arch in ("arm64", "amd64")
    ]
    return images.main("publish", registry.name, version, *paths)


def _calls(registry, what):
    file = registry / "calls"
    lines = file.read_text().splitlines() if file.exists() else []
    return [line for line in lines if line.startswith(f"{what} ")]


def _pushed(registry):
    """The tags that were written, in order."""
    return [line.rpartition(":")[2] for line in _calls(registry, "copy")]


@posix
def test_both_architectures_are_published_as_one(
    tmp_path, registry, monkeypatch, capsys
):
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "output"))
    assert _publish(registry) == 0
    raw = (registry / "it:1.2.3").read_bytes()
    index = json.loads(raw)
    assert [each["platform"]["architecture"] for each in index["manifests"]] == [
        "amd64",
        "arm64",
    ]
    assert index["annotations"]["org.opencontainers.image.source"] == images.SOURCE
    said = (tmp_path / "output").read_text()
    assert said == capsys.readouterr().out
    digests = dict(line.split("=") for line in said.splitlines())
    assert digests == {
        "digest": "sha256:" + hashlib.sha256(raw).hexdigest(),
        "amd64": index["manifests"][0]["digest"],
        "arm64": index["manifests"][1]["digest"],
    }
    (copy,) = _calls(registry, "copy")
    assert "--all --preserve-digests" in copy and "tls-verify" not in copy
    assert copy.endswith(f"docker://{registry.name}:1.2.3")


@posix
def test_a_job_that_runs_again_finds_its_own_bytes(registry):
    assert _publish(registry) == _publish(registry) == 0
    assert _pushed(registry) == ["1.2.3"]


@posix
def test_a_published_version_is_never_replaced(tmp_path, registry, capsys):
    assert _publish(registry) == 0
    before = (registry / "it:1.2.3").read_bytes()
    assert _publish(registry, Cmd=["other"]) == 1
    said = capsys.readouterr().out
    assert "::error::This version was not pushed: " in said
    assert "is already published" in said and '"Re-run failed jobs"' in said
    assert (registry / "it:1.2.3").read_bytes() == before


@posix
@pytest.mark.parametrize("listed", [True, False])
@pytest.mark.parametrize(
    "kind",
    [
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ],
)
def test_a_version_of_another_type_is_not_replaced(registry, capsys, kind, listed):
    held = json.dumps({"schemaVersion": 2, "mediaType": kind})
    (registry / "it:1.2.3").write_text(held)
    if not listed:
        (registry / "stale").touch()
    assert _publish(registry) == 1
    assert "it:1.2.3 is already published, as sha256:" in capsys.readouterr().out
    assert (registry / "it:1.2.3").read_text() == held and not _pushed(registry)


def _errors(*errors):
    return json.dumps({"errors": errors}).encode("ascii")


BAD_GATEWAY = 502, ABSENT
DENIED = 403, _errors({"code": "DENIED"})


@posix
@pytest.mark.parametrize("said", [DENIED, (404, ABSENT), BAD_GATEWAY])
@pytest.mark.parametrize("changes", [{}, {"Cmd": ["other"]}])
def test_an_error_does_not_replace_a_published_version(registry, capsys, said, changes):
    (registry / "it:0.0.1").unlink()  # it is the first one, and the only one
    assert _publish(registry) == 0
    before = (registry / "it:1.2.3").read_bytes()
    wrong = "is already published" if changes else None
    unread = "is there, and cannot be read"
    for lists, reads, reason in (
        # Nothing can be read, and what is pushed is taken.
        (99, 99, "us/it cannot be listed: "),
        # The list alone comes back, right after the push of the marker.
        (4, 4, unread),
        (4, 0, wrong),
        (0, 4, unread),
        (0, 3, wrong),
    ):
        if lists:
            (registry / "fail-list-tags").write_text(f"HTTP 502|{lists}")
        registry.instead = [said] * reads
        assert _publish(registry, **changes) == bool(reason)
        assert (reason or "digest=sha256:") in capsys.readouterr().out
        (registry / "fail-list-tags").unlink(missing_ok=True)
        assert (registry / "it:1.2.3").read_bytes() == before
    assert _pushed(registry).count("1.2.3") == 1


@posix
@pytest.mark.parametrize("said", [None, DENIED, BAD_GATEWAY])
@pytest.mark.parametrize("changes", [{}, {"Cmd": ["other"]}])
def test_a_list_that_forgets_a_version_does_not_replace_it(
    registry, capsys, said, changes
):
    assert _publish(registry) == 0
    before = (registry / "it:1.2.3").read_bytes()
    (registry / "stale").write_text("")
    registry.instead = [said] * 3 if said else []  # not at the first try
    capsys.readouterr()
    assert _publish(registry, **changes) == bool(changes)
    expected = "is already published, as sha256:" if changes else "digest=sha256:"
    assert expected in capsys.readouterr().out
    assert _pushed(registry) == ["1.2.3"]
    assert (registry / "it:1.2.3").read_bytes() == before


@posix
@pytest.mark.parametrize("lists, reads", [(2, 1), (1, 1), (1, 99)])
@pytest.mark.parametrize("changes", [{}, {"Cmd": ["other"]}])
def test_one_wrong_answer_of_each_does_not_replace_a_version(
    registry, capsys, lists, reads, changes
):
    """An old list and a 404 for a tag that is there; then the list, the
    registry, or both say otherwise."""
    assert _publish(registry) == 0
    before = (registry / "it:1.2.3").read_bytes()
    (registry / "late").write_text("." * lists)
    registry.late = reads
    capsys.readouterr()
    assert _publish(registry, **changes) == 1
    said = capsys.readouterr().out
    assert "::error::This version was not pushed: " in said
    now = "is there, and cannot be read" if reads > 1 else "was absent, then there, as"
    assert now in said
    assert _pushed(registry) == ["1.2.3"]
    assert (registry / "it:1.2.3").read_bytes() == before


@posix
@pytest.mark.parametrize("silent", ["registry", "list"])
def test_a_second_look_without_an_answer_publishes_nothing(
    registry, monkeypatch, capsys, silent
):
    """Both said at first that the version is absent."""
    looked = []

    def sleep(seconds):
        if seconds != 60:
            return
        looked.append(registry.asked())
        if silent == "registry":
            registry.instead = [BAD_GATEWAY] * 4
        else:
            (registry / "fail-list-tags").write_text("HTTP 502|4")

    monkeypatch.setattr(images, "LATER", 60)
    monkeypatch.setattr(images.time, "sleep", sleep)
    assert _publish(registry) == 1
    assert looked == [["1.2.3"]]
    assert "::error::This version was not pushed: " in capsys.readouterr().out
    assert _calls(registry, "copy") == []


PAGE = b"<html>manifest unknown, MANIFEST_UNKNOWN</html>"
# None: it closes without a word.
SAYS_NOTHING = {
    "a gateway quotes it": BAD_GATEWAY,
    "another status quotes it": (400, ABSENT),
    "a page": (404, PAGE),
    "no body": (404, b""),
    "another error": (404, _errors({**UNKNOWN, "code": "NAME_UNKNOWN"})),
    "two errors": (404, _errors(UNKNOWN, {"code": "DENIED"})),
    "no error": (404, _errors()),
    "not a list": (404, json.dumps({"errors": UNKNOWN}).encode("ascii")),
    "nested too deep": (404, b"[" * 200_000),
    "cut": (404, ABSENT, {}, 9),
    "too long": (404, ABSENT + b" " * (4 * 1024 * 1024)),
    "refused": DENIED,
    "refused with a token": (401, ABSENT),
    "an empty manifest": (200, b""),
    "a page as a manifest": (200, PAGE),
    "the error as a manifest": (200, ABSENT),
    "closed": None,
}


def _is_not_pushed(registry, capsys, tries=4):
    """An unlisted version, of which nothing proves that it is absent."""
    assert _publish(registry) == 1
    said = capsys.readouterr()
    assert "::error::This version was not pushed: " in said.out
    reason = said.out.partition("it:1.2.3 may be there, and cannot be read: ")[2]
    assert reason
    assert [path for path, _given in registry.reads].count(TAGS + "1.2.3") >= tries
    assert _pushed(registry) == []
    everything = said.out + said.err
    for secret in (ACCOUNT, "example-password", TOKEN):
        assert secret not in everything
    return reason


@posix
@pytest.mark.parametrize("what", SAYS_NOTHING)
def test_a_version_out_of_the_list_that_cannot_be_read_is_not_pushed(
    registry, capsys, what
):
    registry.instead = [SAYS_NOTHING[what]] * 4
    _is_not_pushed(registry, capsys)
    assert registry.asked() == ["1.2.3"] * 4
    # Once it says so, and nothing else, the version is absent.
    registry.instead = [(404, ABSENT)]
    assert _publish(registry) == 0
    assert _pushed(registry) == ["1.2.3"]


@posix
def test_a_redirection_is_not_followed(tmp_path, registry, certificate, capsys):
    """The other host, which says "absent", must see neither the token nor us."""
    (tmp_path / "other").mkdir()
    with Registry(tmp_path / "other", certificate / "server.pem") as other:
        there = {"Location": f"https://{other.name}/manifests/1.2.3"}
        registry.instead = [(307, ABSENT, there)] * 4
        assert "the registry answered 307" in _is_not_pushed(registry, capsys)
        assert other.reads == other.exchanges == []


@posix
def test_the_account_goes_to_the_registry_alone(
    tmp_path, registry, certificate, capsys
):
    (tmp_path / "other").mkdir()
    with Registry(tmp_path / "other", certificate / "server.pem") as other:
        for realm in (
            other.realm,
            f"http://{registry.host}/token",
            f"https://{registry.host}@{other.host}/token",
            f"https://{registry.host}.example.org/token",
            "",
        ):
            registry.realm = realm
            assert "sent elsewhere" in _is_not_pushed(registry, capsys)
        assert other.reads == other.exchanges == registry.exchanges == []
    registry.realm = f"https://{registry.host}/token"
    assert _publish(registry) == 0
    query = {"service": "us", "scope": "repository:us/it:pull"}
    assert registry.exchanges == [(f"Basic {ACCOUNT}", query)] * 3


# JSON, where a text that is not empty has to be.
NO_TEXT = (b"null", b'""', b"7", b"true", b'["x"]', b'{"x": "x"}')


@posix
@pytest.mark.parametrize(
    "token",
    [
        (403, json.dumps({"token": TOKEN}).encode("ascii")),
        *((200, b'{"token": %s}' % it) for it in NO_TEXT),
        (200, b"[7]"),
        (200, b"null"),
        (200, PAGE),
        (200, json.dumps({"token": f"{TOKEN}\r\nother"}).encode("ascii")),
    ],
)
def test_without_a_token_nothing_is_known(registry, capsys, token):
    registry.token = token
    _is_not_pushed(registry, capsys)
    # Nothing was made of it: each question was the first, without a token.
    assert all(given is None for _path, given in registry.reads)


@posix
def test_without_an_account_nothing_is_known(tmp_path, registry, capsys):
    given = [{registry.host: {"auth": json.loads(it)}} for it in NO_TEXT]
    for auths in ({}, {registry.host: {}}, {registry.host: "x"}, "x", None, *given):
        _log_in(tmp_path, auths)
        assert "docker is not logged in" in _is_not_pushed(registry, capsys)
    for text in ("[7]", "{", ""):
        (tmp_path / ".docker/config.json").write_text(text)
        assert "docker is not logged in" in _is_not_pushed(registry, capsys)
    (tmp_path / ".docker/config.json").unlink()
    assert "docker is not logged in" in _is_not_pushed(registry, capsys)
    assert registry.exchanges == []


@posix
def test_a_registry_that_does_not_answer_is_not_waited_for(
    registry, monkeypatch, capsys
):
    monkeypatch.setattr(images, "TIMEOUT", 0.2)
    end = threading.Event()
    registry.instead = [end] * 4
    assert "gave no answer: TimeoutError" in _is_not_pushed(registry, capsys)
    end.set()


@posix
def test_the_registry_is_known_by_its_certificate(registry, monkeypatch, capsys):
    monkeypatch.delenv("SSL_CERT_FILE")
    assert "SSLCertVerificationError" in _is_not_pushed(registry, capsys, tries=0)
    assert registry.reads == []


@posix
def test_a_version_that_is_absent_is_looked_for_twice(registry, monkeypatch, capsys):
    waits = []
    monkeypatch.setattr(images, "LATER", 60)
    monkeypatch.setattr(images.time, "sleep", waits.append)
    assert _publish(registry) == 0
    assert waits == [60] and _pushed(registry) == ["1.2.3"]
    # Asked twice before the push, and once after.
    assert registry.asked() == ["1.2.3"] * 3
    assert len(_calls(registry, "list-tags")) == 2
    # What the rehearsal looks for.
    said = capsys.readouterr().err
    assert said == "The registry answered that it has no 1.2.3\n"


@posix
def test_the_first_version_finds_no_package(tmp_path, registry):
    (registry / "it:0.0.1").unlink()
    assert _publish(registry) == 0
    assert _pushed(registry) == [images.MARKER, "1.2.3"]
    # The list that the marker made does not name it: it is asked for all the same.
    calls = (registry / "calls").read_text().splitlines()
    done = [line.partition(" ")[0] for line in calls]
    assert done == ["list-tags"] * 4 + ["copy"] + ["list-tags"] * 2 + ["copy", "pull"]
    assert registry.asked() == ["1.2.3"] * 3
    # Whatever came of it, the next one needs nothing of the kind.
    (registry / "it:1.2.3").unlink()
    assert _publish(registry) == 0
    assert _pushed(registry) == [images.MARKER, "1.2.3", "1.2.3"]


@posix
@pytest.mark.parametrize("late, status", [(3, 0), (4, 1)])
def test_a_list_that_does_not_name_the_marker_proves_nothing(
    tmp_path, registry, capsys, late, status
):
    (registry / "fail-list-tags").write_text("HTTP 502|4")
    (registry / "late").write_text("." * late)
    assert _publish(registry) == status
    assert _pushed(registry) == [images.MARKER, "1.2.3"][: 2 - status]
    said = "the list does not name not-a-version" in capsys.readouterr().out
    assert said == bool(status)


@posix
@pytest.mark.parametrize(
    "answer",
    [
        "",
        "[]",
        "null",
        "{}",
        '{"Tag": []}',
        '{"Tags": null}',
        '{"Tags": 7}',
        '{"Tags": {"not-a-version": 7}}',
        # In a text, `in` finds a part of it.
        '{"Tags": "not-a-version"}',
        '{"Tags": ["not-a-version", null]}',
        '{"Tags": ["not-a-version", 7]}',
        '{"Tags": ["not-a-version", ["1.2.3"]]}',
        pytest.param("[" * 200_000, id="deep"),
    ],
)
def test_a_list_that_is_none_proves_nothing(registry, capsys, answer):
    (registry / "garbled").write_text(answer)
    assert _publish(registry) == 1
    said = capsys.readouterr().out
    assert "us/it cannot be listed: skopeo list-tags did not answer with a" in said
    assert _pushed(registry) == [images.MARKER] and registry.reads == []


@posix
def test_the_marker_that_is_refused_ends_it(tmp_path, registry, capsys):
    (registry / "fail-list-tags").write_text("denied|4")
    (registry / "fail-copy").write_text("denied")
    assert _publish(registry) == 1
    said = capsys.readouterr().out
    assert "us/it:not-a-version failed: skopeo copy ended with 1, denied" in said
    assert "This version was not pushed: " in said
    assert _pushed(registry) == [images.MARKER]


MARKER = "sha256:939ce9ed8286f6a59383f86634b3be5ca40f61e3b606afb89fad848c1c2c131b"  # fmt: skip


def test_the_marker_is_no_version_and_always_the_same(tmp_path):
    assert not re.match(r"v?\d|latest", images.MARKER)
    digests = set()
    for name in ("one", "other"):
        digests.add(images._marker(tmp_path / name))
    # Another one would leave the former without a tag in the package.
    assert digests == {MARKER}
    blobs = tmp_path / "one/blobs/sha256"
    manifest = json.loads((blobs / MARKER.partition(":")[2]).read_bytes())
    config = blobs / manifest["config"]["digest"].partition(":")[2]
    labels = json.loads(config.read_bytes())["config"]["Labels"]
    assert labels == {"org.opencontainers.image.source": images.SOURCE}
    assert sum(each.stat().st_size for each in blobs.iterdir()) < 2048


@posix
@pytest.mark.parametrize("late, status", [(3, 0), (4, 1)])
def test_a_registry_slow_to_show_what_it_got_is_asked_again(
    registry, monkeypatch, capsys, late, status
):
    waits = []
    monkeypatch.setattr(images, "PAUSE", 15)
    monkeypatch.setattr(images.time, "sleep", waits.append)
    registry.late = late
    assert _publish(registry) == status
    # LATER, before the push; then between two of the four tries, never after.
    assert waits == [0, 15, 15, 15]
    said = "it:1.2.3 is there, and cannot be read: the registry answered that it has no"
    assert (said in capsys.readouterr().out) == bool(status)


@posix
def test_a_download_that_dies_without_a_word_is_no_download(registry, capsys):
    """Killed four times, it says nothing: that is not a success."""
    dead = "cannot be downloaded whole: skopeo copy ended with -9, without a word"
    for pushes in (1, 2):
        (registry / "fail-pull").write_text("killed|8")
        assert _publish(registry) == 1
        said = capsys.readouterr().out
        assert dead in said and "may be published, and was not proven whole" in said
        assert len(_pushed(registry)) == pushes
        (registry / "fail-pull").unlink(missing_ok=True)
    assert _publish(registry) == 0
    digest = re.search("digest=(.*)", capsys.readouterr().out)[1]
    (registry / "fail-pull").write_text("killed|4")
    assert images.main("public", registry.name, digest) == 1
    said = capsys.readouterr().out
    assert dead in said and "Anybody can" not in said
    assert images.main("public", registry.name, digest) == 0


@posix
@pytest.mark.parametrize("part", ["manifest", "config", "layer"])
@pytest.mark.parametrize("how", ["lost", "altered"])
def test_a_version_that_cannot_be_downloaded_whole_fails_the_job(
    tmp_path, registry, capsys, part, how
):
    (registry / "damage").write_text(f"{part} {how}")
    # Right after the push, then when the job runs again.
    for pushes in (1, 2):
        assert _publish(registry) == 1
        said = capsys.readouterr().out
        reason = "blob unknown" if how == "lost" else "Digest did not match"
        assert "::error::This version may be published, and was not" in said
        assert re.search(f"us/it@.* cannot be downloaded whole: .*{reason}", said)
        assert '"Re-run failed jobs" tries again' in said
        assert len(_pushed(registry)) == pushes
    # Once the registry keeps what it gets, the same bytes are pushed again.
    (registry / "damage").unlink()
    assert _publish(registry) == 0
    assert len(_pushed(registry)) == 3
    pulls = _calls(registry, "pull")
    assert all(" --all --preserve-digests " in line for line in pulls)
    digest = hashlib.sha256((registry / "it:1.2.3").read_bytes()).hexdigest()
    assert all(
        f" docker://{registry.name}@sha256:{digest} dir:" in line for line in pulls
    )


@posix
def test_an_image_only_we_can_download_fails_the_job(tmp_path, registry, capsys):
    assert _publish(registry) == 0
    digest = "sha256:" + hashlib.sha256((registry / "it:1.2.3").read_bytes()).hexdigest()  # fmt: skip
    assert images.main("public", registry.name, digest) == 0
    assert capsys.readouterr().out.endswith(
        f"Anybody can download {registry.name}@{digest}\n"
    )
    (registry / "private").write_text("")
    assert _publish(registry) == 0  # this one has an account
    assert images.main("public", registry.name, digest) == 1
    said = capsys.readouterr().out
    assert "access to the resource is denied" in said
    assert 'make it public in its settings on GitHub, once, then "Re-run' in said


@posix
def test_a_push_that_fails_or_lies_fails_the_job(
    tmp_path, registry, monkeypatch, capsys
):
    (registry / "fail-copy").write_text("no room")
    assert _publish(registry) == 1
    said = capsys.readouterr().out
    # The registry may have taken it all before it failed.
    assert "::error::This version may be published, and was not proven whole: " in said
    assert "us/it:1.2.3 failed: skopeo copy ended with 1, no room" in said
    # Whoever reads this needs to know which of GitHub's two buttons works.
    assert '"Re-run failed jobs" tries again; "Re-run all jobs" cannot' in said
    monkeypatch.setattr(
        images, "_digest", lambda *_args, listed=True: "another" if listed else None
    )
    assert _publish(registry) == 1
    assert "is another after the push of sha256:" in capsys.readouterr().out


@posix
def test_only_the_two_images_of_that_version(tmp_path, registry, capsys):
    assert _publish(registry, version="1.2.4") == 1
    assert "is version 1.2.3, not 1.2.4" in capsys.readouterr().out
    one = _archive(tmp_path / "it.tar", "amd64", "1.2.3")
    assert images.main("publish", registry.name, "1.2.3", one, one) == 1
    assert "one image for each of amd64 and arm64" in capsys.readouterr().out
    assert _calls(registry, "copy") == []


@posix
@pytest.mark.parametrize("what", ["dry-run", "Publish", ""])
def test_an_unknown_command_does_nothing(tmp_path, registry, capsys, what):
    paths = [_archive(tmp_path / f"{it}.tar", it, "1.2.3") for it in ("amd64", "arm64")]
    assert images.main(what, registry.name, "1.2.3", *paths) == 2
    said = capsys.readouterr()
    assert "kubernetes_image.py publish NAME VERSION ARCHIVE ARCHIVE" in said.err
    assert said.out == "" and registry.reads == []
    assert not (registry / "calls").exists()


@posix
def test_a_registry_of_this_machine_has_no_certificate(tmp_path, registry):
    (tmp_path / ".docker/config.json").unlink()  # nor an account
    with Registry(registry.path) as here:
        assert here.name.startswith("localhost:")
        assert _publish(here) == 0
        assert here.reads == [(TAGS + "1.2.3", None)] * 3
    assert "--dest-tls-verify=false" in _calls(registry, "copy")[0]
    assert " --tls-verify=false " in _calls(registry, "list-tags")[0]
    assert " --src-tls-verify=false " in _calls(registry, "pull")[0]


# Its chart


CHART_YAML = """annotations:
  fivenines.io/image-digest: sha256:0123
  version: 9.9.9
apiVersion: v2
appVersion: "1.2.3"
description: 'It is: a chart'
name: it
version: 1.2.3
"""


@pytest.fixture
def charts(tmp_path, registry):
    """The same registry, which gives back what is no image too."""
    skopeo = tmp_path / "bin/skopeo.py"
    text = skopeo.read_text()
    images_of = 'for image in json.loads(read(args[1].partition("@")[2]))["manifests"]:'
    assert text.count(images_of) == 1
    top = 'json.loads(read(args[1].partition("@")[2]))'
    one = """for each in [{top}] if "layers" in {top} else []:
        for part in [each["config"], *each["layers"]]:
            read(part["digest"])
    for image in {top}.get("manifests", []):""".replace("{top}", top)
    skopeo.write_text(text.replace(images_of, one))
    return registry


def _publish_chart(registry, version="1.2.3", text=CHART_YAML, more=b"replicas: 1"):
    path = registry.path.parent / "it.tgz"
    with tarfile.open(path, "w:gz") as tar:
        for name, data in (("Chart.yaml", text.encode()), ("values.yaml", more)):
            info = tarfile.TarInfo(f"it/{name}")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return images.main("publish-chart", registry.name, version, path)


@posix
def test_a_chart_is_stored_as_helm_stores_one(tmp_path, charts, monkeypatch, capsys):
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "output"))
    assert _publish_chart(charts) == 0
    raw = (charts / "it:1.2.3").read_bytes()
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    said = (tmp_path / "output").read_text()
    assert said == capsys.readouterr().out == f"digest={digest}\n"
    manifest = json.loads(raw)
    config, [layer] = manifest.pop("config"), manifest.pop("layers")
    assert manifest == {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        # The first is what ties a new package to this repository.
        "annotations": {
            "org.opencontainers.image.source": images.SOURCE,
            "org.opencontainers.image.version": "1.2.3",
        },
    }
    kind = "application/vnd.cncf.helm."
    assert config["mediaType"] == kind + "config.v1+json"
    assert layer["mediaType"] == kind + "chart.content.v1.tar+gzip"
    kept = {
        name: (charts / each["digest"].replace(":", "-")).read_bytes()
        for name, each in (("config", config), ("chart", layer))
    }
    assert kept["chart"] == (tmp_path / "it.tgz").read_bytes()
    assert json.loads(kept["config"]) == {
        "apiVersion": "v2",
        "appVersion": "1.2.3",
        "name": "it",
        "version": "1.2.3",
    }
    assert images.main("public", charts.name, digest) == 0


@posix
def test_a_published_chart_is_never_replaced(charts, capsys):
    assert _publish_chart(charts) == 0
    before = (charts / "it:1.2.3").read_bytes()
    file = charts.path.parent / "it.tgz"
    # The job that runs again has the same file.
    assert images.main("publish-chart", charts.name, "1.2.3", file) == 0
    assert _pushed(charts) == ["1.2.3"]
    capsys.readouterr()
    assert _publish_chart(charts, more=b"replicas: 2") == 1
    said = capsys.readouterr().out
    assert "::error::This version was not pushed: " in said
    assert "is already published" in said
    assert (charts / "it:1.2.3").read_bytes() == before


@posix
def test_a_chart_that_is_absent_is_looked_for_twice(charts, monkeypatch, capsys):
    waits = []
    monkeypatch.setattr(images, "LATER", 60)
    monkeypatch.setattr(images.time, "sleep", waits.append)
    assert _publish_chart(charts) == 0
    assert waits == [60] and charts.asked() == ["1.2.3"] * 3
    before = (charts / "it:1.2.3").read_bytes()
    # An old list and a 404, once each, for a chart that is there.
    (charts / "late").write_text(".")
    charts.late = 1
    capsys.readouterr()
    assert _publish_chart(charts, more=b"replicas: 2") == 1
    assert "was absent, then there, as" in capsys.readouterr().out
    assert _pushed(charts) == ["1.2.3"]
    assert (charts / "it:1.2.3").read_bytes() == before


@posix
@pytest.mark.parametrize(
    "broken", ["cut", "empty", "no name", "elsewhere", "bytes", "not gzip"]
)
def test_a_file_that_is_no_chart_is_refused(charts, capsys, broken):
    path = charts.path.parent / "it.tgz"
    text = CHART_YAML.encode()
    if broken == "no name":
        text = text.replace(b"name: it", b"")
    elif broken == "bytes":
        text += b"\xff"
    with tarfile.open(path, "w" if broken == "not gzip" else "w:gz") as tar:
        info = tarfile.TarInfo("it/other" if broken == "elsewhere" else "it/Chart.yaml")
        info.size = len(text)
        tar.addfile(info, io.BytesIO(text))
    whole = path.read_bytes()
    path.write_bytes({"cut": whole[:60], "empty": b""}.get(broken, whole))
    assert images.main("publish-chart", charts.name, "1.2.3", path) == 1
    said = capsys.readouterr().out
    assert said.startswith("::error::This version was not pushed: ")
    assert "it.tgz is no chart" in said
    assert _calls(charts, "copy") == []


@posix
def test_the_first_chart_finds_no_package(charts):
    (charts / "it:0.0.1").unlink()
    assert _publish_chart(charts) == 0
    assert _pushed(charts) == [images.MARKER, "1.2.3"]


@posix
def test_only_the_chart_of_that_name_and_version(charts, capsys):
    assert _publish_chart(charts, version="1.2.4") == 1
    assert "is it 1.2.3, not 1.2.4" in capsys.readouterr().out
    other = CHART_YAML.replace("name: it", "name: other")
    assert _publish_chart(charts, text=other) == 1
    assert "is other 1.2.3, not 1.2.3" in capsys.readouterr().out
    assert _calls(charts, "copy") == []


# The script that downloads


DOCKER = """#!/bin/sh
echo "$*" >> "$LOG"
case "$*" in *"${DOWN:-nothing is down}"*) exit 1 ;; esac
eval "${THEN:-}"
case "$1" in run) cat "$LOG" ;; esac
while [ $# -gt 0 ]; do
  case "$1" in --buildkitd-config) cat "$2" ;; esac
  shift
done
"""


def _shell(tmp_path, *args, script=SCRIPT, **environ):
    """(exit status, output, the calls made to docker)"""
    docker = tmp_path / "docker"
    docker.write_text(DOCKER)
    docker.chmod(docker.stat().st_mode | stat.S_IXUSR)
    log = tmp_path / "log"
    done = subprocess.run(
        ["sh", str(script), *args],
        capture_output=True,
        text=True,
        timeout=60,
        env={
            "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}",
            "LOG": str(log),
            "PAUSES": "0 0",
            **environ,
        },
    )
    calls = log.read_text().splitlines() if log.exists() else []
    return done.returncode, done.stdout + done.stderr, calls


@posix
def test_the_build_names_the_version_and_attests_nothing_by_itself(tmp_path):
    status, out, calls = _shell(tmp_path, "build", "arm64", "it.tar")
    assert status == 0
    # The mirror of Docker Hub, given to BuildKit too.
    assert tomllib.loads(out) == {
        "registry": {"docker.io": {"mirrors": ["mirror.gcr.io"]}}
    }
    pull, create, build = calls
    assert pull.startswith("pull -q moby/buildkit:")
    assert "--driver-opt image=moby/buildkit:" in create and "@sha256:" in create
    assert "--platform linux/arm64 " in build
    assert f"--build-arg VERSION={images.version()} " in build
    assert "--provenance=false --sbom=false" in build and "push" not in build


@posix
def test_an_image_without_a_version_is_not_built(tmp_path):
    (tmp_path / "ci").mkdir()
    script = tmp_path / "ci/it.sh"
    script.write_text(SCRIPT.read_text(encoding="utf-8"))
    (tmp_path / "pyproject.toml").write_text('version = ""\n')
    status, out, calls = _shell(tmp_path, "build", "amd64", "it.tar", script=script)
    assert status == 1 and calls == [] and "says no version" in out


@posix
def test_a_registry_that_is_down_is_tried_again_then_replaced(tmp_path):
    # Docker Hub down: its mirror, under the same digest.
    status, _out, calls = _shell(
        tmp_path, "build", "amd64", "it.tar", DOWN="pull -q moby/"
    )
    assert status == 0
    assert calls[1].startswith("pull -q mirror.gcr.io/moby/buildkit:")
    assert "--driver-opt image=mirror.gcr.io/moby/buildkit:" in calls[2]


@posix
def test_the_registry_of_the_rehearsal_starts_from_the_mirror(tmp_path):
    curl = tmp_path / "curl"
    curl.write_text('#!/bin/sh\necho "curl $*" >> "$LOG"\n')
    curl.chmod(0o755)
    status, _out, calls = _shell(tmp_path, "registry", "5000", DOWN="pull -q registry:")
    assert status == 0
    _first, pull, run, ready = calls
    # An official image is under library/ there.
    mirrored = pull.removeprefix("pull -q ")
    assert mirrored.startswith("mirror.gcr.io/library/registry:")
    assert run.startswith("run -d --pull=never ") and run.endswith(f" {mirrored}")
    assert ready.startswith("curl ") and ready.endswith("127.0.0.1:5000/v2/")


@posix
def test_what_is_not_our_fault_says_so(tmp_path):
    status, out, calls = _shell(tmp_path, "build", "amd64", "it.tar", DOWN="pull")
    assert status == 1 and len(calls) == 6
    assert "::error::moby/buildkit" in out and "run the job again" in out
    (tmp_path / "log").unlink()
    status, out, calls = _shell(tmp_path, "build", "amd64", "it.tar", DOWN="--platform")
    assert status == 1 and len(calls) == 5
    assert "::error::The image could not be built" in out


@posix
@pytest.mark.parametrize(
    "what, during, then, status",
    [
        ("build", "nothing", "", 0),
        ("build", "buildx build", "exit 1", 1),
        ("build", "buildx build", "kill -TERM $PPID", 143),
        ("load", "nothing", "", 0),
        ("load", "copy", "exit 3", 3),
        ("load", "load", "kill -INT $PPID", 130),
        ("load", "load", "kill -HUP $PPID", 129),
    ],
)
def test_nothing_temporary_is_left(tmp_path, what, during, then, status):
    """However it ends, with the status that says so."""
    temporary = tmp_path / "a tmp"
    temporary.mkdir()
    skopeo = tmp_path / "skopeo"
    skopeo.write_text('#!/bin/sh\nexec "${0%skopeo}docker" "$@"\n')
    skopeo.chmod(0o755)
    there = 'ls "$TMPDIR" >> "$LOG"'
    then = f'{there}; case "$*" in "{during}"*) {then} ;; esac'
    options = {"TMPDIR": str(temporary), "THEN": then}
    found, _out, calls = _shell(tmp_path, what, "it.tar", "name", **options)
    assert found == status
    # It lasted as long as the last command that can need it.
    assert calls[-1].startswith("tmp.") and list(temporary.iterdir()) == []


@posix
def test_the_components_are_listed_without_a_network(tmp_path):
    (tmp_path / "it.tar").write_text("")
    out = tmp_path / "it.json"
    status, _out, _calls = _shell(tmp_path, "list", str(tmp_path / "it.tar"), str(out))
    assert status == 0
    assert re.search(r"run .*--network none .*scan oci-archive:", out.read_text())
    for args in ((), ("build",), ("build", "amd64"), ("other", "it")):
        status, said, _calls = _shell(tmp_path, *args)
        assert status == 2 and "kubernetes-image.sh build ARCH" in said


@posix
@pytest.mark.parametrize("fails, status", [("inspect", 0), ("run", 0), ("run", 1)])
def test_a_container_nobody_can_look_at_is_removed(
    tmp_path, monkeypatch, fails, status
):
    """Docker answers too late: with a container, or with none to remove."""
    log = tmp_path / "a log"
    monkeypatch.setenv("LOG", str(log))
    docker = tmp_path / "docker"
    docker.write_text(
        f'#!/bin/sh\necho "$*" >> "$LOG"\n[ "$1" != rm ] || exit {status}\n'
        f'[ "$1" != {fails} ] || exec sleep 20\n'
    )
    docker.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    real = kubernetes_image._docker
    monkeypatch.setattr(
        kubernetes_image,
        "_docker",
        lambda *args, **options: real(*args, **{**options, "timeout": 1}),
    )
    with pytest.raises(subprocess.TimeoutExpired):
        kubernetes_image.Container("it", {}, {})
    calls = log.read_text().splitlines()
    name = re.search(r" --name=(\S+)", "\n".join(calls))[1]
    assert calls[-1] == f"rm -f {name}"
    assert calls[-2].startswith(fails)


CONTAINERS = """#!/bin/sh
# Docker, for the names of its containers: a file for each, in $NAMES.
case "$1" in
  run)
    for each; do case "$each" in --name=*) name=${each#--name=} ;; esac; done
    [ ! -e "$NAMES/$name" ] || { echo "the name is already in use" >&2; exit 125; }
    [ ! -e "$NAMES/full" ] || exit 125
    echo "$name" > "$NAMES/$name" ;;
  rm) rm -f "$NAMES/$3" ;;
esac
"""


@posix
def test_only_its_own_container_is_removed(tmp_path, monkeypatch):
    docker, names = tmp_path / "bin/docker", tmp_path / "names"
    for directory in (docker.parent, names):
        directory.mkdir()
    docker.write_text(CONTAINERS)
    docker.chmod(0o755)
    monkeypatch.setenv("PATH", f"{docker.parent}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("NAMES", str(names))
    # Somebody else's, under the name this one once had for all.
    (names / "kubernetes-image-test").write_text("")
    first = kubernetes_image.Container("it", {}, {})
    second = kubernetes_image.Container("it", {}, {})
    there = {"kubernetes-image-test", first.name, second.name}
    assert {each.name for each in names.iterdir()} == there and len(there) == 3
    (names / "full").write_text("")
    with pytest.raises(subprocess.CalledProcessError):
        kubernetes_image.Container("it", {}, {})
    second.remove()
    left = {each.name for each in names.iterdir()} - {"full"}
    assert left == there - {second.name}


@posix
def test_a_probe_that_takes_too_long_is_killed(tmp_path, monkeypatch):
    mounts = [tmp_path / name for name in ("account", "key", "secret")]
    pid = tmp_path / "a pid"
    command = ["sh", "-c", 'echo $$ > "$1"; exec sleep 60', "sh", str(pid)]
    agent = kubernetes_image.Process(command, {}, dict(enumerate(mounts)))
    try:
        end = time.monotonic() + 20
        while not pid.exists() or not pid.read_text():
            assert agent.running(), f"it ended without its PID: {agent.log()}"
            assert time.monotonic() < end, "it did not write its PID in 20 seconds"
            time.sleep(0.01)
        assert int(pid.read_text()) == agent.agent.pid
        monkeypatch.setattr(kubernetes_image, "PROBE_LIMIT", 1)
        with pytest.raises(subprocess.TimeoutExpired):
            agent.probe()
        probe = int(pid.read_text())
        assert probe != agent.agent.pid
        with pytest.raises(ProcessLookupError):
            os.kill(probe, 0)
        assert agent.running()
    finally:
        agent.remove()


def test_an_empty_log_hides_nothing():
    said = f"Kubernetes agent 1.2.3 on node {kubernetes_image.NODE}, for us"
    kubernetes_image._hides(said, "1.2.3", "a secret")
    for log in ("", f"{said} a secret", f"{said} Traceback"):
        with pytest.raises(AssertionError):
            kubernetes_image._hides(log, "1.2.3", "a secret")


# The workflows


def _workflow(name):
    """A workflow without its comments."""
    text = (WORKFLOWS / name).read_text(encoding="utf-8")
    return re.sub(r"(?m)^\s*#.*\n", "", text)


def _job(text, name):
    return re.split(r"(?m)^  [\w-]+:\n", text.split(f"\n  {name}:\n")[1])[0]


def _steps(text, job):
    return _job(text, job).split("    steps:\n")[1].split("      - name: ")[1:]


def _run(step):
    return textwrap.dedent(step.split("        run: |\n")[1])


def test_only_a_release_tag_publishes_the_image():
    """A pull request, a branch or a fork reaches neither the registry nor a
    token that can write to it."""
    text = _workflow("kubernetes-image-publish.yml")
    name = re.search(r"(?m)^  IMAGE: (ghcr\.io/\S+)$", text)[1]
    # In one place: another name is a change of one line.
    everywhere = [
        path.relative_to(ROOT).as_posix()
        for directory in (WORKFLOWS, ROOT / "ci", IMAGE)
        for path in directory.rglob("*")
        if path.is_file() and name in path.read_text(encoding="utf-8", errors="replace")
    ]
    assert everywhere == [".github/workflows/kubernetes-image-publish.yml"]
    assert text.count(name) == 1 and ":latest" not in text
    # Reached by a call alone, and only for a tag, said on both sides.
    called = text.split("\non:\n")[1].split("\npermissions: {}\n")[0]
    assert re.findall(r"(?m)^ {,4}\S.*$", called) == [
        "  workflow_call:",
        "    outputs:",
    ]
    tag = "    if: startsWith(github.ref, 'refs/tags/v')"
    assert re.findall(r"(?m)^    if: .*$", text) == [
        tag,
        f"{tag} && needs.allowed.outputs.publish == 'yes'",
    ]
    callers = [
        path.name
        for path in WORKFLOWS.iterdir()
        if "kubernetes-image-publish.yml" in _workflow(path.name)
    ]
    assert callers == ["build-release.yml"]
    build = _workflow("build-release.yml")
    assert build.count("kubernetes-image-publish.yml") == 1
    job = _job(build, "publish-kubernetes-image")
    assert "    needs: [release, kubernetes-image]\n" in job
    assert "    if: startsWith(github.ref, 'refs/tags/v')\n" in job
    # A pre-release's tag, or v1.2.3-rc1, is no version.
    # Of three tags at once, none is given up for the next.
    assert "      group: kubernetes-image-publish-${{ github.ref }}\n" in text
    assert _steps(text, "publish")[0].startswith("Refuse a tag")


@posix
@pytest.mark.parametrize(
    "ref, status",
    [
        ("refs/tags/v1.2.3", 0),
        ("refs/tags/v1.2.3-rc1", 1),
        ("refs/tags/v1.2", 1),
        ("refs/heads/v1.2.3", 1),
    ],
)
def test_a_tag_that_is_no_version_stops_the_publication(ref, status):
    text = _workflow("kubernetes-image-publish.yml")
    done = subprocess.run(
        ["bash", "-e", "-c", _run(_steps(text, "publish")[0])],
        env={**os.environ, "GITHUB_REF": ref},
    )
    assert done.returncode == status


@posix  # a checkout on Windows can write CRLF
def test_the_lock_is_one_word():
    assert (ROOT / "kubernetes/publish").read_bytes() in (b"no\n", b"yes\n")


def test_nothing_is_published_before_both_readings():
    """The first skips the job, the second stops it: before anything there is
    downloaded, logs in, pushes or attests."""
    text = _workflow("kubernetes-image-publish.yml")
    assert re.findall(r"(?m)^  ([\w-]+):$", text.split("\njobs:\n")[1]) == [
        "allowed",
        "publish",
    ]
    first = _job(text, "allowed")
    rights = first.split("    permissions:\n")[1].split("    outputs:\n")[0]
    assert rights == "      contents: read\n"
    checkout, read = _steps(text, "allowed")
    assert "uses: actions/checkout@" in checkout and read.count("uses:") == 0
    assert "publish: ${{ steps.read.outputs.publish }}\n" in first
    assert "        id: read\n" in read
    # The commit of the tag, which is what a checkout takes when told nothing.
    assert "ref:" not in text
    job = _job(text, "publish")
    assert job.startswith("    needs: [allowed]\n")
    names = [step.partition("\n")[0] for step in _steps(text, "publish")]
    assert names[:4] == [
        "Refuse a tag that is not a release version",
        "Checkout code",
        "Refuse without a yes",
        "Download both images",
    ]
    # No step goes on after one that failed.
    assert "always()" not in text and "failure()" not in text
    assert " if: " not in "".join(_steps(text, "publish"))


@posix
@pytest.mark.parametrize(
    "held, says",
    [
        (b"yes\n", None),
        (b"no\n", "says no"),
        (b"yes", "does not say yes"),
        (b"yes \n", "does not say yes"),
        (b" yes\n", "does not say yes"),
        (b"YES\n", "does not say yes"),
        (b"", "does not say yes"),
        (None, "does not say yes"),
        (b"yes\nyes\n", "does not say yes"),
        (b"no\nyes\n", "does not say yes"),
        (b"yes\n\n", "does not say yes"),
        (b"yes\r\n", "does not say yes"),
        (b"\xef\xbb\xbfyes\n", "does not say yes"),
    ],
)
def test_the_image_goes_on_a_yes_alone(tmp_path, held, says):
    text = _workflow("kubernetes-image-publish.yml")
    (tmp_path / "kubernetes").mkdir()
    if held is not None:
        (tmp_path / "kubernetes/publish").write_bytes(held)
    output, summary = tmp_path / "output", tmp_path / "summary"

    def run(step):
        output.write_text("")
        summary.write_text("")
        return subprocess.run(
            ["bash", "-e", "-c", _run(step)],
            env={
                **os.environ,
                "GITHUB_REF_NAME": "v1.2.3",
                "GITHUB_OUTPUT": str(output),
                "GITHUB_STEP_SUMMARY": str(summary),
            },
            cwd=tmp_path,
            capture_output=True,
            text=True,
        )

    # Never red: a no is an answer.
    assert run(_steps(text, "allowed")[1]).returncode == 0
    assert output.read_text() == ("" if says else "publish=yes\n")
    said = (
        f"Nothing of Kubernetes was published: kubernetes/publish {says} in v1.2.3.\n"
    )
    assert summary.read_text() == (said if says else "")
    # Red: the job should not be there.
    done = run(_steps(text, "publish")[2])
    assert done.returncode == (1 if says else 0)
    assert done.stdout.startswith("::error::") == bool(says)


@posix
def test_the_release_publishes_its_version_and_both_images(tmp_path):
    text = _workflow("kubernetes-image-publish.yml")
    (step,) = [
        step
        for step in _steps(text, "publish")
        if step.startswith("Publish the version\n")
    ]
    said = tmp_path / "said"
    (tmp_path / "python3").write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$SAID"\n')
    (tmp_path / "python3").chmod(0o755)
    subprocess.run(
        ["bash", "-e", "-c", step.split("        run: ")[1]],
        env={
            "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}",
            "SAID": str(said),
            "IMAGE": "ghcr.io/us/it",
            "GITHUB_REF_NAME": "v1.2.3",
        },
        check=True,
    )
    assert said.read_text().splitlines() == [
        "ci/kubernetes_image.py",
        "publish",
        "ghcr.io/us/it",
        "1.2.3",
        "image/amd64.tar",
        "image/arm64.tar",
    ]


@posix
def test_the_run_says_what_it_published(tmp_path):
    (step,) = [
        step
        for step in _steps(_workflow("kubernetes-image-publish.yml"), "publish")
        if step.startswith("Say what was published\n")
    ]
    summary = tmp_path / "summary"
    subprocess.run(
        ["bash", "-e", "-c", _run(step)],
        env={
            "PATH": os.environ["PATH"],
            "GITHUB_STEP_SUMMARY": str(summary),
            "GITHUB_REF_NAME": "v1.2.3",
            "IMAGE": "ghcr.io/us/it",
            "DIGEST": "sha256:0123",
        },
        check=True,
    )
    assert summary.read_text() == (
        "Kubernetes agent: `ghcr.io/us/it:1.2.3@sha256:0123`\n"
    )


@posix
@pytest.mark.parametrize("status", [0, 1])
def test_the_caller_is_told_that_it_is_published(tmp_path, status):
    """Once the last step went well: a job that is skipped or fails says
    nothing."""
    text = _workflow("kubernetes-image-publish.yml")
    assert "        value: ${{ jobs.publish.outputs.published }}\n" in text
    job = _job(text, "publish")
    assert "      published: ${{ steps.anybody.outputs.published }}\n" in job
    last = _steps(text, "publish")[-1]
    assert "        id: anybody\n" in last and text.count("published=true") == 1
    (tmp_path / "python3").write_text(f"#!/bin/sh\nexit {status}\n")
    (tmp_path / "python3").chmod(0o755)
    output = tmp_path / "output"
    output.write_text("")
    done = subprocess.run(
        ["bash", "-e", "-c", _run(last)],
        env={
            "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}",
            "GITHUB_OUTPUT": str(output),
            "IMAGE": "it",
            "DIGEST": "sha256:0",
        },
    )
    assert done.returncode == status
    assert output.read_text() == ("" if status else "published=true\n")


def test_the_workflow_that_builds_the_image_cannot_publish_it():
    text = _workflow("kubernetes-image.yml")
    assert re.search(r"(?m)^on:\n  workflow_call:\n\npermissions:\n  contents: read\n\n", text)  # fmt: skip
    assert text.count("permissions:") == 1
    assert not re.search(r"login|secrets|ghcr\.io|write\b|--push|attest", text)
    assert re.findall(r"\bNAME: (\S+)", text) == ["localhost:5000/rehearsal"]
    published = re.findall(r"kubernetes_image\.py publish (\S+)", text)
    assert published == ['"$NAME"'] * 3
    # The first time, a real registry says that the version is absent.
    assert 'grep -x "The registry answered that it has no $version" said\n' in text
    # The third time it has to refuse.
    damaged = text.split("- name: Damage a layer")[1]
    assert re.search(r"if python3 .* publish .*; then\n.*\n +exit 1\n +fi\n", damaged)
    assert "grep 'cannot be downloaded whole' third\n" in damaged
    # A registry that is new has no list, as the real one the first time.
    assert text.index("registry 5000") < text.index("image.py publish")
    assert "docker push" not in text
    # Docker takes the layers of the platform it is told, no other's.
    pull = 'docker pull --platform "linux/$arch" "$NAME@$digest"'
    assert f"for arch in amd64 arm64; do\n            {pull}\n" in text
    # A fork's pull request and a draft build it too. The one condition is that
    # of test_a_run_has_one_image.
    assert text.count(" if: ") == 1
    job = _job(_workflow("build-release.yml"), "kubernetes-image")
    assert job.strip() == "uses: ./.github/workflows/kubernetes-image.yml"


@posix
@pytest.mark.parametrize("kept", [True, False])
def test_a_run_has_one_image(tmp_path, kept):
    """A job that runs again takes the image that an earlier attempt tested and
    kept: two images of one version would need two runs, and `release` refuses
    the second."""
    text = _workflow("kubernetes-image.yml")
    steps = _job(text, "build").split("    steps:\n")[1].split("      - name: ")[1:]
    names = [step.partition("\n")[0] for step in steps]
    taken = names.index("Take the image this run already has")
    take, build, *tests, keep = steps[taken:]
    assert "uses: actions/download-artifact@" in take
    # With `name`, an artifact that is not there would be an error.
    with_ = "pattern: kubernetes-image-${{ matrix.arch }}\n"
    assert with_ in take and " name: " not in take and "path: image\n" in take
    # A download that fails stops the job.
    assert "continue-on-error" not in text and " if: " not in take + build
    # What is taken is tested as what is built, and is not sent again.
    assert len(tests) == 5 and " if: " not in "".join(tests)
    assert "uses: actions/upload-artifact@" in keep
    assert "        if: steps.build.outputs.new == 'true'\n" in keep
    assert "name: kubernetes-image-${{ matrix.arch }}\n" in keep
    assert "overwrite" not in text and "        id: build\n" in build
    (tmp_path / "ci").mkdir()
    (tmp_path / "ci/kubernetes-image.sh").write_text('echo "$1 $2" > "$3"\n')
    if kept:
        (tmp_path / "image").mkdir()
        (tmp_path / "image/amd64.tar").write_text("the first\n")
    output = tmp_path / "output"
    output.write_text("")
    subprocess.run(
        ["bash", "-e", "-c", textwrap.dedent(build.split("        run: |\n")[1])],
        env={**os.environ, "ARCH": "amd64", "GITHUB_OUTPUT": str(output)},
        cwd=tmp_path,
        check=True,
    )
    image = (tmp_path / "image/amd64.tar").read_text()
    assert image == ("the first\n" if kept else "build amd64\n")
    assert output.read_text() == ("" if kept else "new=true\n")


def test_the_host_agents_release_waits_for_neither_job():
    """The image's own jobs never take the host agent's release down, nor hold
    it."""
    build = _workflow("build-release.yml")
    needs = {
        name: set(re.findall(r"[\w-]+", "".join(re.findall(r"(?m)^    needs: (.*)$", _job(build, name)))))  # fmt: skip
        for name in re.findall(r"(?m)^  ([\w-]+):$", build.split("\njobs:\n")[1])
    }
    ours = {"kubernetes-image", "publish-kubernetes-image"}
    for name in ("release", "sync-to-r2", "pre-release"):
        reached, left = set(), [name]
        while left:
            each = left.pop()
            left += needs[each] - reached
            reached |= needs[each]
        assert reached and not reached & ours, name
    waiting = {name for name, others in needs.items() if others & ours}
    assert waiting == {
        "linux-checks",
        "publish-kubernetes-image",
        "kubernetes-install",
        "package-kubernetes-install",
        "publish-kubernetes-chart",
        "publish-kubernetes-manifest",
    }
    # The release downloads every fivenines-agent-* artifact.
    names = re.findall(r"name: (\S+)-\$\{\{ matrix", _workflow("kubernetes-image.yml"))
    assert names == ["kubernetes-image"]


def test_what_is_published_is_attested():
    text = _workflow("kubernetes-image-publish.yml")
    steps = [step for step in text.split("      - name: ") if "actions/attest@" in step]
    assert len(steps) == 3
    for step, subject in zip(steps, ("digest", "amd64", "arm64")):
        assert "subject-digest: ${{ steps.publish.outputs.%s }}" % subject in step
        assert "push-to-registry: true" in step
        assert ("sbom-path: image/%s.spdx.json" % subject in step) == (
            subject != "digest"
        )
    # Then, last of all, as somebody without an account.
    last = text.split("      - name: ")[-1]
    assert "DIGEST: ${{ steps.publish.outputs.digest }}" in last
    assert 'python3 ci/kubernetes_image.py public "$IMAGE" "$DIGEST"\n' in last
    assert " if: " not in last and "continue-on-error" not in text


def test_a_check_that_fails_is_not_hidden_by_tee():
    """GitHub's own shell takes the status of the last command of a pipe;
    `shell: bash` that of any."""
    found = 0
    for name in ("kubernetes-image.yml", "kubernetes-image-publish.yml"):
        for step in _workflow(name).split("      - name: ")[1:]:
            if "| tee" in step:
                found += 1
                assert "        shell: bash\n" in step, step
    assert found == 2


def test_the_workflows_pin_their_actions():
    for name in ("kubernetes-image.yml", "kubernetes-image-publish.yml"):
        text = (WORKFLOWS / name).read_text(encoding="utf-8")
        for action in re.findall(r"uses: (.*)", text):
            assert re.fullmatch(r"[\w/-]+@[0-9a-f]{40} # v[\d.]+", action), action
        assert text.count("actions/checkout@") == text.count("persist-credentials: false")  # fmt: skip


# The liveness probe


def test_the_limit_of_the_probe_is_that_of_the_loop(world):
    """The longest turn there can be: a copy, whose secret is not kept yet, and
    where every call takes all of its time, enrolls, finds another secret in
    the place of its new one, is told that it is refused, and goes back to its
    own."""
    clock, touched = world.clock, []

    def slow(call, seconds, _what):
        end = clock.now + seconds
        result = call()
        clock.now = end
        return result

    world.api.put(OTHER)
    world.api.sync()
    world.stub.add_cluster(OTHER, uid=world.reading["cluster"]["uid"])
    world.stub.answer("enroll", "200_enrolled", times=1)  # accepted meanwhile

    def another():
        if world.calls and world.calls[-1][1] == "enroll" and not world.found:
            world.found = True
            world.api.put("another-secret-of-a-second-pod-0000000000")

    world.found, world.api.before = False, another
    world.start(bounded=slow)
    world.loop._secret, world.loop._unsaved, world.loop._copy = OTHER, True, True
    world.loop._uid = world.reading["cluster"]["uid"]
    touch = world.loop._touch
    world.loop._touch = lambda: (touched.append(clock.now), touch())
    calls = world.run(600)
    assert [call for _when, call in calls[:2]] == ["enroll", "collect"]
    longest = max(after - before for before, after in zip(touched, touched[1:]))
    by_hand = (
        loop.READING_SECONDS
        + loop.READING_GRACE
        + 4 * (loop.PATCH_SECONDS + loop.CALL_GRACE)
        + 2 * (loop.CALL_SECONDS_MIN + loop.CALL_GRACE)
    )
    assert longest == by_hand
    assert alive.LIMIT == longest + loop.SLICE


def test_the_probe_fails_once_the_file_is_too_old(tmp_path, monkeypatch, capsys):
    file = tmp_path / "alive"
    monkeypatch.setenv("LIVENESS_FILE", str(file))
    assert alive.main() == 1
    assert "cannot be read (FileNotFoundError)" in capsys.readouterr().err
    file.touch()
    os.utime(file, (1000, 1000))
    monkeypatch.setattr(alive.time, "time", lambda: 1000.0 + alive.LIMIT)
    assert alive.main() == 0
    monkeypatch.setattr(alive.time, "time", lambda: 1001.0 + alive.LIMIT)
    assert alive.main() == 1
    assert "150 seconds ago, 149 at most" in capsys.readouterr().err
    # A clock that was set back: the file is of a time to come.
    monkeypatch.setattr(alive.time, "time", lambda: 1000.0 - alive.LIMIT)
    assert alive.main() == 0
    monkeypatch.setattr(alive.time, "time", lambda: 999.0 - alive.LIMIT)
    assert alive.main() == 1
    assert "150 seconds from now: the clock moved" in capsys.readouterr().err


def test_the_probe_looks_where_the_loop_writes(environ, monkeypatch):
    seen = []
    monkeypatch.setattr(alive, "why_not", lambda path, _now: seen.append(path))
    environ.pop("LIVENESS_FILE", None)
    with pytest.warns(RuntimeWarning), pytest.raises(SystemExit) as end:
        runpy.run_module("fivenines_agent.cluster.alive", run_name="__main__")
    assert end.value.code == 1  # /run/fivenines is not on this machine
    for path in ("", "/elsewhere/alive"):
        environ["LIVENESS_FILE"] = path
        alive.main()
        assert seen.pop() == settings.from_env().liveness_file


def test_the_probe_loads_nothing_of_the_agent():
    code = (
        "import sys, fivenines_agent.cluster.alive; print(*sorted("
        "name for name in sys.modules if name.partition('.')[0] in "
        "('fivenines_agent', 'requests', 'ssl', 'threading')))"
    )
    done = subprocess.run(
        [sys.executable, "-S", "-c", code], capture_output=True, text=True, cwd=ROOT
    )
    assert done.stdout.split() == [
        "fivenines_agent",
        "fivenines_agent.cluster",
        "fivenines_agent.cluster.alive",
    ], done.stderr


# The whole of it, as it is started


FASTER = """
import runpy, sys, time
real, skipped = time.monotonic, [0]
def sleep(seconds):
    skipped[0] += seconds
time.monotonic, time.sleep = lambda: real() + skipped[0], sleep
runpy.run_module(sys.argv[1], run_name="__main__", alter_sys=True)
"""


@pytest.mark.skipif(not Path("/proc/self/status").exists(), reason="reads /proc")
def test_the_program_enrolls_and_pushes_twice(tmp_path, monkeypatch):
    """What GitHub runs on the image; the 30 seconds between two pushes pass at
    once."""

    def start(given, mounts):
        given = {**given, "PYTHONPATH": str(ROOT)}
        command = [sys.executable, "-c", FASTER]
        return kubernetes_image.Process(command, given, mounts)

    seen = []
    is_right = kubernetes_image._is_right
    monkeypatch.setattr(kubernetes_image, "_is_right", lambda *args: seen.append(args))
    figures = kubernetes_image.run(start, tmp_path, cli.VERSION)
    assert re.fullmatch(r"\d+ MiB at rest, \d+ MiB at most", figures)
    ((stub, version),) = seen
    is_right(stub, version)
    # And it sees what goes wrong: a push that is not stored, the figures of
    # another, a row that is lost.
    second = stub.requests[2]
    monkeypatch.setitem(second, "answer", "401_unauthorized")
    with pytest.raises(AssertionError, match="401_unauthorized"):
        is_right(stub, version)
    monkeypatch.setitem(second, "answer", "collect_200_stored")
    stub.requests.append({**second, "answer": "401_unauthorized"})
    with pytest.raises(AssertionError, match="401_unauthorized"):
        is_right(stub, version)
    stub.requests.pop()
    for name in ("nodes", "pods"):
        rows = second["body"][name]["items"]
        row = next(row for row in rows if row["usage"])
        right = row["usage"]
        row["usage"] = {**right, "cpu_millis": right["cpu_millis"] + 1}
        with pytest.raises(AssertionError, match=f"what the {name} use: 2, "):
            is_right(stub, version)
        for nothing in (None, {**right, "cpu_millis": None}):
            row["usage"] = nothing
            with pytest.raises(AssertionError, match=f"push 2 measures none .*{name}"):
                is_right(stub, version)
        row["usage"] = right
    is_right(stub, version)
    lost = second["body"]["pods"]["items"].pop()
    with pytest.raises(AssertionError, match=f"pods: .*{lost['name']}"):
        is_right(stub, version)
