"""The image of the Kubernetes agent (kubernetes/image/) and what goes around
it, all of it without Docker: what goes in, the script that checks an image,
the one that publishes it, the workflows that run both, and the liveness probe.

GitHub alone builds the image; tests/kubernetes_image.py starts it there.
"""

import hashlib
import importlib.util
import io
import json
import os
import re
import runpy
import shutil
import stat
import subprocess
import sys
import tarfile
import textwrap
import tomllib
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from fivenines_agent import cli
from fivenines_agent.cluster import alive, loop, settings
from tests import kubernetes_image, test_kubernetes_loop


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


def _archive(path, arch="amd64", version=None, hidden=None, omit=(), **changes):
    """An OCI archive that is right, but for the changes."""
    ours, _packages = images.loaded()
    files = {images.PYTHON: b"\x7fELF", "usr/lib/libc.so.6": b"\x7fELF"}
    files["etc/passwd"] = b"nonroot:x:65532:65532::/home/nonroot:/sbin/nologin\n"
    for name in {*ours, *(f"{name}/__init__.py" for name in images.PACKAGES)}:
        files[images.SITE + name] = b""
    files[images.SITE + "idna-3.15.dist-info/METADATA"] = b""
    files[images.SITE + "fivenines_agent/__pycache__/cli.cpython-311.pyc"] = b""
    for name in omit:
        del files[images.SITE + name]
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
    layers = [_layer(hidden or {}), _layer(files)]
    manifest = {
        "schemaVersion": 2,
        "config": descriptor(
            json.dumps(
                {"architecture": arch, "os": "linux", "config": config}
            ).encode(),
            "config.v1+json",
        ),
        "layers": [descriptor(layer, "layer.v1.tar+gzip") for layer in layers],
    }
    entry = descriptor(json.dumps(manifest).encode(), "manifest.v1+json")
    with tarfile.open(path, "w") as tar:
        parts = {f"blobs/sha256/{digest}": data for digest, data in blobs.items()}
        parts["index.json"] = json.dumps({"manifests": [entry]}).encode()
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


def test_an_archive_that_is_not_what_it_says(tmp_path):
    archive = images.Archive(_archive(tmp_path / "it.tar"))
    digest = archive.entry["digest"]
    other = archive.manifest["config"]["digest"]
    archive._open = lambda _digest, real=archive._open: real(other)
    with pytest.raises(ValueError, match="is not what it says"):
        archive.blob(digest)
    with tarfile.open(tmp_path / "two.tar", "w") as tar:
        data = b'{"manifests": []}'
        digest = hashlib.sha256(data).hexdigest()
        index = json.dumps({"manifests": [{"digest": f"sha256:{digest}"}]}).encode()
        for name, part in (("index.json", index), (f"blobs/sha256/{digest}", data)):
            info = tarfile.TarInfo(name)
            info.size = len(part)
            tar.addfile(info, io.BytesIO(part))
    with pytest.raises(ValueError, match="more than one image"):
        images.Archive(tmp_path / "two.tar")


def test_a_list_of_components_names_those_that_matter(tmp_path, capsys):
    listed = [{"name": name.replace("_", "-")} for name in sorted(images.LISTED)]
    file = tmp_path / "it.json"
    file.write_text(json.dumps({"packages": listed}))
    assert images.main("components", file) == 0
    file.write_text(json.dumps({"packages": listed[1:]}))
    assert images.main("components", file) == 1
    assert "does not list certifi" in capsys.readouterr().out


# Publishing it


SKOPEO = """#!{python}
# A registry in a directory: one file for each reference, holding its index.
import json, os, pathlib, sys
here = pathlib.Path(os.environ["REGISTRY"])
args = [arg for arg in sys.argv[1:] if not arg.startswith("--") and arg != "10m"]
with open(here / "calls", "a") as calls:
    calls.write(" ".join(sys.argv[1:]) + "\\n")
fail = here / f"fail-{{args[0]}}"
if fail.exists():
    said, _, times = fail.read_text().partition("|")
    if int(times or 1) > 1:
        fail.write_text(f"{{said}}|{{int(times) - 1}}")
    else:
        fail.unlink()
    sys.exit(said)
name = here / args[-1].rpartition("/")[2]
repository = name.name.partition(":")[0]
if args[0] == "inspect":
    if not name.exists():
        sys.exit("reading manifest 1.2.3 in it: manifest unknown")
    sys.stdout.buffer.write(name.read_bytes())
elif args[0] == "list-tags":
    tags = [each.name.partition(":")[2] for each in here.glob(name.name + ":*")]
    if not tags:
        sys.exit("fetching tags list: name unknown")
    print(json.dumps({{"Repository": "it", "Tags": tags}}))
else:
    layout = pathlib.Path(args[1].removeprefix("oci:"))
    (entry,) = json.loads((layout / "index.json").read_text())["manifests"]
    index = (layout / "blobs" / entry["digest"].replace(":", "/")).read_bytes()
    for each in json.loads(index)["manifests"]:
        image = (layout / "blobs" / each["digest"].replace(":", "/")).read_bytes()
        if not (here / "lose").exists() or each["platform"]["architecture"] != "arm64":
            image += b" " * (here / "alter").exists()
            (here / f"{{repository}}@{{each['digest']}}").write_bytes(image)
    name.write_bytes(index)
    if (here / "slow").exists():
        (here / "slow").rename(here / "fail-inspect")
"""


@pytest.fixture
def registry(tmp_path, monkeypatch):
    directory = tmp_path / "registry"
    directory.mkdir()
    (directory / "it:0.0.1").write_text("another version")
    skopeo = tmp_path / "bin/skopeo"
    skopeo.parent.mkdir()
    skopeo.write_text(SKOPEO.format(python=sys.executable))
    skopeo.chmod(0o755)
    monkeypatch.setenv("PATH", f"{skopeo.parent}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("REGISTRY", str(directory))
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    monkeypatch.setattr(images, "PAUSE", 0)
    return directory


@pytest.fixture
def tags(tmp_path, monkeypatch):
    """Makes the repository: tags without the workflow, then tags with it."""

    def make(*without, image=()):
        repo = tmp_path / "repo"
        shutil.rmtree(repo, ignore_errors=True)
        (repo / images.WORKFLOW).parent.mkdir(parents=True)

        def git(*args):
            who = ["-c", "user.name=it", "-c", "user.email=it@example.org"]
            subprocess.run(["git", *who, "-C", str(repo), *args], check=True)

        git("init", "-q")
        for names in (without, image):
            git("add", ".")
            git("commit", "-q", "--allow-empty", "-m", "it")
            for name in names:
                git("tag", name)
            (repo / images.WORKFLOW).write_text("")

    for name in ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM"):
        monkeypatch.setenv(name, os.devnull)
    monkeypatch.setattr(images, "REPO", tmp_path / "repo")
    return make


NAME = "example.org/us/it"


def _publish(tmp_path, version="1.2.3", **changes):
    paths = [
        _archive(tmp_path / f"{arch}.tar", arch, "1.2.3", **changes)
        for arch in ("arm64", "amd64")
    ]
    return images.main("publish", NAME, version, *paths)


def _calls(registry, what):
    file = registry / "calls"
    lines = file.read_text().splitlines() if file.exists() else []
    return [line for line in lines if f" {what} " in line]


@posix
def test_both_architectures_are_published_as_one(
    tmp_path, registry, monkeypatch, capsys
):
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "output"))
    assert _publish(tmp_path) == 0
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
    assert copy.endswith(f"docker://{NAME}:1.2.3")


@posix
def test_a_job_that_runs_again_finds_its_own_bytes(tmp_path, registry):
    assert _publish(tmp_path) == _publish(tmp_path) == 0
    assert len(_calls(registry, "copy")) == 1


@posix
def test_a_published_version_is_never_replaced(tmp_path, registry, capsys):
    assert _publish(tmp_path) == 0
    before = (registry / "it:1.2.3").read_bytes()
    assert _publish(tmp_path, Cmd=["other"]) == 1
    assert "is already published" in capsys.readouterr().out
    assert (registry / "it:1.2.3").read_bytes() == before


@posix
@pytest.mark.parametrize("said", ["denied: denied", "manifest unknown", "HTTP 502"])
def test_a_wrong_answer_does_not_replace_a_published_version(
    tmp_path, registry, capsys, said
):
    assert _publish(tmp_path) == 0
    before = (registry / "it:1.2.3").read_bytes()
    (registry / "fail-inspect").write_text(f"{said}|3")
    assert _publish(tmp_path, Cmd=["other"]) == 1
    assert "is already published" in capsys.readouterr().out
    assert (registry / "it:1.2.3").read_bytes() == before


SAID = ["requested access to the resource is denied", "manifest unknown", "HTTP 502"]


@posix
@pytest.mark.parametrize("said", SAID)
@pytest.mark.parametrize("changes", [{}, {"Cmd": ["other"]}])
def test_a_version_that_cannot_be_read_is_not_taken_for_absent(
    tmp_path, registry, tags, capsys, said, changes
):
    tags("v1.2.1", image=["v1.2.2", "v1.2.3"])
    assert _publish(tmp_path) == 0
    before = (registry / "it:1.2.3").read_bytes()
    # The list has it.
    (registry / "fail-inspect").write_text(f"{said}|4")
    assert _publish(tmp_path, **changes) == 1
    assert "it:1.2.3 is there, and cannot be read" in capsys.readouterr().out
    # Not even a list.
    for what in ("inspect", "list-tags"):
        (registry / f"fail-{what}").write_text(f"{said}|4")
    assert _publish(tmp_path, **changes) == 1
    out = capsys.readouterr().out
    assert f"can be read ({said})" in out
    assert "the failed jobs of v1.2.2 again" in out and "NEVER_PUBLISHED" in out
    assert len(_calls(registry, "copy")) == 1
    assert (registry / "it:1.2.3").read_bytes() == before


@posix
@pytest.mark.parametrize(
    "without, image, never, status",
    [
        (["v1.2.2"], ["v1.2.3"], (), 0),
        # The first one failed, others came out: it can still be run again.
        (["v1.2.2"], ["v1.2.3", "v1.2.4", "v1.10.0"], (), 0),
        (["v1.2.1"], ["v1.2.2", "v1.2.3"], (), 1),
        # It could not work, and this version repairs it.
        (["v1.2.1"], ["v1.2.2", "v1.2.3"], ("1.2.2",), 0),
        (["v1.2.0"], ["v1.2.1", "v1.2.2", "v1.2.3"], ("1.2.2",), 1),
        # Not a version of the agent.
        (["v1.2.2"], ["v1.2.1-rc1", "v.1.2.1", "other", "v1.2.3"], (), 0),
    ],
)
def test_the_first_version_makes_the_package(
    tmp_path, registry, tags, monkeypatch, without, image, never, status
):
    (registry / "it:0.0.1").unlink()
    tags(*without, image=image)
    monkeypatch.setattr(images, "NEVER_PUBLISHED", never)
    assert _publish(tmp_path) == status
    assert len(_calls(registry, "copy")) == 1 - status


@posix
def test_a_copy_without_the_tags_proves_nothing(tmp_path, registry, tags, capsys):
    (registry / "it:0.0.1").unlink()
    for others in ((), ("v1.2.4", "v2.0.0")):
        tags(*others, image=["v1.2.3"])
        assert _publish(tmp_path) == 1
        assert "no older version's tag in this copy" in capsys.readouterr().out
    shutil.rmtree(images.REPO / ".git")
    assert _publish(tmp_path) == 1
    assert "git tag failed: " in capsys.readouterr().out
    assert _calls(registry, "copy") == []


@posix
def test_versions_are_compared_as_numbers(tags):
    tags("v1.8.0", image=["v1.9.0", "v1.10.0", "v1.11.0"])
    assert images._elders("1.10.0") == ["1.9.0"]
    assert images._elders("1.9.0") == []
    assert images._elders("1.11.0") == ["1.9.0", "1.10.0"]


def test_no_version_is_said_to_have_published_nothing():
    # Until a first publication fails for a reason of its own.
    assert images.NEVER_PUBLISHED == ()
    assert (ROOT / images.WORKFLOW).is_file()


@posix
def test_a_registry_slow_to_show_what_it_got_is_asked_again(tmp_path, registry):
    (registry / "slow").write_text("manifest unknown|3")
    assert _publish(tmp_path) == 0


@posix
def test_an_index_without_one_of_its_images_fails_the_job(tmp_path, registry, capsys):
    (registry / "lose").write_text("")
    assert _publish(tmp_path) == 1
    assert "it:1.2.3 has no image for arm64" in capsys.readouterr().out
    # Run again, it does not take the index for the whole.
    (registry / "lose").unlink()
    assert _publish(tmp_path) == 0
    assert len(_calls(registry, "copy")) == 2


@posix
def test_an_image_that_is_not_the_one_asked_for_fails_the_job(
    tmp_path, registry, capsys
):
    (registry / "alter").write_text("")
    # After the push, then before one: the index alone is right.
    for _ in range(2):
        assert _publish(tmp_path) == 1
        said = capsys.readouterr().out
        assert re.search(r"it answers sha256:\w+ when asked for sha256:", said)
    assert len(_calls(registry, "copy")) == 1


@posix
def test_a_push_that_fails_or_lies_fails_the_job(
    tmp_path, registry, monkeypatch, capsys
):
    (registry / "fail-copy").write_text("no room")
    assert _publish(tmp_path) == 1
    said = capsys.readouterr().out
    assert "the push failed: no room" in said
    # Whoever reads this needs to know which of GitHub's two buttons works.
    assert '"Re-run failed jobs" tries again; "Re-run all jobs" cannot' in said
    monkeypatch.setattr(images, "published", lambda *_args: None)
    assert _publish(tmp_path) == 1
    assert "is None after the push of sha256:" in capsys.readouterr().out


@posix
def test_only_the_two_images_of_that_version(tmp_path, registry, capsys):
    assert _publish(tmp_path, version="1.2.4") == 1
    assert "is version 1.2.3, not 1.2.4" in capsys.readouterr().out
    one = _archive(tmp_path / "it.tar", "amd64", "1.2.3")
    assert images.main("publish", NAME, "1.2.3", one, one) == 1
    assert "one image for each of amd64 and arm64" in capsys.readouterr().out
    assert _calls(registry, "copy") == []


@posix
def test_a_registry_of_this_machine_has_no_certificate(tmp_path, registry):
    paths = [_archive(tmp_path / a, a, "1.2.3") for a in ("amd64", "arm64")]
    assert images.main("publish", "localhost:5000/it", "1.2.3", *paths) == 0
    assert "--dest-tls-verify=false" in _calls(registry, "copy")[0]
    asked = _calls(registry, "inspect") + _calls(registry, "list-tags")
    assert len(asked) == 8 and all("--tls-verify=false" in line for line in asked)


# The script that downloads


DOCKER = """#!/bin/sh
echo "$*" >> "$LOG"
case "$*" in *"${DOWN:-nothing is down}"*) exit 1 ;; esac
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
    # Where BuildKit takes the base images when Docker Hub does not answer.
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
def test_the_components_are_listed_without_a_network(tmp_path):
    (tmp_path / "it.tar").write_text("")
    out = tmp_path / "it.json"
    status, _out, _calls = _shell(tmp_path, "list", str(tmp_path / "it.tar"), str(out))
    assert status == 0
    assert re.search(r"run .*--network none .*scan oci-archive:", out.read_text())
    for args in ((), ("build",), ("build", "amd64"), ("other", "it")):
        status, said, _calls = _shell(tmp_path, *args)
        assert status == 2 and "kubernetes-image.sh build ARCH" in said


# The workflows


def _workflow(name):
    """A workflow without its comments."""
    text = (WORKFLOWS / name).read_text(encoding="utf-8")
    return re.sub(r"(?m)^\s*#.*\n", "", text)


def _job(text, name):
    return re.split(r"(?m)^  [\w-]+:\n", text.split(f"\n  {name}:\n")[1])[0]


def test_only_a_release_tag_publishes_the_image():
    """A pull request, a branch or a fork reaches neither the registry nor a
    token that can write to it."""
    text = _workflow("kubernetes-image-publish.yml")
    # Every tag, or nothing says which version is the first.
    assert (
        "persist-credentials: false\n" in text and "          fetch-depth: 0\n" in text
    )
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
    assert re.search(r"(?m)^on:\n  workflow_call:\n\n", text)
    assert text.count("    if: startsWith(github.ref, 'refs/tags/v')\n") == 1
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
    assert "Refuse a tag" in text.split("    steps:\n")[1].split("- name: ")[1]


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
    first = text.split("    steps:\n")[1].split("      - name: ")[1]
    script = textwrap.dedent(first.split("        run: |\n")[1])
    done = subprocess.run(
        ["bash", "-e", "-c", script], env={**os.environ, "GITHUB_REF": ref}
    )
    assert done.returncode == status


def test_the_workflow_that_builds_the_image_cannot_publish_it():
    text = _workflow("kubernetes-image.yml")
    assert re.search(r"(?m)^on:\n  workflow_call:\n\npermissions:\n  contents: read\n\n", text)  # fmt: skip
    assert text.count("permissions:") == 1
    assert not re.search(r"login|secrets|ghcr\.io|write\b|--push|attest", text)
    assert re.findall(r"\bNAME: (\S+)", text) == ["localhost:5000/rehearsal"]
    published = re.findall(r"kubernetes_image\.py publish (\S+)", text)
    assert published == ['"$NAME"'] * 2
    # The registry has a list of versions by then, as the real one.
    assert 0 < text.find('docker push "$NAME:other"\n') < text.find("image.py publish")
    # Docker takes the layers of the platform it is told, no other's.
    pull = 'docker pull --platform "linux/$arch" "$NAME@$digest"'
    assert f"for arch in amd64 arm64; do\n            {pull}\n" in text
    # A fork's pull request and a draft build it too.
    assert " if: " not in text
    job = _job(_workflow("build-release.yml"), "kubernetes-image")
    assert job.strip() == "uses: ./.github/workflows/kubernetes-image.yml"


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
    assert waiting == {"linux-checks", "publish-kubernetes-image"}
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
