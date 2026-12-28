"""The publication of the shell page cannot happen by accident.

shell-page-publish.yml is started by hand and by nothing else, from the head of
main, named in full. It stops before anything leaves the runner when it has
nothing to publish with, and one step of one job sees the secrets beside other
people's code.
"""

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

WORKFLOWS = Path(__file__).resolve().parent.parent / ".github" / "workflows"
PUBLISH = WORKFLOWS / "shell-page-publish.yml"
SHA = "a" * 40
_RUNS_BASH = pytest.mark.skipif(sys.platform == "win32", reason="runs bash")


def _text():
    return PUBLISH.read_text(encoding="utf-8")


def _block(text, key, indent):
    """The lines under `key`, up to the next key at the same indent."""
    match = re.search(
        r"(?ms)^%s%s:\n(.*?)(?=^ {0,%d}[\w-]|\Z)" % (" " * indent, key, indent), text
    )
    assert match, key
    return match.group(1)


def _jobs():
    jobs = _block(_text(), "jobs", 0)
    return {name: _block(jobs, name, 2) for name in re.findall(r"(?m)^  (\w+):$", jobs)}


def _steps(job):
    return re.split(r"(?m)^      - ", job)[1:]


def _script(step):
    lines = step.split("run: |\n", 1)[1].splitlines()
    return "\n".join(line[10:] for line in lines if not line.startswith("      #"))


def _run(step, **env):
    return subprocess.run(
        ["bash", "-e", "-c", _script(step)],
        env={"PATH": os.environ["PATH"], **env},
        stdout=subprocess.PIPE,
        text=True,
        check=False,
    )


def test_a_hand_is_the_only_trigger():
    triggers = re.findall(r"(?m)^  (\w+):", _block(_text(), "on", 0))
    assert triggers == ["workflow_dispatch"]
    for workflow in WORKFLOWS.glob("*.yml"):
        if workflow != PUBLISH:
            assert PUBLISH.name + "\n" not in workflow.read_text(encoding="utf-8")


def test_each_job_waits_for_the_one_before():
    needs = {
        name: re.findall(r"(?m)^    needs: (.*)$", job) for name, job in _jobs().items()
    }
    assert needs == {
        "ready": [],
        "test": ["ready"],
        "publish": ["test"],
        "check": ["publish"],
    }
    assert not re.search(r"(?m)^\s*(- )?if:", _text())
    assert "continue-on-error" not in _text()


def test_the_secrets_reach_one_job_and_two_steps():
    jobs = _jobs()
    holders = [name for name, job in jobs.items() if "secrets" in job]
    assert holders == ["publish"]
    assert [name for name, job in jobs.items() if "environment:" in job] == ["publish"]
    steps = _steps(jobs["publish"])
    assert [i for i, step in enumerate(steps) if "secrets." in step] == [
        0,
        len(steps) - 1,
    ]
    assert "uses:" not in steps[0] and "npm" not in steps[0]
    assert "pages deploy" in steps[-1]
    assert _text().count("pages deploy") == 1
    # Nowhere else, a job's or the workflow's own `env:` included.
    assert len(re.findall(r"\bsecrets\b\s*[.\[:]", _text())) == 4
    assert "github.token" not in _text()
    assert _block(_text(), "permissions", 0).strip() == "contents: read"
    assert _text().count("permissions:") == 1


def test_it_publishes_what_was_tested_and_runs_no_install_script():
    text = _text()
    assert not re.search(r"(?m)^\s*(ref|repository):", text)
    installs = re.findall(r"(?m)^\s*npm .*$", text)
    assert len(installs) == 3
    for install in installs:
        assert "npm ci --ignore-scripts" in install
    uses = re.findall(r"(?m)^    uses: (.*)$", _jobs()["test"])
    assert uses == ["./.github/workflows/shell-page.yml"]
    assert "git ls-remote" in _steps(_jobs()["publish"])[-2]


@_RUNS_BASH
def test_it_stops_when_main_has_moved(tmp_path):
    def git(*args):
        run = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args]
        done = subprocess.run(
            run, cwd=repo, stdout=subprocess.PIPE, text=True, check=True
        )
        return done.stdout.strip()

    repo = tmp_path / "repo"
    repo.mkdir()
    git("init", "-q", "-b", "main")
    git("commit", "-q", "--allow-empty", "-m", "one")
    env = {
        "GITHUB_SERVER_URL": str(tmp_path),
        "GITHUB_REPOSITORY": "repo",
        "GITHUB_SHA": git("rev-parse", "HEAD"),
    }
    step = _steps(_jobs()["publish"])[-2]
    _expect(_run(step, **env), None)
    git("commit", "-q", "--allow-empty", "-m", "two")
    _expect(_run(step, **env), "The head of main is now " + git("rev-parse", "HEAD"))
    _expect(_run(step, **{**env, "GITHUB_REPOSITORY": "none"}), "now unknown")


@_RUNS_BASH
@pytest.mark.parametrize(
    "changed, said",
    [
        ({}, None),
        ({"GITHUB_REF": "refs/heads/fix/x"}, "from main only"),
        ({"COMMIT": "b" * 40}, "not the head of main"),
        ({"COMMIT": SHA[:12]}, "not the head of main"),
        ({"PROJECT": ""}, "No project"),
    ],
)
def test_only_the_named_head_of_main(changed, said):
    env = {
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_SHA": SHA,
        "COMMIT": SHA,
        "PROJECT": "page",
    }
    run = _run(_steps(_jobs()["ready"])[0], **{**env, **changed})
    _expect(run, said)


@_RUNS_BASH
@pytest.mark.parametrize(
    "changed, said",
    [
        ({}, None),
        ({"TOKEN": ""}, "No secret"),
        ({"ACCOUNT": ""}, "No secret"),
        ({"GITHUB_RUN_ATTEMPT": "2"}, "publishes once"),
    ],
)
def test_it_stops_with_nothing_to_publish_with(changed, said):
    env = {"TOKEN": "t", "ACCOUNT": "a", "GITHUB_RUN_ATTEMPT": "1"}
    run = _run(_steps(_jobs()["publish"])[0], **{**env, **changed})
    _expect(run, said)


def _expect(run, said):
    if said is None:
        assert (run.returncode, run.stdout) == (0, "")
    else:
        assert run.returncode == 1
        assert said in run.stdout
        assert "Nothing is published." in run.stdout
