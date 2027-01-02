# Contributing

Bug reports, feature requests and pull requests are welcome as
[issues](https://github.com/Five-Nines-io/fivenines_agent/issues) and pull
requests. For a security issue, follow [SECURITY.md](SECURITY.md) instead of
opening a public issue.

## Development

```bash
make install   # dependencies, via Poetry
make lint      # isort, black, flake8, mypy, bandit
make format    # isort + black
make test      # the test suite, with the coverage gate

poetry run pytest tests/test_collectors.py -v   # one file
```

The agent supports Python 3.11 to 3.13. Source files are ASCII-only, which CI
enforces, with one exception: the shell page's French and German sentences
(`shell-page/site/page/strings/fr.js` and `de.js`), which may hold the letters,
quotation marks and non-breaking spaces of their language, and nothing else
(`shell-page/test/strings.test.mjs`).

The linters are not Poetry dependencies, so `make install` does not provide
them: install isort, black, flake8, mypy and bandit yourself. CI runs Bandit
at the version pinned in `.github/bandit-requirements.txt`; the suppression
check (`ci/check-nosec.sh`, run by `make lint`) needs Python 3.11 or later.

## Tests

A change comes with tests for what it changes, and new functionality comes
with tests that cover it. `make test` fails below 100% line coverage of
`fivenines_agent`, and so does CI, which runs the whole suite on Linux
(`build-release.yml`'s `test-linux` job); it runs it on Windows too
(`windows.yml`, where the tests that need Linux skip), and runs the built Linux
binaries across a matrix of distributions (`build-release.yml`).
The shell page has tests of its own (`shell-page.yml`, `shell-page/README.md`).
`tests/test_icmp.py` sends real pings to `127.0.0.1` and `::1`: it fails on a
machine where your account cannot ping (see
[What a ping needs](README.md#what-a-ping-needs)) or without IPv6 on loopback.
Once a branch changes the Windows installer or its CI (the paths are listed in
`windows/installer/README.md`, "Domain controllers"), every run of its pull
request that runs everything also runs the MSI on real domain controllers
(`windows.yml`'s DC job, about 25 minutes).

`kubernetes/manifest.yaml` is made from the chart in `kubernetes/chart/`. After
a change there, write it again, with Helm installed:
`sh ci/kubernetes-chart.sh manifest > kubernetes/manifest.yaml`. A run that runs
everything fails when the two differ, and installs both on real clusters.

Test data and examples use invented names only: host names, addresses from
`192.0.2.0/24` (from `172.30.10.0/24` where a private one is needed), serial
numbers, mail addresses. Replace them before the first commit.

## What CI runs on a pull request

A run on a pull request tests your branch joined to the branch it goes into,
`main` as a rule, as that one is then. A draft gets the quick tests; mark it
ready for everything. Changing the branch it goes into starts no run and keeps
the old checks: close the pull request and open it again.

| Pull request | `build-release.yml` runs | `windows.yml` runs |
|---|---|---|
| Ready for review | everything a push to `main` runs | everything a push to `main` runs |
| Draft | the lint, the Python tests, the tests of the scripts, and the build and tests of the Kubernetes agent's image | the Python and PowerShell tests |
| Ready, but from a fork or opened by Dependabot | as for a draft | everything a push to `main` runs |

Each workflow ends with a check of all its jobs: `Linux checks` and
`Windows checks` after everything, `Linux checks (tests only)` and
`Windows checks (tests only)` after the quick tests. They are green only when
every job passed; the domain controllers may be left out, when the installer did
not change. While the pull request conflicts with `main`, GitHub starts no run
and the checks are missing. A draft made ready before its quick tests ended lets
them end, beside the whole run.

Without a pull request, a push to any branch but `main` runs nothing, except on
`feature/**` and `release/**`, where it runs `windows.yml` too and publishes a
pre-release once its builds, their tests and `windows.yml` passed. Use those
names only when you want one. To run a workflow on any other branch, start it by
hand. None of these runs counts as a check of a pull request: their last check
has another name.

**A pull request from a fork** never builds the Linux binaries, so it never gets
`Linux checks`. Once a maintainer has read the change, they push it to a branch
of this repository and open the pull request from there.

**A pull request of Dependabot's** does not build the Linux binaries at first:
those jobs can write to our container registry, so somebody reads the change
before it runs there. Once the quick tests have ended, read the last commit,
click "Convert to draft", then "Ready for review": that click starts the whole
run. After another push, whoever made it, read and click again.

## Security checks

These run on every pull request and every push to `main`:

| Check | Workflow | Fails when |
|-------|----------|------------|
| Bandit (Python security lint) | [`bandit.yml`](.github/workflows/bandit.yml) | any finding the policy below does not cover |
| CodeQL (Python, the shell page and the workflows, `security-extended` queries) | [`codeql.yml`](.github/workflows/codeql.yml) | any result at all (on a pull request, any result in the lines it changes) |

CodeQL also runs weekly, so new queries reach code that has not changed.
[OpenSSF Scorecard](.github/workflows/scorecard.yml) scores the repository's
practices weekly and on every push to `main`.

### Findings and suppressions

1. **Fix it.** A finding is fixed in the code whenever that is possible.
2. **Bandit, not a real issue:** suppress it on the line, naming the one test
   and giving the reason, as `# nosec B110  # best-effort close`. A bare
   `# nosec` silences every test on the line, including ones added later, so
   CI rejects it. Every Bandit run lists all suppressions and their reasons in
   its run summary.
3. **Bandit, global skips:** `[tool.bandit]` in `pyproject.toml` skips B404,
   B603 and B607, each with its reason there. `ci/check-nosec.sh` pins that
   table to exactly this and rejects any `.bandit` file, so widening the
   policy -- a skip, a `tests` allowlist, an excluded directory, a second
   config file -- fails CI until the script is changed too: a deliberate,
   reviewed edit with a reason.
4. **CodeQL:** fix it, or exclude the query in `codeql.yml`'s `config` with a
   comment giving the reason. Do not dismiss the alert in GitHub's UI: only
   repository writers can see code scanning alerts, so a dismissal there is a
   decision nobody outside the project can check. Keeping every exception in
   this repository keeps it public.
5. **Dependencies:** Dependabot opens security-update PRs for the Python
   lockfile and keeps the pinned GitHub Actions current, as well as the two
   base images of `kubernetes/image/Dockerfile`, pinned by digest. When a
   transitive dependency needs a patched minimum, add it to `pyproject.toml`
   with the advisory ID, like the existing security floors there.

### Workflows

Actions are pinned to a full commit SHA with the version in a comment
(`uses: actions/checkout@<sha> # v5.1.0`), and Dependabot updates both
together. Workflows start from `permissions: contents: read` and a job asks for
more only when it needs it. Never download and run a script in a workflow
(`curl ... | sh`): the release jobs hold the release signing key and the
download mirror's credentials.

Those secrets live in the `release` environment, which only `v*` tag builds can
use, never in repository-level secrets. A job that needs them declares
`environment: release`; a job that runs for branches must not need them.

What the builds download is pinned too: the libvirt, libtirpc and Python
source tarballs by SHA-256 in the Dockerfiles, and every Python build tool by
hash in `ci/requirements/` (installed with `pip install --require-hashes`). Two
inputs are still pinned by tag or version only: the base images of the
Dockerfiles at the root of the repository (Linux and Alpine), and the WiX
toolchain the Windows MSI is built with. The base images of
`kubernetes/image/Dockerfile` are pinned by digest. To change a
build tool, edit the `.in` file and run `sh ci/requirements/compile.sh`
(needs [uv](https://docs.astral.sh/uv/)); Dependabot does not update these
files. A weekly cold build of `main` checks that every download still resolves.

The jobs that publish never run on a pull request. Before tagging a release
that includes an update of an action they use, push it on a `feature/**` branch
so the pre-release and its attestation run once with the new version; what
publishes the Kubernetes agent's image, its chart and its manifest runs for a
tag alone, never there.

## The oldest version the updaters accept

`MIN_VERSION` at the root of the repository is one line, `X.Y.Z`. Every release
publishes it, signed, and every updater that reads that release refuses older
versions from then on. It only goes up: a host never forgets the highest value
it has read, so a release cannot take one back. To raise it, change the file in
the pull request that prepares the release. The release job refuses a value that
is not `X.Y.Z`, is above the release's own version, or is below that of an
earlier release (`ci/check-min-version.sh`). A host whose new release does not
work still goes back to its previous one, whatever its version.

**Do not raise it yet: it stays at `0.0.0`.** The release job and
`tests/test_min_version.py` refuse a higher value for now (`HELD_AT` in
`ci/check-min-version.sh`).
