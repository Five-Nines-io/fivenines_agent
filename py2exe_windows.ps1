# Build the Windows agent binary.
#
# Usage:   .\py2exe_windows.ps1
# Env:     TARGET_ARCH = amd64 (default) or arm64
#
# Output:  .\dist\windows\fivenines-agent-windows-<arch>\
#
# Uses the runner's Python directly (no extra venv layer - GitHub's
# windows-latest python from actions/setup-python is already isolated).
# The virtualization Poetry group is excluded: libvirt does not build on
# Windows, systemd-watchdog is Linux-only and proxmoxer is not bundled here.
# The windows group (pywin32, wmi, and pynvml, which the virtualization group
# names too) is included so the disk-health, software-inventory and NVIDIA GPU
# collectors have what they need at runtime. The dev group (pyinstaller) is
# included by default since Poetry includes non-optional groups unless
# --without is passed.

$ErrorActionPreference = "Stop"

$TARGET_ARCH = if ($env:TARGET_ARCH) { $env:TARGET_ARCH } else { "amd64" }
$BINARY_NAME = "fivenines-agent-windows-$TARGET_ARCH"

Write-Host "=== Python Environment Check ==="
python --version
python -m pip --version

# The build tools (pip, setuptools, wheel, poetry and its dependencies) are
# installed, hash-pinned, by the CI workflow's "Install build tools" step
# (.github/workflows/windows.yml + build-release.yml) from
# ci/requirements/build-tools.txt; upgrading any of them here would replace a
# verified version with an unverified one. Re-installing poetry here also
# breaks on Windows when the existing poetry.exe is locked by the running
# Python process (pip's uninstall step fails with WinError 32 "process
# cannot access the file"). Anyone running this script outside CI must
# install the build tools first, the same way.
poetry --version
if ($LASTEXITCODE -ne 0) {
    Write-Error "poetry is not on PATH. Install the build tools first: python -m pip install --require-hashes --no-deps --only-binary :all: -r ci/requirements/build-tools.txt"
    exit 1
}

Write-Host "=== Installing project dependencies (windows + dev, virtualization excluded) ==="
# Use a project-local venv (.venv in CWD) rather than the runner's global
# Python. Running 'poetry install' against the global Python triggers a
# 'pip uninstall poetry' on Windows whenever deps shift in a way that
# conflicts with poetry's own pins (idna, urllib3, etc.) - and that uninstall
# fails with WinError 32 because poetry.exe is locked by the running process.
# A venv isolates the project's deps from poetry's runtime, so the self-
# uninstall path never fires.
poetry config virtualenvs.in-project true
# Wheels only (hash-checked against poetry.lock): an sdist poetry would have to
# build fetches its build backend unpinned, so that fails instead. Scoped to
# this install, so a local run does not leave it in the caller's session.
$env:POETRY_INSTALLER_ONLY_BINARY = ":all:"
poetry install --no-interaction --without virtualization --with windows
$poetryExit = $LASTEXITCODE
Remove-Item Env:POETRY_INSTALLER_ONLY_BINARY
if ($poetryExit -ne 0) { Write-Error "poetry install failed"; exit 1 }

# Defensive: confirm the excluded groups are not importable.
$forbidden = @("libvirt", "systemd_watchdog", "proxmoxer")
foreach ($mod in $forbidden) {
    $check = poetry run python -c "import $mod" 2>&1
    if ($LASTEXITCODE -eq 0) {
        Write-Warning "Unexpected: $mod is importable. It should not be on Windows."
    } else {
        Write-Host "Confirmed: $mod not importable (expected)."
    }
}

Write-Host "=== Verifying PyInstaller is importable ==="
poetry run python -c "import PyInstaller; print('PyInstaller', PyInstaller.__version__)"
if ($LASTEXITCODE -ne 0) { Write-Error "PyInstaller not importable"; exit 1 }

Write-Host "=== Building Executable ==="
$buildDir = ".\build"
$distDir  = ".\dist\windows"
New-Item -ItemType Directory -Force -Path $buildDir, $distDir | Out-Null

$pyInstallerArgs = @(
    # NB: --strip is intentionally omitted on Windows. PyInstaller's --strip
    # invokes GNU strip on every bundled binary; that corrupts the embedded
    # Python DLL on Windows and the resulting exe fails with
    # "LoadLibrary: Invalid access to memory location" at first run.
    "--optimize=2",
    "--exclude-module", "tkinter",
    "--exclude-module", "unittest",
    "--exclude-module", "pdb",
    "--exclude-module", "doctest",
    "--exclude-module", "test",
    "--exclude-module", "distutils",
    "--exclude-module", "libvirt",
    "--exclude-module", "libvirtmod",
    "--exclude-module", "systemd_watchdog",
    "--exclude-module", "proxmoxer",
    "--hidden-import", "win32timezone",
    "--hidden-import", "wmi",
    # The nvidia_gpu collector's (it loads the driver's nvml.dll at run time).
    "--hidden-import", "pynvml",
    # The windows_update reader (imported inside its functions).
    "--hidden-import", "pythoncom",
    "--hidden-import", "win32com.client",
    "--hidden-import", "win32evtlog",
    "--hidden-import", "scramp",
    "--hidden-import", "dateutil.parser",
    "--hidden-import", "paho.mqtt.client",
    # PyMySQL (the mysql collector, imported lazily).
    "--hidden-import", "pymysql",
    # pymongo (the mongodb collector, imported lazily) imports some of its own
    # modules only when a feature needs them (auth mechanisms, compression).
    "--collect-submodules", "pymongo",
    "--collect-submodules", "bson",
    "--copy-metadata", "pg8000",
    "--copy-metadata", "scramp",
    "--noconfirm",
    "--onedir",
    "--name", $BINARY_NAME,
    "--workpath", "$buildDir\tmp",
    "--distpath", $buildDir,
    "--clean",
    ".\py2exe_entrypoint.py"
)

poetry run python -m PyInstaller @pyInstallerArgs
if ($LASTEXITCODE -ne 0) {
    Write-Error "PyInstaller failed with exit code $LASTEXITCODE"
    exit 1
}

# Quick sanity check on the built binary.
Write-Host "=== Binary Verification ==="
$exePath = Join-Path $buildDir "$BINARY_NAME\$BINARY_NAME.exe"
if (-not (Test-Path $exePath)) {
    Write-Error "Binary not found: $exePath"
    exit 1
}
$size = (Get-Item $exePath).Length
Write-Host "Executable size: $size bytes"

# --check-imports must succeed: it imports the agent and every collector, plus
# each module named here -- the agent imports wmi, win32pdh, win32service,
# pythoncom, win32com.client and win32evtlog inside functions (most catching
# ImportError) and pynvml under try/except, pywin32 imports win32timezone only
# at runtime (the classic pywin32-PyInstaller gotcha), and the mongodb and mysql
# collectors import pymongo and pymysql only when they run (pymysql's RSA
# authentication imports cryptography under try/except) -- so a missing hidden import fails the
# build here rather than silently at install time. Keep the list in step with
# the --hidden-import / --collect-submodules arguments above. --version proves
# less: it exits before the agent is imported, to stay fast.
& $exePath --check-imports wmi pynvml win32pdh win32service pythoncom win32com.client win32evtlog win32timezone pymongo pymysql cryptography.hazmat.primitives.asymmetric.padding
if ($LASTEXITCODE -ne 0) {
    Write-Error "Smoke check failed: $exePath --check-imports returned $LASTEXITCODE"
    exit 1
}
& $exePath --version
if ($LASTEXITCODE -ne 0) {
    Write-Error "Smoke check failed: $exePath --version returned $LASTEXITCODE"
    exit 1
}

# Move to the final dist directory.
$finalDir = Join-Path $distDir $BINARY_NAME
if (Test-Path $finalDir) { Remove-Item -Recurse -Force $finalDir }
Move-Item -Path (Join-Path $buildDir $BINARY_NAME) -Destination $finalDir

# The modules the --check-imports line above names, beside the executable:
# the MSI installs the file, and the Windows updater's pre-flight runs a
# release's agent with --check-imports and that release's own list
# (fivenines_updater.ps1). tests/test_windows_installer.py keeps the two
# lists equal.
[System.IO.File]::WriteAllText((Join-Path $finalDir "CHECK_IMPORTS"), "wmi pynvml win32pdh win32service pythoncom win32com.client win32evtlog win32timezone pymongo pymysql cryptography.hazmat.primitives.asymmetric.padding`n", [System.Text.Encoding]::ASCII)

# Cleanup.
Remove-Item -Recurse -Force "$buildDir\tmp" -ErrorAction SilentlyContinue
Get-ChildItem "$buildDir\*.spec" | Remove-Item -Force -ErrorAction SilentlyContinue

Write-Host ""
Write-Host "[OK] Build completed successfully!"
Write-Host "Output directory: $finalDir"
Write-Host "Executable: $finalDir\$BINARY_NAME.exe"
