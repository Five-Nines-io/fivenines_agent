"""The Windows installer with a server of your own (fivenines_setup.ps1
-Server, the MSI's SERVER): what can be read without Windows.
ci/windows-own-server.ps1 runs all of it on a real one."""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SETUP = "fivenines_setup.ps1"
UPDATE = "fivenines_update.ps1"
UNINSTALL = "fivenines_uninstall.ps1"
UPDATER = "fivenines_updater.ps1"
ACCOUNT = "windows/installer/CreateServiceAccount.ps1"
SCRIPTS = (SETUP, UPDATE, UNINSTALL, UPDATER, ACCOUNT)


def _read(path):
    return (ROOT / path).read_text(encoding="ascii")


def _function(path, name):
    found = re.findall(rf"(?ms)^function {name} \{{.*?^\}}", _read(path))
    assert len(found) == 1, f"{name} in {path}"
    return found[0]


def _code(text):
    return re.sub(r"(?m)^\s*#.*\n", "", text)


# Value: protects=the address rules, the recorded server and the .env rules each script carries its own copy of; fails_when=one copy changes alone, and a host records an address another script refuses; why_new=these helpers are new, windows.yml checks them on Windows only; seam=none; no_claim=that they work, which ci/windows-own-server.ps1 proves
@pytest.mark.parametrize(
    "name, first, second",
    [
        ("ConvertTo-ServerUrl", SETUP, ACCOUNT),
        ("Get-OtherSettings", UNINSTALL, ACCOUNT),
        ("Get-RecordedServer", SETUP, UPDATE),
        ("Get-RecordedServer", UPDATE, UPDATER),
        ("Save-ServerFile", SETUP, UPDATE),
    ],
)
def test_the_copies_are_identical(name, first, second):
    assert _function(first, name) == _function(second, name)


# Value: protects=the check of the server's certificate; fails_when=any script accepts one that Windows refuses; why_new=no test read the scripts for it; seam=none; no_claim=what Windows itself refuses
def test_no_script_turns_the_certificate_check_off():
    for path in SCRIPTS:
        text = _code(_read(path))
        assert not re.search(
            r"ServerCertificateValidationCallback|ServerCertificateCustomValidation"
            r"|SkipCertificateCheck|TrustAllCert|AllFlags|AllowUnknown"
            r"|VerificationFlags|--insecure|http://\{|return true;\s*\}\s*;",
            text,
        ), path
    # The one callback there is answers what the two checks found.
    check = _function(SETUP, "Initialize-ServerCheckType")
    assert check.count("return refusal == null;") == 1
    assert check.count("refusal = Judge(certificate, chain, errors);") == 1
    judge = check.split("static string Judge(")[1]
    assert judge.count("return null;") == 1
    assert "if (trusted && errors == SslPolicyErrors.None) { return null; }" in judge
    assert "new X509Chain(true)" in judge


# Value: protects=a host of your own from fivenines.io's mirrors; fails_when=a read of the updater names a mirror itself; why_new=the source became a choice; seam=none; no_claim=the requests, which the Windows run logs
def test_the_updater_asks_one_function_where_releases_come_from():
    text = _code(_read(UPDATER))
    source = _code(_function(UPDATER, "Get-ReleaseSource"))
    for name in ("$ReleaseMirrors", "$LatestVersionUrl"):
        # Where it is set, and there.
        assert text.count(name) == 2, name
        assert source.count(name) == 1, name
    assert "(Get-ReleaseSource).Mirrors" in _function(UPDATER, "Get-VerifiedRelease")
    assert "(Get-ReleaseSource).Latest" in _function(
        UPDATER, "Get-LatestReleaseVersion"
    )
    # A record that cannot be read fails: it never falls through to them.
    assert "throw (New-UpdaterFailure" in source
    # It installs without SERVER: a host keeps the server it has.
    assert "SERVER=" not in text


# Value: protects=a token from being sent to another server; fails_when=the address is written after the TOKEN, or the updater's record after the address; why_new=a new write in the account step; seam=none; no_claim=a power cut between the two writes, after which the service is not started
def test_the_address_is_written_before_the_token():
    text = _read(ACCOUNT)
    read = text.index('".env", 65536, $true)')
    account = text.index('if ($plan.Action -eq "Refuse")')
    record = text.index('SetValue("Server"')
    env = text.index('$sid, ".env",')
    token = text.index("# TOKEN last,")
    assert text.index("if ($Server) {") < read < account < record < env < token


# Value: protects=an install without -Server, unchanged; fails_when=the property gets a value of its own, or a script passes or reads it unasked; why_new=a property every install now carries; seam=none; no_claim=what msiexec does with it
def test_the_property_is_empty_unless_asked():
    product = _read("windows/installer/Product.wxs")
    assert '<Property Id="SERVER" Secure="yes" />' in product
    assert product.count("[SERVER]") == 1
    assert "-Server &quot;[SERVER]&quot;" in product
    assert 'if ($ServerUrl) { $msiArgs += "SERVER="' in _read(SETUP)
    assert "SERVER=" not in _code(_read(UPDATE))


# Value: protects=the next install after an uninstall; fails_when=the record goes while .env still names the server, and an install for fivenines.io sends its token there; why_new=a new removal; seam=none; no_claim=the files, which the Windows run reads
def test_the_uninstall_forgets_the_address_before_the_record():
    removal = _function(UNINSTALL, "Remove-ServerRecord")
    assert removal.index("Get-OtherSettings") < removal.index(
        'Remove-ItemProperty -LiteralPath $KeyPath -Name "Server"'
    )
    failure = removal.split("} catch {")[1]
    assert failure.index("return") < failure.index("Remove-ItemProperty")
    # The MSI's own removal keeps it, as it keeps TOKEN and .env.
    assert '"Server"' not in _read(UPDATER).split("if ($UnregisterTask) {")[1]
