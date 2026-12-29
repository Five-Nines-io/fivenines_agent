#!/bin/sh

# Fivenines Agent User-Level Update Script
# Updates an existing user-level installation
#
# Usage: bash fivenines_update_user.sh [--no-auto-update]
#
#   --no-auto-update       Turn the user updater's automatic updates off (the
#                          local veto, <install dir>/updater.conf). It stays
#                          installed: fivenines_updater.sh --enable turns them on.
#
# Environment variables:
#   FIVENINES_AGENT_URL    - Custom download URL for the agent tarball (e.g., pre-release builds).
#                            Unverified unless FIVENINES_AGENT_SHA256 is also set.
#   FIVENINES_AGENT_SHA256 - Expected SHA-256 of the tarball. Overrides the published
#                            SHA256SUMS; the only way to verify a custom URL.
#   FIVENINES_SKIP_VERIFY  - Set to 1 to install WITHOUT verifying the tarball. Unsupported.
#   FIVENINES_ALLOW_UNSIGNED - Set to 1 to install on a host with no openssl, with
#                            checksum-only verification. Without it, a missing openssl
#                            aborts the install (the signature cannot be checked).
#   FIVENINES_REQUIRE_SIGNATURE - Set to 1 to abort even when this installer embeds no
#                            public key at all (the key-rotation escape hatch). A
#                            signature that cannot be checked is already fatal.
#   FIVENINES_INSTALL_DIR  - Custom install directory (default: ~/.local/fivenines)
#   FIVENINES_CONFIG_DIR   - Custom config directory (default: ~/.config/fivenines_agent)
#
# Example with custom build:
#   FIVENINES_AGENT_URL="https://github.com/Five-Nines-io/fivenines_agent/releases/download/feature-branch-abc1234/fivenines-agent-linux-amd64.tar.gz" bash fivenines_update_user.sh

set -e

# Mirror URLs (R2 is IPv6-compatible, GitHub is fallback)
R2_BASE_URL="https://releases.fivenines.io/latest"
GITHUB_RELEASES_URL="https://github.com/Five-Nines-io/fivenines_agent/releases/latest/download"

INSTALL_DIR="${FIVENINES_INSTALL_DIR:-$HOME/.local/fivenines}"
# pregate-literal: CONFIG_DIR="${FIVENINES_CONFIG_DIR:-$HOME/.config/fivenines_agent}" the default, unchanged (start.sh exports the value)
CONFIG_DIR="${FIVENINES_CONFIG_DIR:-$HOME/.config/fivenines_agent}"
# The installation's own config directory is the one its start.sh exports
# (start.sh is rewritten below, and must keep it).
if [ -f "$INSTALL_DIR/start.sh" ]; then
    START_CONFIG_DIR=$(sed -n 's/^export CONFIG_DIR="\(.*\)"$/\1/p' "$INSTALL_DIR/start.sh" 2> /dev/null | head -n 1)
    if [ -n "$START_CONFIG_DIR" ]; then
        CONFIG_DIR="$START_CONFIG_DIR"
    fi
fi
LOG_FILE="$INSTALL_DIR/agent.log"
# Never inherited from the environment: the installation's lock, once this
# run holds it (acquire_user_lock).
USER_LOCK=""
# Automatic updates (D1): on unless --no-auto-update, which turns them off.
AUTO_UPDATE=1
for arg in "$@"; do
    case "$arg" in
        --no-auto-update) AUTO_UPDATE=0 ;;
        --server | --server=* | --ca-file | --ca-file=*)
            # Never ignored: the update would go on from fivenines.io.
            echo "An update takes no --server nor --ca-file: it goes by what the installation recorded. To install for a server of your own, or for another one, run fivenines_setup_user.sh TOKEN --server HOST[:PORT]. Nothing was changed." >&2
            exit 1
            ;;
        *)
            # Never its value: a token passed out of habit would land in a log.
            echo "Ignoring an unknown argument (this script takes only --no-auto-update)."
            ;;
    esac
done
# Never inherited from the environment: the private directory of the run.
WORK_DIR=""
# Never inherited from the environment either: the run's signed manifest,
# its version and mirror (load_release_manifest; an inherited RELEASE_MANIFEST
# would skip the signature check), and the agent tarball's release
# (verify_agent_tarball).
RELEASE_MANIFEST=""
RELEASE_VERSION=""
MANIFEST_SOURCE=""
AGENT_RELEASE_VERSION=""
# A server of your own, read from its record below, and never inherited.
SERVER_URL=""
SERVER_CA_SOURCE=""
SERVER_CA_COPY=""
SERVER_BUNDLE=""
SERVER_GET_SECONDS=""

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

# The message is printed as it is (%s): through %b, a backslash sequence in a
# path it names (a directory another account chose) became an escape.
print_success() {
    printf '%b%s\n' "${GREEN}[+]${NC} " "$1"
}

print_warning() {
    printf '%b%s\n' "${YELLOW}[!]${NC} " "$1"
}

print_error() {
    printf '%b%s\n' "${RED}[-]${NC} " "$1"
}

exit_with_error() {
    print_error "$1"
    exit 1
}

download_file() {
    url="$1"
    output="$2"

    if command -v wget > /dev/null 2>&1; then
        wget -q -T 10 "$url" -O "$output"
    elif command -v curl > /dev/null 2>&1; then
        # -f: an error page (404, 503) is a failure, never the file, so the other
        # mirror is asked. A transfer that stalls for 30 seconds ends too.
        curl -fsSL --connect-timeout 10 --speed-limit 1 --speed-time 30 "$url" -o "$output"
    else
        return 1
    fi
}

download_with_fallback() {
    filename="$1"
    output="$2"
    r2_url="${R2_BASE_URL}/${filename}"
    github_url="${GITHUB_RELEASES_URL}/${filename}"

    # Record which mirror served the file: the signed manifest has to be read
    # from that same mirror (see load_release_manifest).
    DOWNLOAD_SOURCE=""

    # Once the run's manifest is loaded, every later file comes from the
    # mirror that served it (load_release_manifest): the other one may serve
    # another release for a while.
    if [ -n "${MANIFEST_SOURCE:-}" ]; then
        DOWNLOAD_SOURCE="$MANIFEST_SOURCE"
        if download_release_file "$filename" "$output"; then
            print_success "Downloaded from the mirror that served the release's manifest"
            return 0
        fi
        DOWNLOAD_SOURCE=""
        return 1
    fi

    # A server of your own, and nothing else (use_server).
    if [ -n "${SERVER_URL:-}" ]; then
        DOWNLOAD_SOURCE="r2"
        if download_release_file "$filename" "$output"; then
            print_success "Downloaded from ${SERVER_URL}"
            return 0
        fi
        DOWNLOAD_SOURCE=""
        return 1
    fi

    # Try R2 first (IPv6 compatible)
    if download_file "$r2_url" "$output" 2>/dev/null; then
        DOWNLOAD_SOURCE="r2"
        print_success "Downloaded from releases.fivenines.io"
        return 0
    fi

    # Fallback to GitHub
    print_warning "R2 mirror unavailable, trying GitHub..."
    if download_file "$github_url" "$output" 2>/dev/null; then
        DOWNLOAD_SOURCE="github"
        print_success "Downloaded from GitHub"
        return 0
    fi

    return 1
}

# Everything downloaded before it has been verified lands in a private
# directory. /tmp is world-writable and these files are written as root under
# predictable names, so a local user who pre-creates one as a symlink turns a
# download into an arbitrary root-owned overwrite. mktemp -d hands back a
# fresh 0700 directory that nobody else can have staged in advance.
make_work_dir() {
    dir=$(mktemp -d 2>/dev/null) || return 1
    [ -d "$dir" ] || return 1
    chmod 700 "$dir" 2>/dev/null || true
    printf '%s' "$dir"
}

# Portable SHA-256 of a file. Prints the lowercase hex digest on stdout, or
# nothing at all when the host has no digest tool. sha256sum covers coreutils
# and BusyBox (so every distro in the support matrix); shasum and openssl are
# fallbacks for stripped-down images.
compute_sha256() {
    file="$1"

    if command -v sha256sum > /dev/null 2>&1; then
        sha256sum "$file" 2>/dev/null | cut -d' ' -f1
    elif command -v shasum > /dev/null 2>&1; then
        shasum -a 256 "$file" 2>/dev/null | cut -d' ' -f1
    elif command -v openssl > /dev/null 2>&1; then
        # "SHA256(file)= <hex>" on every OpenSSL back to 1.0.2 (CentOS 7).
        openssl dgst -sha256 "$file" 2>/dev/null | sed 's/^.*= *//'
    fi
}

# Look up one file's expected digest in a sha256sum-format SHA256SUMS file.
# The name is matched exactly, and against the whole field: a substring or
# suffix match would let the arm64 line answer a request for the amd64
# tarball. "*name" is the binary-mode spelling of the same entry. Prints
# nothing and returns non-zero when the file is not listed.
sha256_from_sums() {
    sums_file="$1"
    wanted="$2"

    awk -v want="$wanted" '
        $2 == want || $2 == "*" want { print $1; found = 1; exit }
        END { exit !found }
    ' "$sums_file" 2>/dev/null
}

# Compare a downloaded file against an expected digest. Returns 0 only on a
# proven match: a host with no digest tool returns non-zero exactly like a
# mismatch does, because "could not check it" and "checked it and it is
# wrong" must not install different amounts of code.
verify_sha256() {
    file="$1"
    expected=$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')
    label="$3"

    actual=$(compute_sha256 "$file" | tr '[:upper:]' '[:lower:]')

    if [ -z "$actual" ]; then
        print_error "Cannot verify ${label}: this host has no sha256sum, shasum or openssl."
        print_error "Install coreutils and re-run, or see the README to override deliberately."
        return 1
    fi

    if [ "$actual" != "$expected" ]; then
        print_error "Checksum mismatch for ${label}"
        print_error "  expected: ${expected}"
        print_error "  actual:   ${actual}"
        return 1
    fi

    print_success "Verified ${label} (sha256 ${actual})"
    return 0
}

# Public key the release signature is checked against. ECDSA P-256 with
# SHA-256 rather than Ed25519: OpenSSL 1.0.2 on CentOS 7 cannot verify
# Ed25519, and CentOS 7 is in the support matrix.
#
# The matching PRIVATE key lives only in the RELEASE_SIGNING_KEY secret of
# the `release` GitHub environment, which only v* tag builds can read - never
# in the release bucket - which is what makes this worth anything: a mirror
# that rewrites SHA256SUMS cannot re-sign it.
#
# ROTATION IS A BREAKING CHANGE. Every installed agent carries the key below
# verbatim, so a release signed with a different key is REJECTED by every
# host until it picks up a new installer. To rotate: publish the installer
# carrying the new key first, let the fleet take it, and only then switch
# RELEASE_SIGNING_KEY. Emptying this block is the escape hatch - it drops
# back to checksum-only verification, loudly, rather than failing closed.
#
#   openssl ecparam -name prime256v1 -genkey -noout -out fivenines-release.key
#   openssl ec -in fivenines-release.key -pubout
#
# The key must be identical here and in all four install scripts;
# ci/build-scripts.sh --check fails if they drift, because a key pasted into
# three scripts out of four leaves the fourth verifying nothing. CI also
# refuses to sign a release whose key does not match this block.
release_signing_pubkey() {
    cat <<'PUBKEY'
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEYEeNw0yIcXeLpQifrLGT7iU02K9R
36O9k+TrWYiVYF2xyCrykF3qFkwOOAl+gbFmi6c/9oFsMFcuinr8p9UJtw==
-----END PUBLIC KEY-----
PUBKEY
}

# Verify the detached signature over SHA256SUMS. Four outcomes, and the
# difference between the last three is the whole point:
#   0 - verified against the embedded public key
#   1 - a signature was expected and did NOT verify. Always fatal.
#   2 - no key is embedded in this script at all. That is the documented
#       rotation escape hatch (see release_signing_pubkey), not a property of
#       the host, so it degrades to checksum-only with a warning.
#   3 - a key IS embedded but this host has no openssl to check it with.
#       Fatal by default since 1.18.1: "the signature is good" and "I could
#       not look at the signature" must not install the same bytes, and a
#       host with no openssl is exactly the host an attacker would prefer to
#       be talking to. FIVENINES_ALLOW_UNSIGNED=1 is the documented opt-out.
verify_sums_signature() {
    sums_file="$1"
    sig_file="$2"

    pubkey=$(release_signing_pubkey)
    if [ -z "$pubkey" ]; then
        return 2
    fi

    if ! command -v openssl > /dev/null 2>&1; then
        print_warning "No openssl on this host: the release signature cannot be checked."
        return 3
    fi

    if [ ! -s "$sig_file" ]; then
        print_error "SHA256SUMS.sig is missing or empty: this release should carry a signature."
        return 1
    fi

    pubkey_file="${sums_file}.pub"
    printf '%s\n' "$pubkey" > "$pubkey_file"

    if openssl dgst -sha256 -verify "$pubkey_file" -signature "$sig_file" "$sums_file" > /dev/null 2>&1; then
        rm -f "$pubkey_file"
        print_success "Release signature verified against the embedded public key."
        return 0
    fi

    rm -f "$pubkey_file"
    print_error "Release signature does NOT verify against the embedded public key."
    print_error "Someone may be serving you artifacts that fivenines.io did not publish."
    return 1
}

# SHA256SUMS, its signature and VERSION come from the SAME mirror that served
# the first file the run checks (load_release_manifest), and every later file
# of the run from that mirror too (download_with_fallback, MANIFEST_SOURCE).
# During a release the two mirrors can briefly hold different releases, and a
# file from one checked against the other's manifest would be refused.
download_release_file() {
    remote="$1"
    output="$2"

    case "${DOWNLOAD_SOURCE:-}" in
        r2) url="${R2_BASE_URL}/${remote}" ;;
        github) url="${GITHUB_RELEASES_URL}/${remote}" ;;
        *) return 1 ;;
    esac

    if [ -n "${SERVER_URL:-}" ]; then
        download_from_server "$url" "$output"
        return
    fi

    download_file "$url" "$output" 2>/dev/null
}

# NOTE: the functions below call download_release_file and
# download_with_fallback, which are deliberately NOT shared: the system
# scripts fetch with wget directly while the user scripts go through
# download_file (wget or curl). Each script defines its own, just above its
# copy of these functions.
# Check one downloaded artifact against the run's signed manifest
# (load_release_manifest). Shared by the agent tarball and by the startup
# definitions the system installers drop into place as root, so both get the
# same proof, from the same manifest.
#
# The two layers do different jobs. The digest alone proves the bytes arrived
# intact and are the ones that mirror published - a truncated download, a
# half-finished mirror sync, a swapped asset. It cannot catch an attacker who
# owns the mirror, because they would rewrite SHA256SUMS too. The signature
# is what closes that: the signing key lives in a GitHub environment secret,
# not in the bucket, so a manifest the attacker rewrote will not verify
# (issue #143).
verify_from_manifest() {
    # Names of their own: sh has no local variables, and verify_sha256, which
    # load_release_manifest calls, sets file.
    vfm_file="$1"
    vfm_asset="$2"

    load_release_manifest "$vfm_file" "$vfm_asset" || return 1

    vfm_sha256=$(sha256_from_sums "$RELEASE_MANIFEST" "$vfm_asset" || true)
    if [ -z "$vfm_sha256" ]; then
        print_error "${vfm_asset} is not listed in the published SHA256SUMS."
        return 1
    fi

    verify_sha256 "$vfm_file" "$vfm_sha256" "$vfm_asset"
}

# Fetch the release's signed manifest ONCE per run, and check every file of
# the run against that one copy (verify_from_manifest). Fetched again for each
# file, as earlier releases did, two files of one install could be checked
# against two different, each genuinely signed, manifests: one release's
# agent with another release's unit. The manifest comes from the mirror that
# served the first file checked (DOWNLOAD_SOURCE), and every later file of the
# run from that same mirror (MANIFEST_SOURCE, download_with_fallback): during
# a release the two mirrors can briefly serve different releases, and a file
# from the other one would be refused against this manifest.
#
# The manifest must also list VERSION, the release's version, which is
# fetched and checked like any other file, then read into RELEASE_VERSION
# (refuse_older_release compares it with the installed one): an older,
# genuinely signed release no longer passes for the current one.
#
# The copy lives in WORK_DIR (the private directory of the run; next to the
# first file checked, $1, when there is none) as release-SHA256SUMS; $2 is
# that file's name on the mirror, for the messages. Sets
# RELEASE_MANIFEST, RELEASE_VERSION and MANIFEST_SOURCE (the mirror it came
# from: download_with_fallback fetches every later file of the run there);
# returns non-zero, with all three empty, when the manifest cannot be
# trusted. The three are set empty at the top of each script, never taken
# from the environment: an inherited RELEASE_MANIFEST would skip the
# signature.
load_release_manifest() {
    if [ -n "${RELEASE_MANIFEST:-}" ] && [ -s "$RELEASE_MANIFEST" ] && [ -n "${RELEASE_VERSION:-}" ]; then
        return 0
    fi
    RELEASE_MANIFEST=""
    RELEASE_VERSION=""
    MANIFEST_SOURCE=""

    lrm_dir="${WORK_DIR:-}"
    if [ -z "$lrm_dir" ] || [ ! -d "$lrm_dir" ]; then
        lrm_dir=$(dirname "$1")
    fi
    lrm_sums="${lrm_dir}/release-SHA256SUMS"
    lrm_sig="${lrm_sums}.sig"
    lrm_version_file="${lrm_dir}/release-VERSION"
    rm -f "$lrm_sums" "$lrm_sig" "$lrm_version_file"

    if ! download_release_file "SHA256SUMS" "$lrm_sums"; then
        print_error "Could not download SHA256SUMS from the mirror that served ${2}."
        rm -f "$lrm_sums" "$lrm_sig"
        return 1
    fi

    # Fetch the signature unconditionally. Whether its absence is fatal is
    # verify_sums_signature's decision, not the download's - otherwise an
    # attacker could downgrade the check by dropping one request.
    download_release_file "SHA256SUMS.sig" "$lrm_sig" || true

    lrm_sig_status=0
    verify_sums_signature "$lrm_sums" "$lrm_sig" || lrm_sig_status=$?
    rm -f "$lrm_sig"

    if [ "$lrm_sig_status" -eq 1 ]; then
        rm -f "$lrm_sums"
        return 1
    fi

    if [ "$lrm_sig_status" -eq 3 ]; then
        # No openssl here, so the signature cannot be checked at all. Fail
        # closed: a digest read out of a manifest nobody authenticated only
        # proves the mirror agrees with itself, which is free for whoever
        # owns the mirror.
        if [ "${FIVENINES_ALLOW_UNSIGNED:-}" != "1" ]; then
            print_error "Cannot verify the release signature: this host has no openssl."
            print_error "Install it and re-run:"
            print_error "  apk add openssl  |  apt-get install -y openssl  |  yum install -y openssl"
            print_error "To install anyway, with checksum-only verification, re-run with"
            print_error "FIVENINES_ALLOW_UNSIGNED=1 (see the README)."
            rm -f "$lrm_sums"
            return 1
        fi
        print_warning "FIVENINES_ALLOW_UNSIGNED=1 - the release signature was NOT checked."
    elif [ "$lrm_sig_status" -eq 2 ]; then
        # No key embedded in this script: the rotation escape hatch.
        if [ "${FIVENINES_REQUIRE_SIGNATURE:-}" = "1" ]; then
            print_error "FIVENINES_REQUIRE_SIGNATURE=1, but this installer embeds no public key."
            rm -f "$lrm_sums"
            return 1
        fi
        print_warning "Release signature not checked - falling back to the published checksum."
    fi

    # The release's version, under the same signature.
    lrm_version_sha256=$(sha256_from_sums "$lrm_sums" "VERSION" || true)
    if [ -z "$lrm_version_sha256" ]; then
        print_error "The published SHA256SUMS lists no VERSION: it is not a release this installer can check."
        rm -f "$lrm_sums"
        return 1
    fi
    if ! download_release_file "VERSION" "$lrm_version_file" \
        || ! verify_sha256 "$lrm_version_file" "$lrm_version_sha256" "VERSION"; then
        print_error "Could not verify the release's VERSION against the published SHA256SUMS."
        rm -f "$lrm_sums" "$lrm_version_file"
        return 1
    fi
    lrm_version=$(head -n 1 "$lrm_version_file" | tr -d '\r')
    rm -f "$lrm_version_file"
    if ! is_release_version "$lrm_version"; then
        print_error "The release's VERSION is not a version number."
        rm -f "$lrm_sums"
        return 1
    fi

    RELEASE_MANIFEST="$lrm_sums"
    RELEASE_VERSION="$lrm_version"
    MANIFEST_SOURCE="$DOWNLOAD_SOURCE"
    print_success "Release ${RELEASE_VERSION}: every file of this run is checked against its signed manifest."
    return 0
}

# A release version as VERSION spells it: MAJOR.MINOR.PATCH, digits only.
is_release_version() {
    case "$1" in
        "" | *[!0-9.]* | .* | *. | *..*) return 1 ;;
    esac
    [ "$(printf '%s' "$1" | tr -cd '.' | wc -c | tr -d ' ')" -eq 2 ]
}

# Is release version $1 older than $2? Both MAJOR.MINOR.PATCH
# (is_release_version), compared number by number.
release_version_older() {
    rvo_a="$1"
    rvo_b="$2"
    for rvo_i in 1 2 3; do
        rvo_x=$(printf '%s' "$rvo_a" | cut -d. -f"$rvo_i")
        rvo_y=$(printf '%s' "$rvo_b" | cut -d. -f"$rvo_i")
        # Leading zeros are decimal here, never octal.
        rvo_x=$(printf '%s' "$rvo_x" | sed 's/^0*//')
        rvo_y=$(printf '%s' "$rvo_y" | sed 's/^0*//')
        if [ "${rvo_x:-0}" -lt "${rvo_y:-0}" ]; then
            return 0
        fi
        if [ "${rvo_x:-0}" -gt "${rvo_y:-0}" ]; then
            return 1
        fi
    done
    return 1
}

# Refuse to install a release older than the installed one. The installed
# version is the one record_release_version wrote at the last install or
# update ($1, in the install directory); with $2 = root, a record that is not
# root's, or that others can write, is ignored (the system installers: in
# earlier releases the install directory was the agent account's). The
# directory is asked through a link (stat -L): an install directory that is
# a link to another volume is one claim_install_dir accepts (#399). The
# version compared is the agent tarball's (AGENT_RELEASE_VERSION, set by
# verify_agent_tarball only when the tarball was checked against the signed
# manifest), never merely the version of a manifest this run read for another
# file: nothing to compare when the tarball was not checked against one (a
# pinned digest, a custom URL, FIVENINES_SKIP_VERIFY) or no record is there.
# A record there that cannot be read (not a regular file, a read that fails,
# no version in it) is refused like an older release (#403): no record means
# never recorded, not one this run could not read.
# FIVENINES_ALLOW_DOWNGRADE=1 is the operator's way back to an older release,
# and past a record that cannot be read.
refuse_older_release() {
    ror_record="$1"
    ror_owner="${2:-}"
    if [ -z "${AGENT_RELEASE_VERSION:-}" ]; then
        return 0
    fi
    # No record means never recorded only where its absence can be seen:
    # the nearest path above it that exists (a link counts, even one whose
    # target cannot be reached) must be a searchable directory, or no
    # directory at all (a 0750 install directory, or a link into one, hides
    # its record from another account).
    if [ ! -e "$ror_record" ] && [ ! -L "$ror_record" ]; then
        ror_dir=$(dirname -- "$ror_record")
        while [ ! -e "$ror_dir" ] && [ ! -L "$ror_dir" ] && [ "$ror_dir" != "/" ] && [ "$ror_dir" != "." ]; do
            ror_dir=$(dirname -- "$ror_dir")
        done
        if { [ -d "$ror_dir" ] && [ -x "$ror_dir" ]; } || { [ -e "$ror_dir" ] && [ ! -d "$ror_dir" ]; }; then
            return 0
        fi
    fi
    if [ "$ror_owner" = "root" ]; then
        # stat, not find: some minimal images (rockylinux:8) have no findutils.
        # The directory too: in one another account can change (an install
        # directory an earlier release left to the agent account) the file
        # checked may not be the file read. A link at the record itself
        # (stat without -L: mode 777) is not root's alone.
        case "$(stat -c '%u %a' "$ror_record" 2>/dev/null)" in
            "0 "*[2367]? | "0 "*[2367]) return 0 ;;
            "0 "*) ;;
            "") ;;
            *) return 0 ;;
        esac
        case "$(stat -L -c '%u %a' "$(dirname -- "$ror_record")" 2>/dev/null)" in
            "0 "*[2367]? | "0 "*[2367]) return 0 ;;
            "0 "*) ;;
            "") ;;
            *) return 0 ;;
        esac
    fi
    ror_installed=""
    if [ -f "$ror_record" ] && ror_installed=$(head -n 1 "$ror_record" 2>/dev/null); then
        ror_installed=$(printf '%s' "$ror_installed" | tr -d '\r')
    else
        ror_installed=""
    fi
    if ! is_release_version "$ror_installed"; then
        if [ "${FIVENINES_ALLOW_DOWNGRADE:-}" = "1" ]; then
            print_warning "FIVENINES_ALLOW_DOWNGRADE=1 - installing release ${AGENT_RELEASE_VERSION} over a release record that cannot be read (${ror_record})."
            return 0
        fi
        print_error "The installed release is recorded in ${ror_record}, which cannot be read or holds"
        print_error "no release (empty or damaged): it cannot be compared with ${AGENT_RELEASE_VERSION}. Nothing was"
        print_error "changed. Make it readable, or re-run with FIVENINES_ALLOW_DOWNGRADE=1 to install over it"
        print_error "(the install then writes a new record; see the README)."
        return 1
    fi
    if ! release_version_older "$AGENT_RELEASE_VERSION" "$ror_installed"; then
        return 0
    fi
    if [ "${FIVENINES_ALLOW_DOWNGRADE:-}" = "1" ]; then
        print_warning "FIVENINES_ALLOW_DOWNGRADE=1 - installing release ${AGENT_RELEASE_VERSION} over ${ror_installed}."
        return 0
    fi
    print_error "The mirror serves release ${AGENT_RELEASE_VERSION}, older than the installed ${ror_installed}."
    print_error "Nothing was changed. To go back to an older release deliberately, re-run with"
    print_error "FIVENINES_ALLOW_DOWNGRADE=1 (see the README)."
    return 1
}

# Record the version just installed ($1: the record's path in the install
# directory), for the next run's refuse_older_release; removed when the
# tarball was not checked against the signed manifest (a pinned digest, a
# custom URL), whose version is unknown. Written through a sibling renamed
# into place (#403): a write that fails (a full or read-only file system)
# leaves the previous record, never none or an empty one. The sibling is made
# with noclobber, so nothing another process left at its name is written
# through; a directory at the record's name is refused rather than the new
# record moved into it (plain mv: BusyBox's may not know -T).
record_release_version() {
    rrv_tmp="${1}.fivenines-new"
    rm -f "$rrv_tmp" || return 1
    if [ -z "${AGENT_RELEASE_VERSION:-}" ]; then
        rm -f "$1"
        return
    fi
    if [ -d "$1" ]; then
        return 1
    fi
    if (umask 022 && set -C && printf '%s\n' "$AGENT_RELEASE_VERSION" > "$rrv_tmp") 2>/dev/null \
        && mv -f "$rrv_tmp" "$1"; then
        return 0
    fi
    rm -f "$rrv_tmp"
    return 1
}

# Can this host verify a release AT ALL? Called before anything is stopped,
# downloaded or replaced.
#
# Since 1.18.1 a signature that cannot be checked is fatal, and "no openssl"
# is a property of the host, not of the download: on a minimal image (busybox
# has no openssl applet, and `openssl` is a separate apk/apt package) EVERY
# update would fail. The update scripts stop the agent before they verify
# anything, so without this preflight that deterministic failure lands after
# the stop and leaves the host unmonitored. Fail while the agent is still
# running, and say exactly what to install.
# The scope argument is optional by design: the system scripts pass one, the
# user scripts have no startup definition to verify and pass none.
# shellcheck disable=SC2120
verification_preflight() {
    # "$1" is "with-startup-files" when the caller also installs a startup
    # definition (the two SYSTEM scripts), or runs one of the release's
    # scripts as root (fivenines_setup_user.sh --from-system and its
    # fivenines_uninstall.sh). Those always go through the signed
    # manifest -- install_verified_release_file ignores FIVENINES_AGENT_SHA256,
    # which pins the TARBALL only -- so a pinned digest does not exempt them,
    # or the preflight would pass and the refusal would land after the agent
    # was stopped and the binary replaced.
    pf_scope="${1:-}"

    # FIVENINES_TEST_MODE skips ALL service management, so a test-mode run
    # installs no startup definition however it was called -- and demanding
    # openssl for files it will never fetch turns the release test matrix red
    # on any image without the CLI (ci/test-distro.sh installs python3, wget
    # and shadow, and drives both system installers with a pinned digest).
    # This grants nothing: test mode already skips service setup entirely, and
    # anyone who can set it can already set FIVENINES_SKIP_VERIFY.
    if [ "${FIVENINES_TEST_MODE:-}" = "1" ]; then
        pf_scope=""
    fi

    if [ "${FIVENINES_SKIP_VERIFY:-}" = "1" ] || [ "${FIVENINES_ALLOW_UNSIGNED:-}" = "1" ]; then
        return 0
    fi
    if [ -n "${FIVENINES_AGENT_SHA256:-}" ] && [ "$pf_scope" != "with-startup-files" ]; then
        return 0  # operator-pinned digest, and nothing else needs a manifest
    fi
    if [ -z "$(release_signing_pubkey)" ]; then
        return 0  # no key embedded: checksum-only, openssl not required
    fi
    if command -v openssl > /dev/null 2>&1; then
        return 0
    fi

    print_error "This host has no openssl, so the release signature cannot be checked."
    print_error "Install it and re-run:"
    print_error "  apk add openssl  |  apt-get install -y openssl  |  yum install -y openssl"
    print_error "To proceed anyway, with checksum-only verification, re-run with"
    print_error "FIVENINES_ALLOW_UNSIGNED=1 (see the README)."
    return 1
}

# Check an agent tarball before it is unpacked. The expected digest comes from
# FIVENINES_AGENT_SHA256 when the operator pinned one, otherwise from the
# signed SHA256SUMS the same mirror publishes next to the tarball. A non-zero
# return means the tarball must not be installed.
verify_agent_tarball() {
    tarball="$1"
    asset_name="$2"
    # The tarball's release, for refuse_older_release and
    # record_release_version: known only once the tarball itself verified
    # against the signed manifest.
    AGENT_RELEASE_VERSION=""

    if [ "${FIVENINES_SKIP_VERIFY:-}" = "1" ]; then
        print_warning "FIVENINES_SKIP_VERIFY=1 - installing an UNVERIFIED agent tarball."
        return 0
    fi

    if [ -n "${FIVENINES_AGENT_SHA256:-}" ]; then
        # An out-of-band digest from the operator: there is no manifest in
        # play, so there is nothing for the signature to cover.
        if verify_sha256 "$tarball" "$FIVENINES_AGENT_SHA256" "$asset_name"; then
            return 0
        fi
        return 1
    fi

    if [ -z "${DOWNLOAD_SOURCE:-}" ]; then
        # No mirror served this file: a custom FIVENINES_AGENT_URL, or a
        # tarball pre-placed by the CI test harness. There is no published
        # digest to check it against, so say so plainly rather than letting
        # silence imply it was checked.
        print_warning "UNVERIFIED agent tarball: this source publishes no checksum."
        print_warning "Pass FIVENINES_AGENT_SHA256=<sha256> to verify a custom build."
        return 0
    fi

    verify_from_manifest "$tarball" "$asset_name" || return 1
    AGENT_RELEASE_VERSION="$RELEASE_VERSION"
}

# ---------------------------------------------------------------------------
# A server of your own (--server, --ca-file): an agent that reports to a
# Fivenines on the customer's own machine. Everything then comes from that
# server and nothing from fivenines.io nor GitHub. Without --server, and on a
# host none was ever recorded for, SERVER_URL is empty and none of this runs.

# The address $1 as https://host[:port] (http:// for this machine only), or 1
# when it is not one. What it accepts is a strict part of what the agent
# reads in API_URL (parse_address in server_address.py; a test compares the
# two), so no installer writes an address the agent refuses: a name, an IPv4
# address, an IPv6 one (in brackets before a port), a port. An international
# name goes in its xn-- form.
server_url() {
    printf '%s\n' "$1" | LC_ALL=C awk '
        function fail() { failed = 1; exit 1 }
        function ipv4(h,    part, n, i) {
            n = split(h, part, ".")
            if (n != 4) return 0
            for (i = 1; i <= 4; i++)
                if (part[i] !~ /^(0|[1-9][0-9]?[0-9]?)$/ || part[i] + 0 > 255) return 0
            return 1
        }
        function groups(s,    part, n, i) {
            if (s == "") return 0
            n = split(s, part, ":")
            for (i = 1; i <= n; i++)
                if (part[i] !~ /^[0-9a-f][0-9a-f]?[0-9a-f]?[0-9a-f]?$/) return 99
            return n
        }
        function ipv6(h,    i) {
            i = index(h, "::")
            if (i == 0) return groups(h) == 8
            return groups(substr(h, 1, i - 1)) + groups(substr(h, i + 2)) <= 7
        }
        function name(h,    part, n, i) {
            if (h == "" || length(h) > 253) return 0
            n = split(h, part, ".")
            for (i = 1; i <= n; i++)
                if (length(part[i]) > 63 || part[i] !~ /^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?$/) return 0
            return part[n] !~ /^([0-9]+|0x[0-9a-f]*)$/
        }
        NR > 1 { fail() }
        {
            rest = tolower($0)
            if (length(rest) > 300) fail()
            scheme = ""
            if (index(rest, "https://") == 1) { scheme = "https"; rest = substr(rest, 9) }
            else if (index(rest, "http://") == 1) { scheme = "http"; rest = substr(rest, 8) }
            sub(/\/$/, "", rest)
            port = ""; has_port = 0; six = 0
            if (substr(rest, 1, 1) == "[") {
                i = index(rest, "]")
                if (i == 0) fail()
                host = substr(rest, 2, i - 2)
                rest = substr(rest, i + 1)
                if (rest != "") {
                    if (substr(rest, 1, 1) != ":") fail()
                    port = substr(rest, 2); has_port = 1
                }
                six = 1
            } else {
                host = rest
                i = index(rest, ":")
                if (i > 0 && index(substr(rest, i + 1), ":") > 0) six = 1
                else if (i > 0) { host = substr(rest, 1, i - 1); port = substr(rest, i + 1); has_port = 1 }
            }
            loopback = 0
            if (six) {
                if (!ipv6(host)) fail()
                loopback = (host == "::1")
            } else if (ipv4(host)) loopback = (host ~ /^127\./)
            else {
                sub(/\.$/, "", host)
                if (!name(host)) fail()
                loopback = (host == "localhost")
            }
            if (scheme == "") scheme = (host == "localhost") ? "http" : "https"
            if (scheme == "http" && !loopback) fail()
            if (has_port) {
                if (port !~ /^[0-9][0-9]?[0-9]?[0-9]?[0-9]?$/ || port + 0 < 1 || port + 0 > 65535) fail()
                port += 0
            }
            if (six) host = "[" host "]"
            if (has_port && port != (scheme == "https" ? 443 : 80)) host = host ":" port
            answer = scheme "://" host
        }
        END { if (failed || answer == "") exit 1; print answer }'
}

# The certificates of the file $1, alone, as PEM in $2: the installers keep
# their own copy, which holds nothing else the file may (a private key).
# Refused when a certificate in it is cut or damaged, never used in part.
copy_ca_file() {
    if ! command -v openssl > /dev/null 2>&1; then
        print_error "--ca-file needs openssl, to read the certificate file: install it and re-run."
        return 1
    fi
    if [ ! -f "$1" ] || [ ! -r "$1" ]; then
        print_error "The certificate file (--ca-file) is not a file that can be read."
        return 1
    fi
    ccf_raw="${2}.raw"
    ccf_one="${2}.one"
    rm -f "$2" "$ccf_raw" "$ccf_one"
    # One byte past the limit is read at most (the agent's own limit).
    if ! head -c 4194305 "$1" > "$ccf_raw" || [ "$(wc -c < "$ccf_raw")" -gt 4194304 ]; then
        print_error "The certificate file (--ca-file) is too large or cannot be read."
        rm -f "$ccf_raw"
        return 1
    fi
    ccf_ok=1
    ccf_begin=$(LC_ALL=C grep -c 'BEGIN CERTIFICATE' "$ccf_raw") || true
    ccf_end=$(LC_ALL=C grep -c 'END CERTIFICATE' "$ccf_raw") || true
    if [ "$ccf_begin" = "0" ] && [ "$ccf_end" = "0" ]; then
        openssl x509 -inform DER -in "$ccf_raw" -outform PEM > "$2" 2> /dev/null || ccf_ok=0
    elif [ "$ccf_begin" != "$ccf_end" ]; then
        ccf_ok=0
    else
        true > "$2" || ccf_ok=0
        ccf_n=0
        while [ "$ccf_n" -lt "$ccf_begin" ] && [ "$ccf_ok" = "1" ]; do
            ccf_n=$((ccf_n + 1))
            LC_ALL=C awk -v want="$ccf_n" '
                { sub(/\r$/, "") }
                /BEGIN CERTIFICATE/ { n++; on = 1 }
                on && n == want { print }
                /END CERTIFICATE/ { on = 0 }' "$ccf_raw" > "$ccf_one"
            openssl x509 -in "$ccf_one" -outform PEM >> "$2" 2> /dev/null || ccf_ok=0
        done
    fi
    rm -f "$ccf_raw" "$ccf_one"
    if [ "$ccf_ok" != "1" ] || [ ! -s "$2" ]; then
        rm -f "$2"
        print_error "The certificate file (--ca-file) is not a certificate, or holds one that is cut or damaged (PEM or DER is expected)."
        return 1
    fi
}

# What the downloads check the server's certificate against with a
# certificate file ($1): the system's list and that file, in $2. curl
# replaces the system's list by the file it is given, so it gets both.
make_server_bundle() {
    # Not ": >": where that write fails, dash ends the whole script.
    true > "$2" || return 1
    for msb_list in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt \
        /etc/ssl/ca-bundle.pem /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem /etc/ssl/cert.pem; do
        if [ -f "$msb_list" ] && [ -r "$msb_list" ]; then
            cat "$msb_list" >> "$2" && echo "" >> "$2" || return 1
            break
        fi
    done
    cat "$1" >> "$2"
}

# What the server answers to a GET of $1, on stdout, checked against
# SERVER_BUNDLE when a certificate file was given. Straight to it: no proxy
# (the agent uses none), and a redirect is a failure, never the file. One
# exception: BusyBox's wget (Alpine with neither GNU wget nor curl) follows a
# redirect wherever it leads and has no option against it; what it brings back
# is checked against the release's signature all the same. There is no way to
# ask for less than a checked certificate: BusyBox's wget is used only with
# its helper that checks one (ssl_client, Alpine's).
# SERVER_GET_SECONDS, when set, bounds the whole request.
server_get() {
    # GNU Wget 1 alone: Wget2 (Fedora's wget) ends a refused redirect with
    # success and nothing on stdout.
    if command -v wget > /dev/null 2>&1 && wget --version 2> /dev/null | grep -q '^GNU Wget 1'; then
        set -- --check-certificate --no-proxy --max-redirect=0 -O - "$1"
        if [ -n "${SERVER_BUNDLE:-}" ]; then
            set -- --ca-certificate="$SERVER_BUNDLE" "$@"
        fi
        set -- wget -nv -T 15 -t 2 "$@"
    elif command -v curl > /dev/null 2>&1; then
        # -q first: no ~/.curlrc, which could hold "insecure". -L with no
        # redirect allowed: without it, curl gives the page of a redirect as
        # if it were the file, and succeeds.
        set -- --noproxy '*' "$1"
        if [ -n "${SERVER_BUNDLE:-}" ]; then
            set -- --cacert "$SERVER_BUNDLE" "$@"
        fi
        set -- curl -q -fsS -L --max-redirs 0 --connect-timeout 15 --speed-limit 1 --speed-time 30 "$@"
    elif command -v wget > /dev/null 2>&1 && command -v ssl_client > /dev/null 2>&1; then
        set -- wget -q -T 15 -Y off -O - "$1"
        if [ -n "${SERVER_BUNDLE:-}" ]; then
            set -- env SSL_CERT_FILE="$SERVER_BUNDLE" "$@"
        fi
    else
        echo "neither GNU wget (1.x) nor curl is installed here" >&2
        return 1
    fi
    if [ -n "${SERVER_GET_SECONDS:-}" ]; then
        set -- timeout "$SERVER_GET_SECONDS" "$@"
    fi
    "$@"
}

# The URL $1 of that server into the file $2, saying why when it fails.
download_from_server() {
    if server_get "$1" > "$2" 2> "${2}.err"; then
        rm -f "${2}.err"
        return 0
    fi
    print_warning "$1: $(tail -n 1 "${2}.err" | LC_ALL=C tr -c ' -~\n' '?' | cut -c 1-300)"
    rm -f "$2" "${2}.err"
    return 1
}

# Use the server at SERVER_URL for the whole run, with the certificate file
# SERVER_CA_SOURCE when there is one: its copy, checked, in the private
# directory $1 (SERVER_CA_COPY).
use_server() {
    if [ -n "${FIVENINES_AGENT_URL:-}" ]; then
        print_error "FIVENINES_AGENT_URL is set, and this installation takes its releases from ${SERVER_URL} alone: unset it and re-run."
        return 1
    fi
    R2_BASE_URL="${SERVER_URL}/agent/latest"
    GITHUB_RELEASES_URL=""
    SERVER_CA_COPY=""
    SERVER_BUNDLE=""
    if [ -n "${SERVER_CA_SOURCE:-}" ]; then
        copy_ca_file "$SERVER_CA_SOURCE" "$1/server_ca.crt" || return 1
        if ! make_server_bundle "$1/server_ca.crt" "$1/server_bundle.crt"; then
            print_error "Could not write in $1."
            return 1
        fi
        SERVER_CA_COPY="$1/server_ca.crt"
        SERVER_BUNDLE="$1/server_bundle.crt"
    fi
}

# The server recorded in the updater's configuration $1, for the runs that
# get no --server (an update, a move, the updater): sets SERVER_URL and
# SERVER_CA_SOURCE. 1: none is, this host uses fivenines.io. 2: one is that
# cannot be used, or nothing tells (the file is there and cannot be read), and
# the run must stop: never fivenines.io's mirrors in its place. $2: the only account that may have written the file (0 for a system
# installation), or any for UNRAID's flash drive, which has no owners.
read_server_record() {
    if [ ! -e "$1" ] && [ ! -L "$1" ]; then
        return 1
    fi
    [ -f "$1" ] && [ -r "$1" ] || return 2
    rsr_rc=0
    grep -q '^server=' "$1" 2> /dev/null || rsr_rc=$?
    case "$rsr_rc" in
        0) ;;
        1) return 1 ;;
        *) return 2 ;;
    esac
    if [ "$2" != "any" ]; then
        # stat, not find: some minimal images have no findutils. A link
        # reads as mode 777.
        case "$(stat -c '%u %a' "$1" 2> /dev/null)" in
            "$2 "*[2367]? | "$2 "*[2367]) return 2 ;;
            "$2 "*) ;;
            *) return 2 ;;
        esac
    fi
    rsr_url=$(sed -n 's/^server=//p' "$1" | head -n 1)
    rsr_ca=$(sed -n 's/^ca_file=//p' "$1" | head -n 1)
    [ -n "$rsr_url" ] && [ "$(server_url "$rsr_url")" = "$rsr_url" ] || return 2
    case "$rsr_ca" in
        "") ;;
        /*) [ -f "$rsr_ca" ] && [ -r "$rsr_ca" ] || return 2 ;;
        *) return 2 ;;
    esac
    SERVER_URL="$rsr_url"
    SERVER_CA_SOURCE="$rsr_ca"
}

# End of the shared functions of a server of your own.

detect_libc() {
    # Check ldd first - if it explicitly reports glibc or musl, trust that
    LDD_OUTPUT=$(ldd --version 2>&1 || true)
    if printf '%s' "$LDD_OUTPUT" | grep -qi glibc; then
        echo "glibc"
    elif printf '%s' "$LDD_OUTPUT" | grep -qi musl; then
        echo "musl"
    elif [ -f "/lib/ld-musl-x86_64.so.1" ] || [ -f "/lib/ld-musl-aarch64.so.1" ]; then
        echo "musl"
    else
        echo "glibc"
    fi
}

# Which published build runs on this host. Sets CURRENT_ARCH, LIBC_TYPE and
# BINARY_NAME, or says why there is none and returns non-zero.
#
# Only the architectures a release actually ships are mapped. The two system
# installers used to hand everything else the amd64 build, which verified
# against SHA256SUMS, installed, and then failed at exec with "Exec format
# error" on every restart (armv7l on 32-bit Raspberry Pi OS, i686, ppc64le,
# s390x, riscv64; issue #170). Every installer calls this before anything is
# downloaded, stopped or changed, so a refused host is left exactly as it was.
# amd64 and arm64 are deliberately not accepted: Linux always reports x86_64
# and aarch64, while amd64 and arm64 are what FreeBSD and Apple-silicon macOS
# report, and a Linux binary cannot run there either.
select_agent_binary() {
    CURRENT_ARCH=$(uname -m)
    LIBC_TYPE=$(detect_libc)
    BINARY_NAME=""
    case "$CURRENT_ARCH" in
        x86_64)
            agent_arch="amd64"
            ;;
        aarch64)
            agent_arch="arm64"
            ;;
        *)
            print_error "Unsupported architecture: $CURRENT_ARCH"
            print_error "Agent binaries are published for x86_64 and aarch64 (64-bit ARM) only."
            return 1
            ;;
    esac
    # uname -m names the KERNEL, not the userland the agent has to run in.
    # 32-bit Raspberry Pi OS on a Pi 4 or 5 boots a 64-bit kernel by default,
    # so it reports aarch64 and would be handed a build it has no loader for.
    # getconf LONG_BIT is the userland's word size. Only an explicit 32
    # refuses: a host with no getconf is not guessed at.
    if [ "$(getconf LONG_BIT 2>/dev/null)" = "32" ]; then
        print_error "Unsupported system: 32-bit userland on a 64-bit $CURRENT_ARCH kernel"
        print_error "Agent binaries are published for 64-bit x86_64 and aarch64 systems only."
        return 1
    fi
    if [ "$LIBC_TYPE" = "musl" ]; then
        BINARY_NAME="fivenines-agent-alpine-${agent_arch}"
    else
        BINARY_NAME="fivenines-agent-linux-${agent_arch}"
    fi
    print_success "Detected architecture: $CURRENT_ARCH, libc: $LIBC_TYPE ($BINARY_NAME)"
    # Explicit: the status is the verdict on the host, never whether that line
    # could be written (a closed or full stdout would otherwise refuse here).
    return 0
}

# Test mode: skip network calls and service management for CI testing
if [ "${FIVENINES_TEST_MODE:-}" = "1" ]; then
  print_warning "WARNING: Test mode enabled - skipping agent stop/start"
fi

echo ""
printf '%b\n' "${BLUE}===============================================================${NC}"
printf '%b\n' "${BLUE}  Fivenines Agent - User-Level Update${NC}"
printf '%b\n' "${BLUE}===============================================================${NC}"
echo ""

if [ -n "${FIVENINES_AGENT_URL:-}" ]; then
    printf '%b\n' "${YELLOW}  Custom build URL detected${NC}"
    echo ""
fi

# Check if installation exists
if [ ! -d "$INSTALL_DIR" ]; then
    exit_with_error "No installation found at $INSTALL_DIR"
fi

# Check for token
if [ ! -f "$CONFIG_DIR/TOKEN" ]; then
    exit_with_error "Token file not found at $CONFIG_DIR/TOKEN"
fi

print_success "Found existing installation"

# Refuse a host no release has a binary for, before the agent is stopped
# (issue #170).
select_agent_binary || exit_with_error "No agent binary runs on this host -- nothing was changed."

# Refuse BEFORE the agent is stopped if this host cannot verify a release at
# all (see fivenines_update.sh for the reasoning).
# shellcheck disable=SC2119
verification_preflight || exit_with_error "Cannot verify a release on this host -- nothing was changed and the agent is still running."

# The pgrep -f pattern for an agent run from INSTALL_DIR: anchored on the
# agent's own path (start.sh runs it by that path), so neither another user's
# agent nor a shell or a tail -f that merely names a file in that directory
# ever matches, with the regex characters a path may hold (/home/a+b) escaped.
# $2, what follows the directory: the agent tree of the layout before the
# user updater (the default), current$ (the link start.sh runs since), or
# releases/ (a release run by its own path).
agent_pattern() {
    printf '^%s/%s' "$(printf '%s' "$1" | sed 's/[][\.*^$+?(){}|]/\\&/g')" "${2:-fivenines-agent-}"
}

# stop.sh, status.sh, logs.sh and refresh.sh. They find the agent two ways:
# by its path (agent_pattern; they used to look for the binary name anywhere
# in any command line, so status.sh could report another user's agent and
# stop.sh or refresh.sh signal it), and by the PID start.sh recorded, when that
# process is an agent. The second catches an agent started under another
# spelling of this directory (a trailing slash, a symlink): start.sh keeps the
# spelling it was written with, while fivenines_update_user.sh rewrites these
# scripts with the one it was given -- a stop.sh trusting the path alone said
# "not running", and the update started a second agent with the same
# identity. The recorded PID is taken only when the binary it runs
# (/proc/PID/exe, resolved) is one of this installation's own (resolved with
# pwd -P), so neither a PID the system has since reused (by a tail -f of the
# agent's log, say) nor another installation's agent under the same account,
# which a command-line shape matched (#324), is ever signalled; /proc/PID/exe
# reads only for this user's own processes. The update rewrites these scripts
# so an existing installation gets them; never start.sh, which carries the
# config directory the installation was made with.
write_control_scripts() {
    # Every path goes into the scripts single-quoted, its own single quotes
    # written as '\'', so a directory name of any spelling stays one word.
    control_dir="'$(printf '%s' "$INSTALL_DIR" | sed "s/'/'\\\\''/g")'"
    control_log="'$(printf '%s' "$INSTALL_DIR/agent.log" | sed "s/'/'\\\\''/g")'"
    control_pattern="'$(agent_pattern "$INSTALL_DIR" | sed "s/'/'\\\\''/g")'"
    control_current="'$(agent_pattern "$INSTALL_DIR" 'current$' | sed "s/'/'\\\\''/g")'"
    control_releases="'$(agent_pattern "$INSTALL_DIR" releases/ | sed "s/'/'\\\\''/g")'"
    control_find=$(cat << EOF
PIDS=\$(pgrep -f $control_pattern 2>/dev/null; pgrep -f $control_current 2>/dev/null; pgrep -f $control_releases 2>/dev/null)
AGENT_PID=\$(cat $control_dir/agent.pid 2>/dev/null)
case "\$AGENT_PID" in
    ''|*[!0-9]*) ;;
    *)
        AGENT_EXE=\$(readlink -f "/proc/\$AGENT_PID/exe" 2>/dev/null)
        AGENT_HOME=\$(cd $control_dir 2>/dev/null && pwd -P)
        if [ -n "\$AGENT_EXE" ] && [ -n "\$AGENT_HOME" ]; then
            case "\$AGENT_EXE" in
                "\$AGENT_HOME"/fivenines-agent-*/fivenines-agent-* | "\$AGENT_HOME"/releases/*/fivenines-agent-*/fivenines-agent-*)
                    PIDS="\$PIDS \$AGENT_PID" ;;
            esac
        fi
        ;;
esac
PIDS=\$(printf '%s\n' \$PIDS | sort -un | tr '\n' ' ')
PIDS=\${PIDS% }
EOF
)

    cat > "$INSTALL_DIR/stop.sh" << EOF
#!/bin/sh
# Stop the Fivenines agent: every process running this installation's agent.
$control_find
rm -f $control_dir/agent.pid
if [ -n "\$PIDS" ] && kill \$PIDS 2>/dev/null; then
    echo "Agent stopped (PID: \$PIDS)"
else
    echo "Agent not running"
fi
EOF
    chmod +x "$INSTALL_DIR/stop.sh"
    print_success "Created stop.sh"

    cat > "$INSTALL_DIR/status.sh" << EOF
#!/bin/sh
# Check Fivenines agent status
$control_find
if [ -n "\$PIDS" ]; then
    echo "Agent is running (PID: \$PIDS)"
    echo "Log file: "$control_log
    echo ""
    echo "Last 10 log lines:"
    tail -10 $control_log 2>/dev/null || echo "(no log yet)"
else
    echo "Agent is not running"
fi
EOF
    chmod +x "$INSTALL_DIR/status.sh"
    print_success "Created status.sh"

    cat > "$INSTALL_DIR/logs.sh" << EOF
#!/bin/sh
# View Fivenines agent logs
tail -f $control_log
EOF
    chmod +x "$INSTALL_DIR/logs.sh"
    print_success "Created logs.sh"

    cat > "$INSTALL_DIR/refresh.sh" << EOF
#!/bin/sh
# Refresh agent capabilities (after permission changes)
$control_find
if [ -n "\$PIDS" ] && kill -HUP \$PIDS 2>/dev/null; then
    echo "Sent SIGHUP to agent (PID: \$PIDS) - capabilities will refresh"
else
    echo "Agent is not running"
fi
EOF
    chmod +x "$INSTALL_DIR/refresh.sh"
    print_success "Created refresh.sh"
}

# ---------------------------------------------------------------------------
# The user updater: fivenines_updater.sh in user mode, installed beside
# start.sh from the agent tarball (<binary>/updater/, covered by its
# signature), which unpacks each release into <install>/releases/ and points
# <install>/current, the link start.sh runs, at it. The agent starts it when
# the server asks for another version; these installers hand it the tarball
# they verified (--install-tarball). Identical in fivenines_setup_user.sh and
# fivenines_update_user.sh (ci/build-scripts.sh).

# The PIDs of this user's processes that run an agent binary of the
# installation in $1: <install>/releases/<dir>/<binary>/<binary>, or the
# layout before the user updater, <install>/<binary>/<binary> (an update's
# <binary>.old included), each one directory deep, by /proc/PID/exe as the
# kernel writes it (no link in it, " (deleted)" once replaced) under $1
# resolved. Never by a command line, which any process can make look like
# the agent's. A process started under another group (newgrp, sg) hides its
# exe link from its own user: for one named like the agent (comm: the
# binary's name, or current, the link start.sh runs) its command line's
# first word stands in, resolved, its owner checked again after the read.
# Identical in the user installers and the updater (ci/build-scripts.sh).
# test -O: dash, bash and BusyBox ash all have it.
# shellcheck disable=SC3067
installation_agents() {
    ia_home=$(cd "$1" 2> /dev/null && pwd -P) || return 0
    for ia_proc in /proc/[0-9]*; do
        [ -O "$ia_proc" ] || continue
        if ! ia_exe=$(readlink "${ia_proc}/exe" 2> /dev/null); then
            case "$(cat "${ia_proc}/comm" 2> /dev/null)" in
                fivenines-agent | current) ;;
                *) continue ;;
            esac
            ia_arg0=$(tr '\000' '\n' 2> /dev/null < "${ia_proc}/cmdline" | head -n 1)
            case "$ia_arg0" in
                /*/*) ;;
                *) continue ;;
            esac
            ia_exe=$(readlink -f "$ia_arg0" 2> /dev/null) || continue
            [ -O "$ia_proc" ] || continue
        fi
        is_installation_exe "$ia_home" "${ia_exe% (deleted)}" || continue
        printf '%s\n' "${ia_proc#/proc/}"
    done
}

# Whether $2, a binary's resolved path, is an agent binary of the
# installation in $1 (resolved): <install>/releases/<dir>/<binary>/<binary>
# or <install>/<binary>/<binary>, each one directory deep, so an
# installation nested in this one, or a sibling sharing its prefix, is not.
# A live tree an installer's re-install renamed to
# releases/.replaced-*/tree still runs its agent until the restart.
is_installation_exe() {
    iie_rel=${2#"$1"/}
    [ -n "$1" ] && [ "$iie_rel" != "$2" ] || return 1
    case "$iie_rel" in
        # A case * matches a slash too: the depth is checked first.
        releases/*/*/*/*/*) return 1 ;;
        releases/.replaced-*/tree/fivenines-agent-*/fivenines-agent-*) return 0 ;;
        releases/*/*/*/*) return 1 ;;
        releases/*/fivenines-agent-*/fivenines-agent-*) return 0 ;;
        */*/*) return 1 ;;
        fivenines-agent-*/fivenines-agent-*) return 0 ;;
    esac
    return 1
}

# The lock a user installation's updater and its installers share: a link
# at $1/updater.lock whose target is the holder's PID and start time, made
# in one step by ln. One whose holder is gone (another process, or none,
# has that PID now) is taken over once, under a second link made the same
# way (.takeover), only while the lock still names that holder. Prints the
# lock's path (exit 0), or its holder's PID and the path (exit 1). Identical
# in the updater and the user installers (ci/build-scripts.sh).
user_lock_script() {
    # Quoted, never a here-document: bash before 5.1 writes one to a file
    # first, and prints nothing on a full disk.
    # shellcheck disable=SC2016
    printf '%s\n' 'lock_path="$1/updater.lock"
lock_start() {
    lock_stat=$(sed "s/.*) //" "/proc/${1}/stat" 2> /dev/null) || return 0
    # A zombie (a holder killed, not reaped yet) holds nothing.
    case "$lock_stat" in
        Z*) return 0 ;;
    esac
    printf "%s\n" "$lock_stat" | cut -d" " -f20
}
lock_me="$2:$(lock_start "$2")"
case "$lock_me" in
    *:)
        printf "unknown %s\n" "$lock_path"
        exit 1
        ;;
esac
if [ -d "$lock_path" ] && [ ! -L "$lock_path" ]; then
    printf "unknown %s\n" "$lock_path"
    exit 1
fi
lock_tries=0
while ! ln -s "$lock_me" "$lock_path" 2> /dev/null; do
    lock_tries=$((lock_tries + 1))
    lock_holder=$(readlink "$lock_path" 2> /dev/null)
    case "$lock_holder" in
        "")
            if [ "$lock_tries" -le 1 ] && [ ! -L "$lock_path" ]; then
                continue
            fi
            ;;
        *[!0-9:]* | :* | *: | *:*:*) ;;
        *)
            if [ "$lock_tries" -le 1 ] \
                && [ "${lock_holder%%:*}:$(lock_start "${lock_holder%%:*}")" != "$lock_holder" ]; then
                # One taker at a time: .takeover, made by ln like the lock.
                # Never removed by another run (no run can remove by name a
                # link another has just made without a race that lets two
                # take the lock), so a taker killed between its two links
                # leaves the lock to be freed by hand (the installers say
                # where).
                if ln -s "$lock_me" "$lock_path.takeover" 2> /dev/null; then
                    if [ "$(readlink "$lock_path.takeover" 2> /dev/null)" = "$lock_me" ]; then
                        if [ "$(readlink "$lock_path" 2> /dev/null)" = "$lock_holder" ]; then
                            rm -f "$lock_path"
                        fi
                        rm -f "$lock_path.takeover"
                    fi
                    continue
                fi
            fi
            ;;
    esac
    lock_pid=${lock_holder%%:*}
    printf "%s %s\n" "${lock_pid:-unknown}" "$lock_path"
    exit 1
done
if [ "$(readlink "$lock_path" 2> /dev/null)" != "$lock_me" ]; then
    printf "unknown %s\n" "$lock_path"
    exit 1
fi
printf "%s\n" "$lock_path"'
}

# User mode: stop the installation's agent, stop.sh first, and wait (60
# seconds) for every one of its processes to exit (an agent holds agent.lock
# for its whole life, and may first finish a synchronous send), then kill
# what still runs, as systemd does after its stop timeout. Non-zero when one
# is still there (stuck in the kernel: the next agent waits for its lock).
stop_installation_agents() {
    sia_pids=$(installation_agents "$INSTALL_DIR" | tr '\n' ' ')
    if [ -f "$INSTALL_DIR/stop.sh" ]; then
        sh "$INSTALL_DIR/stop.sh" > /dev/null 2>&1 < /dev/null || true
    fi
    for sia_pid in $sia_pids; do
        kill -TERM "$sia_pid" 2> /dev/null || true
    done
    sia_waited=0
    while [ -n "$(installation_agents "$INSTALL_DIR")" ] && [ "$sia_waited" -lt 60 ]; do
        sleep 1
        sia_waited=$((sia_waited + 1))
    done
    sia_left=$(installation_agents "$INSTALL_DIR" | tr '\n' ' ')
    [ -n "$sia_left" ] || return 0
    print_warning "The agent did not exit within 60 seconds: killed (PID: ${sia_left% })"
    for sia_pid in $sia_left; do
        kill -KILL "$sia_pid" 2> /dev/null || true
    done
    sia_waited=0
    while [ -n "$(installation_agents "$INSTALL_DIR")" ] && [ "$sia_waited" -lt 10 ]; do
        sleep 1
        sia_waited=$((sia_waited + 1))
    done
    [ -z "$(installation_agents "$INSTALL_DIR")" ]
}

# The installation's lock (user_lock_script), taken before anything of the
# installation changes: one installer, or the updater the agent started, at
# a time. Released on exit (release_user_lock).
acquire_user_lock() {
    aul_rc=0
    aul_out=$(sh -c "$(user_lock_script)" sh "$INSTALL_DIR" "$$") || aul_rc=$?
    aul_out=$(printf '%s\n' "$aul_out" | tail -n 1)
    if [ "$aul_rc" -ne 0 ]; then
        case "$aul_out" in
            [0-9]*" /"*)
                exit_with_error "Another fivenines installer, or the automatic updater, works on this installation (PID ${aul_out%% *}): wait for it to end and re-run. If none runs, remove ${aul_out#* } (and ${aul_out#* }.takeover, if there is one)."
                ;;
            *)
                exit_with_error "Could not take the installation's lock ${aul_out##* }: something other than a lock is there. Remove it and re-run."
                ;;
        esac
    fi
    USER_LOCK="$aul_out"
}

release_user_lock() {
    if [ -n "${USER_LOCK:-}" ] \
        && [ "$(readlink "$USER_LOCK" 2> /dev/null)" = "$$:$(sed 's/.*) //' "/proc/$$/stat" 2> /dev/null | cut -d' ' -f20)" ]; then
        rm -f "$USER_LOCK"
    fi
}

# start.sh: runs <install>/current, the link the updater moves (or, without
# the updater, the tree these installers unpack), with the installation's
# config directory. Written through a temp file renamed into place: the
# updater may run it meanwhile.
write_start_script() {
    wss_tmp="$INSTALL_DIR/start.sh.fivenines-new"
    rm -f "$wss_tmp"
    cat > "$wss_tmp" << WSS_EOF
#!/bin/sh
# Start the Fivenines agent: the release $INSTALL_DIR/current points at.
export CONFIG_DIR="$CONFIG_DIR"
cd "$INSTALL_DIR"
nohup "$INSTALL_DIR/current" >> "$LOG_FILE" 2>&1 &
echo \$! > "$INSTALL_DIR/agent.pid"
echo "Agent started (PID: \$(cat "$INSTALL_DIR/agent.pid"))"
WSS_EOF
    if ! chmod +x "$wss_tmp" || ! mv -f "$wss_tmp" "$INSTALL_DIR/start.sh"; then
        rm -f "$wss_tmp"
        return 1
    fi
}

# Point <install>/current at $1, atomically: a link at a temp name, renamed
# over (BusyBox's mv has no -T: a link is replaced as itself, never moved
# into the directory it names, which current must not be).
point_current() {
    pc_tmp="$INSTALL_DIR/current.fivenines-new"
    rm -f "$pc_tmp"
    ln -s "$1" "$pc_tmp" || return 1
    if mv -T "$pc_tmp" "$INSTALL_DIR/current" 2> /dev/null; then
        return 0
    fi
    if [ -d "$INSTALL_DIR/current" ] && [ ! -L "$INSTALL_DIR/current" ]; then
        rm -f "$pc_tmp"
        return 1
    fi
    if [ -L "$INSTALL_DIR/current" ]; then
        rm -f "$INSTALL_DIR/current"
    fi
    mv -f "$pc_tmp" "$INSTALL_DIR/current"
}

# The version of the active user updater, as the one a committed release
# installed recorded it.
active_user_updater_version() {
    sed -n 's/^version=//p' "$INSTALL_DIR/updater/updater_version" 2> /dev/null | head -n 1
}

# Whether $1 is a directory the user updater made: it holds the marker
# file the updater writes in releases/ and updater/ (claim_user_dir). The
# two are removed whole only then, never a directory of the user's own
# that shares the name (an install directory of $HOME/bin).
updater_made() {
    [ -d "$1" ] && [ ! -L "$1" ] && [ -f "$1/.fivenines-updater" ] && [ ! -L "$1/.fivenines-updater" ]
}

# Install the updater $1 (the agent tarball) carries as
# <install>/fivenines_updater.sh, the local veto ($2: 1 on in a new
# configuration, 0 off, --no-auto-update) and, for an installation of the
# layout before it, <install>/current pointing at its tree. 2, having
# changed nothing but the veto: the updater cannot run here (a tarball
# without one, a release before it or a custom build; a host without the
# tools it needs; a path of the installation of another type than it
# makes), and the installer installs the tree itself, as before. The
# updater it replaces is kept in the work directory (restore_user_updater_files).
install_user_updater_files() {
    iuu_tarball="$1"
    iuu_auto="$2"
    IUU_PLACED=0
    iuu_conf="$INSTALL_DIR/updater.conf"
    if [ -L "$iuu_conf" ] || { [ -e "$iuu_conf" ] && [ ! -f "$iuu_conf" ]; }; then
        print_warning "$iuu_conf is not a regular file: installing without automatic updates."
        return 2
    fi
    # The local veto first: --no-auto-update turns an installed updater
    # off whatever follows.
    iuu_enabled=""
    if [ "$iuu_auto" = "0" ]; then
        iuu_enabled=0
    elif [ ! -e "$iuu_conf" ]; then
        iuu_enabled=1
    fi
    if [ -n "$iuu_enabled" ]; then
        rm -f "$iuu_conf.fivenines-new"
        # Where releases come from stays as it is (read_server_record): a file
        # that cannot be read (2) is never replaced by one without it.
        iuu_server=""
        if [ -e "$iuu_conf" ] && ! iuu_server=$(grep -E '^(server|ca_file)=' "$iuu_conf" || [ "$?" -eq 1 ]); then
            print_error "Could not read $iuu_conf."
            return 1
        fi
        if ! { printf '# Automatic agent updates: enabled=1 on, enabled=0 off (the server never overrides off).\nenabled=%s\n' "$iuu_enabled" && { [ -z "$iuu_server" ] || printf '%s\n' "$iuu_server"; }; } > "$iuu_conf.fivenines-new" \
            || ! chmod 644 "$iuu_conf.fivenines-new" || ! mv -f "$iuu_conf.fivenines-new" "$iuu_conf"; then
            rm -f "$iuu_conf.fivenines-new"
            print_error "Could not write $iuu_conf."
            return 1
        fi
    fi
    for iuu_tool in find timeout stat readlink awk gzip tar sed grep cut; do
        if ! command -v "$iuu_tool" > /dev/null 2>&1; then
            print_warning "No $iuu_tool on this host: installing without automatic updates."
            return 2
        fi
    done
    if ! tar -tzf "$iuu_tarball" 2> /dev/null | grep -qx "${BINARY_NAME}/updater/fivenines_updater.sh"; then
        return 2
    fi
    # start.sh carries the config directory between double quotes, which
    # the updater reads back: a path that cannot be written there as is.
    case "$CONFIG_DIR$INSTALL_DIR" in
        *'"'* | *'$'* | *'`'* | *\\*)
            print_warning "The install or config directory holds a quote, a dollar sign or a backslash: installing without automatic updates."
            return 2
            ;;
    esac
    if { [ -e "$INSTALL_DIR/current" ] && [ ! -L "$INSTALL_DIR/current" ]; } \
        || [ -L "$INSTALL_DIR/releases" ] || { [ -e "$INSTALL_DIR/releases" ] && ! updater_made "$INSTALL_DIR/releases"; } \
        || [ -L "$INSTALL_DIR/updater" ] || { [ -e "$INSTALL_DIR/updater" ] && ! updater_made "$INSTALL_DIR/updater"; } \
        || [ -L "$INSTALL_DIR/fivenines_updater.sh" ] \
        || { [ -e "$INSTALL_DIR/fivenines_updater.sh" ] && [ ! -f "$INSTALL_DIR/fivenines_updater.sh" ]; }; then
        print_warning "$INSTALL_DIR/current, releases, updater or fivenines_updater.sh is not what the updater makes there: installing without automatic updates."
        return 2
    fi
    iuu_src="$WORK_DIR/updater-files"
    rm -rf "$iuu_src"
    mkdir "$iuu_src" || return 1
    if ! tar -xzf "$iuu_tarball" -C "$iuu_src" "${BINARY_NAME}/updater/fivenines_updater.sh" 2> /dev/null \
        || [ ! -f "$iuu_src/${BINARY_NAME}/updater/fivenines_updater.sh" ] \
        || [ -L "$iuu_src/${BINARY_NAME}/updater/fivenines_updater.sh" ]; then
        print_error "Could not unpack the updater from the agent tarball."
        return 1
    fi
    iuu_saved="$WORK_DIR/updater-previous"
    rm -f "$iuu_saved"
    # Never an older updater than the active one (the one a committed
    # release installed): a manual install of an older release keeps it.
    # The release's version is the tarball's (AGENT_RELEASE_VERSION, known
    # only when it verified against the signed manifest).
    iuu_active=$(active_user_updater_version)
    if [ -f "$INSTALL_DIR/fivenines_updater.sh" ] && is_release_version "$iuu_active" \
        && is_release_version "${AGENT_RELEASE_VERSION:-}" \
        && release_version_older "$AGENT_RELEASE_VERSION" "$iuu_active"; then
        print_warning "The active updater ($iuu_active) is newer than this release's ($AGENT_RELEASE_VERSION): kept."
    else
        if [ -f "$INSTALL_DIR/fivenines_updater.sh" ] && ! cp "$INSTALL_DIR/fivenines_updater.sh" "$iuu_saved"; then
            print_error "Could not keep a copy of $INSTALL_DIR/fivenines_updater.sh."
            return 1
        fi
        rm -f "$INSTALL_DIR/fivenines_updater.sh.fivenines-new"
        if ! cp "$iuu_src/${BINARY_NAME}/updater/fivenines_updater.sh" "$INSTALL_DIR/fivenines_updater.sh.fivenines-new" \
            || ! chmod 755 "$INSTALL_DIR/fivenines_updater.sh.fivenines-new" \
            || ! mv -f "$INSTALL_DIR/fivenines_updater.sh.fivenines-new" "$INSTALL_DIR/fivenines_updater.sh"; then
            rm -f "$INSTALL_DIR/fivenines_updater.sh.fivenines-new"
            print_error "Could not install $INSTALL_DIR/fivenines_updater.sh."
            return 1
        fi
        IUU_PLACED=1
    fi
    # The layout before the updater (<install>/<binary>/<binary>, which the
    # running agent runs): current points at it, so the updater has the
    # version it switches from, and rolls back to.
    if [ ! -L "$INSTALL_DIR/current" ] && [ -f "$INSTALL_DIR/$BINARY_NAME/$BINARY_NAME" ]; then
        if ! point_current "$INSTALL_DIR/$BINARY_NAME/$BINARY_NAME"; then
            print_error "Could not make $INSTALL_DIR/current."
            restore_user_updater_files
            return 1
        fi
    fi
    return 0
}

# The updater install_user_updater_files replaced, back (the updater did not
# install the release): the previous one, or none.
restore_user_updater_files() {
    if [ "${IUU_PLACED:-0}" != "1" ]; then
        return 0
    fi
    if [ -f "$WORK_DIR/updater-previous" ]; then
        mv -f "$WORK_DIR/updater-previous" "$INSTALL_DIR/fivenines_updater.sh" || true
    else
        rm -f "$INSTALL_DIR/fivenines_updater.sh"
    fi
    IUU_PLACED=0
}

# After a failed run_user_updater: did the updater leave work behind (its
# journal open, a run killed mid-way, or current moved from $1, what it
# read before)? The updater it installed must then finish that work, at
# the agent's next start (UserUpdater), and stays: the previous one may not
# read its journal. An unreadable journal counts as open, as the agent
# reads it.
updater_left_work() {
    if [ "$(readlink "$INSTALL_DIR/current" 2> /dev/null)" != "$1" ]; then
        return 0
    fi
    ulw_journal="$INSTALL_DIR/updater/journal"
    if [ ! -e "$ulw_journal" ] && [ ! -L "$ulw_journal" ]; then
        return 1
    fi
    # Not a regular file (a FIFO would hold grep), or unreadable: open.
    if [ -L "$ulw_journal" ] || [ ! -f "$ulw_journal" ] || [ ! -r "$ulw_journal" ]; then
        return 0
    fi
    # Read as the agent reads it (user_journal_open): over 4096 bytes
    # (MAX_JOURNAL_BYTES) or not ASCII, open; lines split where Python's
    # splitlines splits ASCII; a NUL kept as a character (the shell would
    # drop it: "finished=1<NUL>" is not finished for either). sed, not
    # grep, which reads a file holding a NUL as binary and prints no line.
    # A read that fails counts as open.
    ulw_size=$(wc -c < "$ulw_journal" 2> /dev/null) || return 0
    [ "$ulw_size" -le 4096 ] 2> /dev/null || return 0
    ulw_high=$(LC_ALL=C tr -d '\000-\177' < "$ulw_journal" 2> /dev/null) || return 0
    [ -z "$ulw_high" ] || return 0
    # One read, its status kept; the NUL made a character before sed sees
    # it (BusyBox sed ends a line at a NUL).
    # shellcheck disable=SC2020 # seven characters, one by one
    ulw_text=$(LC_ALL=C tr '\000\r\013\014\034\035\036' '?\n\n\n\n\n\n' < "$ulw_journal" 2> /dev/null) \
        || return 0
    ulw_values=$(printf '%s\n' "$ulw_text" | LC_ALL=C sed -n -e '/^phase=/p' -e '/^finished=/p')
    ulw_phase=$(printf '%s\n' "$ulw_values" | sed -n 's/^phase=//p' | head -n 1)
    case "$ulw_phase" in
        staged | switching | restarted | rolling_back) return 0 ;;
        committed | rolled_back)
            [ "$(printf '%s\n' "$ulw_values" | sed -n 's/^finished=//p' | head -n 1)" != "1" ]
            return
            ;;
    esac
    return 1
}

# Hand the verified tarball $1 to the updater, which unpacks it into
# releases/, checks it (--version, --check-imports, as this user) and points
# current at it. $2 no-service: the caller starts the agent (setup, and the
# test mode); otherwise the updater stops the running agent and starts the
# new one, rolling back should it not run. The installation's lock is this
# run's (--lock-held, checked against the caller's PID).
run_user_updater() {
    ruu_tarball="$1"
    ruu_service="$2"
    set -- --install-tarball "$ruu_tarball" --lock-held
    if [ -n "${AGENT_RELEASE_VERSION:-}" ]; then
        set -- "$@" --version "$AGENT_RELEASE_VERSION"
    fi
    if [ "$ruu_service" = "no-service" ]; then
        set -- "$@" --no-service
    fi
    sh "$INSTALL_DIR/fivenines_updater.sh" "$@"
}

# Does the agent start.sh just started still run? The PID it recorded, when
# that process runs this installation's binary (/proc/PID/exe, readable for
# this user's own processes only): a pgrep of its path also counted another
# user's process started under that path, and a run that failed read as one
# that started.
agent_started() {
    started_pid=$(cat "$INSTALL_DIR/agent.pid" 2> /dev/null) || return 1
    case "$started_pid" in
        "" | *[!0-9]*) return 1 ;;
    esac
    started_exe=$(readlink -f "/proc/$started_pid/exe" 2> /dev/null) || return 1
    [ -n "$started_exe" ] \
        && [ "$started_exe" = "$(readlink -f "$INSTALL_DIR/current" 2> /dev/null)" ]
}

# Download new version
echo "Downloading latest version..."
TARBALL_NAME="${BINARY_NAME}.tar.gz"

# See make_work_dir: /tmp is world-writable, so the download lands somewhere
# only this process can reach. The CI harness still pre-places a tarball at
# the old path, which is copied in rather than used in place.
PREPLACED_TARBALL="/tmp/${TARBALL_NAME}"
WORK_DIR=$(make_work_dir) || exit_with_error "Failed to create a private temporary directory"
trap 'release_user_lock; rm -rf "$WORK_DIR"' EXIT
# A server of your own (fivenines_setup_user.sh --server): everything below
# comes from it alone. A record that cannot be used stops the update, which
# never goes on from fivenines.io in its place.
SERVER_RC=0
read_server_record "$INSTALL_DIR/updater.conf" "$(id -u)" || SERVER_RC=$?
if [ "$SERVER_RC" = "2" ]; then
    exit_with_error "The server recorded in $INSTALL_DIR/updater.conf (server=, ca_file=) cannot be used: another account can write that file, or a line is damaged, or the certificate file is gone. Re-run fivenines_setup_user.sh TOKEN --server HOST[:PORT]. Nothing was changed and the agent is still running."
fi
if [ -n "$SERVER_URL" ]; then
    use_server "$WORK_DIR" || exit_with_error "Nothing was changed and the agent is still running."
fi
TARBALL_PATH="${WORK_DIR}/${TARBALL_NAME}"

# Only download_with_fallback sets this; an empty value means the tarball did
# not come from a mirror that publishes a checksum.
DOWNLOAD_SOURCE=""

if [ "${FIVENINES_TEST_MODE:-}" = "1" ] && [ -f "$PREPLACED_TARBALL" ]; then
    print_warning "Using pre-placed tarball at $PREPLACED_TARBALL (test mode)"
    cp "$PREPLACED_TARBALL" "$TARBALL_PATH" || exit_with_error "Failed to stage the pre-placed tarball"
elif [ -n "${FIVENINES_AGENT_URL:-}" ]; then
    print_warning "Using custom agent URL: $FIVENINES_AGENT_URL"
    download_file "$FIVENINES_AGENT_URL" "$TARBALL_PATH" || exit_with_error "Failed to download from custom URL"
    print_success "Downloaded from custom URL"
else
    download_with_fallback "$TARBALL_NAME" "$TARBALL_PATH" || exit_with_error "Download failed"
fi

# Verified, and compared with the installed release, while the agent still
# runs: a refusal changes nothing and leaves the host monitored.
if ! verify_agent_tarball "$TARBALL_PATH" "$TARBALL_NAME"; then
    rm -f "$TARBALL_PATH"
    exit_with_error "Refusing to install an unverified agent tarball. Nothing was changed and the agent is still running."
fi
if ! refuse_older_release "$INSTALL_DIR/release_version"; then
    rm -f "$TARBALL_PATH"
    exit_with_error "Refusing to replace the installed agent with an older release. Nothing was changed and the agent is still running."
fi

# The installation's lock, before anything of it changes: the updater the
# agent starts, or another installer, waits for this run.
acquire_user_lock
# Asked again under the lock: the updater may have installed a newer
# release meanwhile.
if ! refuse_older_release "$INSTALL_DIR/release_version"; then
    rm -f "$TARBALL_PATH"
    exit_with_error "Refusing to replace the installed agent with an older release. Nothing was changed and the agent is still running."
fi

# The installation's own control scripts are rewritten first (under the
# lock: never while an updater run uses them), so this update stops the
# agent with the current stop.sh, and an installation made before they
# found the agent by its path gets them. start.sh is rewritten once the new
# release is in place (write_start_script: it runs current), keeping the
# config directory the installation's start.sh exports.
# A plain call: under set -e a failed write ends the update before the stop.
write_control_scripts

# The updater the tarball carries (from 1.25 on) installs it: unpacked into
# releases/, checked as this user, current pointed at it, the agent stopped
# and the new one started (and rolled back should it not run). Without one
# (an older release, a custom build) the tree is installed here, as before.
UPDATER_RC=0
install_user_updater_files "$TARBALL_PATH" "$AUTO_UPDATE" || UPDATER_RC=$?
if [ "$UPDATER_RC" -eq 1 ]; then
    exit_with_error "Could not install the updater: nothing else was changed and the agent is still running."
fi
if [ "$UPDATER_RC" -eq 0 ]; then
    write_start_script || {
        restore_user_updater_files
        exit_with_error "Could not rewrite $INSTALL_DIR/start.sh: nothing else was changed and the agent is still running."
    }
    UPDATER_SERVICE=service
    if [ "${FIVENINES_TEST_MODE:-}" = "1" ]; then
        print_warning "Skipping agent stop and start (test mode)"
        UPDATER_SERVICE=no-service
    fi
    UPDATER_CURRENT=$(readlink "$INSTALL_DIR/current" 2> /dev/null) || UPDATER_CURRENT=""
    if ! run_user_updater "$TARBALL_PATH" "$UPDATER_SERVICE"; then
        UPDATER_LEFT_WORK=0
        if updater_left_work "$UPDATER_CURRENT"; then
            UPDATER_LEFT_WORK=1
        else
            restore_user_updater_files
        fi
        # The updater put the previous version back (or never moved it):
        # it runs, unless the failure left none running.
        if [ "${FIVENINES_TEST_MODE:-}" != "1" ] && [ -z "$(installation_agents "$INSTALL_DIR")" ]; then
            sh "$INSTALL_DIR/start.sh" > /dev/null 2>&1 < /dev/null || true
        fi
        if [ "$UPDATER_LEFT_WORK" = "1" ]; then
            exit_with_error "The update did not finish (see the updater's messages above): the updater resumes it when the agent next starts."
        fi
        exit_with_error "The update failed (see the updater's messages above): the previous version was kept."
    fi
    rm -f "$TARBALL_PATH" 2>/dev/null || true
    print_success "Updated agent binary"
else

# Installed here, as before: current must be a link this run can point at
# the new tree, checked before the agent stops.
if [ -e "$INSTALL_DIR/current" ] && [ ! -L "$INSTALL_DIR/current" ]; then
    exit_with_error "$INSTALL_DIR/current is not a link: remove it and re-run. Nothing was changed and the agent is still running."
fi
# What current runs now, for a new agent that does not start.
PREVIOUS_CURRENT=""
if [ -x "$INSTALL_DIR/current" ]; then
    PREVIOUS_CURRENT=$(readlink "$INSTALL_DIR/current") || PREVIOUS_CURRENT=""
fi

# start.sh, with the signals this window ignores put back (the agent never
# inherits them ignored), in a session of its own where setsid exists: a
# signal to this run's process group can no longer end it before it has
# started the agent.
start_installation() {
    if command -v setsid > /dev/null 2>&1; then
        si_setsid=setsid
    else
        si_setsid=""
    fi
    (
        trap - INT TERM HUP PIPE
        # shellcheck disable=SC2086 # setsid, or nothing
        exec $si_setsid sh "$INSTALL_DIR/start.sh"
    ) || return 1
}

# Once the agent is stopped, a failure starts start.sh again when no agent
# of the installation runs: nothing else would.
fallback_failed() {
    if [ "${FIVENINES_TEST_MODE:-}" != "1" ] && [ -f "$INSTALL_DIR/start.sh" ] \
        && [ -z "$(installation_agents "$INSTALL_DIR")" ]; then
        start_installation > /dev/null 2>&1 < /dev/null || true
    fi
    exit_with_error "$1"
}

# Is the agent just started up, as the check $1 sees it, within 10 seconds (a
# slow disk), and still up 10 seconds later?
stays_up() {
    su_waited=0
    until "$1" || [ "$su_waited" -ge 10 ]; do
        sleep 1
        su_waited=$((su_waited + 1))
    done
    "$1" && sleep 10 && "$1"
}

# Any agent of the installation: the previous one may be from before current.
any_agent_runs() {
    [ -n "$(installation_agents "$INSTALL_DIR")" ]
}

# The previous tree moved aside back in place, and the previous agent (what
# current names, when no tree was moved) started, when the new one
# cannot run (a tarball that does not unpack, holds no agent, or whose
# binary cannot be made executable or does not stay up).
put_back_previous() {
    if [ -d "$INSTALL_DIR/${BINARY_NAME}.old" ]; then
        rm -rf "${INSTALL_DIR:?}/$BINARY_NAME" 2>/dev/null || true
        # A partial tree rm could not remove (a directory it unpacked
        # without write permission) would take .old inside it: renamed
        # aside first, which needs only the install directory.
        pbp_aside=""
        if [ -e "$INSTALL_DIR/$BINARY_NAME" ] || [ -L "$INSTALL_DIR/$BINARY_NAME" ]; then
            pbp_aside="$INSTALL_DIR/${BINARY_NAME}.failed.$$"
            mv "$INSTALL_DIR/$BINARY_NAME" "$pbp_aside" 2>/dev/null || pbp_aside=failed
        fi
        if [ "$pbp_aside" = failed ] || ! mv "$INSTALL_DIR/${BINARY_NAME}.old" "$INSTALL_DIR/$BINARY_NAME"; then
            exit_with_error "$1, and the previous agent could not be put back: it is in $INSTALL_DIR/${BINARY_NAME}.old. Remove $INSTALL_DIR/$BINARY_NAME, rename it back and run $INSTALL_DIR/start.sh."
        fi
        if [ -n "$pbp_aside" ]; then
            print_warning "The partial tree that could not be removed is in $pbp_aside: remove it."
        fi
    fi
    if [ "${FIVENINES_TEST_MODE:-}" = "1" ]; then
        exit_with_error "$1"
    fi
    start_installation || true
    if stays_up any_agent_runs; then
        exit_with_error "$1: the previous agent was put back."
    fi
    exit_with_error "$1, and the previous agent does not run either: no agent runs. Its log is $INSTALL_DIR/agent.log; to start it, type:
  '$INSTALL_DIR/start.sh'"
}

# From the stop until start.sh ran again, INT/TERM/HUP/PIPE are ignored and
# set -e is off (each step's failure is handled): an interrupt, a hangup or
# a closed output pipe (a message that fails) would otherwise end the update
# with the agent stopped, and nothing restarts a user's agent. The system
# installers ignore them during their stop the same way.
trap '' INT TERM HUP PIPE
set +e

# Stop the agent if running (skip in test mode)
if [ "${FIVENINES_TEST_MODE:-}" != "1" ]; then
  echo "Stopping agent..."
  if stop_installation_agents; then
    print_success "Agent stopped"
  else
    # Stuck in the kernel: the new agent waits for its agent.lock
    # (LOCK_WAIT in agent_update.py) before it starts.
    print_warning "The agent did not exit after 60 seconds and a SIGKILL; the new one waits for it"
  fi
else
  print_warning "Skipping agent stop (test mode)"
fi

# Backup old version
if [ -d "$INSTALL_DIR/$BINARY_NAME" ]; then
    rm -rf "$INSTALL_DIR/${BINARY_NAME}.old" 2>/dev/null || true
    # A previous backup rm could not remove (a directory without write
    # permission) would take the tree inside it: renamed aside first.
    if [ -e "$INSTALL_DIR/${BINARY_NAME}.old" ] || [ -L "$INSTALL_DIR/${BINARY_NAME}.old" ]; then
        mv "$INSTALL_DIR/${BINARY_NAME}.old" "$INSTALL_DIR/${BINARY_NAME}.old.$$" \
            || fallback_failed "Could not remove $INSTALL_DIR/${BINARY_NAME}.old: remove it and run the update again."
        print_warning "A previous backup that could not be removed is in $INSTALL_DIR/${BINARY_NAME}.old.$$: remove it."
    fi
    mv "$INSTALL_DIR/$BINARY_NAME" "$INSTALL_DIR/${BINARY_NAME}.old" \
        || fallback_failed "Could not move the previous agent aside."
fi

# Extract new version. A tarball that does not unpack, or holds no agent,
# puts the previous version back and starts it again: the agent was stopped.
if ! tar -xzf "$TARBALL_PATH" -C "$INSTALL_DIR" || [ ! -f "$INSTALL_DIR/$BINARY_NAME/$BINARY_NAME" ]; then
    rm -f "$TARBALL_PATH" 2>/dev/null || true
    put_back_previous "Extraction failed"
fi
rm -f "$TARBALL_PATH" 2>/dev/null || true
chmod +x "$INSTALL_DIR/$BINARY_NAME/$BINARY_NAME" \
    || put_back_previous "Could not make $INSTALL_DIR/$BINARY_NAME/$BINARY_NAME executable"
# start.sh runs current: pointed at the tree just unpacked (also after a
# release the updater installed, which this one replaces).
point_current "$INSTALL_DIR/$BINARY_NAME/$BINARY_NAME" \
    || fallback_failed "Could not point $INSTALL_DIR/current at the new agent."
write_start_script || fallback_failed "Could not rewrite $INSTALL_DIR/start.sh."

# Start the agent (skip in test mode). When it does not run, the previous one
# goes back, with what current ran, and the update fails.
if [ "${FIVENINES_TEST_MODE:-}" != "1" ]; then
  echo "Starting agent..."
  start_installation
  if ! stays_up agent_started; then
    stop_installation_agents
    # current named another place (a release the updater installed): the
    # rejected tree goes first, since on a full disk the link needs the room
    # it frees.
    if [ -n "$PREVIOUS_CURRENT" ] && [ "$PREVIOUS_CURRENT" != "$INSTALL_DIR/$BINARY_NAME/$BINARY_NAME" ]; then
      rm -rf "${INSTALL_DIR:?}/$BINARY_NAME" 2>/dev/null || true
      point_current "$PREVIOUS_CURRENT" \
        || exit_with_error "The new agent did not start (its log: $INSTALL_DIR/agent.log), and $INSTALL_DIR/current could not be pointed back at the previous one: no agent runs. Make room on the disk, then type:
  ln -sfn '$PREVIOUS_CURRENT' '$INSTALL_DIR/current' && '$INSTALL_DIR/start.sh'"
    fi
    put_back_previous "The new agent did not start (its log: $INSTALL_DIR/agent.log)"
  fi
else
  print_warning "Skipping agent start (test mode)"
fi
record_release_version "$INSTALL_DIR/release_version" \
    || print_warning "Could not record the installed release in $INSTALL_DIR/release_version."
print_success "Updated agent binary"
if [ "${FIVENINES_TEST_MODE:-}" != "1" ]; then
  print_success "Agent is running"
fi

# Remove backup
rm -rf "$INSTALL_DIR/${BINARY_NAME}.old" 2>/dev/null || true
set -e
trap - INT TERM HUP PIPE
fi

# The agent the updater started (one installed here was looked at above). By
# the PID start.sh recorded, and the binary it runs: a pgrep of the
# installation's path also counted any user's process started under it.
if [ "${FIVENINES_TEST_MODE:-}" != "1" ] && [ "$UPDATER_RC" -eq 0 ]; then
  sleep 2
  if agent_started; then
      print_success "Agent is running"
  else
      print_warning "Agent may have failed to start. Check: $INSTALL_DIR/logs.sh"
  fi
fi

echo ""
printf '%b\n' "${GREEN}Update complete!${NC}"
echo ""

# Clean up script
rm -f "$0" 2>/dev/null || true
