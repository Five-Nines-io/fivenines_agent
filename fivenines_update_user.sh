#!/bin/sh

# Fivenines Agent User-Level Update Script
# Updates an existing user-level installation
#
# Usage: bash fivenines_update_user.sh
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
CONFIG_DIR="${FIVENINES_CONFIG_DIR:-$HOME/.config/fivenines_agent}"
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
        curl -sL --connect-timeout 10 "$url" -o "$output"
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
agent_pattern() {
    printf '^%s/fivenines-agent-' "$(printf '%s' "$1" | sed 's/[][\.*^$+?(){}|]/\\&/g')"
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
    control_find=$(cat << EOF
PIDS=\$(pgrep -f $control_pattern 2>/dev/null)
AGENT_PID=\$(cat $control_dir/agent.pid 2>/dev/null)
case "\$AGENT_PID" in
    ''|*[!0-9]*) ;;
    *)
        AGENT_EXE=\$(readlink -f "/proc/\$AGENT_PID/exe" 2>/dev/null)
        AGENT_HOME=\$(cd $control_dir 2>/dev/null && pwd -P)
        if [ -n "\$AGENT_EXE" ] && [ -n "\$AGENT_HOME" ]; then
            case "\$AGENT_EXE" in
                "\$AGENT_HOME"/fivenines-agent-*/fivenines-agent-*) PIDS="\$PIDS \$AGENT_PID" ;;
            esac
        fi
        ;;
esac
PIDS=\$(printf '%s\n' \$PIDS | sort -un | tr '\n' ' ')
PIDS=\${PIDS% }
EOF
)

    cat > "$INSTALL_DIR/stop.sh" << EOF
#!/bin/bash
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
#!/bin/bash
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
#!/bin/bash
# View Fivenines agent logs
tail -f $control_log
EOF
    chmod +x "$INSTALL_DIR/logs.sh"
    print_success "Created logs.sh"

    cat > "$INSTALL_DIR/refresh.sh" << EOF
#!/bin/bash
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

# The installation's own control scripts are rewritten first, so this update
# stops the agent with the current stop.sh, and an installation made before
# they found the agent by its path gets them (start.sh is left as it is).
# A plain call: under set -e a failed write ends the update before the stop.
write_control_scripts

# Download new version
echo "Downloading latest version..."
TARBALL_NAME="${BINARY_NAME}.tar.gz"

# See make_work_dir: /tmp is world-writable, so the download lands somewhere
# only this process can reach. The CI harness still pre-places a tarball at
# the old path, which is copied in rather than used in place.
PREPLACED_TARBALL="/tmp/${TARBALL_NAME}"
WORK_DIR=$(make_work_dir) || exit_with_error "Failed to create a private temporary directory"
trap 'rm -rf "$WORK_DIR"' EXIT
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

# Stop the agent if running (skip in test mode)
if [ "${FIVENINES_TEST_MODE:-}" != "1" ]; then
  echo "Stopping agent..."
  stopped_pid=$(cat "$INSTALL_DIR/agent.pid" 2> /dev/null) || stopped_pid=""
  "$INSTALL_DIR/stop.sh" 2>/dev/null || true
  # Wait (bounded) until the stopped agent has exited: an agent holds
  # agent.lock in its config directory for its whole life, so the one started
  # below would exit at once while the old one is still shutting down (its
  # uploaders get up to 15s). By its path, and by the PID start.sh recorded
  # when it still runs one of this installation's binaries.
  install_home=$(cd "$INSTALL_DIR" 2> /dev/null && pwd -P) || install_home=""
  # True when $1 (a resolved /proc/PID/exe) is an agent binary of this
  # installation: <install_home>/fivenines-agent-*/fivenines-agent-*, one
  # directory deep (a case pattern's * also matches a slash, which took an
  # installation nested inside this one for this one's).
  is_own_agent_exe() {
    [ -n "$install_home" ] || return 1
    own_rel=${1#"$install_home"/}
    [ "$own_rel" != "$1" ] || return 1
    case "$own_rel" in
      */*/*) return 1 ;;
      fivenines-agent-*/fivenines-agent-*) return 0 ;;
    esac
    return 1
  }
  stop_waited=0
  while :; do
    still_running=$(pgrep -u "$(id -u)" -f "$(agent_pattern "$INSTALL_DIR")" 2> /dev/null) || still_running=""
    case "$stopped_pid" in
      "" | *[!0-9]*) ;;
      *)
        if is_own_agent_exe "$(readlink -f "/proc/$stopped_pid/exe" 2> /dev/null)"; then
          still_running="$still_running $stopped_pid"
        fi
        ;;
    esac
    if [ -z "$still_running" ] || [ "$stop_waited" -ge 60 ]; then
      break
    fi
    sleep 1
    stop_waited=$((stop_waited + 1))
  done
  if [ -n "$still_running" ]; then
    # Told to stop 60 seconds ago and still there: killed, as systemd does
    # after its stop timeout. Going on beside it would run two agents (one
    # older than agent.lock does not wait for it), and stopping here would
    # leave none once it exits. Only a process running one of this
    # installation's binaries is killed (/proc/PID/exe, readable for the
    # user's own processes alone), never one matched by its command line.
    for pid in $still_running; do
      if is_own_agent_exe "$(readlink -f "/proc/$pid/exe" 2> /dev/null)"; then
        kill -KILL "$pid" 2> /dev/null || true
      fi
    done
    kill_waited=0
    while [ "$kill_waited" -lt 10 ]; do
      left=""
      for pid in $still_running; do
        if kill -0 "$pid" 2> /dev/null; then
          left="$left $pid"
        fi
      done
      [ -z "$left" ] && break
      sleep 1
      kill_waited=$((kill_waited + 1))
    done
    if [ -n "$left" ]; then
      # Stuck in the kernel: the new agent waits for its agent.lock
      # (LOCK_WAIT in agent_update.py) before it starts.
      print_warning "The agent (PID:$left) did not exit after 60 seconds and a SIGKILL; the new one waits for it"
    else
      print_warning "The agent did not exit within 60 seconds and was killed"
    fi
  else
    print_success "Agent stopped"
  fi
else
  print_warning "Skipping agent stop (test mode)"
fi

# Backup old version
if [ -d "$INSTALL_DIR/$BINARY_NAME" ]; then
    rm -rf "$INSTALL_DIR/${BINARY_NAME}.old" 2>/dev/null || true
    mv "$INSTALL_DIR/$BINARY_NAME" "$INSTALL_DIR/${BINARY_NAME}.old"
fi

# Extract new version. A tarball that does not unpack, or holds no agent,
# puts the previous version back and starts it again: the agent was stopped.
if ! tar -xzf "$TARBALL_PATH" -C "$INSTALL_DIR" || [ ! -f "$INSTALL_DIR/$BINARY_NAME/$BINARY_NAME" ]; then
    rm -f "$TARBALL_PATH" 2>/dev/null || true
    if [ -d "$INSTALL_DIR/${BINARY_NAME}.old" ]; then
        rm -rf "${INSTALL_DIR:?}/$BINARY_NAME" 2>/dev/null || true
        mv "$INSTALL_DIR/${BINARY_NAME}.old" "$INSTALL_DIR/$BINARY_NAME" || true
        if [ "${FIVENINES_TEST_MODE:-}" != "1" ] && [ -f "$INSTALL_DIR/start.sh" ]; then
            "$INSTALL_DIR/start.sh" || true
        fi
        exit_with_error "Extraction failed: the previous agent was put back."
    fi
    exit_with_error "Extraction failed"
fi
rm -f "$TARBALL_PATH" 2>/dev/null || true
chmod +x "$INSTALL_DIR/$BINARY_NAME/$BINARY_NAME"
record_release_version "$INSTALL_DIR/release_version" \
    || print_warning "Could not record the installed release in $INSTALL_DIR/release_version."
print_success "Updated agent binary"

# Remove backup
rm -rf "$INSTALL_DIR/${BINARY_NAME}.old" 2>/dev/null || true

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
        && [ "$started_exe" = "$(readlink -f "$INSTALL_DIR/$BINARY_NAME/$BINARY_NAME" 2> /dev/null)" ]
}

# Start the agent (skip in test mode)
if [ "${FIVENINES_TEST_MODE:-}" != "1" ]; then
  echo "Starting agent..."
  if [ -f "$INSTALL_DIR/start.sh" ]; then
      "$INSTALL_DIR/start.sh"
  else
      export CONFIG_DIR="$CONFIG_DIR"
      nohup "$INSTALL_DIR/$BINARY_NAME/$BINARY_NAME" >> "$INSTALL_DIR/agent.log" 2>&1 &
      echo $! > "$INSTALL_DIR/agent.pid"
      echo "Agent started (PID: $!)"
  fi

  sleep 2

  # By the PID start.sh recorded, and the binary it runs: a pgrep of the
  # installation's path also counted any user's process started under it.
  if agent_started; then
      print_success "Agent is running"
  else
      print_warning "Agent may have failed to start. Check: $INSTALL_DIR/logs.sh"
  fi
else
  print_warning "Skipping agent start (test mode)"
fi

echo ""
printf '%b\n' "${GREEN}Update complete!${NC}"
echo ""

# Clean up script
rm -f "$0" 2>/dev/null || true
