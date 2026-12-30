#!/bin/sh
# This script is used to update the fivenines agent
#
# Usage: sudo bash fivenines_update.sh [--with-sudoers] [--no-auto-update]
#
#   --with-sudoers  Also write /etc/sudoers.d/fivenines: the README's sudoers rules
#                   for the monitoring tools installed here (smartctl, mdadm,
#                   fail2ban-client, wg), each checked with visudo first.
#   --no-auto-update  Turn automatic agent updates off (the updater stays
#                   installed: it still installs what this script hands it).
#                   Without it, an existing setting is kept.
#
# From 1.25 on, the release is installed by the updater it carries
# (fivenines_updater.sh): this script verifies the tarball, installs the
# updater and hands it the tarball, and the updater switches to the new
# version, checks its health and rolls back to the previous one on failure.
#
# Environment variables:
#   FIVENINES_AGENT_URL    - Custom download URL for the agent tarball (e.g., pre-release
#                            builds). Unverified unless FIVENINES_AGENT_SHA256 is also set.
#   FIVENINES_AGENT_SHA256 - Expected SHA-256 of the tarball. Overrides the published
#                            SHA256SUMS; the only way to verify a custom URL.
#   FIVENINES_SKIP_VERIFY  - Set to 1 to install WITHOUT verifying the tarball. Unsupported.
#   FIVENINES_ALLOW_UNSIGNED - Set to 1 to install on a host with no openssl, with
#                            checksum-only verification. Without it, a missing openssl
#                            aborts the install (the signature cannot be checked).
#   FIVENINES_REQUIRE_SIGNATURE - Set to 1 to abort even when this installer embeds no
#                            public key at all (the key-rotation escape hatch). A
#                            signature that cannot be checked is already fatal.
#
# Example with custom build:
#   FIVENINES_AGENT_URL="https://github.com/Five-Nines-io/fivenines_agent/releases/download/feature-branch-abc1234/fivenines-agent-linux-amd64.tar.gz" bash fivenines_update.sh

# Mirror URLs (R2 is IPv6-compatible, GitHub is fallback). Both serve
# published release assets, which the signed SHA256SUMS covers. The raw
# main-branch URL that used to serve the service unit, the OpenRC script and
# the UNRAID boot script is deliberately gone: nothing signs a moving branch,
# so those files could never be verified while they came from there (#154).
R2_BASE_URL="https://releases.fivenines.io/latest"
GITHUB_RELEASES_URL="https://github.com/Five-Nines-io/fivenines_agent/releases/latest/download"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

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

download_with_fallback() {
  filename="$1"
  output="$2"
  r2_url="${R2_BASE_URL}/${filename}"
  github_url="$3"

  print_warning "Downloading ${filename}..."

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
  # Use -T (BusyBox-compatible) instead of --connect-timeout (GNU wget only)
  if wget -T 5 -q "$r2_url" -O "$output" 2>/dev/null; then
    DOWNLOAD_SOURCE="r2"
    print_success "Downloaded from releases.fivenines.io"
    return 0
  fi

  # Fallback to GitHub
  print_warning "R2 mirror unavailable, trying GitHub..."
  if wget -T 5 -q "$github_url" -O "$output" 2>/dev/null; then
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

  wget -T 10 -q "$url" -O "$output" 2>/dev/null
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

# Download one of the release's startup definitions - the systemd unit, the
# OpenRC init script, the UNRAID boot script - and put it in place ONLY if it
# verifies against the signed manifest.
#
# Until 1.18.1 these three were fetched straight from the mirror (and, on the
# GitHub fallback, from the main branch, which no manifest covers at all) and
# written directly to their final path. A compromised mirror therefore could
# not touch the agent binary, which was verified, but could still hand every
# installing host an ExecStart of its choosing - running as root, at every
# boot, until someone noticed. The startup definition is the more valuable of
# the two targets, not the lesser one (issue #154).
#
# Staged in the private work dir; whatever is already on disk is replaced only
# after the downloaded file verifies, so a failed check leaves a working
# install exactly as it was.
install_verified_release_file() {
    asset_name="$1"
    dest="$2"
    mode="$3"

    staged="${WORK_DIR}/${asset_name}"
    rm -f "$staged"

    download_with_fallback "$asset_name" "$staged" "${GITHUB_RELEASES_URL}/${asset_name}" || return 1

    if [ "${FIVENINES_SKIP_VERIFY:-}" = "1" ]; then
        print_warning "FIVENINES_SKIP_VERIFY=1 - installing an UNVERIFIED ${asset_name}."
    elif [ -z "${DOWNLOAD_SOURCE:-}" ]; then
        # Defensive: download_with_fallback sets DOWNLOAD_SOURCE on every path
        # that returns 0, so this is unreachable today. It stays because the
        # alternative to refusing is installing a root-run file nothing
        # checked, and that must never be the default when the seam changes.
        print_error "${asset_name} came from no known mirror, so nothing can verify it."
        rm -f "$staged"
        return 1
    elif ! verify_from_manifest "$staged" "$asset_name"; then
        rm -f "$staged"
        return 1
    fi

    # The destination directory is never created here: every supported target
    # (/etc/systemd/system, /etc/init.d, the UNRAID flash config dir) already
    # exists by the time this runs, and creating one would mean guessing that
    # an init system is present on a host where it is not.
    dest_dir=$(dirname "$dest")
    if [ ! -d "$dest_dir" ]; then
        print_error "${dest_dir} does not exist: not installing ${asset_name}."
        rm -f "$staged"
        return 1
    fi

    # Reached once the file verified, or once FIVENINES_SKIP_VERIFY=1 waived
    # the check.
    #
    # Land it through a sibling temp file INSIDE the destination directory,
    # not with a straight mv from the work dir. The work dir is under /tmp,
    # which on most systemd distros is a tmpfs while /etc is on the root
    # filesystem, so that mv is cross-device: open(dest, O_TRUNC) + copy +
    # unlink. A crash, OOM kill or power cut mid-copy leaves a TRUNCATED unit
    # or init script that the following daemon-reload would load. Copying to
    # ${dest}.fivenines-new first and renaming within the same filesystem
    # makes the replace atomic, and lets the mode and the SELinux label be
    # set before anything is visible at the real path.
    staging_dest="${dest}.fivenines-new"
    rm -f "$staging_dest"
    if ! cp "$staged" "$staging_dest"; then
        rm -f "$staged" "$staging_dest"
        return 1
    fi
    rm -f "$staged"

    # Best-effort, and deliberately not the function's exit status: UNRAID's
    # /boot is vfat, which has no POSIX modes at all (the mount options decide
    # them), so a failed chmod there must not turn a verified, correctly
    # installed boot script into a failed install.
    if ! chmod "$mode" "$staging_dest" 2>/dev/null; then
        print_warning "Could not set mode ${mode} on ${dest} (filesystem may not support it)."
    fi

    # Restore the SELinux label BEFORE the rename, so the file is never
    # visible at its real path with the wrong type. This is load-bearing, not
    # decoration: the previous code let wget CREATE the file inside its
    # destination directory, so it inherited the right type. A file copied out
    # of a /tmp work dir keeps the tmp label, and systemd running as init_t
    # cannot read a user_tmp_t unit -- the agent would fail to start on every
    # SELinux-enforcing RHEL-family host.
    if command -v restorecon > /dev/null 2>&1; then
        restorecon -v "$staging_dest" > /dev/null 2>&1 || true
    fi

    if ! mv "$staging_dest" "$dest"; then
        rm -f "$staging_dest"
        return 1
    fi
    return 0
}

# Root acts by name inside the agent's install directory: it removes the
# previous tree, unpacks the new one, makes the launcher link and sets modes.
# A name root acts on in a directory another account can write is that
# account's choice: a link there is followed (ln -sf writes inside the
# directory a link names), and a hard link to a file of root's would be handed
# over by a recursive chown. So the install directory is root's alone,
# 0755, before any of it, and stays so: the agent only reads and runs what is
# in it. Earlier releases gave it to the fivenines account, whose home
# directory it is: an existing one is taken back here, and what that account
# left in it stays, untouched. A link at the path itself (an install
# directory moved to another volume, #399) is taken only when
# linked_dir_target accepts it: the directory it names is then taken back,
# and the link itself (an earlier release's chown -R could leave it the
# account's: chown -R changes a link given on its command line, not what it
# names) made root's. Refuses any other link, and anything but a directory.
claim_install_dir() {
    cid_dir="$1"
    if [ -L "$cid_dir" ]; then
        if ! cid_target=$(linked_dir_target "$cid_dir"); then
            print_error "${cid_dir} is a symbolic link that root cannot follow safely: the link, the"
            print_error "directories above it, and those above the directory it names must be root's"
            print_error "alone (and find installed). Fix their owners and modes, or replace the link"
            print_error "with a bind mount, then re-run (see the README)."
            return 1
        fi
        if ! chown -h 0:0 "$cid_dir" || ! chown 0:0 "$cid_target" || ! chmod 755 "$cid_target" \
            || ! root_only_chain "$cid_dir"; then
            print_error "Could not make ${cid_target}, which ${cid_dir} links to, root's alone."
            return 1
        fi
        return 0
    fi
    if [ -e "$cid_dir" ] && [ ! -d "$cid_dir" ]; then
        print_error "${cid_dir} is not a directory."
        return 1
    fi
    if ! mkdir -p "$cid_dir" || ! chown 0:0 "$cid_dir" || ! chmod 755 "$cid_dir"; then
        print_error "Could not make ${cid_dir} root's alone."
        return 1
    fi
    return 0
}

# The directory the link $1 names, printed when root may act through the
# link: no other account can make the link name another directory, nor
# replace that directory. So the directories above the link are root's alone
# (root_only_chain, which follows and checks every link on the way), the
# target is a directory and not itself a link, and the directories above it
# are root's alone too. The link's own owner is not asked (no account can
# change where a link points: it can only be replaced, by whoever may write
# its directory), nor the target's: claim_install_dir takes it back. Returns
# non-zero, printing nothing, otherwise (also without find, which
# root_only_chain needs). A relative target is read from the link's
# directory; trailing slashes are dropped, and a target that is / is refused.
linked_dir_target() {
    ldt_link="$1"
    ldt_target=$(readlink "$ldt_link") || return 1
    while :; do
        case "$ldt_target" in
            */) ldt_target="${ldt_target%/}" ;;
            *) break ;;
        esac
    done
    case "$ldt_target" in
        "") return 1 ;;
        /*) ;;
        *) ldt_target="$(dirname "$ldt_link")/${ldt_target}" ;;
    esac
    if [ -L "$ldt_target" ] || [ ! -d "$ldt_target" ]; then
        return 1
    fi
    # The path as written first, each link on it followed and checked: one
    # another account can re-point would choose, later, where the install
    # directory leads, whatever the resolved path below is.
    root_only_chain "$(dirname -- "$ldt_target")" || return 1
    # The directory as the kernel resolves it ("." and ".." gone): never /,
    # the directory holding the link or one of its ancestors, nor a
    # directory others can write or a sticky one (/tmp), which the claim
    # would make root's 0755.
    ldt_target=$(cd -P -- "$ldt_target" 2>/dev/null && pwd -P) || return 1
    ldt_parent=$(cd -P -- "$(dirname -- "$ldt_link")" 2>/dev/null && pwd -P) || return 1
    case "$ldt_target" in
        / | "") return 1 ;;
    esac
    case "${ldt_parent%/}/" in
        "${ldt_target}/"*) return 1 ;;
    esac
    if [ -n "$(find "$ldt_target" -prune \( -perm -002 -o -perm -1000 \) -print 2>/dev/null)" ] \
        || ! find "$ldt_target" -prune > /dev/null 2>&1; then
        return 1
    fi
    root_only_chain "$ldt_parent" || return 1
    root_only_chain "$(dirname -- "$ldt_target")" || return 1
    printf '%s\n' "$ldt_target"
}

# Unpack a verified agent tarball into the install directory claim_install_dir
# made root's, then swap it for the previous tree. The tarball is unpacked
# into a new directory of root's alone (mktemp -d, 0700) inside the install
# directory, with -o (no-same-owner, in GNU and BusyBox tar alike): run as
# root, tar otherwise gives each file the archive's owner, a uid that may be
# an account of this host, and that account could open a file of the new
# tree before the chown below took it back. The tree is made root's and
# 0755 there, unreachable by anyone else, and only then renamed into place.
# The previous tree and whatever stands at the launcher's name (a file, a
# link, a directory: earlier releases installed a single binary there) are
# moved aside first, into a holder of root's (AGENT_TREE_OLD, what it holds
# in AGENT_TREE_MOVED), which the caller empties with
# remove_previous_agent_tree once the agent runs again: remove_as_owner can
# wait on a stalled file system, and the caller runs this one with signals
# ignored. The launcher is then a new link to the new executable. Returns 1
# when the tarball does not unpack, 2 when it holds no executable at the
# expected path, 3 when the new tree cannot be made root's,
# moved into place or given its launcher link -- each of these with the
# previous tree and launcher back where they were -- and 4 when one of these
# fails and the previous ones cannot be put back either (the agent cannot
# start until a re-run). What remove_as_owner could not remove
# is left in a hidden .fivenines-old.* directory, said.
install_agent_tree() {
    iat_tarball="$1"
    iat_dir="$2"
    iat_name="$3"
    iat_stage=$(mktemp -d "${iat_dir:?}/.fivenines-new.XXXXXX") || return 3
    if ! tar -xzof "$iat_tarball" -C "$iat_stage"; then
        rm -rf -- "$iat_stage"
        return 1
    fi
    if [ -L "${iat_stage}/${iat_name}" ] || [ -L "${iat_stage}/${iat_name}/${iat_name}" ] \
        || [ ! -f "${iat_stage}/${iat_name}/${iat_name}" ]; then
        rm -rf -- "$iat_stage"
        return 2
    fi
    if ! chown -R 0:0 "${iat_stage}/${iat_name}" || ! chmod -R 755 "${iat_stage}/${iat_name}"; then
        rm -rf -- "$iat_stage"
        return 3
    fi
    iat_old=$(mktemp -d "${iat_dir}/.fivenines-old.XXXXXX") || { rm -rf -- "$iat_stage"; return 3; }
    # 0711: the account owning a previous tree may reach it there, by its
    # name, to delete it (remove_as_owner), but cannot list or change the
    # holder.
    chmod 711 "$iat_old" || { rm -rf -- "$iat_stage"; rmdir -- "$iat_old"; return 3; }
    iat_moved=""
    for iat_entry in tree launcher; do
        if [ "$iat_entry" = "tree" ]; then
            iat_path="${iat_dir}/${iat_name}"
        else
            iat_path="${iat_dir}/fivenines_agent"
        fi
        if [ -e "$iat_path" ] || [ -L "$iat_path" ]; then
            if ! mv -- "$iat_path" "${iat_old}/${iat_entry}"; then
                iat_rc=3
                for iat_back in $iat_moved; do
                    if [ "$iat_back" = "tree" ]; then
                        mv -- "${iat_old}/tree" "${iat_dir}/${iat_name}" || iat_rc=4
                    fi
                done
                rm -rf -- "$iat_stage"
                rmdir -- "$iat_old" 2>/dev/null
                return "$iat_rc"
            fi
            iat_moved="$iat_moved $iat_entry"
        fi
    done
    if ! mv -- "${iat_stage}/${iat_name}" "${iat_dir}/${iat_name}"; then
        iat_rc=3
        for iat_back in $iat_moved; do
            if [ "$iat_back" = "tree" ]; then
                mv -- "${iat_old}/tree" "${iat_dir}/${iat_name}" || iat_rc=4
            else
                mv -- "${iat_old}/launcher" "${iat_dir}/fivenines_agent" || iat_rc=4
            fi
        done
        rm -rf -- "$iat_stage"
        rmdir -- "$iat_old" 2>/dev/null
        return "$iat_rc"
    fi
    if ! ln -s "${iat_dir}/${iat_name}/${iat_name}" "${iat_dir}/fivenines_agent"; then
        # The new tree goes back to the stage, the previous entries back in
        # place: the caller then starts the previous agent again.
        if ! mv -- "${iat_dir}/${iat_name}" "${iat_stage}/${iat_name}"; then
            return 4
        fi
        iat_rc=3
        for iat_back in $iat_moved; do
            if [ "$iat_back" = "tree" ]; then
                mv -- "${iat_old}/tree" "${iat_dir}/${iat_name}" || iat_rc=4
            else
                mv -- "${iat_old}/launcher" "${iat_dir}/fivenines_agent" || iat_rc=4
            fi
        done
        rm -rf -- "$iat_stage"
        rmdir -- "$iat_old" 2>/dev/null
        return "$iat_rc"
    fi
    rmdir -- "$iat_stage"
    AGENT_TREE_OLD="$iat_old"
    AGENT_TREE_MOVED="$iat_moved"
    return 0
}

# Remove what install_agent_tree moved aside (AGENT_TREE_OLD), by
# remove_as_owner, once the agent runs again. Nothing to do when it moved
# nothing aside or this already ran.
remove_previous_agent_tree() {
    if [ -z "${AGENT_TREE_OLD:-}" ]; then
        return 0
    fi
    for rpt_back in ${AGENT_TREE_MOVED:-}; do
        remove_as_owner "${AGENT_TREE_OLD}/${rpt_back}" \
            || print_warning "Could not remove all of the previous agent: what is left is in ${AGENT_TREE_OLD}."
    done
    rmdir -- "$AGENT_TREE_OLD" 2>/dev/null
    AGENT_TREE_OLD=""
    AGENT_TREE_MOVED=""
    return 0
}

# Remove $1 -- a file, a link or a directory tree, in a directory of root's
# alone -- without root ever walking a directory another account can change.
# rm -r walks a tree by name, and BusyBox's (Alpine) looks at each name before
# it opens it: in a directory the agent account owns (every release up to
# 1.24.6 gave it the whole install directory, and /etc/fivenines_agent is
# its), that account can swap a subdirectory for a link in between, and root
# then deletes what the link names. So a directory another account owns is
# emptied AS that account (it deletes only what it could delete anyway), and
# root then removes it if it is empty; root deletes a directory itself only
# when it is root's, writable by no one else (made so first), its entries
# removed the same way, one by one (or at once when find shows every entry
# below is root's and writable by no one else). Run as root. Returns non-zero,
# leaving what could not be removed, when $1 is still there: an owner with
# no name (no account to run as), no setsid, or entries its owner could not
# delete.
remove_as_owner() {
    rao_path="$1"
    if [ -L "$rao_path" ] || { [ -e "$rao_path" ] && [ ! -d "$rao_path" ]; }; then
        rm -f -- "$rao_path"
        return
    fi
    if [ ! -d "$rao_path" ]; then
        return 0
    fi
    rao_owner=$(stat -c '%U' -- "$rao_path" 2>/dev/null || true)
    case "$rao_owner" in
        root)
            chmod go-w -- "$rao_path" || return 1
            if command -v find > /dev/null 2>&1 \
                && rao_other=$(find "$rao_path" \( ! -user 0 -o -perm -0002 -o -perm -0020 \) -print 2>/dev/null) \
                && [ -z "$rao_other" ]; then
                rm -rf -- "$rao_path"
                return
            fi
            rao_rc=0
            for rao_entry in "$rao_path"/* "$rao_path"/.[!.]* "$rao_path"/..?*; do
                if [ -e "$rao_entry" ] || [ -L "$rao_entry" ]; then
                    (remove_as_owner "$rao_entry") || rao_rc=1
                fi
            done
            rmdir -- "$rao_path" 2>/dev/null || rao_rc=1
            return "$rao_rc"
            ;;
        "" | UNKNOWN)
            return 1
            ;;
    esac
    # Without a terminal of root's: a process of that account could otherwise
    # push keystrokes into it (TIOCSTI) or read it. setsid does not fork here
    # (a command of a non-interactive shell is no process group leader), so
    # this waits for rm. No variable of root's environment but PATH reaches
    # that process. util-linux's setpriv, else coreutils' chroot --userspec,
    # drop to the account without a PAM session; su only where neither is
    # there (BusyBox, whose su has no PAM): on a systemd host su's session
    # (pam_systemd) can start user@<uid>.service for the account, which then
    # outlives this call and makes the uninstaller's userdel refuse the
    # account as in use (#401). The account's own groups only: it deletes no
    # more than it owns.
    command -v setsid > /dev/null 2>&1 || return 1
    rao_uid=$(stat -c '%u' -- "$rao_path" 2>/dev/null || true)
    rao_gid=$(id -g "$rao_owner" 2>/dev/null || true)
    case "${rao_uid}:${rao_gid}" in
        *[!0-9:]* | :* | *:) rao_uid="" ;;
    esac
    # shellcheck disable=SC2016
    if [ -n "$rao_uid" ] && setpriv --help 2>&1 | grep -q -- --reuid; then
        env -i PATH="$PATH" setsid setpriv --reuid="$rao_uid" --regid="$rao_gid" --clear-groups \
            -- /bin/sh -c 'rm -rf -- "$1"' sh "$rao_path" < /dev/null > /dev/null 2>&1
    elif [ -n "$rao_uid" ] && chroot --help 2>&1 | grep -q -- --userspec; then
        env -i PATH="$PATH" setsid chroot --userspec="${rao_uid}:${rao_gid}" --groups="$rao_gid" \
            / /bin/sh -c 'rm -rf -- "$1"' sh "$rao_path" < /dev/null > /dev/null 2>&1
    else
        env -i PATH="$PATH" setsid su -s /bin/sh -c 'rm -rf -- "$1"' "$rao_owner" sh "$rao_path" \
            < /dev/null > /dev/null 2>&1
    fi
    rmdir -- "$rao_path" 2>/dev/null
    [ ! -e "$rao_path" ] && [ ! -L "$rao_path" ]
}

# --with-sudoers (fivenines_setup.sh, fivenines_update.sh): the README's "Full
# Monitoring" sudoers rules, written for the monitoring tools this host has.
#
# Owned by root and writable by nobody else? find prints the path only when
# every test holds. A symlink's own mode is always 0777: root_only_chain
# follows links instead of asking this about them.
root_only_path() {
    [ -n "$(find "$1" -prune -user 0 ! -perm -020 ! -perm -002 2>/dev/null)" ]
}

# Can only root change what PATH resolves to? Every component from PATH up to
# /, and through each symbolic link met on the way (a root-owned link, then
# its target, the same way), is root's and writable by no one else. A link
# anywhere in the chain -- /usr/bin/wg -> /etc/alternatives/wg -> ... -- is
# itself replaceable by whoever can write to the directory holding it, so
# resolving the path first (readlink -f) would skip exactly those directories.
# Each link is followed in a subshell (sh has no local variables), at most 40
# deep, the kernel's own limit. The walk up ends at / or //, which POSIX lets
# dirname return for a path that starts with two slashes, and after 4096
# steps whatever happens.
root_only_chain() {
    if [ "${2:-0}" -gt 40 ]; then
        return 1
    fi
    chain_path="$1"
    chain_steps=0
    while :; do
        chain_steps=$((chain_steps + 1))
        if [ "$chain_steps" -gt 4096 ]; then
            return 1
        fi
        if [ -L "$chain_path" ]; then
            if [ -z "$(find "$chain_path" -prune -user 0 2>/dev/null)" ]; then
                return 1
            fi
            chain_target=$(readlink "$chain_path") || return 1
            case "$chain_target" in
                /*) ;;
                *)
                    chain_dir=$(dirname "$chain_path")
                    chain_target="${chain_dir%/}/${chain_target}"
                    ;;
            esac
            ( root_only_chain "$chain_target" $((${2:-0} + 1)) ) || return 1
        elif ! root_only_path "$chain_path"; then
            return 1
        fi
        case "$chain_path" in
            / | //) return 0 ;;
        esac
        chain_path=$(dirname "$chain_path")
    done
}

# Where sudo looks up the commands the agent runs by name: this host's
# secure_path, as its sudo reports it to root (sudo -V, in the C locale since
# the line is translated). RHEL-family sudoers set /sbin:/bin:/usr/sbin:/usr/bin,
# with no /usr/local, so a rule naming a copy there would never match what
# sudo runs. A sudo that reports none (no secure_path, or sudo-rs, whose -V
# prints only its version) searches the caller's PATH: the agent's, systemd's
# default for a service, the list below. Bounded like
# warn_unpinned_sudoers_rules: a sudoers backend that hangs must not hold the
# install.
sudo_secure_path() {
    secure_path=$( { if command -v timeout > /dev/null 2>&1; then
            LC_ALL=C timeout 10 sudo -V
        else
            LC_ALL=C sudo -V
        fi; } 2>/dev/null \
        | sed -n "s/^Value to override user's \$PATH with: //p" | head -n 1)
    if [ -z "$secure_path" ]; then
        secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    fi
    printf '%s' "$secure_path"
}

# Whether the sudo this host runs is sudo-rs (Ubuntu's default from 25.10),
# whose sudoers dialect differs from sudo's in what write_sudoers_rules
# writes: no requiretty and no NOLOG_OUTPUT tag (its visudo refuses both
# lines, and it has no I/O log for the tag to keep a dump out of), and no
# bracket class in a command's arguments ([0-9] is compared as written, so it
# never matches, from 0.2.13 to 0.2.15, and is refused from 0.2.16). sudo-rs
# prints "sudo-rs <version>" for -V, sudo "Sudo version <version>". sudo-rs
# reads no LDAP, so its -V cannot hang; sudo's is bounded like
# sudo_secure_path, and a sudo that does not answer is taken for sudo.
sudo_is_sudo_rs() {
    sudo_version=$( { if command -v timeout > /dev/null 2>&1; then
            LC_ALL=C timeout 10 sudo -V
        else
            LC_ALL=C sudo -V
        fi; } 2>/dev/null | sed -n '1p')
    case "$sudo_version" in
        "sudo-rs" | "sudo-rs "*) return 0 ;;
    esac
    return 1
}

# sudoers_tool_path TOOL [SECURE_PATH]: the path a rule for TOOL names, or
# nothing and a non-zero status when TOOL is not installed, or when anyone but
# root could change what that path runs (root_only_chain): a rule there would
# hand root to whoever can. Looked up in sudo's secure_path (SECURE_PATH, which
# write_sudoers_rules reads once for every tool: sudo -V parses the sudoers
# sources, LDAP included, while the agent may be stopped; else
# sudo_secure_path), in its order, rather than in the caller's PATH (su
# without - keeps a PATH with no sbin); an entry that is not an absolute
# directory ("." or empty) is skipped. Split in the shell itself, with no tool
# that a bare PATH could lack. Warnings go to stderr: the path is this
# function's output.
sudoers_tool_path() {
    tool_path=""
    tool_dirs="${2:-$(sudo_secure_path)}:"
    while [ -n "$tool_dirs" ]; do
        tool_dir=${tool_dirs%%:*}
        tool_dirs=${tool_dirs#*:}
        case "$tool_dir" in
            /*) ;;
            *) continue ;;
        esac
        tool_dir=${tool_dir%/}
        if [ -f "${tool_dir}/$1" ] && [ -x "${tool_dir}/$1" ]; then
            tool_path="${tool_dir}/$1"
            break
        fi
    done
    if [ -z "$tool_path" ]; then
        return 1
    fi
    # Without find nothing can be checked, so nothing is granted (minimal
    # container images, rockylinux:8's among them, ship no findutils).
    if ! command -v find > /dev/null 2>&1; then
        print_warning "No sudoers rule for ${tool_path}: find (findutils) is not installed, so who can change it cannot be checked." >&2
        return 1
    fi
    if ! root_only_chain "$tool_path"; then
        print_warning "No sudoers rule for ${tool_path}: a user other than root can change what it runs." >&2
        return 1
    fi
    printf '%s' "$tool_path"
}

# Writes /etc/sudoers.d/fivenines. Each rule is written only if this host's
# visudo accepts it ON ITS OWN, so a rule one sudo does not understand (an old
# sudo, sudo-rs) costs that rule, never a file that breaks sudo for everyone.
# A file at that path whose first line is not the marker was written by the
# operator and is never touched; fivenines_uninstall.sh removes only a file
# that starts with the marker. Returns non-zero when nothing was written: the
# caller says so and carries on, since the agent runs without these rules.
write_sudoers_rules() {
    sudoers_file="/etc/sudoers.d/fivenines"
    sudoers_marker="# Managed by the fivenines agent installer (--with-sudoers)"

    if ! command -v visudo > /dev/null 2>&1; then
        print_warning "--with-sudoers: sudo is not installed here (no visudo), so no rule was written."
        return 1
    fi
    if [ ! -d /etc/sudoers.d ]; then
        print_warning "--with-sudoers: /etc/sudoers.d does not exist, so no rule was written."
        return 1
    fi
    if [ -e "$sudoers_file" ] || [ -L "$sudoers_file" ]; then
        if ! head -n 1 "$sudoers_file" 2>/dev/null | grep -qxF "$sudoers_marker"; then
            print_warning "--with-sudoers: ${sudoers_file} was not written by this installer, so it was left as it is."
            return 1
        fi
    fi

    sudoers_staged="${WORK_DIR}/sudoers"
    sudoers_one="${WORK_DIR}/sudoers.rule"
    rm -f "$sudoers_staged" "$sudoers_one"
    if ! printf '%s\n%s\n' "$sudoers_marker" \
        "# The monitoring commands of the fivenines agent (README, Full Monitoring)." \
        > "$sudoers_staged"; then
        return 1
    fi
    # always_set_home: fail2ban-client is a Python script, and where sudo
    # keeps the caller's HOME (Ubuntu before 19.10, or env_keep += HOME),
    # Python runs the .pth files of the account's ~/.local as root, whatever
    # the rule's arguments; this gives every command it runs through sudo
    # root's HOME. !requiretty: early RHEL 7 shipped "Defaults requiretty",
    # and a long-lived host keeps it (/etc/sudoers is %config(noreplace)),
    # under which sudo refuses every command run with no terminal, the
    # agent's included. Written whether or not one is set here: it can come
    # from an included file or from LDAP, and does nothing where none is. A
    # user's Defaults apply after the global ones, whatever the file order.
    # !pam_session: sudo opens a PAM session per command, and pam_unix logs
    # its start and its end, so the agent's reads fill the journal three
    # lines at a time. The line sudo logs for each command stays.
    # Neither under sudo-rs: its visudo refuses a setting it does not have.
    sudoers_rs=0
    sudoers_defaults_lines="Defaults:fivenines always_set_home|Defaults:fivenines !requiretty|Defaults:fivenines !pam_session"
    if sudo_is_sudo_rs; then
        sudoers_rs=1
        sudoers_defaults_lines="Defaults:fivenines always_set_home"
        print_success "This host's sudo is sudo-rs: no requiretty default and no [0-9] pattern are written, and each array and NVMe controller listed now gets its own entry."
    fi
    sudoers_ifs=$IFS
    IFS='|'
    for sudoers_defaults in $sudoers_defaults_lines; do
        IFS=$sudoers_ifs
        rm -f "$sudoers_one"
        printf '%s\n' "$sudoers_defaults" > "$sudoers_one" && chmod 440 "$sudoers_one"
        # visudo refuses a setting its sudo does not have (sudo 1.8.6 has no
        # pam_session). One that only warned, naming it, counts as refused too:
        # sudo would print that warning at every command.
        sudoers_setting=${sudoers_defaults##* }
        if sudoers_said=$(visudo -cf "$sudoers_one" 2>&1 > /dev/null) \
            && ! printf '%s\n' "$sudoers_said" | grep -qF "${sudoers_setting#!}"; then
            printf '%s\n' "$sudoers_defaults" >> "$sudoers_staged"
            print_success "sudoers default: ${sudoers_defaults}"
        else
            print_warning "This host's visudo rejects '${sudoers_defaults}': not written."
        fi
    done
    IFS=$sudoers_ifs
    sudoers_rules=0
    sudoers_secure_path=$(sudo_secure_path)
    for sudoers_tool in smartctl nvme mdadm fail2ban-client wg; do
        sudoers_path=$(sudoers_tool_path "$sudoers_tool" "$sudoers_secure_path") || continue
        # Each tool that can run code or change the host given other
        # arguments is held to the argv the agent runs. sudo matches a
        # wildcard across argument boundaries, so a pattern that must not
        # reach a further argument has no '*'. Entries with a pattern ([0-9],
        # *) go on a line of their own ($sudoers_patterns), checked alone, so
        # a visudo that rejects a pattern rejects that line, never the exact
        # entries beside it. Under sudo-rs no [0-9] line is written at all: a
        # sudo-rs before 0.2.16 accepts it and never matches it, which would
        # read as a rule that works. Its trailing lone '*' (any further
        # arguments, from 0.2.13) is kept: fail2ban-client status *.
        sudoers_patterns=""
        case "$sudoers_tool" in
            mdadm)
                # raid_storage.py: --version, and --detail on /dev/<name> for
                # each md line of /proc/mdstat. "--detail *" would also match
                # "--detail /dev/md0 --stop /dev/md1" (misc mode takes an
                # action per device), and a bare rule allows --monitor
                # --program, which runs a command as root. An array the kernel
                # names otherwise (CREATE names=yes, md_d0, md1000) gets its
                # own exact entry: without one the agent's --detail would be
                # refused on every collection, and on Debian and Ubuntu sudo
                # mails root each refusal. One created later needs this run
                # again. Every array listed gets its exact entry, md0 too:
                # under sudo-rs (Ubuntu 25.10 on), which gets no [0-9] line,
                # only the arrays listed now can be read.
                sudoers_rule="fivenines ALL=(ALL) NOPASSWD: ${sudoers_path} --version"
                if [ "$sudoers_rs" -eq 0 ]; then
                    sudoers_patterns="fivenines ALL=(ALL) NOPASSWD: ${sudoers_path} --detail /dev/md[0-9], ${sudoers_path} --detail /dev/md[0-9][0-9], ${sudoers_path} --detail /dev/md[0-9][0-9][0-9]"
                fi
                # One array name per line, never a space (awk prints the first
                # field), so the words are the names.
                # shellcheck disable=SC2013
                for sudoers_md in $(awk '/^md/ { print $1 }' /proc/mdstat 2>/dev/null); do
                    case "$sudoers_md" in
                        # A dash and a dot need no escaping in a rule.
                        *[!A-Za-z0-9_.-]* | . | ..)
                            print_warning "No sudoers entry for /dev/${sudoers_md}: its name holds a character a rule cannot carry as is."
                            ;;
                        *) sudoers_rule="${sudoers_rule}, ${sudoers_path} --detail /dev/${sudoers_md}" ;;
                    esac
                done
                ;;
            nvme)
                # smart_storage.py: version (its probe), and smart-log as JSON
                # on each NVMe controller smartctl --scan lists, which it looks
                # for as /dev/nvme[0-9] and /dev/nvme[1-9][0-9]. A bare rule
                # allows format, sanitize and firmware commands, which erase or
                # reflash a drive. Every controller the kernel lists gets its
                # exact entry too: under sudo-rs, which gets no [0-9] line, one
                # added later needs this run again.
                sudoers_rule="fivenines ALL=(ALL) NOPASSWD: ${sudoers_path} version"
                if [ "$sudoers_rs" -eq 0 ]; then
                    sudoers_patterns="fivenines ALL=(ALL) NOPASSWD: ${sudoers_path} smart-log /dev/nvme[0-9] -o json, ${sudoers_path} smart-log /dev/nvme[1-9][0-9] -o json"
                fi
                for sudoers_nvme in /sys/class/nvme/nvme*; do
                    sudoers_nvme=${sudoers_nvme##*/}
                    case "$sudoers_nvme" in
                        nvme[0-9] | nvme[1-9][0-9])
                            sudoers_rule="${sudoers_rule}, ${sudoers_path} smart-log /dev/${sudoers_nvme} -o json"
                            ;;
                    esac
                done
                ;;
            fail2ban-client)
                # fail2ban.py: version, status, status JAIL. A bare rule allows
                # "set JAIL action ... actionban CMD", which runs CMD as root;
                # anything after status only reaches the read-only status.
                sudoers_rule="fivenines ALL=(ALL) NOPASSWD: ${sudoers_path} version, ${sudoers_path} status"
                sudoers_patterns="fivenines ALL=(ALL) NOPASSWD: ${sudoers_path} status *"
                ;;
            wg)
                # The exact argv wireguard.py runs, never wg alone, which would
                # let the agent reconfigure every tunnel. NOLOG_OUTPUT keeps
                # the keys the dump prints out of an I/O log. sudo-rs has no
                # I/O log, and its visudo refuses the tag ("ignored by
                # sudo-rs"), so there, and only there, the rule goes without
                # it when the tagged one is refused; a sudo refusing the tag
                # gets no wg rule rather than one its I/O log could record.
                sudoers_rule="fivenines ALL=(root) NOPASSWD:NOLOG_OUTPUT: ${sudoers_path} show all dump"
                if [ "$sudoers_rs" -eq 1 ]; then
                    rm -f "$sudoers_one"
                    printf '%s\n' "$sudoers_rule" > "$sudoers_one" && chmod 440 "$sudoers_one"
                    if ! visudo -cf "$sudoers_one" > /dev/null 2>&1; then
                        sudoers_rule="fivenines ALL=(root) NOPASSWD: ${sudoers_path} show all dump"
                    fi
                fi
                ;;
            *)
                # smartctl: the agent passes options and a device that vary by
                # drive, so the rule names none. It runs no command and writes
                # no file, but it can change a drive's settings (-s, --set,
                # -t): the README says so.
                sudoers_rule="fivenines ALL=(ALL) NOPASSWD: ${sudoers_path}"
                ;;
        esac
        for sudoers_line in "$sudoers_rule" "$sudoers_patterns"; do
            [ -n "$sudoers_line" ] || continue
            rm -f "$sudoers_one"
            printf '%s\n' "$sudoers_line" > "$sudoers_one" && chmod 440 "$sudoers_one"
            if visudo -cf "$sudoers_one" > /dev/null 2>&1; then
                printf '%s\n' "$sudoers_line" >> "$sudoers_staged"
                sudoers_rules=$((sudoers_rules + 1))
                print_success "sudoers rule: ${sudoers_line}"
            else
                print_warning "This host's visudo rejects '${sudoers_line}': not written."
            fi
        done
    done
    rm -f "$sudoers_one"

    if [ "$sudoers_rules" -eq 0 ]; then
        print_warning "--with-sudoers: none of smartctl, nvme, mdadm, fail2ban-client or wg is usable here, so no rule was written."
        rm -f "$sudoers_staged"
        # An earlier run's file would keep granting a tool this run refused
        # (one that anyone but root can now change): it goes too.
        if [ -e "$sudoers_file" ]; then
            if rm -f "$sudoers_file"; then
                print_warning "--with-sudoers: removed ${sudoers_file}, which an earlier run wrote."
            else
                print_warning "--with-sudoers: could not remove ${sudoers_file}, which an earlier run wrote: remove it."
            fi
        fi
        return 1
    fi
    chmod 440 "$sudoers_staged"
    if ! visudo -cf "$sudoers_staged" > /dev/null 2>&1; then
        print_warning "--with-sudoers: visudo rejects the rules together, so none was written."
        rm -f "$sudoers_staged"
        return 1
    fi

    # Landed like install_verified_release_file lands a unit: through a
    # sibling in the destination directory, renamed into place. sudo skips
    # every name in /etc/sudoers.d that contains a dot, so it never reads the
    # sibling half-written, and a file created there gets the directory's
    # SELinux type (sudo cannot read one labelled as /tmp).
    sudoers_new="${sudoers_file}.fivenines-new"
    rm -f "$sudoers_new"
    if ! cp "$sudoers_staged" "$sudoers_new" || ! chown 0:0 "$sudoers_new" \
        || ! chmod 440 "$sudoers_new"; then
        rm -f "$sudoers_staged" "$sudoers_new"
        return 1
    fi
    rm -f "$sudoers_staged"
    if command -v restorecon > /dev/null 2>&1; then
        restorecon "$sudoers_new" > /dev/null 2>&1 || true
    fi
    if ! mv -f "$sudoers_new" "$sudoers_file"; then
        rm -f "$sudoers_new"
        return 1
    fi
    print_success "Wrote ${sudoers_file} (${sudoers_rules} rule(s))"
    if ! grep -Eq '^[[:space:]]*[#@]includedir[[:space:]]+/etc/sudoers\.d/?[[:space:]]*$' /etc/sudoers 2>/dev/null; then
        print_warning "/etc/sudoers has no includedir line for /etc/sudoers.d: sudo ignores ${sudoers_file} until it does."
    fi
    return 0
}

# An earlier README gave the fivenines account bare mdadm and fail2ban-client
# rules, and the fivenines settings page gave "mdadm *", "fail2ban-client *"
# and "nvme *": the first two let it run code as root (mdadm --monitor
# --program, fail2ban-client set JAIL action ...), nvme format, erase or
# reflash a drive. Said at every install and update while sudo still lists
# one; the operator's sudoers files are never edited. Said as what it is, a
# rule to narrow on a host where the agent works: the single line it used to
# be named mdadm and fail2ban-client's root access on a host whose only such
# rule was nvme's, gave no file, and read as a failed update. So each rule
# gets its own line, with what the agent runs of that tool, what the rule
# allows besides, and the local sudoers files that hold it: a rule line
# (continuation lines joined, a comment dropped) for fivenines, ALL or a group
# of the account, where the path starts a command (after "=", ":", ",", a
# runas list or an option such as CWD= after a runas list or a tag) with
# nothing, a lone "*", a "," or a ":" after it; a file whose rule is not for
# fivenines alone is named with its user list, since removing that rule takes
# it from the others too. Another account's rule or an alias naming the same
# tool is not counted: told to remove it, the operator would take another
# program's access and leave the agent's. sudo reads no name in /etc/sudoers.d
# with a dot or a trailing "~". Then the fix: on UNRAID, the flash file the
# README keeps the rules in (the update script refuses UNRAID, and the next
# boot copies that file back over /etc/sudoers.d/fivenines); beside an
# /etc/sudoers.d/fivenines of the operator's (no marker), the README's rules,
# by hand: write_sudoers_rules never writes over it, and deleting it could
# take rules this function does not read; else --with-sudoers, where it can
# write a file sudo reads, and the README's rules.
warn_unpinned_sudoers_rules() {
    command -v sudo > /dev/null 2>&1 || return 0
    id fivenines > /dev/null 2>&1 || return 0
    # sudo -l -U lists each rule's commands after its tags, comma-separated:
    # one item per line, an unpinned one is a path with nothing or a lone "*"
    # after it (sudo's "*" matches any arguments). Run once the agent is back:
    # a sudoers backend that hangs (sssd, LDAP) delays only the end of the
    # script, and timeout bounds it where there is one.
    unpinned_rules=$( { if command -v timeout > /dev/null 2>&1; then
            timeout 10 sudo -n -l -U fivenines
        else
            sudo -n -l -U fivenines
        fi; } 2>/dev/null \
        | awk '{ n = split($0, item, ", "); for (i = 1; i <= n; i++) print item[i] }' \
        | grep -oE '(^|: )/[^ ,]*/(mdadm|fail2ban-client|nvme)( \*)?[[:space:]]*$' \
        | sed 's/^: //; s/[[:space:]]*$//; s/ \*$//' | sort -u | tr '\n' ' ')
    [ -n "$unpinned_rules" ] || return 0
    sudoers_marker="# Managed by the fivenines agent installer (--with-sudoers)"
    readme_rules="the README's Full Monitoring section (https://github.com/Five-Nines-io/fivenines_agent#full-monitoring-recommended)"
    # One path per positional parameter, not globbed: sudo takes a wildcard
    # in a command path, which the shell would expand against this host.
    set -f
    # shellcheck disable=SC2086
    set -- $unpinned_rules
    set +f
    if [ "$#" -gt 1 ]; then
        unpinned_it="them"
        print_warning "Recommended: narrow the sudo rules that give the fivenines account more than the agent needs (the agent works as it is)."
    else
        unpinned_it="it"
        print_warning "Recommended: narrow a sudo rule that gives the fivenines account more than the agent needs (the agent works as it is)."
    fi
    unpinned_groups=" $(id -Gn fivenines 2>/dev/null) "
    for unpinned_path do
        case "$unpinned_path" in
            */mdadm)
                unpinned_runs='"mdadm --version" and "mdadm --detail"'
                unpinned_also="run any program as root (mdadm --monitor --program)"
                ;;
            */fail2ban-client)
                unpinned_runs='"fail2ban-client version" and "fail2ban-client status"'
                unpinned_also="run any command as root (a jail action)"
                ;;
            *)
                unpinned_runs='"nvme version" and "nvme smart-log"'
                unpinned_also="format, erase or reflash a drive"
                ;;
        esac
        unpinned_where=""
        for unpinned_file in /etc/sudoers /etc/sudoers.d/*; do
            [ -f "$unpinned_file" ] || continue
            case "${unpinned_file##*/}" in
                *.* | *"~") continue ;;
            esac
            # Prints the rule's user list when it is not fivenines alone.
            unpinned_for=$(awk -v p="$unpinned_path" -v groups="$unpinned_groups" '
                /^[ \t]*#/ && line == "" { next }
                {
                    line = line " " $0
                    if (sub(/\\$/, "", line)) next
                    s = line
                    line = ""
                    sub(/[ \t]#([^0-9].*)?$/, "", s)
                    u = s
                    gsub(/[ \t]*,[ \t]*/, ",", u)
                    split(u, word, " ")
                    n = split(word[1], user, ",")
                    for (k = 1; k <= n; k++) {
                        if (user[k] == "fivenines" || user[k] == "ALL" \
                            || (user[k] ~ /^%/ && index(groups, " " substr(user[k], 2) " ")))
                            break
                    }
                    if (k > n) next
                    off = 0
                    while ((i = index(substr(s, off + 1), p)) > 0) {
                        pre = substr(s, 1, off + i - 1)
                        off += i + length(p) - 1
                        rest = substr(s, off + 1)
                        sub(/[ \t]+$/, "", pre)
                        while (match(pre, /[:)][ \t]+[A-Z_]+=[^ \t]+$/))
                            pre = substr(pre, 1, RSTART)
                        sub(/^[ \t]+\*/, "", rest)
                        if (pre ~ /[:,=)]$/ && rest ~ /^[ \t]*([,:]|$)/) {
                            if (word[1] != "fivenines")
                                print word[1]
                            found = 1
                            exit
                        }
                    }
                }
                END { exit !found }' "$unpinned_file" 2>/dev/null) || continue
            unpinned_where="${unpinned_where:+${unpinned_where}; }${unpinned_file}${unpinned_for:+, a rule for ${unpinned_for}}"
        done
        printf '    %s\n' "- ${unpinned_path}, with any arguments (${unpinned_where:-not found in /etc/sudoers or /etc/sudoers.d: an alias, an included file, LDAP or sssd}). The agent runs only ${unpinned_runs}; any arguments also let the account ${unpinned_also}."
    done
    if [ "${SYSTEM_TYPE:-}" = "unraid" ]; then
        printf '    %s\n' "To narrow ${unpinned_it}, replace ${unpinned_it} in /boot/config/fivenines-sudoers (or /boot/config/go, wherever you keep ${unpinned_it}) with the rules of ${readme_rules}, then run the line you added to /boot/config/go once more (the README's UNRAID section)."
        return 0
    fi
    # Anything at /etc/sudoers.d/fivenines but a regular file starting with
    # the marker is the operator's (only a regular file is read: head would
    # wait on a FIFO): write_sudoers_rules never writes over it, and what else
    # it grants is not read here, so it is never offered for deletion.
    if { [ -e /etc/sudoers.d/fivenines ] || [ -L /etc/sudoers.d/fivenines ]; } \
        && { [ ! -f /etc/sudoers.d/fivenines ] \
            || ! head -n 1 /etc/sudoers.d/fivenines 2>/dev/null | grep -qxF "$sudoers_marker"; }; then
        printf '    %s\n' "To narrow ${unpinned_it}, replace ${unpinned_it} with the rules of ${readme_rules}."
        return 0
    fi
    # What write_sudoers_rules needs to write a file sudo reads. visudo is
    # also looked for where sudo installs it: a root shell reached through su
    # without - may not have sbin on its PATH, and the update command below
    # runs under sudo, whose secure_path has it.
    if ! command -v find > /dev/null 2>&1 \
        || { ! command -v visudo > /dev/null 2>&1 && [ ! -x /usr/sbin/visudo ] && [ ! -x /sbin/visudo ]; } \
        || [ ! -d /etc/sudoers.d ] \
        || ! grep -Eq '^[[:space:]]*[#@]includedir[[:space:]]+/etc/sudoers\.d/?[[:space:]]*$' /etc/sudoers 2>/dev/null; then
        printf '    %s\n' "To narrow ${unpinned_it}, replace ${unpinned_it} with the rules of ${readme_rules} (--with-sudoers cannot write them here: it needs find, visudo and an /etc/sudoers.d that /etc/sudoers includes)."
        return 0
    fi
    printf '    %s\n' "To narrow ${unpinned_it}, remove ${unpinned_it} and let the installer write the rules the agent needs:"
    if [ -n "${SERVER_URL:-}" ]; then
        # This host's own server, and no other.
        printf '      %s\n' "wget ${SERVER_CA_SOURCE:+--ca-certificate=${SERVER_CA_PATH} }-T 3 -q -O fivenines_update.sh ${SERVER_URL}/agent/latest/fivenines_update.sh && sudo bash fivenines_update.sh --with-sudoers"
    else
        printf '      %s\n' "wget -T 3 -q -O fivenines_update.sh https://releases.fivenines.io/latest/fivenines_update.sh && sudo bash fivenines_update.sh --with-sudoers"
    fi
    printf '    %s\n' "or replace ${unpinned_it} by hand with the rules of ${readme_rules}."
    return 0
}

# The updater (fivenines_updater.sh) installs and switches every release from
# 1.25 on: the installers verify a tarball as before, install the updater the
# tarball carries (<binary>/updater/, covered by the tarball's signature) and
# hand it the tarball (fivenines_updater.sh --install-tarball), which unpacks
# it into /opt/fivenines/releases/, checks it as the agent account and points
# the launcher at it. Returns 2, having changed nothing, where the updater
# cannot run: a tarball without one (a release before it, a custom build),
# or a host without the tools it needs (findutils: rockylinux:8 images), so
# the installer installs the tree itself, as before. $1 the tarball, $2 the
# binary name, $3 1 to turn automatic updates on in a new configuration, 0 to
# turn them off (--no-auto-update), keep to leave an existing one as it is.
install_updater_files() {
    iuf_tarball="$1"
    iuf_bin="$2"
    iuf_auto="$3"
    IUF_SAVED=""
    IUF_LEGACY=""
    for iuf_tool in find timeout stat readlink awk gzip tar sed; do
        if ! command -v "$iuf_tool" > /dev/null 2>&1; then
            print_warning "No ${iuf_tool} on this host: installing without automatic updates."
            return 2
        fi
    done
    if [ ! -d /run/systemd/system ] && ! command -v rc-service > /dev/null 2>&1 \
        && [ "${FIVENINES_TEST_MODE:-}" != "1" ]; then
        return 2
    fi
    if ! tar -tzf "$iuf_tarball" 2> /dev/null | grep -qx "${iuf_bin}/updater/fivenines_updater.sh"; then
        return 2
    fi
    # The updater acts only under directories root alone can write (it
    # refuses otherwise, at every run): where the install directory, /var/lib
    # or the updater's own directory (its nearest existing parent: a
    # /usr/local of group staff, 2775, on Debian hosts installed long ago) is
    # not, the agent is installed without it, as before.
    iuf_dir=/usr/local/libexec/fivenines
    iuf_parent="$iuf_dir"
    while [ ! -e "$iuf_parent" ] && [ ! -L "$iuf_parent" ]; do
        iuf_parent=$(dirname "$iuf_parent")
    done
    if ! root_only_chain "$INSTALL_DIR" || ! root_only_chain /var/lib || ! root_only_chain "$iuf_parent"; then
        print_warning "${INSTALL_DIR}, /var/lib or ${iuf_parent} can be written by another account than root: installing without automatic updates."
        return 2
    fi
    iuf_conf=/etc/fivenines_updater.conf
    if [ -L "$iuf_dir" ] || { [ -e "$iuf_dir" ] && [ ! -d "$iuf_dir" ]; } \
        || [ -L "$iuf_conf" ] || { [ -e "$iuf_conf" ] && [ ! -f "$iuf_conf" ]; }; then
        print_warning "${iuf_dir} is not a directory, or ${iuf_conf} not a regular file: installing without automatic updates."
        return 2
    fi
    iuf_src="${WORK_DIR}/updater-files"
    rm -rf "$iuf_src"
    mkdir "$iuf_src" || return 1
    if ! tar -xzf "$iuf_tarball" -C "$iuf_src" "${iuf_bin}/updater" 2> /dev/null; then
        print_error "Could not unpack the updater from the agent tarball."
        return 1
    fi
    iuf_src="${iuf_src}/${iuf_bin}/updater"
    if ! mkdir -p "$iuf_dir" || ! chown 0:0 "$iuf_dir" || ! chmod 755 "$iuf_dir" \
        || ! root_only_chain "$iuf_dir"; then
        print_error "Could not make ${iuf_dir} root's alone."
        return 1
    fi
    # Each file through a sibling temp file, mode and label set, then renamed;
    # the one it replaces kept in the work directory first, so a release the
    # updater does not install leaves the active updater as it was
    # (restore_updater_files).
    set -- "fivenines_updater.sh ${iuf_dir}/fivenines_updater.sh 755"
    # The oldest version the updaters still accept, beside the updater, which
    # records it at its next run. A release from before it carries none.
    if [ -f "${iuf_src}/MIN_VERSION" ]; then
        set -- "$@" "MIN_VERSION ${iuf_dir}/MIN_VERSION 644"
    fi
    if [ -d /run/systemd/system ]; then
        set -- "$@" "fivenines-agent-updater.service /etc/systemd/system/fivenines-agent-updater.service 644" \
            "fivenines-agent-updater.path /etc/systemd/system/fivenines-agent-updater.path 644" \
            "fivenines-agent-updater.timer /etc/systemd/system/fivenines-agent-updater.timer 644"
    elif command -v rc-service > /dev/null 2>&1 && [ -d /etc/init.d ]; then
        set -- "$@" "fivenines-agent-updater.openrc /etc/init.d/fivenines-agent-updater 755"
    fi
    # Never an older updater than the active one (the one a committed release
    # installed, recorded root-only in its state): a switch back to an older
    # release keeps it, and so does a manual install of one. The release's
    # version is the tarball's (AGENT_RELEASE_VERSION, known only when it
    # verified against the signed manifest); unknown versions (a pinned
    # digest, a custom URL, no record) replace it as before, but for a script
    # from before MIN_VERSION: it would no longer hold automatic updates to
    # the oldest version recorded on this host.
    iuf_active=$(active_updater_version)
    IUF_ACTIVE="$iuf_active"
    if [ -f "${iuf_dir}/fivenines_updater.sh" ] && is_release_version "$iuf_active" \
        && is_release_version "${AGENT_RELEASE_VERSION:-}" \
        && release_version_older "$AGENT_RELEASE_VERSION" "$iuf_active"; then
        print_warning "The active updater (${iuf_active}) is newer than this release's (${AGENT_RELEASE_VERSION}): kept."
        set --
    elif grep -qF 'min_version=1' "${iuf_dir}/fivenines_updater.sh" 2> /dev/null \
        && ! grep -qF 'min_version=1' "${iuf_src}/fivenines_updater.sh" 2> /dev/null; then
        print_warning "This release's updater is from before MIN_VERSION: the active one is kept, with the oldest version it accepts."
        set --
    fi
    iuf_saved="${WORK_DIR}/updater-previous"
    rm -rf "$iuf_saved"
    mkdir "$iuf_saved" || return 1
    for iuf_entry in "$@"; do
        # shellcheck disable=SC2086 # three words: name, destination, mode
        set -- $iuf_entry
        if [ ! -f "${iuf_src}/$1" ] || [ -L "${iuf_src}/$1" ]; then
            print_error "The agent tarball carries no updater/$1."
            restore_updater_files
            return 1
        fi
        # A unit the operator masked (a link to /dev/null) stays masked; the
        # updater script itself is always installed.
        case "$1" in
            *.service | *.path | *.timer)
                if [ "$(readlink "$2" 2> /dev/null)" = /dev/null ]; then
                    continue
                fi
                ;;
        esac
        if [ -f "$2" ] && [ ! -L "$2" ]; then
            if ! cp "$2" "${iuf_saved}/$1"; then
                print_error "Could not keep a copy of $2."
                restore_updater_files
                return 1
            fi
        fi
        IUF_SAVED="${IUF_SAVED}$1 $2 $3
"
        rm -f "$2.fivenines-new"
        if ! cp "${iuf_src}/$1" "$2.fivenines-new" || ! chown 0:0 "$2.fivenines-new" \
            || ! chmod "$3" "$2.fivenines-new"; then
            rm -f "$2.fivenines-new"
            print_error "Could not install $2."
            restore_updater_files
            return 1
        fi
        if command -v restorecon > /dev/null 2>&1; then
            restorecon "$2.fivenines-new" > /dev/null 2>&1 || true
        fi
        if ! mv -f "$2.fivenines-new" "$2"; then
            rm -f "$2.fivenines-new"
            print_error "Could not install $2."
            restore_updater_files
            return 1
        fi
    done
    # The local veto (I5): written by root, read by the updater only when no
    # one else could change it.
    iuf_enabled=""
    if [ "$iuf_auto" = "0" ]; then
        iuf_enabled=0
    elif [ ! -e "$iuf_conf" ]; then
        iuf_enabled=1
    fi
    if [ -n "$iuf_enabled" ]; then
        rm -f "${iuf_conf}.fivenines-new"
        # Where releases come from stays as it is (read_server_record): a file
        # that cannot be read (2) is never replaced by one without it.
        iuf_server=""
        if [ -e "$iuf_conf" ] && ! iuf_server=$(grep -E '^(server|ca_file)=' "$iuf_conf" || [ "$?" -eq 1 ]); then
            print_error "Could not read ${iuf_conf}."
            restore_updater_files
            return 1
        fi
        if ! { printf '# Automatic agent updates: enabled=1 on, enabled=0 off (the server never overrides off).\nenabled=%s\n' "$iuf_enabled" && { [ -z "$iuf_server" ] || printf '%s\n' "$iuf_server"; }; } > "${iuf_conf}.fivenines-new" \
            || ! chown 0:0 "${iuf_conf}.fivenines-new" || ! chmod 644 "${iuf_conf}.fivenines-new" \
            || ! mv -f "${iuf_conf}.fivenines-new" "$iuf_conf"; then
            rm -f "${iuf_conf}.fivenines-new"
            print_error "Could not write ${iuf_conf}."
            restore_updater_files
            return 1
        fi
    fi
    # The launcher is a link, the single binary of the oldest releases (moved
    # aside below), or nothing. A directory there, or one at the name it is
    # moved to, may be another account's (releases before 1.24 gave
    # /opt/fivenines to the agent account): never root's rm -rf here; the
    # install without the updater replaces it as before. Checked after the
    # conf, so --no-auto-update still turns an installed updater off.
    iuf_launcher="${INSTALL_DIR}/fivenines_agent"
    if { [ -e "$iuf_launcher" ] && [ ! -L "$iuf_launcher" ] && [ ! -f "$iuf_launcher" ]; } \
        || { [ -e "${iuf_launcher}.legacy" ] && [ ! -L "${iuf_launcher}.legacy" ] && [ ! -f "${iuf_launcher}.legacy" ]; }; then
        print_warning "${iuf_launcher} (or ${iuf_launcher}.legacy) is not a file nor a link: installing without automatic updates."
        restore_updater_files
        return 2
    fi
    # The single binary of the oldest releases is moved aside, in a
    # directory root's alone (claim_install_dir), and put back should the
    # updater not install the release (restore_legacy_launcher).
    if [ -f "$iuf_launcher" ] && [ ! -L "$iuf_launcher" ]; then
        if ! rm -f "${iuf_launcher}.legacy" || ! mv "$iuf_launcher" "${iuf_launcher}.legacy"; then
            print_error "Could not move ${iuf_launcher} aside."
            restore_updater_files
            return 1
        fi
        IUF_LEGACY="${iuf_launcher}.legacy"
    fi
    return 0
}

# Put back what install_updater_files replaced (IUF_SAVED): the updater and
# its units as they were, a file that was not there removed.
restore_updater_files() {
    # The updater installed one itself meanwhile (it finished an earlier
    # commit, recorded root-only): that one stays.
    # IUF_SAVED is kept: --from-user's undo restores whatever the record says.
    if [ -n "${IUF_SAVED:-}" ] && [ "$(active_updater_version)" != "${IUF_ACTIVE:-}" ]; then
        return 0
    fi
    printf '%s' "${IUF_SAVED:-}" | while read -r ruf_name ruf_dest ruf_mode; do
        [ -n "$ruf_name" ] || continue
        if [ -f "${WORK_DIR}/updater-previous/${ruf_name}" ]; then
            rm -f "${ruf_dest}.fivenines-new"
            if cp "${WORK_DIR}/updater-previous/${ruf_name}" "${ruf_dest}.fivenines-new" \
                && chown 0:0 "${ruf_dest}.fivenines-new" && chmod "$ruf_mode" "${ruf_dest}.fivenines-new"; then
                if command -v restorecon > /dev/null 2>&1; then
                    restorecon "${ruf_dest}.fivenines-new" > /dev/null 2>&1 || true
                fi
                mv -f "${ruf_dest}.fivenines-new" "$ruf_dest" || rm -f "${ruf_dest}.fivenines-new"
            else
                rm -f "${ruf_dest}.fivenines-new"
            fi
        else
            rm -f "$ruf_dest"
        fi
    done
    IUF_SAVED=""
    if [ -d /run/systemd/system ]; then
        systemctl daemon-reload > /dev/null 2>&1 || true
    fi
}

# The version of the active updater, as the updater recorded it (root's).
active_updater_version() {
    auv_record=/var/lib/fivenines-updater/updater_version
    if [ -f "$auv_record" ] && [ ! -L "$auv_record" ] \
        && [ "$(stat -c %u "$auv_record" 2> /dev/null)" = "0" ]; then
        sed -n 's/^version=//p' "$auv_record" 2> /dev/null | head -n 1
    fi
}

# An install without the updater (install_updater_files' status 2), said when
# it is older than the oldest version automatic updates accept on this host,
# as the updater recorded it (root's): root's choice, and that limit stays.
# The updater says it itself for the tarballs it installs.
warn_below_min_version() {
    wbm_record=/var/lib/fivenines-updater/min_version
    wbm_floor=""
    if [ -f "$wbm_record" ] && [ ! -L "$wbm_record" ] \
        && [ "$(stat -c %u "$wbm_record" 2> /dev/null)" = "0" ]; then
        wbm_floor=$(sed -n 's/^version=//p' "$wbm_record" 2> /dev/null | head -n 1)
    fi
    if ! is_release_version "$wbm_floor" || [ "$wbm_floor" = "0.0.0" ]; then
        return 0
    fi
    if ! is_release_version "${AGENT_RELEASE_VERSION:-}"; then
        print_warning "Automatic updates accept no version older than ${wbm_floor} on this host; this build's version is not known. That limit stays."
    elif release_version_older "$AGENT_RELEASE_VERSION" "$wbm_floor"; then
        print_warning "Release ${AGENT_RELEASE_VERSION} is older than ${wbm_floor}, the oldest version automatic updates accept on this host: installed as asked, and that limit stays."
    fi
}

# Put the single-binary launcher install_updater_files moved aside back, when
# the updater installed nothing in its place.
restore_legacy_launcher() {
    # Back where it was when the launcher is absent, or the updater's
    # rollback left it a link to the moved binary.
    if [ -n "${IUF_LEGACY:-}" ] && [ -f "$IUF_LEGACY" ] && [ ! -L "$IUF_LEGACY" ] \
        && { { [ ! -e "${INSTALL_DIR}/fivenines_agent" ] && [ ! -L "${INSTALL_DIR}/fivenines_agent" ]; } \
            || { [ -L "${INSTALL_DIR}/fivenines_agent" ] \
                && [ "$(readlink "${INSTALL_DIR}/fivenines_agent")" = "$IUF_LEGACY" ]; }; }; then
        mv -f "$IUF_LEGACY" "${INSTALL_DIR}/fivenines_agent" || return 1
    fi
    IUF_LEGACY=""
}

# Start the updater's units: the systemd path and timer, or the OpenRC loop.
start_updater_units() {
    if [ -d /run/systemd/system ] && { [ -f /etc/systemd/system/fivenines-agent-updater.path ] \
        || [ -f /etc/systemd/system/fivenines-agent-updater.timer ]; }; then
        systemctl daemon-reload
        # Each trigger the operator has not masked (a mask is a link to
        # /dev/null, no regular file).
        for suu in fivenines-agent-updater.path fivenines-agent-updater.timer; do
            if [ -f "/etc/systemd/system/$suu" ]; then
                systemctl enable "$suu" > /dev/null 2>&1 || return 1
                systemctl restart "$suu" || return 1
            fi
        done
    elif [ -f /etc/init.d/fivenines-agent-updater ]; then
        rc-update add fivenines-agent-updater default > /dev/null 2>&1 || return 1
        # With SIGPIPE at its default for what the service starts (the
        # installers ignore it).
        (
            trap - PIPE
            rc-service fivenines-agent-updater restart > /dev/null 2>&1 \
                || exec rc-service fivenines-agent-updater start > /dev/null 2>&1
        ) || return 1
    fi
    return 0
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

detect_system() {
  if command -v rc-service >/dev/null 2>&1 && [ -d "/etc/init.d" ]; then
    echo "openrc"
  elif command -v systemctl >/dev/null 2>&1 && [ -d "/etc/systemd/system" ]; then
    echo "systemd"
  else
    echo "unknown"
  fi
}

# Ceph on Proxmox VE (fivenines_server#3011): the cluster's configuration is
# /etc/pve/ceph.conf (/etc/ceph/ceph.conf links to it), and pmxcfs serves every
# file there root:www-data 0640 whatever chmod says, so the agent's account
# cannot read it -- and the www-data group is no way out: it also reads the
# nodes' TLS private keys (/etc/pve/nodes/*/pve-ssl.key, pve-www.key). Root
# copies what a Ceph CLIENT reads into the agent's config directory instead,
# where the agent finds it (fivenines_agent/ceph.py, when the dashboard sends
# no config path and the default one is unreadable): the fsid, the monitors
# (mon_host, and the legacy [mon.<id>] mon_addr), the auth_* and ms_* settings
# a client uses. Only those keys, named one by one: never a keyring path (PVE
# puts `keyring = /etc/pve/priv/$cluster.$name.keyring` in [client], in
# [global] on PVE 5, and ceph would then look for client.fivenines' key where
# the agent cannot read), nor any other setting. A ceph.conf holds no secret,
# and this one holds none of the keys that could name one (key, keyfile).
# Rewritten by every install and update, so a change of monitors reaches it
# with the next update; removed when the node no longer has a ceph.conf.
#
# Never writes over, nor removes, a file at that name whose first line is not
# the marker below (a copy the operator made by hand). Root acts by name in a
# directory of the agent's account, so the directory is root's alone for the
# duration (as for import_user_state): no process of that account can put a
# link or a FIFO where root reads or writes. A host without the source and
# without a copy is not touched at all. A copy that cannot be made is a
# warning: the agent runs without it. Returns 1 only when the directory could
# not be given back to the account.
write_pve_ceph_conf() {
    pcc_src="$1"
    pcc_dir="$2"
    pcc_owner="$3"
    pcc_dest="${pcc_dir}/pve_ceph.conf"
    pcc_marker="# fivenines agent: the Ceph client settings of /etc/pve/ceph.conf, rewritten by every install and update."
    pcc_tmp="${pcc_dir}/.pve_ceph.conf.new"
    pcc_srcdir=$(dirname "$pcc_src")
    # Listed by its parent even where a stat of it fails (ENOTCONN): a
    # directory read of /etc, never of pmxcfs.
    pcc_listed=0
    for pcc_entry in "$(dirname "$pcc_srcdir")"/* "$(dirname "$pcc_srcdir")"/.*; do
        if [ "$pcc_entry" = "$pcc_srcdir" ]; then
            pcc_listed=1
        fi
    done
    # A pmxcfs that is up but deadlocked never answers a stat or a read, and
    # the update calls this with the agent stopped: asked first in a child
    # that marks its answer (an error is one, a command a signal ended is
    # not) in a directory of root's, abandoned when it has
    # not answered in 10 seconds (a lookup queued behind the deadlock sleeps
    # uninterruptibly, which no signal ends, so neither would a wait). It is
    # neither killed nor waited for then, and its directory stays: removed,
    # another account could put a link where the probe writes as root. No
    # directory for the probe (a full disk) is no answer either: a read
    # without it could wait forever.
    if [ "$pcc_listed" = "1" ]; then
        if ! pcc_flag=$(mktemp -d 2> /dev/null); then
            print_warning "No directory could be made to ask ${pcc_srcdir} in: the copy of the Proxmox VE Ceph configuration was left as it is."
            return 0
        fi
        sh -c 'ls -a "$1" > /dev/null 2>&1; [ "$?" -lt 128 ] || exit 1; if [ -f "$2" ]; then cat -- "$2" > /dev/null 2>&1; [ "$?" -lt 128 ] || exit 1; fi; : > "$3/done"' \
            sh "$pcc_srcdir" "$pcc_src" "$pcc_flag" > /dev/null 2>&1 &
        pcc_probe=$!
        pcc_tenths=0
        while [ ! -e "${pcc_flag}/done" ]; do
            if [ "$pcc_tenths" -ge 100 ]; then
                print_warning "${pcc_srcdir} did not answer in 10 seconds (is pve-cluster hung?): the copy of the Proxmox VE Ceph configuration was left as it is."
                return 0
            fi
            if sleep 0.2 2> /dev/null; then
                pcc_tenths=$((pcc_tenths + 2))
            else
                sleep 1
                pcc_tenths=$((pcc_tenths + 10))
            fi
        done
        wait "$pcc_probe" 2> /dev/null
        rm -rf "$pcc_flag"
    fi
    if [ ! -e "$pcc_src" ] && [ ! -e "$pcc_dest" ] && [ ! -L "$pcc_dest" ]; then
        return 0
    fi
    if [ -L "$pcc_dir" ] || [ ! -d "$pcc_dir" ]; then
        print_warning "${pcc_dir} is not a directory: no copy of the Proxmox VE Ceph configuration was written."
        return 0
    fi
    # The source is read before the directory is made root's: a read that
    # hangs on pmxcfs, then an interrupt, would otherwise leave the agent's
    # directory root-only.
    pcc_body=""
    if [ -e "$pcc_src" ]; then
        pcc_state="write"
    elif [ -e "${pcc_srcdir}/.version" ] || [ "$pcc_listed" = "0" ]; then
        # pmxcfs serves .version: the cluster file system is up and has no
        # ceph.conf, or the directory itself is gone (no longer a PVE node).
        pcc_state="gone"
    else
        # The empty mount point (pve-cluster stopped), or a stat that fails
        # with ENOTCONN after a crash: nothing tells whether Ceph is still
        # configured.
        pcc_state="unmounted"
    fi
    if [ "$pcc_state" = "write" ]; then
        if [ ! -f "$pcc_src" ] || [ ! -r "$pcc_src" ]; then
            pcc_state="unreadable"
        elif pcc_body=$(awk '
            function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t\r]+$/, "", s); return s }
            # A quoted value is kept with its quotes; an unquoted one ends at a
            # comment (# or ;), as ceph reads it.
            function value_of(v,   q, c) {
                v = trim(v)
                q = substr(v, 1, 1)
                if (q == "\"" || q == "\047") {
                    c = index(substr(v, 2), q)
                    return c ? substr(v, 1, c + 1) : ""
                }
                c = match(v, /[#;]/)
                if (c) v = substr(v, 1, c - 1)
                return trim(v)
            }
            BEGIN {
                n = split("fsid mon_host mon_dns_srv_name auth_client_required auth_cluster_required auth_service_required auth_supported ms_bind_ipv4 ms_bind_ipv6 ms_bind_msgr1 ms_bind_msgr2 ms_client_mode ms_cluster_mode ms_service_mode ms_mon_client_mode ms_mon_cluster_mode ms_mon_service_mode", w, " ")
                for (i = 1; i <= n; i++) keep[w[i]] = 1
            }
            {
                line = $0
                while (line ~ /\\$/ && (getline more) > 0) line = substr(line, 1, length(line) - 1) more
                line = trim(line)
                if (line == "" || line ~ /^[#;]/) next
                if (substr(line, 1, 1) == "[") {
                    c = index(line, "]")
                    sec = c ? trim(substr(line, 2, c - 2)) : ""
                    next
                }
                c = index(line, "=")
                if (!c) next
                # ceph reads a space in a key as an underscore (PVE 5 wrote
                # "mon addr"), and a dash too.
                key = trim(substr(line, 1, c - 1))
                gsub(/[ \t-]+/, "_", key)
                val = value_of(substr(line, c + 1))
                if (val == "" || val == "\"\"" || val == "\047\047") next
                if (sec == "global" && (key in keep)) {
                    g[++ng] = key " = " val
                    if (key == "mon_host" || key == "mon_dns_srv_name") mons = 1
                } else if (sec ~ /^mon\.[A-Za-z0-9_.-]+$/ && key == "mon_addr") {
                    if (!(sec in seen)) { seen[sec] = 1; order[++nm] = sec }
                    addr[sec] = val
                    mons = 1
                }
            }
            END {
                if (!mons) exit 3
                print "# Written as root from /etc/pve/ceph.conf, which only root and www-data"
                print "# can read: what a client needs (no keyring path, no other setting)."
                print "# After a change of monitors, run the agent update again."
                print "[global]"
                for (i = 1; i <= ng; i++) print "\t" g[i]
                for (i = 1; i <= nm; i++) printf "[%s]\n\tmon_addr = %s\n", order[i], addr[order[i]]
            }' "$pcc_src"); then
            :
        elif [ "$?" = "3" ]; then
            pcc_state="nomon"
        else
            # A read that failed half-way (EIO on pmxcfs).
            pcc_state="unreadable"
        fi
    fi
    # From here the directory is root's until it is given back: in a subshell
    # that ignores INT, TERM and HUP, so an interrupt (the installer's trap
    # runs once the subshell has returned) never leaves it root-only, and
    # PIPE, so a closed output does not either.
    (
        trap '' INT TERM HUP PIPE
        if ! chown 0:0 "$pcc_dir" || ! chmod 700 "$pcc_dir"; then
            print_warning "Could not make ${pcc_dir} root-only: no copy of the Proxmox VE Ceph configuration was written."
            if ! chown "${pcc_owner}:${pcc_owner}" "$pcc_dir" || ! chmod 750 "$pcc_dir"; then
                print_error "Could not give ${pcc_dir} back to the ${pcc_owner} account."
                exit 1
            fi
            exit 0
        fi
        pcc_ours=1
        if [ -L "$pcc_dest" ] || { [ -e "$pcc_dest" ] && [ ! -f "$pcc_dest" ]; }; then
            pcc_ours=0
        elif [ -f "$pcc_dest" ] && [ "$(head -c 200 "$pcc_dest" | head -n 1)" != "$pcc_marker" ]; then
            pcc_ours=0
        fi
        if [ "$pcc_ours" = "0" ]; then
            print_warning "${pcc_dest} was not written by this installer: left as it is."
        elif [ "$pcc_state" = "gone" ]; then
            if rm -f "$pcc_dest"; then
                print_success "Removed ${pcc_dest}: this node has no Ceph configuration any more."
            fi
        elif [ "$pcc_state" = "unmounted" ]; then
            print_warning "${pcc_srcdir} is not mounted (is pve-cluster running?): ${pcc_dest} was left as it is."
        elif [ "$pcc_state" = "unreadable" ]; then
            print_warning "${pcc_src} cannot be read: no copy of the Proxmox VE Ceph configuration was written."
        elif [ "$pcc_state" = "nomon" ]; then
            print_warning "${pcc_src} names no monitor: no copy of the Proxmox VE Ceph configuration was written."
        elif ! rm -f "$pcc_tmp" \
            || ! (set -C && umask 077 && printf '%s\n%s\n' "$pcc_marker" "$pcc_body" > "$pcc_tmp") \
            || ! chown "${pcc_owner}:${pcc_owner}" "$pcc_tmp" || ! chmod 600 "$pcc_tmp" \
            || ! mv -f "$pcc_tmp" "$pcc_dest"; then
            # The last copy, if any, stays: it is replaced only by a finished one.
            rm -f "$pcc_tmp"
            print_warning "Could not write ${pcc_dest}: the Proxmox VE Ceph configuration was not refreshed."
        else
            print_success "Wrote ${pcc_dest}: the Ceph monitors of this Proxmox VE node, for the agent."
        fi
        if ! chown "${pcc_owner}:${pcc_owner}" "$pcc_dir" || ! chmod 750 "$pcc_dir"; then
            print_error "Could not give ${pcc_dir} back to the ${pcc_owner} account."
            exit 1
        fi
        exit 0
    )
}

# Test mode: skip network calls and service management for CI testing
if [ "${FIVENINES_TEST_MODE:-}" = "1" ]; then
  print_warning "WARNING: Test mode enabled - skipping network checks and service management"
fi

# Print banner
echo ""
printf '%b\n' "${BLUE}===============================================================${NC}"
printf '%b\n' "${BLUE}  Fivenines Agent - System Update${NC}"
printf '%b\n' "${BLUE}===============================================================${NC}"
echo ""

# The script, run as root with the holder's PID as $1, that takes the lock
# serialising the runs that change the system installation (#322):
# fivenines_setup.sh, fivenines_update.sh and fivenines_setup_user.sh
# --from-system (two moves at once both passed the preflight before either
# imported, the second replacing the TOKEN and MACHINE_ID the first wrote;
# an update during a move restarted the agent the move had stopped). The lock
# is a symbolic link whose target is the holder's PID, made in one step by
# ln, which fails when it exists: no window where it exists without its PID.
# One whose holder is gone (killed before its EXIT trap) is taken over, once,
# under a second link made the same way (.takeover), and only while the lock
# still names that holder: two runs that found it stale at once could
# otherwise both take it, the second removing the first's fresh lock. Prints
# the lock's path (exit 0), or its holder and path (exit 1). Identical in the
# three scripts (ci/build-scripts.sh).
setup_lock_script() {
    # Quoted, never a here-document: bash before 5.1 writes one to a file
    # first, and prints nothing on a full disk.
    # shellcheck disable=SC2016
    printf '%s\n' 'lock_path=/etc/fivenines_setup.lock
if [ -d /run ]; then
    lock_path=/run/fivenines_setup.lock
fi
# A directory there would take the link inside it (ln -s DIR), and every run
# would believe it held the lock.
if [ -d "$lock_path" ] && [ ! -L "$lock_path" ]; then
    printf "unknown %s\n" "$lock_path"
    exit 1
fi
lock_tries=0
while ! ln -s "$1" "$lock_path" 2> /dev/null; do
    lock_tries=$((lock_tries + 1))
    lock_pid=$(readlink "$lock_path" 2> /dev/null)
    case "$lock_pid" in
        "")
            # Released between the two: tried again, once.
            if [ "$lock_tries" -le 1 ] && [ ! -L "$lock_path" ]; then
                continue
            fi
            ;;
        *[!0-9]*) ;;
        *)
            if [ "$lock_tries" -le 1 ] && ! kill -0 "$lock_pid" 2> /dev/null \
                && ln -s "$1" "$lock_path.takeover" 2> /dev/null; then
                if [ "$(readlink "$lock_path" 2> /dev/null)" = "$lock_pid" ]; then
                    rm -f "$lock_path"
                fi
                rm -f "$lock_path.takeover"
                continue
            fi
            ;;
    esac
    printf "%s %s\n" "${lock_pid:-unknown}" "$lock_path"
    exit 1
done
# Made by this run, not inside a directory that appeared meanwhile.
if [ "$(readlink "$lock_path" 2> /dev/null)" != "$1" ]; then
    if [ -L "$lock_path/$1" ]; then
        rm -f "$lock_path/$1"
    fi
    printf "unknown %s\n" "$lock_path"
    exit 1
fi
printf "%s\n" "$lock_path"'
}

# One run at a time with fivenines_setup.sh and fivenines_setup_user.sh
# --from-system (setup_lock_script): an update during a move restarted the
# agent the move had stopped. Taken before the agent is stopped.
acquire_setup_lock() {
  lock_rc=0
  lock_out=$(sh -c "$(setup_lock_script)" sh "$$") || lock_rc=$?
  if [ "$lock_rc" -ne 0 ]; then
    case "$lock_out" in
      [0-9]*" /"*)
        lock_path=${lock_out#* }
        exit_with_error "Another fivenines installer holds $lock_path (PID ${lock_out%% *}): wait for it to end and re-run. If none runs, remove $lock_path (and $lock_path.takeover, if there is one). Nothing was changed."
        ;;
      *)
        lock_path=${lock_out##* }
        case "$lock_path" in
          /*) ;;
          *) lock_path="/run/fivenines_setup.lock (/etc/fivenines_setup.lock without /run)" ;;
        esac
        exit_with_error "Could not take the setup lock $lock_path: it could not be made there (not run as root, a read-only /run), or something other than a lock is there. If no fivenines installer runs, remove it and re-run. Nothing was changed."
        ;;
    esac
  fi
  SETUP_LOCK="$lock_out"
  trap cleanup_on_exit EXIT
}

# Run on every exit once the lock is taken: the private work directory, and
# the lock, when it is still this run's.
cleanup_on_exit() {
  if [ -n "${WORK_DIR:-}" ]; then
    rm -rf "$WORK_DIR"
  fi
  if [ -n "${SETUP_LOCK:-}" ] && [ "$(readlink "$SETUP_LOCK" 2> /dev/null)" = "$$" ]; then
    rm -f "$SETUP_LOCK"
  fi
}

# Is the agent process actually up? Used to report the truth after a failed
# service-definition update, where the difference between "restarted on the
# old unit" and "your host is not monitored" is the whole message.
agent_is_running() {
  if [ "$SYSTEM_TYPE" = "openrc" ]; then
    rc-service fivenines-agent status >/dev/null 2>&1
  else
    systemctl is-active --quiet fivenines-agent.service
  fi
}

# Never inherited from the environment: what cleanup_on_exit removes.
WORK_DIR=""
SETUP_LOCK=""
IUF_SAVED=""
IUF_ACTIVE=""
IUF_LEGACY=""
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
SERVER_CA_PATH=/etc/fivenines_server_ca.crt
# What install_agent_tree moved aside, never inherited.
AGENT_TREE_OLD=""
AGENT_TREE_MOVED=""

# Any other argument is ignored, as every argument was before --with-sudoers
# existed (a token passed out of habit must not stop an update), and said
# without its value: that token would otherwise land in a job's log.
WITH_SUDOERS=0
AUTO_UPDATE=keep
for arg in "$@"; do
  case "$arg" in
    --with-sudoers) WITH_SUDOERS=1 ;;
    --no-auto-update) AUTO_UPDATE=0 ;;
    --server | --server=* | --ca-file | --ca-file=*)
      # Never ignored: the update would go on from fivenines.io.
      exit_with_error "An update takes no --server nor --ca-file: it goes by what the installation recorded. To install for a server of your own, or for another one, run fivenines_setup.sh TOKEN --server HOST[:PORT]. Nothing was changed."
      ;;
    *) print_warning "Ignoring an argument this script does not take (usage: sudo bash fivenines_update.sh [--with-sudoers] [--no-auto-update])" ;;
  esac
done

# Detect system type
SYSTEM_TYPE=$(detect_system)

# UNRAID has never been updatable by this script: INSTALL_DIR below is
# hard-coded to /opt/fivenines while an UNRAID agent lives on the flash drive
# under /boot/config/custom/fivenines_agent, and this script's detect_system
# reports "unknown" there (no systemd, no OpenRC). It used to extract into the
# wrong directory and then fail at the service step, half-applied and quiet.
# Say so before anything is touched, and point at the script that does support
# UNRAID (fivenines_setup.sh, which re-installs in place and keeps the TOKEN).
# Narrower than detect_system's `-d /boot/config` on purpose: a bare
# /boot/config directory exists on assorted embedded images, and this branch
# blocks the update permanently, so it demands /boot/config/go (the UNRAID
# startup file the agent installs into) before claiming UNRAID.
# The printed command is linted by ci/test-signing.sh (issue #160), which
# finds this block by its `if [ -f /etc/unraid-version ]` line: keep that
# line's shape, or move the lint with it.
if [ -f /etc/unraid-version ] || { [ -d /boot/config ] && [ -f /boot/config/go ]; }; then
  UNRAID_SERVER_RC=0
  read_server_record /boot/config/custom/fivenines_agent/updater.conf any || UNRAID_SERVER_RC=$?
  if [ "$UNRAID_SERVER_RC" != "1" ]; then
    # This host's own server, and no other.
    exit_with_error "UNRAID detected. This update script only supports systemd and OpenRC installs.
Re-run the setup script of your server (${SERVER_URL:-the server= line of /boot/config/custom/fivenines_agent/updater.conf})
instead: it updates an existing UNRAID install in place. Download it from
${SERVER_URL:-https://HOST}/agent/latest/fivenines_setup.sh, then:
  sudo bash fivenines_setup.sh \$(cat /boot/config/custom/fivenines_agent/TOKEN) --server ${SERVER_URL:-HOST}"
  fi
  exit_with_error "UNRAID detected. This update script only supports systemd and OpenRC installs.
Re-run the setup script instead -- it updates an existing UNRAID install in
place and keeps your token:
  wget -T 3 -q -O fivenines_setup.sh \\
    https://releases.fivenines.io/latest/fivenines_setup.sh \\
    && sudo bash fivenines_setup.sh \$(cat /boot/config/custom/fivenines_agent/TOKEN)"
fi

# Refuse a host no release has a binary for, also BEFORE the agent is stopped
# (issue #170).
select_agent_binary || exit_with_error "No agent binary runs on this host -- nothing was changed."

# Refuse BEFORE the agent is stopped if this host cannot verify a release at
# all. "No openssl" is a property of the host, so it fails every single time:
# discovering it after the stop would leave the host unmonitored on every
# update attempt (issue #154).
verification_preflight "with-startup-files" || exit_with_error "Cannot verify a release on this host -- nothing was changed and the agent is still running."

acquire_setup_lock

# BINARY_NAME was chosen by select_agent_binary, before anything else.
INSTALL_DIR="/opt/fivenines"

TARBALL_NAME="${BINARY_NAME}.tar.gz"

# The CI harness pre-places a tarball at the old, predictable path; it is
# copied into the private work directory rather than used in place, so the
# verified-then-extracted file is one nothing else can swap underneath us.
PREPLACED_TARBALL="/tmp/${TARBALL_NAME}"
WORK_DIR=$(make_work_dir) || exit_with_error "Failed to create a private temporary directory"
# A server of your own (fivenines_setup.sh --server): everything below comes
# from it alone. A record that cannot be used stops the update, which never
# goes on from fivenines.io in its place.
SERVER_RC=0
read_server_record /etc/fivenines_updater.conf 0 || SERVER_RC=$?
if [ "$SERVER_RC" = "2" ]; then
  exit_with_error "The server recorded in /etc/fivenines_updater.conf (server=, ca_file=) cannot be used: another account than root can write that file, or a line is damaged, or the certificate file is gone. Re-run fivenines_setup.sh TOKEN --server HOST[:PORT]. Nothing was changed and the agent is still running."
fi
if [ -n "$SERVER_URL" ]; then
  use_server "$WORK_DIR" || exit_with_error "Nothing was changed and the agent is still running."
fi
TARBALL_PATH="${WORK_DIR}/${TARBALL_NAME}"
AGENT_DIR="${INSTALL_DIR}/${BINARY_NAME}"
AGENT_EXECUTABLE="${AGENT_DIR}/${BINARY_NAME}"

# Only download_with_fallback sets this; an empty value means the tarball did
# not come from a mirror that publishes a checksum.
DOWNLOAD_SOURCE=""

# Everything the update installs is downloaded and checked while the agent
# still runs: a refusal (a tarball or a service definition that does not
# verify, an older release than the installed one) changes nothing and
# leaves the host monitored.
if [ "${FIVENINES_TEST_MODE:-}" = "1" ] && [ -f "$PREPLACED_TARBALL" ]; then
    print_warning "Using pre-placed tarball at $PREPLACED_TARBALL (test mode)"
    cp "$PREPLACED_TARBALL" "$TARBALL_PATH" || exit_with_error "Failed to stage the pre-placed tarball"
elif [ -n "${FIVENINES_AGENT_URL:-}" ]; then
    print_warning "Using custom agent URL: $FIVENINES_AGENT_URL"
    wget -T 10 -q "$FIVENINES_AGENT_URL" -O "$TARBALL_PATH" || exit_with_error "Failed to download from custom URL"
    print_success "Downloaded from custom URL"
else
    download_with_fallback "$TARBALL_NAME" "$TARBALL_PATH" "${GITHUB_RELEASES_URL}/${TARBALL_NAME}" || exit_with_error "Failed to download agent"
fi

if ! verify_agent_tarball "$TARBALL_PATH" "$TARBALL_NAME"; then
    rm -f "$TARBALL_PATH"
    exit_with_error "Refusing to install an unverified agent tarball. Nothing was changed and the agent is still running."
fi
# The installed release is recorded root's in the install directory
# (record_release_version); an older release than that one is refused.
if ! refuse_older_release "${INSTALL_DIR}/release_version" root; then
    rm -f "$TARBALL_PATH"
    exit_with_error "Refusing to replace the installed agent with an older release. Nothing was changed and the agent is still running."
fi

# The service definition, verified against the same signed manifest before
# it replaces the one on disk (issue #154), also while the agent runs: a
# definition replaced under a running service is read at the daemon-reload
# below, and the previous one stays in place when this one does not verify.
# A copy of the previous one is kept: a failure after the stop that leaves
# the previous agent in place puts it back (restart_agent_and_exit), so the
# previous agent never starts under the new release's definition.
if [ "$SYSTEM_TYPE" = "openrc" ]; then
  SERVICE_DEFINITION=/etc/init.d/fivenines-agent
else
  SERVICE_DEFINITION=/etc/systemd/system/fivenines-agent.service
fi
# A link is kept as a link (cp -P); a copy that fails stops the update
# here, before anything changed.
PREVIOUS_DEFINITION=""
if [ -e "$SERVICE_DEFINITION" ] || [ -L "$SERVICE_DEFINITION" ]; then
  cp -P -p "$SERVICE_DEFINITION" "${WORK_DIR}/previous-definition" \
    || exit_with_error "Could not keep a copy of $SERVICE_DEFINITION. Nothing was changed and the agent is still running."
  PREVIOUS_DEFINITION="${WORK_DIR}/previous-definition"
fi
if [ "${FIVENINES_TEST_MODE:-}" != "1" ]; then
  print_warning "Updating the service file..."
  if [ "$SYSTEM_TYPE" = "openrc" ]; then
    install_verified_release_file "fivenines-agent.openrc" \
      "/etc/init.d/fivenines-agent" 755 \
      || exit_with_error "The service definition could not be verified. Nothing was changed and the agent is still running; re-run this update once the download mirror is healthy."
  else
    install_verified_release_file "fivenines-agent.service" \
      "/etc/systemd/system/fivenines-agent.service" 644 \
      || exit_with_error "The service definition could not be verified. Nothing was changed and the agent is still running; re-run this update once the download mirror is healthy."
  fi
fi

# Put the previous service definition (PREVIOUS_DEFINITION, when one was
# kept) back, through a sibling renamed into place (as
# install_verified_release_file lands one). Non-zero when it could not.
put_back_previous_definition() {
  if [ -z "$PREVIOUS_DEFINITION" ]; then
    return 0
  fi
  if rm -f "${SERVICE_DEFINITION}.fivenines-old" \
    && cp -P -p "$PREVIOUS_DEFINITION" "${SERVICE_DEFINITION}.fivenines-old" \
    && mv -f "${SERVICE_DEFINITION}.fivenines-old" "$SERVICE_DEFINITION"; then
    if command -v restorecon > /dev/null 2>&1; then
      restorecon "$SERVICE_DEFINITION" 2>/dev/null || true
    fi
    return 0
  fi
  rm -f "${SERVICE_DEFINITION}.fivenines-old"
  return 1
}

# Start the agent again on what is installed, and stop with $1: a failure
# after the stop below that left the previous agent in place must not leave
# the host unmonitored.
restart_agent_and_exit() {
  # Run once to the end, also when a signal's trap called it, and start the
  # agent before printing anything: a write to a closed output (a tee the
  # Ctrl-C ended, a dropped ssh session) must not stop it first.
  trap '' INT TERM HUP PIPE
  if [ "${FIVENINES_TEST_MODE:-}" != "1" ]; then
    # The previous definition back first.
    restart_definition_kept=1
    put_back_previous_definition || restart_definition_kept=0
    if [ "$SYSTEM_TYPE" = "openrc" ]; then
      # With SIGPIPE at its default for what the service starts.
      (trap - PIPE; exec rc-service fivenines-agent start) > /dev/null 2>&1 || true
    else
      systemctl daemon-reload > /dev/null 2>&1 || true
      systemctl start fivenines-agent.service > /dev/null 2>&1 || true
    fi
    if [ "$restart_definition_kept" = "0" ]; then
      print_warning "Could not put the previous service definition back: the previous agent was started under this release's."
    fi
    if agent_is_running; then
      print_error "$1
The agent is running again."
      # The previous tree, if the new one was in place, only now, with the
      # signals back: removed as its owner, which can wait on a stalled file
      # system, and an interrupt then leaves it in its holder.
      trap - INT TERM HUP
      remove_previous_agent_tree
      exit 1
    fi
    # The previous tree is kept, and said: the one way back by hand.
    restart_kept=""
    if [ -n "${AGENT_TREE_OLD:-}" ]; then
      restart_kept="
The previous agent is kept in ${AGENT_TREE_OLD}."
    fi
    exit_with_error "$1
The agent is STOPPED and could not be started again -- start it by hand:
  systemctl start fivenines-agent    (or: rc-service fivenines-agent start)${restart_kept}"
  fi
  exit_with_error "$1"
}

# A failure or an interrupt after install_updater_files, before the updater
# ran: the updater and units it replaced, and a single-binary launcher it
# moved aside, back first, then restart_agent_and_exit with $1.
undo_updater_handoff() {
  trap '' INT TERM HUP PIPE
  restore_updater_files
  restore_legacy_launcher || print_error "Could not put ${INSTALL_DIR}/fivenines_agent back from ${INSTALL_DIR}/fivenines_agent.legacy."
  restart_agent_and_exit "$1"
}

# An interrupt while the updater ran (--install-tarball): it ended too, its
# transaction journalled, which its next run closes (a switch it did not
# judge is rolled back). Its units and the agent are started again; the
# service definition is the updater's to put back.
updater_interrupted() {
  trap '' INT TERM HUP PIPE
  if [ "${FIVENINES_TEST_MODE:-}" != "1" ]; then
    start_updater_units > /dev/null 2>&1 || true
    if ! agent_is_running; then
      if [ "$SYSTEM_TYPE" = "openrc" ]; then
        (trap - PIPE; exec rc-service fivenines-agent start) > /dev/null 2>&1 || true
      else
        # The definition the updater may have placed before it ended.
        systemctl daemon-reload > /dev/null 2>&1 || true
        systemctl start fivenines-agent.service > /dev/null 2>&1 || true
      fi
    fi
  fi
  exit_with_error "The update was interrupted while the updater ran: its next run finishes or rolls back the switch.
  Status: /usr/local/libexec/fivenines/fivenines_updater.sh --status"
}

# From here on, an interrupted update starts the agent again on what is
# installed, never leaving it stopped (armed before the stop: a signal during
# it would otherwise end the update with the agent down). SIGPIPE is ignored:
# with the output closed (a tee the Ctrl-C ended, a dropped ssh session),
# the next message would end the run before the agent is started again; its
# writes now fail and the run goes on.
trap '' PIPE
trap 'restart_agent_and_exit "The update was interrupted: the previous agent was left in place."' INT TERM HUP

# stop the agent (skip in test mode)
if [ "${FIVENINES_TEST_MODE:-}" != "1" ]; then
  print_warning "Stopping fivenines-agent service..."
  if [ "$SYSTEM_TYPE" = "openrc" ]; then
    rc-service fivenines-agent stop 2>/dev/null || true
  else
    systemctl stop fivenines-agent.service
  fi
  print_success "Agent stopped"
else
  print_warning "Skipping service stop (test mode)"
fi

# The account's home of the earliest releases, /home/fivenines, is left
# as it is (#404): the agent runs from /opt/fivenines whatever its home, and
# a file the operator put there for it (a ~/.pgpass) stays where it reads
# it (ProtectHome=read-only reads). The uninstaller removes it. Moving it
# (usermod -m) before anything was installed left a failed update starting
# the previous agent from files no longer where its definition said, and
# refused a host where /opt/fivenines already existed.

# The previous tree (and an old single-binary install at the launcher's
# name) goes, the new one is root's, and the launcher at a fixed path for the
# service is a new link, in an install directory root's alone
# (claim_install_dir, install_agent_tree).
claim_install_dir "$INSTALL_DIR" || restart_agent_and_exit "Could not prepare $INSTALL_DIR: nothing was replaced."

# Ceph on Proxmox VE: the copy of the cluster's client settings the agent
# reads, rewritten so a change of monitors reaches it (write_pve_ceph_conf).
# Written here, with the agent stopped, for both paths below: the updater's
# path ends in its own exit 0, and the updater refreshes the copy only at a
# restart it makes, never under --no-service (test mode). Its restart after a
# real switch rewrites it again, which changes nothing.
write_pve_ceph_conf /etc/pve/ceph.conf /etc/fivenines_agent fivenines \
  || exit_with_error "Could not give /etc/fivenines_agent back to the fivenines account. The agent is stopped: run chown fivenines:fivenines /etc/fivenines_agent and chmod 750 /etc/fivenines_agent, then re-run this update."

# The updater the release carries installs it (install_updater_files): 2 is
# a release or a host without one, installed below as before.
UPDATER_RC=0
# Until the updater runs, an interrupt also puts back what
# install_updater_files replaced and the single-binary launcher it moved
# aside: the service would otherwise start no agent.
trap 'undo_updater_handoff "The update was interrupted: the previous agent was left in place."' INT TERM HUP
install_updater_files "$TARBALL_PATH" "$BINARY_NAME" "$AUTO_UPDATE" || UPDATER_RC=$?
if [ "$UPDATER_RC" = "1" ]; then
  undo_updater_handoff "Could not install the updater: the previous agent was not replaced."
fi
if [ "$UPDATER_RC" != "0" ]; then
  trap 'restart_agent_and_exit "The update was interrupted: the previous agent was left in place."' INT TERM HUP
fi
if [ "$UPDATER_RC" = "0" ]; then
  # Before the switch, so the new agent's first capability probe sees them.
  SUDOERS_SKIPPED=0
  if [ "$WITH_SUDOERS" = "1" ]; then
    write_sudoers_rules || SUDOERS_SKIPPED=1
  fi
  if [ -d /etc/fivenines_agent ]; then
    chown fivenines:fivenines /etc/fivenines_agent
    chmod 750 /etc/fivenines_agent
  fi
  if [ -f "/etc/cloudlinux-release" ] && getent group clsupergid >/dev/null 2>&1 \
    && ! id -nG fivenines | grep -qw clsupergid; then
    usermod -a -G clsupergid fivenines
  fi
  # The release's own definition is the updater's to install, and the one
  # it replaces is what a rollback puts back: the previous agent's, not the
  # one installed above for the path without the updater.
  if [ "${FIVENINES_TEST_MODE:-}" != "1" ]; then
    put_back_previous_definition \
      || undo_updater_handoff "Could not put the previous service definition back: the previous agent was left in place."
  fi
  # The updater checks this lock is held by its caller (--lock-held): the
  # subshell execs it, so its parent is this shell. SIGPIPE back at its
  # default, for the agent it starts (a signal ignored when a shell starts
  # cannot be trapped in it); the version is the tarball's own, known only
  # when the tarball verified against the signed manifest.
  set -- --install-tarball "$TARBALL_PATH" --lock-held
  if [ -n "${AGENT_RELEASE_VERSION:-}" ]; then
    set -- "$@" --version "$AGENT_RELEASE_VERSION"
  fi
  if [ "${FIVENINES_TEST_MODE:-}" = "1" ]; then
    set -- "$@" --no-service
  else
    print_warning "Switching to the new version; the updater checks that it runs and reports (a few minutes) and rolls back otherwise..."
  fi
  # An interrupt while it runs ends it too: its journal stays open and the
  # next run closes it (rolls back a switch it did not judge), so only the
  # updater's units and the agent are started here, never a definition put
  # back under it.
  trap 'updater_interrupted' INT TERM HUP
  UPDATER_END=0
  (trap - PIPE; exec sh /usr/local/libexec/fivenines/fivenines_updater.sh "$@") || UPDATER_END=$?
  if [ "$UPDATER_END" = "4" ]; then
    print_warning "The new version is installed. The last steps of its update did not finish (see the updater's lines above): its next run, within the hour, goes on with them. To do it at once, when this script has ended, type as root:
  sh /usr/local/libexec/fivenines/fivenines_updater.sh --once"
  elif [ "$UPDATER_END" != "0" ]; then
    trap '' INT TERM HUP
    rm -f "$TARBALL_PATH"
    # The release was not installed: the active updater and its units as they
    # were (it updates itself only through a release that passed health), and
    # a single-binary launcher moved aside put back.
    restore_updater_files
    restore_legacy_launcher || print_error "Could not put ${INSTALL_DIR}/fivenines_agent back from ${INSTALL_DIR}/fivenines_agent.legacy."
    if [ "${FIVENINES_TEST_MODE:-}" != "1" ]; then
      start_updater_units || true
    fi
    # The updater put the previous definition back itself when it had
    # replaced it: nothing to put back here.
    PREVIOUS_DEFINITION=""
    restart_agent_and_exit "The new version was not installed (see the updater's lines above).
  Status: /usr/local/libexec/fivenines/fivenines_updater.sh --status"
  fi
  # The new agent runs: an interrupt from here only starts it again.
  PREVIOUS_DEFINITION=""
  trap 'restart_agent_and_exit "The update was interrupted: the new agent is in place."' INT TERM HUP
  rm -f "$TARBALL_PATH" "${INSTALL_DIR}/run_agent.sh"
  if [ -n "${IUF_LEGACY:-}" ]; then
    rm -f "$IUF_LEGACY"
  fi
  if [ "${FIVENINES_TEST_MODE:-}" != "1" ]; then
    start_updater_units || print_warning "Could not start the updater's units: automatic updates wait for the next boot."
    if ! agent_is_running; then
      exit_with_error "The agent was updated but did not come back up. Check:
  systemctl status fivenines-agent    (or: rc-service fivenines-agent status)
  journalctl -u fivenines-agent -n 50"
    fi
  fi
  trap - INT TERM HUP
  echo ""
  printf '%b\n' "${BLUE}===============================================================${NC}"
  printf '%b\n' "${BLUE}  Update Complete!${NC}"
  printf '%b\n' "${BLUE}===============================================================${NC}"
  echo ""
  if [ "$AUTO_UPDATE" = "0" ]; then
    print_success "Automatic agent updates are off (/etc/fivenines_updater.conf)."
  fi
  if [ "$SUDOERS_SKIPPED" = "1" ]; then
    print_warning "No sudoers rule was written (see above). The README's Full Monitoring section lists them."
    echo ""
  fi
  warn_unpinned_sudoers_rules
  rm -f fivenines_update.sh 2>/dev/null || true
  exit 0
fi
warn_below_min_version
print_warning "Extracting agent to $INSTALL_DIR..."
tree_rc=0
# No signal cuts the swap short: between moving the previous tree aside and
# putting the new one (or the previous one) in place, the host has neither.
trap '' INT TERM HUP
install_agent_tree "$TARBALL_PATH" "$INSTALL_DIR" "$BINARY_NAME" || tree_rc=$?
if [ "$tree_rc" = "0" ]; then
  # Its release recorded before any signal can end the run: a new tree under
  # the previous release's record would let a later run downgrade it.
  record_release_version "${INSTALL_DIR}/release_version" \
    || print_warning "Could not record the installed release in ${INSTALL_DIR}/release_version."
  # Its SELinux labels before anything can start it (no-op if SELinux is
  # not active): the new tree and the launcher only, never a tree of the
  # install directory that another account may still own.
  if command -v restorecon >/dev/null 2>&1; then
    restorecon -v "$INSTALL_DIR" "${INSTALL_DIR}/fivenines_agent" "${INSTALL_DIR}/release_version" 2>/dev/null || true
    restorecon -Rv "$AGENT_DIR" 2>/dev/null || true
  fi
  # The new agent is in place: an interrupt from here starts it under the
  # new definition, the previous one no longer applies.
  PREVIOUS_DEFINITION=""
  trap 'restart_agent_and_exit "The update was interrupted: the new agent is in place."' INT TERM HUP
else
  trap 'restart_agent_and_exit "The update was interrupted: the previous agent was left in place."' INT TERM HUP
fi
rm -f "$TARBALL_PATH"
case "$tree_rc" in
        0) ;;
        1) restart_agent_and_exit "Failed to extract the agent: the previous one was left in place." ;;
        2) restart_agent_and_exit "No agent executable in the tarball at $AGENT_EXECUTABLE: the previous agent was left in place." ;;
        3) restart_agent_and_exit "Could not set the owner or modes of the new agent, move it into place or link its launcher: the previous one was left in place." ;;
        *) exit_with_error "The new agent could not be put in place in ${INSTALL_DIR}, and the previous agent could not be put back: the agent cannot start. Re-run this update." ;;
esac

# Remove old wrapper script if it exists
rm -f "${INSTALL_DIR}/run_agent.sh"

# Heal installs set up before the config dir was owned by the agent user:
# without ownership of /etc/fivenines_agent the agent can never persist
# MACHINE_ID, so a reinstall on such a box enrolls a duplicate host.
if [ -d /etc/fivenines_agent ]; then
        chown fivenines:fivenines /etc/fivenines_agent
        chmod 750 /etc/fivenines_agent
fi

# CloudLinux: ensure fivenines is in clsupergid group for proper permissions
if [ -f "/etc/cloudlinux-release" ]; then
        print_success "CloudLinux detected"
        if getent group clsupergid >/dev/null 2>&1; then
                if ! id -nG fivenines | grep -qw clsupergid; then
                        print_success "Adding fivenines user to clsupergid group"
                        usermod -a -G clsupergid fivenines
                fi
        fi
fi

print_success "Agent updated successfully at $AGENT_DIR"

# Before the restart, so the agent's first capability probe sees them. Not
# fatal: the agent runs without them, as it did before this update.
SUDOERS_SKIPPED=0
if [ "$WITH_SUDOERS" = "1" ]; then
  write_sudoers_rules || SUDOERS_SKIPPED=1
fi

# Restart (skip in test mode)
if [ "${FIVENINES_TEST_MODE:-}" != "1" ]; then
  if [ "$SYSTEM_TYPE" != "openrc" ]; then
    print_warning "Reloading the systemd daemon..."
    systemctl daemon-reload
  fi

  # Restart the agent
  if [ "$SYSTEM_TYPE" = "openrc" ]; then
    print_warning "Restarting fivenines-agent service..."
  else
    print_warning "Restarting fivenines-agent service (systemd waits until the agent is ready, 5 minutes at most)..."
  fi
  if [ "$SYSTEM_TYPE" = "openrc" ]; then
    # With SIGPIPE at its default for what the service starts.
    (trap - PIPE; exec rc-service fivenines-agent restart)
  else
    systemctl restart fivenines-agent.service
  fi
  # Checked: an update that ends in "Agent restarted" and exit 0 while the
  # agent is down turns a visible failure (a bad unit, 216/GROUP on a
  # stripped image, 226/NAMESPACE on an OpenVZ kernel) into a host that has
  # simply stopped reporting, and automation that shells out to this script
  # records success.
  if ! agent_is_running; then
    # The previous tree is kept, and said: the one way back by hand.
    update_kept=""
    if [ -n "$AGENT_TREE_OLD" ]; then
      update_kept="
The previous agent is kept in ${AGENT_TREE_OLD}."
    fi
    exit_with_error "The agent was updated but did not come back up. Check:
  systemctl status fivenines-agent    (or: rc-service fivenines-agent status)
  journalctl -u fivenines-agent -n 50${update_kept}"
  fi
  print_success "Agent restarted"
else
  print_warning "Skipping service restart (test mode)"
fi
trap - INT TERM HUP
# The previous tree only now, the agent running again: removed as its owner,
# which can wait on a stalled file system (remove_as_owner); an interrupt
# then leaves it in its holder, nothing else.
remove_previous_agent_tree

echo ""
printf '%b\n' "${BLUE}===============================================================${NC}"
printf '%b\n' "${BLUE}  Update Complete!${NC}"
printf '%b\n' "${BLUE}===============================================================${NC}"
echo ""
if [ "$SUDOERS_SKIPPED" = "1" ]; then
  print_warning "No sudoers rule was written (see above). The README's Full Monitoring section lists them."
  echo ""
fi
warn_unpinned_sudoers_rules

# Remove the update script
rm -f fivenines_update.sh 2>/dev/null || true
