#!/bin/sh
# Verify that shared shell functions are consistent across install scripts.
# fivenines_common.sh is the source of truth for shared functions.
#
# This script checks that key functions (detect_libc, the SHA-256 verification
# helpers, etc.) in each install script match the canonical versions in
# fivenines_common.sh.
#
# Usage: sh ci/build-scripts.sh [--check]
#   --check: Exit with error if functions are out of sync (CI mode)

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
COMMON="$SCRIPT_DIR/fivenines_common.sh"
CHECK_MODE=false

if [ "${1:-}" = "--check" ]; then
    CHECK_MODE=true
fi

if [ ! -f "$COMMON" ]; then
    echo "ERROR: fivenines_common.sh not found at $COMMON"
    exit 1
fi

# Functions that must be byte-identical in every install script. The checksum
# and signature helpers are on this list deliberately: they are what stands
# between a tampered tarball and a root-level extract, so a copy that quietly
# drifts in one script is a security regression, not a style nit.
# release_signing_pubkey is here for the same reason - a public key pasted
# into three scripts out of four leaves the fourth verifying nothing.
# select_agent_binary is the one uname -m -> artifact mapping: separate copies
# are how the system scripts came to hand every unknown architecture the amd64
# build while the user scripts refused it (issue #170).
SHARED_FUNCTIONS="detect_libc select_agent_binary make_work_dir compute_sha256 \
sha256_from_sums verify_sha256 release_signing_pubkey verify_sums_signature \
load_release_manifest is_release_version release_version_older refuse_older_release record_release_version \
verification_preflight verify_from_manifest verify_agent_tarball"

# Only the two SYSTEM installers place the startup definitions (systemd unit,
# OpenRC init script, UNRAID boot script), so only they carry the helper that
# verifies one before it lands. Checked in its own list rather than added to
# the one above, which would report it "MISSING" from the user scripts that
# have no business installing a service at all. The --with-sudoers helpers
# are system-only for the same reason: they write a root-read sudoers file.
SYSTEM_FUNCTIONS="install_verified_release_file claim_install_dir linked_dir_target install_agent_tree remove_previous_agent_tree remove_as_owner root_only_path root_only_chain sudo_secure_path sudo_is_sudo_rs \
sudoers_tool_path write_sudoers_rules warn_unpinned_sudoers_rules install_updater_files restore_updater_files active_updater_version warn_below_min_version restore_legacy_launcher start_updater_units"

ALL_SCRIPTS="$SCRIPT_DIR/fivenines_setup.sh \
$SCRIPT_DIR/fivenines_update.sh \
$SCRIPT_DIR/fivenines_setup_user.sh \
$SCRIPT_DIR/fivenines_update_user.sh"

SYSTEM_SCRIPTS="$SCRIPT_DIR/fivenines_setup.sh \
$SCRIPT_DIR/fivenines_update.sh"

ERRORS=0

check_function_in() {
    func="$1"
    shift

    CANONICAL=$(sed -n "/^${func}()/,/^}/p" "$COMMON")

    if [ -z "$CANONICAL" ]; then
        echo "ERROR: ${func}() not found in fivenines_common.sh"
        ERRORS=$((ERRORS + 1))
        return
    fi

    for script in "$@"; do
        if [ ! -f "$script" ]; then
            # Never silent: a typo in the hardcoded lists below would
            # otherwise check nothing and still print "All shared functions
            # are in sync", and these lists name the two scripts that install
            # a root-run ExecStart.
            echo "ERROR: ${script} not found (check the script lists)"
            ERRORS=$((ERRORS + 1))
            continue
        fi

        COPY=$(sed -n "/^${func}()/,/^}/p" "$script")

        if [ -z "$COPY" ]; then
            echo "MISSING: ${func}() in $(basename "$script")"
            ERRORS=$((ERRORS + 1))
        elif [ "$CANONICAL" != "$COPY" ]; then
            echo "WARNING: ${func}() in $(basename "$script") differs from fivenines_common.sh"
            ERRORS=$((ERRORS + 1))
        else
            echo "OK: ${func}() in $(basename "$script")"
        fi
    done
}

for func in $SHARED_FUNCTIONS; do
    # The script lists are deliberately word-split into separate arguments.
    # shellcheck disable=SC2086
    check_function_in "$func" $ALL_SCRIPTS
done

for func in $SYSTEM_FUNCTIONS; do
    # The script lists are deliberately word-split into separate arguments.
    # shellcheck disable=SC2086
    check_function_in "$func" $SYSTEM_SCRIPTS
done

# Ceph on Proxmox VE (fivenines_server#3011): the copy of the cluster's
# client settings both system scripts and the background updater (at each
# release switch and rollback, #410) write as root into the agent's config
# directory. Checked on its own line rather than added to SYSTEM_FUNCTIONS.
# The script list is deliberately word-split into separate arguments.
# shellcheck disable=SC2086
check_function_in write_pve_ceph_conf $SYSTEM_SCRIPTS "$SCRIPT_DIR/fivenines_updater.sh"

# The system uninstaller removes what the fivenines account owns in
# /etc/fivenines_agent and /opt/fivenines the same way the installers remove
# a previous agent tree: as that account, never by a root walk of it. And it
# follows a link at /opt/fivenines (#399) only by the installers' rule.
for func in remove_as_owner root_only_path root_only_chain linked_dir_target; do
    check_function_in "$func" "$SCRIPT_DIR/fivenines_uninstall.sh"
done

# A server of your own (--server, #502): what an address is, how a
# certificate file is read, how that server is asked, and where its record
# is. The updates only read the record, and so does the updater, which gets
# its own certificate file; the setups write it too.
for func in server_url make_server_bundle server_get read_server_record; do
    # shellcheck disable=SC2086
    check_function_in "$func" $ALL_SCRIPTS "$SCRIPT_DIR/fivenines_updater.sh"
done
for func in copy_ca_file download_from_server use_server; do
    # shellcheck disable=SC2086
    check_function_in "$func" $ALL_SCRIPTS
done
for func in is_agent_token check_server write_server_record other_settings server_env env_server choose_server; do
    check_function_in "$func" "$SCRIPT_DIR/fivenines_setup.sh" "$SCRIPT_DIR/fivenines_setup_user.sh"
done

# Functions the verification chain DEPENDS on but which cannot be canonical:
# download_with_fallback and download_release_file fetch with wget in the
# system scripts and through download_file (wget or curl) in the user scripts.
# They set and consume DOWNLOAD_SOURCE, which decides whether a root-installed
# startup definition is verified or refused, so drift inside a pair is still a
# security regression. Compare each pair against itself.
PAIR_FUNCTIONS="download_with_fallback download_release_file"

check_function_pair() {
    func="$1"
    a="$2"
    b="$3"

    A_COPY=$(sed -n "/^${func}()/,/^}/p" "$a")
    B_COPY=$(sed -n "/^${func}()/,/^}/p" "$b")

    if [ -z "$A_COPY" ] || [ -z "$B_COPY" ]; then
        echo "MISSING: ${func}() in $(basename "$a") or $(basename "$b")"
        ERRORS=$((ERRORS + 1))
    elif [ "$A_COPY" != "$B_COPY" ]; then
        echo "WARNING: ${func}() differs between $(basename "$a") and $(basename "$b")"
        ERRORS=$((ERRORS + 1))
    else
        echo "OK: ${func}() matches across $(basename "$a") / $(basename "$b")"
    fi
}

for func in $PAIR_FUNCTIONS; do
    check_function_pair "$func" \
        "$SCRIPT_DIR/fivenines_setup.sh" "$SCRIPT_DIR/fivenines_update.sh"
    check_function_pair "$func" \
        "$SCRIPT_DIR/fivenines_setup_user.sh" "$SCRIPT_DIR/fivenines_update_user.sh"
done

# How the user scripts find a user-level agent (agent_pattern: anchored on
# its path, so nothing else is signalled; fivenines_setup.sh --from-user goes
# by the binary each process runs instead, own_agents), writes the scripts that find it
# (write_control_scripts, rewritten by the update), and finds the crontab
# line that starts it (start_spellings). fivenines_setup_user.sh holds the
# reference copy of each.
for script in fivenines_update_user.sh fivenines_uninstall_user.sh; do
    check_function_pair agent_pattern \
        "$SCRIPT_DIR/fivenines_setup_user.sh" "$SCRIPT_DIR/$script"
done
for script in fivenines_setup.sh fivenines_uninstall_user.sh; do
    check_function_pair start_spellings \
        "$SCRIPT_DIR/fivenines_setup_user.sh" "$SCRIPT_DIR/$script"
done
check_function_pair write_control_scripts \
    "$SCRIPT_DIR/fivenines_setup_user.sh" "$SCRIPT_DIR/fivenines_update_user.sh"
check_function_pair agent_started \
    "$SCRIPT_DIR/fivenines_setup_user.sh" "$SCRIPT_DIR/fivenines_update_user.sh"

# The user updater (fivenines_updater.sh in user mode) and the two user
# installers that install it and hand it their verified tarball: how each
# finds the installation's agents (installation_agents, by the binary each
# process runs) and takes the installation's lock (user_lock_script, whose
# text holds a function of its own, so it is compared up to its last
# line), and the installers' shared steps.
for script in fivenines_setup_user.sh fivenines_update_user.sh; do
    check_function_pair installation_agents \
        "$SCRIPT_DIR/fivenines_updater.sh" "$SCRIPT_DIR/$script"
    check_function_pair is_installation_exe \
        "$SCRIPT_DIR/fivenines_updater.sh" "$SCRIPT_DIR/$script"
    A_COPY=$(sed -n '/^user_lock_script()/,/^printf .*lock_path".$/p' "$SCRIPT_DIR/fivenines_updater.sh")
    B_COPY=$(sed -n '/^user_lock_script()/,/^printf .*lock_path".$/p' "$SCRIPT_DIR/$script")
    if [ -z "$A_COPY" ] || [ -z "$B_COPY" ]; then
        echo "MISSING: user_lock_script() in fivenines_updater.sh or $script"
        ERRORS=$((ERRORS + 1))
    elif [ "$A_COPY" != "$B_COPY" ]; then
        echo "WARNING: user_lock_script() differs between fivenines_updater.sh and $script"
        ERRORS=$((ERRORS + 1))
    else
        echo "OK: user_lock_script() matches across fivenines_updater.sh / $script"
    fi
done
# The user uninstaller takes the same lock before it removes anything.
A_COPY=$(sed -n '/^user_lock_script()/,/^printf .*lock_path".$/p' "$SCRIPT_DIR/fivenines_updater.sh")
B_COPY=$(sed -n '/^user_lock_script()/,/^printf .*lock_path".$/p' "$SCRIPT_DIR/fivenines_uninstall_user.sh")
if [ -z "$A_COPY" ] || [ -z "$B_COPY" ]; then
    echo "MISSING: user_lock_script() in fivenines_updater.sh or fivenines_uninstall_user.sh"
    ERRORS=$((ERRORS + 1))
elif [ "$A_COPY" != "$B_COPY" ]; then
    echo "WARNING: user_lock_script() differs between fivenines_updater.sh and fivenines_uninstall_user.sh"
    ERRORS=$((ERRORS + 1))
else
    echo "OK: user_lock_script() matches across fivenines_updater.sh / fivenines_uninstall_user.sh"
fi
for func in stop_installation_agents acquire_user_lock release_user_lock write_start_script \
    point_current active_user_updater_version updater_made install_user_updater_files \
    restore_user_updater_files updater_left_work run_user_updater; do
    check_function_pair "$func" \
        "$SCRIPT_DIR/fivenines_setup_user.sh" "$SCRIPT_DIR/fivenines_update_user.sh"
done

# The uninstaller removes releases/ and updater/ by the same rule.
check_function_pair updater_made \
    "$SCRIPT_DIR/fivenines_setup_user.sh" "$SCRIPT_DIR/fivenines_uninstall_user.sh"

# The setup lock (#322): one run at a time of the three scripts that change
# the system installation. The script that takes it runs as root (through
# sudo in fivenines_setup_user.sh), and the two root scripts release it the
# same way: three copies of one lock, which must not drift into two.
for script in fivenines_update.sh fivenines_setup_user.sh; do
    check_function_pair setup_lock_script \
        "$SCRIPT_DIR/fivenines_setup.sh" "$SCRIPT_DIR/$script"
done
check_function_pair cleanup_on_exit \
    "$SCRIPT_DIR/fivenines_setup.sh" "$SCRIPT_DIR/fivenines_update.sh"

# The updater (fivenines_updater.sh) runs as root on what mirrors serve: it
# carries the installers' own verification chain, the architecture mapping,
# the root-only path checks and the setup lock (one update at a time, manual
# or automatic), which must not drift from theirs.
UPDATER_FUNCTIONS="detect_libc select_agent_binary make_work_dir compute_sha256 \
sha256_from_sums verify_sha256 release_signing_pubkey verify_sums_signature \
is_release_version release_version_older root_only_path root_only_chain remove_as_owner"
for func in $UPDATER_FUNCTIONS; do
    check_function_in "$func" "$SCRIPT_DIR/fivenines_updater.sh"
done
check_function_pair setup_lock_script \
    "$SCRIPT_DIR/fivenines_setup.sh" "$SCRIPT_DIR/fivenines_updater.sh"
# The system uninstaller takes it too: an update running is not removed from
# under itself.
check_function_pair setup_lock_script \
    "$SCRIPT_DIR/fivenines_setup.sh" "$SCRIPT_DIR/fivenines_uninstall.sh"

# What root runs, or what its units run, for the remote shell: a release that only
# root can change.
check_function_pair release_is_roots \
    "$SCRIPT_DIR/fivenines_uninstall.sh" "$SCRIPT_DIR/fivenines_updater.sh"

# How the agent's SELinux modules are unloaded, by the setup before it loads
# its own and by the uninstaller (#481).
check_function_pair remove_selinux_modules \
    "$SCRIPT_DIR/fivenines_setup.sh" "$SCRIPT_DIR/fivenines_uninstall.sh"

# Constants two scripts must agree on, each a whole line. STATE_FILES and
# STATE_FILE_MAX: what fivenines_setup.sh --from-user and
# fivenines_setup_user.sh --from-system carry from one installation to the
# other -- a file one direction drops (the journal allowlist) widens what the
# agent may read. The sudoers marker: fivenines_uninstall.sh removes
# /etc/sudoers.d/fivenines only when its first line is the one
# write_sudoers_rules wrote.
check_line_pair() {
    label="$1"
    a_line="$2"
    b_line="$3"
    where="$4"

    if [ -z "$a_line" ] || [ -z "$b_line" ]; then
        echo "MISSING: ${label} in ${where}"
        ERRORS=$((ERRORS + 1))
    elif [ "$a_line" != "$b_line" ]; then
        echo "WARNING: ${label} differs between ${where}"
        ERRORS=$((ERRORS + 1))
    else
        echo "OK: ${label} matches across ${where}"
    fi
}

for const in STATE_FILES STATE_FILE_MAX; do
    check_line_pair "$const" \
        "$(grep "^${const}=" "$SCRIPT_DIR/fivenines_setup.sh")" \
        "$(grep "^${const}=" "$SCRIPT_DIR/fivenines_setup_user.sh")" \
        "fivenines_setup.sh / fivenines_setup_user.sh"
done

# What a user-level installation consists of: the files fivenines_setup.sh
# --from-user and fivenines_uninstall_user.sh remove, and nothing else in the
# two directories (#313). A file one of them forgets is left behind; one only
# it lists, a file of the user's removed by the other.
for const in USER_INSTALL_FILES USER_CONFIG_FILES; do
    check_line_pair "$const" \
        "$(grep "^${const}=" "$SCRIPT_DIR/fivenines_setup.sh")" \
        "$(grep "^${const}=" "$SCRIPT_DIR/fivenines_uninstall_user.sh")" \
        "fivenines_setup.sh / fivenines_uninstall_user.sh"
done
# And what fivenines_setup_user.sh --from-system takes back when the agent it
# extracted cannot run.
check_line_pair USER_INSTALL_FILES \
    "$(grep "^USER_INSTALL_FILES=" "$SCRIPT_DIR/fivenines_setup.sh")" \
    "$(grep "^USER_INSTALL_FILES=" "$SCRIPT_DIR/fivenines_setup_user.sh")" \
    "fivenines_setup.sh / fivenines_setup_user.sh"

# write_sudoers_rules and warn_unpinned_sudoers_rules both set it: one
# spelling between them, the one the uninstaller removes.
check_line_pair "the sudoers marker" \
    "$(sed -n 's/^    sudoers_marker="\(.*\)"$/\1/p' "$COMMON" | sort -u)" \
    "$(sed -n 's/^SUDOERS_MARKER="\(.*\)"$/\1/p' "$SCRIPT_DIR/fivenines_uninstall.sh")" \
    "fivenines_common.sh / fivenines_uninstall.sh"

if [ "$ERRORS" -gt 0 ]; then
    echo ""
    echo "$ERRORS function(s) out of sync with fivenines_common.sh"
    if [ "$CHECK_MODE" = true ]; then
        exit 1
    fi
else
    echo ""
    echo "All shared functions are in sync."
fi
