#!/bin/sh
# Refuse a release whose MIN_VERSION, the oldest agent version the updaters
# still accept, does not hold. Run by the release job from the checkout of the
# tag, before anything is signed or published:
#
#   sh ci/check-min-version.sh X.Y.Z
#
# MIN_VERSION must be one version, X.Y.Z, in the updaters' own grammar; not
# above the release's own version, which the updaters would then refuse
# themselves; and not below what an earlier release stated: every updater that
# read that one keeps the higher value, so a lower one would only be true for
# the hosts that skipped it. Earlier releases are the vX.Y.Z tags below this
# version: the highest MIN_VERSION among them counts (none in the tag, or one
# the updaters refuse, counts for nothing).
#
# HELD_AT is the highest value a release may state for now. Empty: no limit.
#
# Exit status: 0 it holds, 1 it does not, 2 it cannot be checked.
set -eu

HELD_AT=0.0.0

fail() {
    echo "::error::$1" >&2
    exit 1
}

cannot() {
    echo "::error::cannot check MIN_VERSION: $1" >&2
    exit 2
}

# The updaters' grammar (valid_version in fivenines_updater.sh): three
# numbers of at most four digits, no leading zero. A second line fails it.
valid_version() {
    [ "$(printf '%s\n' "$1" | wc -l)" -eq 1 ] || return 1
    printf '%s\n' "$1" | LC_ALL=C grep -Eq '^(0|[1-9][0-9]{0,3})(\.(0|[1-9][0-9]{0,3})){2}$'
}

# Is version $1 below version $2? Each part compared as a number.
below() {
    awk -v a="$1" -v b="$2" 'BEGIN {
        split(a, x, "."); split(b, y, ".")
        for (i = 1; i <= 3; i++) {
            if (x[i] + 0 != y[i] + 0) exit !(x[i] + 0 < y[i] + 0)
        }
        exit 1
    }'
}

VERSION="${1:-}"
valid_version "$VERSION" || cannot "usage: check-min-version.sh X.Y.Z (got '${VERSION}')"
[ -f MIN_VERSION ] || fail "MIN_VERSION is missing at the root of the repository."
MIN=$(cat MIN_VERSION)
if ! valid_version "$MIN" || ! printf '%s\n' "$MIN" | cmp -s - MIN_VERSION; then
    fail "MIN_VERSION must hold one version, X.Y.Z, a newline and nothing else (got '${MIN}')."
fi
if [ -n "$HELD_AT" ] && below "$HELD_AT" "$MIN"; then
    fail "MIN_VERSION (${MIN}) must stay at ${HELD_AT} for now. See 'The oldest version the updaters accept' in CONTRIBUTING.md."
fi
if below "$VERSION" "$MIN"; then
    fail "MIN_VERSION (${MIN}) is above the release's own version (${VERSION}): the updaters would refuse this release."
fi

# Every earlier tag must be here: a clone that lacks some would pass a value
# one of them forbids.
[ "$(git rev-parse --is-shallow-repository)" = "false" ] || cannot "this clone is shallow (fetch-depth: 0 fetches every tag)."
[ -n "$(git tag -l "v${VERSION}")" ] || cannot "tag v${VERSION} is not in this clone: were the tags fetched?"
TAGS=$(git tag -l 'v*') || cannot "git tag failed."
HIGHEST=0.0.0
HIGHEST_TAG=""
for tag in $TAGS; do
    released="${tag#v}"
    if ! valid_version "$released" || ! below "$released" "$VERSION"; then
        continue
    fi
    listed=$(git ls-tree --name-only "refs/tags/${tag}" MIN_VERSION) || cannot "git ls-tree ${tag} failed."
    if [ -z "$listed" ]; then
        continue
    fi
    stated=$(git show "refs/tags/${tag}:MIN_VERSION") || cannot "git show ${tag}:MIN_VERSION failed."
    if ! valid_version "$stated" || below "$released" "$stated"; then
        continue
    fi
    if below "$HIGHEST" "$stated"; then
        HIGHEST="$stated"
        HIGHEST_TAG="$tag"
    fi
done
if below "$MIN" "$HIGHEST"; then
    fail "MIN_VERSION (${MIN}) is below ${HIGHEST}, which ${HIGHEST_TAG} states: it never goes down. Set it to ${HIGHEST} or higher."
fi
echo "MIN_VERSION ${MIN} holds for release ${VERSION} (highest stated before: ${HIGHEST}${HIGHEST_TAG:+, ${HIGHEST_TAG}})."
