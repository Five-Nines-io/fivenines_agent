#!/bin/sh
# Fail when an ELF file under DIR needs a glibc symbol version above FLOOR
# (default 2.17, CentOS 7's glibc, the manylinux2014 floor the Linux binaries
# keep).
#
# Usage: sh ci/check-glibc-floor.sh DIR [FLOOR]
#
# py2exe.sh runs it on the PyInstaller tree of every manylinux build (amd64,
# arm64 and both Synology variants) before the tree becomes an artifact: the
# test-distro matrix runs the binary on centos:7, but a library that needs a
# newer glibc fails there only once it is loaded, and the Synology builds never
# reach the matrix. A file is an ELF file by its first four bytes, never by
# whether readelf reads it: readelf crashes on some of the tree's data files.
# A file is checked through the versions its dynamic section NEEDS (readelf's
# "Version needs" section), never the versions a library defines itself.
# GLIBC_ABI_DT_RELR (packed relocations) dates from glibc 2.36 and counts as
# 2.36; any other GLIBC_ABI_ marker cannot be dated here and fails the check;
# GLIBC_PRIVATE is not compared.
#
# Whatever it cannot read fails the check rather than passing it: readelf
# exits 0 after some errors (a section table past the end of the file), so
# anything it writes on stderr counts as a failure, and a file whose dynamic
# section declares version needs (DT_VERNEED) that `readelf -V` does not list
# (its section headers stripped) is not read as needing nothing. Every step is
# checked on its own, never through a pipeline whose status is its last
# command's.
#
# Exit 0 when every file is at or below FLOOR, 1 when one is above it, 2 when
# the check cannot run (no readelf, a FLOOR that is not a version such as 2.17,
# a file it cannot read, no ELF file found).
set -eu

# readelf's headers and field names are translated under a locale binutils has
# a catalog for; matched in another language, no file would read as needing
# anything and the check would pass without checking.
LC_ALL=C
export LC_ALL
unset LANGUAGE
# A readelf that crashes leaves no core file in the tree being checked.
ulimit -c 0 2> /dev/null || true

dir="${1:?usage: check-glibc-floor.sh DIR [FLOOR]}"
floor="${2-2.17}"
case "$floor" in
    [0-9]*.*[0-9])
        case "$floor" in
            *[!0-9.]* | *..*) floor_ok=0 ;;
            *) floor_ok=1 ;;
        esac
        ;;
    *) floor_ok=0 ;;
esac
if [ "$floor_ok" -ne 1 ]; then
    echo "check-glibc-floor: the floor must be a version such as 2.17, not '$floor'" >&2
    exit 2
fi

cannot() {
    echo "check-glibc-floor: $1: the glibc floor cannot be checked" >&2
    exit 2
}

if ! command -v readelf > /dev/null 2>&1; then
    cannot "readelf not found"
fi
if [ ! -d "$dir" ]; then
    cannot "$dir is not a directory"
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
find "$dir" -type f > "$work/files" || cannot "cannot list $dir"
: > "$work/above"

# The newest of the versions in a file, one a line, in $newest ("" when none).
newest_in() {
    sort -uV "$1" > "$work/sorted" || cannot "sort -V failed"
    newest=""
    while IFS= read -r line; do
        newest="$line"
    done < "$work/sorted"
}

# Whether version $2 is above version $1.
is_above() {
    [ "$1" != "$2" ] || return 1
    printf '%s\n%s\n' "$1" "$2" > "$work/pair" || cannot "cannot write $work/pair"
    newest_in "$work/pair"
    [ "$newest" = "$2" ]
}

# readelf FILE OPTIONS... into $work/out: any failure, or any word readelf
# writes on stderr, stops the check.
read_elf() {
    target="$1"
    shift
    status=0
    readelf "$@" "$target" > "$work/out" 2> "$work/error" || status=$?
    if [ "$status" -ne 0 ] || [ -s "$work/error" ]; then
        cat "$work/error" >&2
        cannot "readelf $1 cannot read $target"
    fi
}

elf=0
highest=""
highest_file=""
while IFS= read -r file; do
    dd if="$file" of="$work/head" bs=4 count=1 2> /dev/null || cannot "cannot read $file"
    od -An -tx1 "$work/head" > "$work/magic" || cannot "od failed on $file"
    magic=$(tr -d ' \n' < "$work/magic")
    [ "$magic" = "7f454c46" ] || continue
    elf=$((elf + 1))
    read_elf "$file" -V -W
    mv "$work/out" "$work/versions"
    read_elf "$file" -d -W
    verneed=0
    grep -q '(VERNEED)' "$work/out" || verneed=$?
    listed=0
    grep -q '^Version needs section' "$work/versions" || listed=$?
    [ "$verneed" -le 1 ] && [ "$listed" -le 1 ] || cannot "grep failed on $file"
    if [ "$verneed" -eq 0 ] && [ "$listed" -eq 1 ]; then
        cannot "$file declares version needs (DT_VERNEED) that readelf -V does not list"
    fi
    awk '/^Version needs section/ { n = 1; next } /^Version (symbols|definition) section/ { n = 0 } n' \
        "$work/versions" > "$work/window" || cannot "awk failed on $file"
    sed -n 's/.*Name: \(GLIBC_[A-Za-z0-9_.]*\).*/\1/p' "$work/window" > "$work/names" \
        || cannot "sed failed on $file"
    status=0
    grep -v -e '^GLIBC_[0-9][0-9.]*$' -e '^GLIBC_PRIVATE$' -e '^GLIBC_ABI_DT_RELR$' \
        "$work/names" > "$work/unknown" || status=$?
    [ "$status" -le 1 ] || cannot "grep failed on $file"
    while IFS= read -r name; do
        printf '  %s needs %s, which this check cannot date\n' "$file" "$name" >> "$work/above"
    done < "$work/unknown"
    sed -n 's/^GLIBC_\([0-9][0-9.]*\)$/\1/p' "$work/names" > "$work/numbers" \
        || cannot "sed failed on $file"
    status=0
    grep -q '^GLIBC_ABI_DT_RELR$' "$work/names" || status=$?
    case "$status" in
        0) echo 2.36 >> "$work/numbers" ;;
        1) ;;
        *) cannot "grep failed on $file" ;;
    esac
    newest_in "$work/numbers"
    needed="$newest"
    [ -n "$needed" ] || continue
    if [ -z "$highest" ] || is_above "$highest" "$needed"; then
        highest="$needed"
        highest_file="$file"
    fi
    if is_above "$floor" "$needed"; then
        printf '  %s needs GLIBC_%s\n' "$file" "$needed" >> "$work/above"
    fi
done < "$work/files"

if [ "$elf" -eq 0 ]; then
    echo "check-glibc-floor: no ELF file under $dir: nothing was checked" >&2
    exit 2
fi
if [ -s "$work/above" ]; then
    echo "check-glibc-floor: FAILED: these files need a glibc newer than $floor and would not load on CentOS 7:" >&2
    cat "$work/above" >&2
    exit 1
fi
echo "check-glibc-floor: $elf ELF files, none needs a glibc above $floor (highest: GLIBC_${highest:-none}${highest_file:+, $highest_file})"
