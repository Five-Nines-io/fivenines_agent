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
# whether readelf reads it: readelf crashes on some of the tree's data files,
# and a file it fails to read must fail the check, not pass it. A file is
# checked through the versions its dynamic section NEEDS (readelf's "Version
# needs" section), never the versions a library defines itself.
# GLIBC_ABI_DT_RELR (packed relocations) dates from glibc 2.36 and counts as
# 2.36; any other GLIBC_ABI_ marker cannot be dated here and fails the check;
# GLIBC_PRIVATE is not compared. Exit 0 when every file is at or below FLOOR, 1
# when one is above it, 2 when the check cannot run (no readelf, a FLOOR that
# is not a dotted number, an ELF file readelf cannot read, no ELF file found).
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
floor="${2:-2.17}"
case "$floor" in
    *[!0-9.]* | .* | *. | *..*)
        echo "check-glibc-floor: the floor must be a version such as 2.17, not $floor" >&2
        exit 2
        ;;
esac

if ! command -v readelf > /dev/null 2>&1; then
    echo "check-glibc-floor: readelf not found: the glibc floor cannot be checked" >&2
    exit 2
fi
if [ ! -d "$dir" ]; then
    echo "check-glibc-floor: $dir is not a directory" >&2
    exit 2
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
find "$dir" -type f > "$work/files"
: > "$work/above"

elf=0
highest=""
highest_file=""
while IFS= read -r file; do
    magic=$(dd if="$file" bs=4 count=1 2> /dev/null | od -An -tx1 | tr -d ' \n')
    [ "$magic" = "7f454c46" ] || continue
    elf=$((elf + 1))
    if ! readelf -V -W "$file" > "$work/versions" 2> "$work/error"; then
        echo "check-glibc-floor: readelf cannot read $file: the glibc floor cannot be checked" >&2
        cat "$work/error" >&2
        exit 2
    fi
    awk '/^Version needs section/ { n = 1; next } /^Version (symbols|definition) section/ { n = 0 } n' \
        "$work/versions" | sed -n 's/.*Name: \(GLIBC_[A-Za-z0-9_.]*\).*/\1/p' > "$work/names"
    if grep -v -e '^GLIBC_[0-9][0-9.]*$' -e '^GLIBC_PRIVATE$' -e '^GLIBC_ABI_DT_RELR$' "$work/names" > "$work/unknown"; then
        while IFS= read -r name; do
            printf '  %s needs %s, which this check cannot date\n' "$file" "$name" >> "$work/above"
        done < "$work/unknown"
    fi
    needed=$( {
        sed -n 's/^GLIBC_\([0-9][0-9.]*\)$/\1/p' "$work/names"
        grep -q '^GLIBC_ABI_DT_RELR$' "$work/names" && echo 2.36
    } | sort -uV | tail -n 1)
    [ -n "$needed" ] || continue
    if [ -z "$highest" ] || [ "$(printf '%s\n%s\n' "$highest" "$needed" | sort -V | tail -n 1)" = "$needed" ]; then
        highest="$needed"
        highest_file="$file"
    fi
    if [ "$needed" != "$floor" ] && [ "$(printf '%s\n%s\n' "$floor" "$needed" | sort -V | tail -n 1)" = "$needed" ]; then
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
