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
# reach the matrix. A file is checked through the versions its dynamic section
# NEEDS (readelf's "Version needs" section), never the versions a library
# defines itself. GLIBC_PRIVATE and the other non-numeric versions are not
# compared. Exit 0 when every file is at or below FLOOR, 1 when one is above
# it, 2 when the check cannot run (no readelf, no ELF file found).
set -eu

# readelf's headers and field names are translated under a locale binutils has
# a catalog for; matched in another language, no file would read as needing
# anything and the check would pass without checking.
LC_ALL=C
export LC_ALL
unset LANGUAGE

dir="${1:?usage: check-glibc-floor.sh DIR [FLOOR]}"
floor="${2:-2.17}"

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
    readelf -h "$file" > /dev/null 2>&1 || continue
    elf=$((elf + 1))
    needed=$(readelf -V -W "$file" 2> /dev/null \
        | awk '/^Version needs section/ { n = 1; next } /^Version (symbols|definition) section/ { n = 0 } n' \
        | sed -n 's/.*Name: GLIBC_\([0-9][0-9.]*\).*/\1/p' \
        | sort -uV | tail -n 1)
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
