#!/usr/bin/env bash
# Download a large file in parallel byte ranges, then check its SHA-256.
#
# Usage: download-iso.sh URL SHA256 OUT
#
# Microsoft's servers give one connection 10 to 20 MB/s and an evaluation ISO
# is 5 GB: one download took 6 to 11 minutes of the domain-controller job, 16
# ranges take under one. Anything but a clean answer to every range (a server
# that ignores ranges and answers 200 with the whole file, a size it does not
# give, a range that keeps failing) falls back to one plain download. The
# digest is checked last, whichever way the file came, and decides alone.
set -euo pipefail

url=$1
sha256=$2
out=$3
ranges=${FN_ISO_RANGES:-16}

# One range, written at its place in the file. --max-filesize refuses, before
# the body, an answer longer than the range asked for (a 200 with the whole
# file); the status is checked too, for an answer with no length. A failed
# try starts the range again: curl's own --retry would append to the pipe. A
# range that stalls for a minute has failed too.
fetch_range() {
    local first=$1 last=$2 status=$3 try
    for try in 1 2 3; do
        if curl -fsS --connect-timeout 30 --speed-limit 1024 --speed-time 60 \
            --max-filesize $((last - first + 1)) -r "$first-$last" \
            -w '%{stderr}%{http_code}\n' "$final_url" 2> "$status" |
            dd of="$out" bs=1M seek="$first" oflag=seek_bytes conv=notrunc status=none &&
            [ "$(tail -n 1 "$status")" = 206 ]; then
            return 0
        fi
        echo "range $first-$last, try $try: $(tr '\n' ' ' < "$status")" >&2
        sleep "$try"
    done
    return 1
}

fetch_ranges() {
    # Every range comes from the same final URL, resolved once.
    final_url=$(curl -fsSL --retry 3 -r 0-0 --max-filesize 1 -o /dev/null -D "$work/headers" -w '%{url_effective}' "$url") || return 1
    local size part first last pid failed=0 pids=()
    # The last Content-Range is the final answer's: "bytes 0-0/<size>".
    size=$(tr -d '\r' < "$work/headers" | sed -n 's|^[Cc]ontent-[Rr]ange: bytes 0-0/\([0-9][0-9]*\)$|\1|p' | tail -n 1)
    [ -n "$size" ] || return 1
    part=$(((size + ranges - 1) / ranges))
    truncate -s "$size" "$out"
    for ((first = 0; first < size; first += part)); do
        last=$((first + part - 1))
        [ "$last" -lt "$size" ] || last=$((size - 1))
        fetch_range "$first" "$last" "$work/$first" &
        pids+=($!)
    done
    for pid in "${pids[@]}"; do
        wait "$pid" || failed=1
    done
    return "$failed"
}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
began=$SECONDS
rm -f "$out"
if fetch_ranges; then
    echo "Downloaded in $ranges ranges in $((SECONDS - began)) s"
else
    echo "The server did not answer every range: one plain download instead" >&2
    rm -f "$out"
    curl -fsSL --retry 3 -o "$out" "$url"
    echo "Downloaded whole in $((SECONDS - began)) s"
fi
echo "$sha256  $out" | sha256sum -c -
