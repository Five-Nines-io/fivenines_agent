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
# digest is checked last, over the whole file, whichever way it came, and
# decides alone.
#
# Every request gets three tries, the ranges 10 minutes in all and the plain
# download an hour, and the log says which try answered.
set -euo pipefail

url=$1
sha256=$2
out=$3
ranges=${FN_ISO_RANGES:-16}

# A connection that stalls for a minute has failed, and nothing outlives the
# deadline of what it is part of (never 0, which curl reads as no limit).
request() {
    local left=$((deadline - SECONDS))
    curl -fsS --connect-timeout 30 --speed-limit 1024 --speed-time "${FN_ISO_STALL:-60}" \
        --max-time $((left > 0 ? left : 1)) "$@"
}

# tries NAME COMMAND...: up to three times, while there is time left.
tries() {
    local name=$1 try
    shift
    for try in 1 2 3; do
        [ "$SECONDS" -lt "$deadline" ] || break
        if "$@"; then
            echo "$name: try $try answered, $((SECONDS - began)) s after the start"
            return 0
        fi
        echo "$name: try $try failed, $((SECONDS - began)) s after the start"
        [ "$try" = 3 ] || sleep $((try * ${FN_ISO_PAUSE:-1}))
    done
    return 1
}

# Every range comes from the same final URL, resolved once, by a HEAD:
# --max-filesize would refuse a redirect that carries a body.
resolve() {
    final_url=$(request -IL -o /dev/null -w '%{url_effective}' "$url")
}

# The size is in the answer to the first byte: "bytes 0-0/<size>", the last
# one should the header come twice.
read_size() {
    request -r 0-0 --max-filesize 1 -o /dev/null -D "$work/headers" "$final_url" || return 1
    size=$(tr -d '\r' < "$work/headers" | sed -n 's|^[Cc]ontent-[Rr]ange: bytes 0-0/\([1-9][0-9]\{0,11\}\)$|\1|p' | tail -n 1)
    [ -n "$size" ]
}

# One range, written at its place in the file. --max-filesize refuses, before
# the body, an answer longer than the range asked for (a 200 with the whole
# file). What came is then checked: the status, the length and the range, so
# a short answer is a failed try. A new try starts the range again: curl's own
# --retry would append to the pipe.
fetch_range() {
    local first=$1 last=$2 length=$(($2 - $1 + 1))
    local answer=$work/$1
    request --max-filesize "$length" -r "$first-$last" \
        -w '%{stderr}\n%{http_code} %{size_download} %header{content-range}\n' "$final_url" 2> "$answer" |
        dd of="$out" bs=1M seek="$first" oflag=seek_bytes conv=notrunc status=none &&
        [ "$(tail -n 1 "$answer")" = "206 $length bytes $first-$last/$size" ] && return 0
    echo "range $first-$last: $(tr -s '\n' ' ' < "$answer")"
    return 1
}

fetch_ranges() {
    local part first last pid failed=0 pids=()
    tries "final address" resolve || return 1
    tries "size" read_size || return 1
    part=$(((size + ranges - 1) / ranges))
    truncate -s "$size" "$out"
    for ((first = 0; first < size; first += part)); do
        last=$((first + part - 1))
        [ "$last" -lt "$size" ] || last=$((size - 1))
        tries "range $first-$last" fetch_range "$first" "$last" &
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
deadline=$((SECONDS + ${FN_ISO_RANGES_LIMIT:-600}))
if fetch_ranges; then
    echo "Downloaded in $ranges ranges in $((SECONDS - began)) s"
else
    echo "::warning::The server did not answer every range: one plain download instead"
    rm -f "$out"
    deadline=$((SECONDS + 3600))
    tries "whole file" request -L -o "$out" "$url"
    echo "Downloaded whole in $((SECONDS - began)) s"
fi
echo "$sha256  $out" | sha256sum -c -
