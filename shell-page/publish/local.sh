#!/bin/sh
# Serves dist/ with the host's own server, on this machine, and holds it to check.mjs: the
# tests' host (test/answers.mjs) answers as we believe the real one does, and this is the
# proof. Needs dist/ and the packages of this folder.
set -eu
cd "$(dirname "$0")"
site=http://127.0.0.1:${PORT:-18788}
export WRANGLER_SEND_METRICS=false WRANGLER_HIDE_BANNER=true CI=1

node node_modules/wrangler/bin/wrangler.js pages dev ../dist --ip 127.0.0.1 --port "${PORT:-18788}" \
  --compatibility-date 2026-12-01 > local.log 2>&1 &
server=$!
trap 'kill "$server" 2>/dev/null || true' EXIT

tries=0
until curl --silent --output /dev/null --max-time 5 "$site/"; do
  tries=$((tries + 1))
  if [ "$tries" -ge 60 ] || ! kill -0 "$server" 2>/dev/null; then cat local.log; echo "The host's server did not start."; exit 1; fi
  sleep 1
done
node check.mjs "$site"
