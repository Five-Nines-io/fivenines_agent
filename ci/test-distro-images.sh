#!/bin/sh
# Runs ci/test-distro.sh in several images at once, a container each, and
# reports them one by one: a failing image stops and hides none of the others.
#
# Usage: sh ci/test-distro-images.sh VARIANT AGENT_DIR OUTPUT_DIR IMAGE...
#   VARIANT     binary variant (linux-amd64, alpine-arm64, ...)
#   AGENT_DIR   directory holding the extracted fivenines-agent-VARIANT/
#   OUTPUT_DIR  where each image's log and test files go, in a directory each
#
# Each image gets a collapsible group in the job's log, its line in the step
# summary with the number of its checks, and an error annotation naming it
# when it fails. An image that leaves no results counts as a failure whatever
# its container's exit code, and so does a number of results that is not the
# number of images. Give it about one image per core.

set -u

[ "$#" -ge 4 ] || { echo "usage: $0 VARIANT AGENT_DIR OUTPUT_DIR IMAGE..." >&2; exit 2; }
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VARIANT=$1
AGENT_DIR="$(cd "$2" && pwd)" || exit 2
mkdir -p "$3" || exit 2
OUTPUT_DIR="$(cd "$3" && pwd)" || exit 2
shift 3
EXPECTED=$#
SUMMARY="${GITHUB_STEP_SUMMARY:-/dev/null}"
# Seconds an image may take (1 to 2 minutes, 5 on a slow mirror).
IMAGE_TIMEOUT=900
KILL_TIMEOUT=30

# musl's ldd is no glibc ldd: that check is for the glibc builds.
case "$VARIANT" in
  alpine-*) SKIP_LDD=1 ;;
  *) SKIP_LDD=0 ;;
esac

# $1 number, $2 image
run_image() {
  dir="$OUTPUT_DIR/$1"
  name="distro-$$-$1"
  start=$(date +%s)
  mkdir -p "$dir/files"
  # KILL for the client: it passes a TERM on to the container's first process,
  # a shell that ignores it, and both would stay.
  timeout -s KILL "$IMAGE_TIMEOUT" docker run --rm --name "$name" \
    -v "$AGENT_DIR:/agent:ro" \
    -v "$ROOT:/scripts:ro" \
    -v "$dir/files:/test-output" \
    -e BINARY_VARIANT="$VARIANT" \
    -e AGENT_DIR=/agent \
    -e SCRIPTS_DIR=/scripts \
    -e SKIP_LDD="$SKIP_LDD" \
    -e FIVENINES_TEST_MODE=1 \
    -e TEST_OUTPUT_DIR=/test-output \
    "$2" sh /scripts/ci/test-distro.sh > "$dir/log" 2>&1 < /dev/null
  rc=$?
  seconds=$(($(date +%s) - start))
  # GNU's timeout answers 137 after a KILL, Ubuntu 26.04's 124.
  if { [ "$rc" -eq 137 ] || [ "$rc" -eq 124 ]; } && [ "$seconds" -ge "$IMAGE_TIMEOUT" ]; then
    # Only the client ended: the container is stopped by its name. Bounded,
    # since a daemon that no longer answers must not hide the other images.
    if timeout -s KILL "$KILL_TIMEOUT" docker kill "$name" > /dev/null 2>&1; then
      echo "Stopped after ${IMAGE_TIMEOUT}s" >> "$dir/log"
    else
      echo "Given up after ${IMAGE_TIMEOUT}s: its container could not be stopped" >> "$dir/log"
    fi
  fi
  echo "$seconds" > "$dir/seconds"
  echo "$rc" > "$dir/rc"
  echo "$2: done in ${seconds}s"
}

# $1 image directory, $2 PASS, FAIL or SKIP: the count its summary printed
count() {
  sed -n "s/^  $2: \([0-9][0-9]*\)\$/\1/p" "$1/log" | tail -n 1
}

echo "Running $EXPECTED images at once: $*"
i=0
for image in "$@"; do
  i=$((i + 1))
  run_image "$i" "$image" &
done
wait

{
  echo "### Distro tests: $VARIANT"
  echo ""
  echo "| Image | Result | Pass | Fail | Skip | Seconds |"
  echo "|-------|--------|------|------|------|---------|"
} >> "$SUMMARY"

FAILED=0
RESULTS=0
i=0
for image in "$@"; do
  i=$((i + 1))
  dir="$OUTPUT_DIR/$i"
  rc=$(cat "$dir/rc" 2> /dev/null || echo none)
  pass=$(count "$dir" PASS)
  fail=$(count "$dir" FAIL)
  skip=$(count "$dir" SKIP)
  why=""
  if [ -s "$dir/files/test-results.md" ] && [ "${pass:-0}" -gt 0 ]; then
    RESULTS=$((RESULTS + 1))
  else
    why="no test results"
  fi
  if [ "$rc" != 0 ]; then
    why="exit code $rc${why:+, $why}"
    failing=$(awk -F ' \\| ' '$2 == "FAIL" { sub(/^\| /, "", $1); printf "%s%s", sep, $1; sep = ", " }' \
      "$dir/files/test-results.md" 2> /dev/null)
    why="$why${failing:+: $failing}"
  fi

  echo "::group::$image ($VARIANT)"
  cat "$dir/log"
  echo "::endgroup::"
  counts="pass ${pass:--}, fail ${fail:--}, skip ${skip:--}"
  if [ -z "$why" ]; then
    verdict=ok
    echo "ok   $image ($counts)"
  else
    verdict="**FAILED**"
    FAILED=$((FAILED + 1))
    echo "FAIL $image ($counts): $why"
    echo "::error title=$image ($VARIANT)::$why"
  fi
  echo "| $image | $verdict | ${pass:--} | ${fail:--} | ${skip:--} | $(cat "$dir/seconds" 2> /dev/null) |" >> "$SUMMARY"
done

echo "" >> "$SUMMARY"
i=0
while [ "$i" -lt "$EXPECTED" ]; do
  i=$((i + 1))
  cat "$OUTPUT_DIR/$i/files/test-results.md" >> "$SUMMARY" 2> /dev/null
done

echo "Images: $EXPECTED, with results: $RESULTS, failed: $FAILED"
if [ "$RESULTS" -ne "$EXPECTED" ]; then
  echo "::error title=Distro tests ($VARIANT)::$RESULTS results for $EXPECTED images"
  exit 1
fi
[ "$FAILED" -eq 0 ]
