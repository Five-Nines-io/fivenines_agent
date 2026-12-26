#!/bin/sh
# Publishes the plain manifest of the Kubernetes agent, for the release's job
# publish-kubernetes-manifest (.github/workflows/build-release.yml):
#
#   kubernetes-manifest.sh DIRECTORY PLACE
#
# puts DIRECTORY/kubernetes.yaml in the bucket $BUCKET of rclone's remote "r2",
# then reads https://releases.fivenines.io/PLACE/kubernetes.yaml as anybody
# would: the very same bytes, or it fails. PLACE is "latest", or a release's
# tag, where a manifest that is already there is never replaced.
set -eu
PAUSES=${PAUSES-5 15 30 60}

[ "$#" -eq 2 ] || { sed -n '5s/^# *//p' "$0" >&2; exit 2; }
kept="Cache-Control: no-cache, must-revalidate"
[ "$2" = latest ] || kept="Cache-Control: max-age=31536000, immutable"
# "rclone copyto" replaces the file whatever --immutable says: v1.75.1 looks at
# it for a directory alone.
once=--immutable
[ "$2" != latest ] || once=--verbose
rclone copy "$1/" "r2:$BUCKET/$2/" --include /kubernetes.yaml "$once" --checksum \
  --s3-no-check-bucket --header-upload "$kept"

url=https://releases.fivenines.io/$2/kubernetes.yaml
read_back=$(mktemp)
trap 'rm -f "$read_back"' EXIT
for pause in $PAUSES last; do
  if curl -fsS --max-time 30 -o "$read_back" "$url" && cmp "$read_back" "$1/kubernetes.yaml"; then
    echo "$url is what was published"
    exit 0
  fi
  [ "$pause" = last ] || sleep "$pause"
done
echo "::error::$url does not give what was published. \"Re-run failed jobs\" tries again."
exit 1
