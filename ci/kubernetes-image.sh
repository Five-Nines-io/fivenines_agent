#!/bin/sh
# What the workflows of the Kubernetes agent's image run on a machine with
# Docker (.github/workflows/kubernetes-image.yml).
#
#   kubernetes-image.sh build ARCH ARCHIVE      builds the image for this
#                                               machine's architecture
#   kubernetes-image.sh list ARCHIVE FILE       its components, as SPDX JSON
#   kubernetes-image.sh load ARCHIVE NAME       gives it to Docker
#   kubernetes-image.sh registry PORT           a registry that lasts as long
#                                               as this machine
#
# Everything downloaded is pinned by digest and tried several times: these
# checks stop every pull request, and must not fail for somebody else's reason.
# What comes from Docker Hub is taken from Google's mirror of it when Docker Hub
# does not answer. The base image, on gcr.io, and the Python packages have none.
set -eu
cd "$(dirname "$0")/.."

# The same as BUILDKIT_IMAGE in build-release.yml.
BUILDKIT=moby/buildkit:v0.32.2@sha256:28a898719c18a33f4e8000685287fa36fd0dd9560c6440227d3a732d79bb41d8
SYFT=anchore/syft:v1.58.0@sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03
REGISTRY=registry:3.1.5@sha256:4462e9291b968e7103f505f94c7613450e6939a5e74809470b3984353f116e8e
MIRROR=mirror.gcr.io
PAUSES=${PAUSES-15 30 60}
NOT_OURS="The agent is not at fault: run the job again."

# What is temporary, removed however this ends, with the same exit status. After a
# signal, the trap of EXIT runs because the signal's own trap exits.
work=
trap '[ -z "$work" ] || rm -rf "$work" || :' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

usage() {
  sed -n '5,11s/^# *//p' "$0" >&2
  exit 2
}

# Runs a command until it works, once more after each pause.
again() {
  for pause in $PAUSES last; do
    "$@" && return 0
    [ "$pause" = last ] && return 1
    echo "Failed, tried again in ${pause}s: $*" >&2
    sleep "$pause"
  done
}

pull_once() {
  timeout -k 10 180 docker pull -q "$1" >&2 && found=$1 && return 0
  case $1 in */*) mirrored=$MIRROR/$1 ;; *) mirrored=$MIRROR/library/$1 ;; esac
  timeout -k 10 180 docker pull -q "$mirrored" >&2 && found=$mirrored
}

# Leaves in `found` the name the image came under: the digest is the same.
pull() {
  if ! again pull_once "$1"; then
    echo "::error::$1 could not be downloaded, from Docker Hub nor from $MIRROR. $NOT_OURS"
    exit 1
  fi
}

build() {
  docker buildx build --builder kubernetes-image --platform "linux/$1" \
    --file kubernetes/image/Dockerfile --build-arg "VERSION=$3" \
    --provenance=false --sbom=false --progress=plain \
    --output "type=oci,dest=$2" .
}

[ "$#" -ge 2 ] || usage
what=$1
shift
case $what in
  build)
    [ "$#" -eq 2 ] || usage
    version=$(sed -n 's/^version = "\(.*\)"$/\1/p' pyproject.toml | head -n 1)
    [ -n "$version" ] || { echo "::error::pyproject.toml says no version"; exit 1; }
    work=$(mktemp -d)
    printf '[registry."docker.io"]\n  mirrors = ["%s"]\n' "$MIRROR" > "$work/buildkitd.toml"
    pull "$BUILDKIT"
    docker buildx create --name kubernetes-image --driver docker-container \
      --driver-opt "image=$found" --buildkitd-config "$work/buildkitd.toml" --bootstrap
    if ! again build "$1" "$2" "$version"; then
      echo "::error::The image could not be built. When the log above says that a download failed: $NOT_OURS"
      exit 1
    fi
    ;;
  list)
    [ "$#" -eq 2 ] || usage
    pull "$SYFT"
    docker run --rm --pull=never --network none --tmpfs /tmp \
      -e SYFT_CHECK_FOR_APP_UPDATE=false \
      -v "$(realpath "$1"):/image.tar:ro" "$found" \
      scan oci-archive:/image.tar --source-name fivenines-kubernetes-agent \
      -o spdx-json > "$2"
    ;;
  load)
    [ "$#" -eq 2 ] || usage
    # Not every Docker reads an OCI archive.
    work=$(mktemp -d)
    skopeo copy "oci-archive:$1" "docker-archive:$work/image.tar:$2"
    docker load -i "$work/image.tar"
    ;;
  registry)
    pull "$REGISTRY"
    docker run -d --pull=never --name kubernetes-image-registry \
      -p "127.0.0.1:$1:5000" "$found"
    again curl -fsS -o /dev/null "http://127.0.0.1:$1/v2/"
    ;;
  *) usage ;;
esac
