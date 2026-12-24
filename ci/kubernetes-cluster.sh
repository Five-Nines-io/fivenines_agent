#!/bin/sh
# A real cluster of two nodes on a machine with Docker, for
# tests/kubernetes_install.py (.github/workflows/kubernetes-install.yml):
#
#   kubernetes-cluster.sh helm VERSION FILE    downloads Helm
#   kubernetes-cluster.sh create VERSION       a cluster of this Kubernetes,
#                                              which takes what is on ghcr.io
#                                              from the registry that
#                                              kubernetes-image.sh started
#   kubernetes-cluster.sh metrics              gives it metrics-server
#
# Everything downloaded is pinned by digest and tried several times: these
# checks stop every pull request, and must not fail for somebody else's reason.
# The nodes' image comes from Google's mirror when Docker Hub does not answer.
set -eu
cd "$(dirname "$0")/.."

CLUSTER=fivenines
REGISTRY=kubernetes-image-registry
METRICS=v0.9.2
METRICS_YAML=2c8b89d78dadd8e0b73c8d00a684d5e5e067f622616ef0f6af9b0278638cf504
METRICS_IMAGE=sha256:4d9d1c00911c693b5c17f5306c76955822a9c4b822ae6e8d37ff6829b5eadbd1
PAUSES=${PAUSES-15 30 60}
NOT_OURS="The agent is not at fault: run the job again."

usage() {
  sed -n '5,10s/^# *//p' "$0" >&2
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
  for found in "$1" "mirror.gcr.io/$1"; do
    timeout -k 10 300 docker pull -q "$found" >&2 && return 0
  done
  return 1
}

# download URL SHA256 FILE
download() {
  if ! again curl -fsSL --max-time 120 -o "$3" "$1"; then
    echo "::error::$1 could not be downloaded. $NOT_OURS"
    exit 1
  fi
  echo "$2  $3" | sha256sum -c - > /dev/null || {
    echo "::error::$1 is not the file that was pinned"
    exit 1
  }
}

[ "$#" -ge 1 ] || usage
what=$1
shift
case $what in
  helm)
    [ "$#" -eq 2 ] || usage
    case $1 in
      v3.14.0) digest=f43e1c3387de24547506ab05d24e5309c0ce0b228c23bd8aa64e9ec4b8206651 ;;
      v3.22.2) digest=ceb5ab7ba9f8e973a79c23fe68b5932dbf4f943cb2de0679aaf54e68794a9ffd ;;
      v4.3.3) digest=6cdf79e68da335e67f615c89c9ff090ff4733dbfef5ee8fd5f93ffbdd7460656 ;;
      *) echo "::error::no digest is known for Helm $1"; exit 1 ;;
    esac
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    download "https://get.helm.sh/helm-$1-linux-amd64.tar.gz" "$digest" "$work/helm.tar.gz"
    tar -xzf "$work/helm.tar.gz" -C "$work" linux-amd64/helm
    mv "$work/linux-amd64/helm" "$2"
    ;;
  create)
    [ "$#" -eq 1 ] || usage
    # Those that Kubernetes still maintains, as the notes of kind v0.33.0 give
    # them.
    case $1 in
      1.37) node=v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5 ;;
      1.36) node=v1.36.4@sha256:099e049362a1526b2db71494e1947aae99bd16290d7c895f2b7ea312e3cbfaed ;;
      1.35) node=v1.35.8@sha256:07b2536e30b803ed61d1677a79df6115f798ce64c80f9e22f6ed45afd09323c0 ;;
      *) echo "::error::no image is known for Kubernetes $1"; exit 1 ;;
    esac
    if ! again pull_once "kindest/node:$node"; then
      echo "::error::kindest/node:$node could not be downloaded. $NOT_OURS"
      exit 1
    fi
    printf '%s\n' 'kind: Cluster' 'apiVersion: kind.x-k8s.io/v1alpha4' \
      'nodes: [{role: control-plane}, {role: worker}]' |
      kind create cluster --name "$CLUSTER" --image "$found" --config - --wait 180s
    # So the nodes pull the image as those of a customer do, by its digest, and
    # never the one that is already published.
    docker network connect kind "$REGISTRY"
    for node in $(kind get nodes --name "$CLUSTER"); do
      printf 'server = "%s"\n[host."%s"]\n  capabilities = ["pull", "resolve"]\n' \
        "http://$REGISTRY:5000" "http://$REGISTRY:5000" |
        docker exec -i "$node" sh -c \
          'mkdir -p /etc/containerd/certs.d/ghcr.io && cat > /etc/containerd/certs.d/ghcr.io/hosts.toml'
    done
    ;;
  metrics)
    [ "$#" -eq 0 ] || usage
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    download "https://github.com/kubernetes-sigs/metrics-server/releases/download/$METRICS/components.yaml" \
      "$METRICS_YAML" "$work/components.yaml"
    # kind's kubelets sign their own certificate, as kubeadm's do.
    sed -e "s|\(image: .*metrics-server\):$METRICS\$|\1@$METRICS_IMAGE|" \
      -e 's|^\( *\)- --secure-port=.*|&\n\1- --kubelet-insecure-tls|' \
      "$work/components.yaml" > "$work/ours.yaml"
    grep -q "@$METRICS_IMAGE" "$work/ours.yaml"
    grep -q kubelet-insecure-tls "$work/ours.yaml"
    kubectl apply -f "$work/ours.yaml"
    if ! kubectl -n kube-system rollout status deployment/metrics-server --timeout=300s; then
      echo "::error::metrics-server did not start. $NOT_OURS"
      exit 1
    fi
    ;;
  *) usage ;;
esac
