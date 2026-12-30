#!/bin/sh
# Packages the chart of the Kubernetes agent (kubernetes/chart/) and makes the
# plain manifest from it, for the people who do not use Helm:
#
#   kubernetes-chart.sh release IMAGE VERSION DIGEST DIRECTORY
#       DIRECTORY/fivenines-agent-VERSION.tgz and DIRECTORY/kubernetes.yaml,
#       which both run IMAGE:VERSION@DIGEST
#   kubernetes-chart.sh manifest
#       the repository's manifest, on stdout
#   kubernetes-chart.sh check
#       that kubernetes/manifest.yaml is what the chart gives
#
# VERSION is the agent's: the chart, the image and the manifest share it. The
# repository's say 0.0.0, which names no image. After a change of the chart:
# ci/kubernetes-chart.sh manifest > kubernetes/manifest.yaml
#
# HELM is the program to use, "helm" by default. Helm 3 and 4 give the same
# objects. Two packages of one commit are the same bytes with Helm 4, which
# writes the date of the files; Helm 3 writes that of the day.
set -eu
cd "$(dirname "$0")/.."
HELM=${HELM:-helm}

usage() {
  sed -n '5,11s/^# *//p' "$0" >&2
  exit 2
}

refuse() {
  echo "::error::$1"
  exit 1
}

# The whole of $1 is made of what the pattern $2 says.
matches() {
  [ "$(printf '%s' "$1" | tr '\n' ' ' | grep -cxE "$2")" = 1 ]
}

# render CHART: what it gives, on stdout
render() {
  "$HELM" template fivenines-agent "$1" --namespace fivenines \
    --set existingKeySecret=fivenines-key
}

# manifest CHART
manifest() {
  rendered=$(render "$1")
  cat <<'TEXT'
# The Fivenines agent for one Kubernetes cluster.
# Made from kubernetes/chart/ by ci/kubernetes-chart.sh: change the chart.
#
# Install, with the enrollment key of the page that adds a cluster:
#
#   kubectl apply -f FILE && kubectl -n fivenines create secret generic fivenines-key --from-literal=api-url=https://api.fivenines.io --from-literal=key=KEY
#
# The key goes to that address alone: for a Fivenines server of your own, write its
# address there. If the certificate of that server comes from an authority of your
# own, add --from-file=ca.crt=AUTHORITY.pem to that command.
#
# The agent waits for that Secret with its first two fields, and does not start
# again without them: when you replace it, give all of them.
# It reads the address and the authority at start: after a change, restart the
# deployment, then do what its log says: it sends a secret to the server that gave
# it, and to no other.
#
# The key stays valid, in the Secret "fivenines-key" and in your shell's history.
# It may be the one that your servers enroll with too. Revoke it only when nothing
# else is to enroll with it: an agent that loses its Secret then needs a new key.
#
# FILE is https://releases.fivenines.io/latest/kubernetes.yaml or your copy of it.
# Update: apply the new one. An agent that already has a secret goes on with it
# and does not use the key. If its log says that the server no longer knows this
# cluster, choose "New key" in the cluster's settings in Fivenines.
#
# Remove everything: kubectl delete -f FILE
# That deletes the namespace "fivenines" with everything in it, what is not the
# agent's included.
---
apiVersion: v1
kind: Namespace
metadata:
  name: fivenines
  labels:
    app.kubernetes.io/name: fivenines-agent
TEXT
  # Helm 3 and 4 do not leave the same blank lines. Without a CHART_VERSION the
  # agent says that no chart installed it (docs/kubernetes-contract.md, 2). The
  # annotation is for Helm alone.
  printf '%s\n' "$rendered" |
    sed -e '/^# Source: /d' -e '/^$/d' -e '/- name: CHART_VERSION$/{N;d;}' \
      -e '/^  annotations:$/{N;/helm.sh\/resource-policy/d;}'
}

# release IMAGE VERSION DIGEST DIRECTORY
release() {
  matches "$2" '[0-9]+\.[0-9]+\.[0-9]+' || refuse "$2 is not a release version"
  matches "$3" 'sha256:[0-9a-f]{64}' || refuse "$3 is not the digest of an image"
  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  cp -R kubernetes/chart "$work/chart"
  printf 'annotations:\n  fivenines.io/image-digest: %s\n' "$3" >> "$work/chart/Chart.yaml"
  day=$(TZ=UTC git log -1 --date=format-local:%Y-%m-%dT%H:%M:%SZ --format=%cd)
  find "$work/chart" -exec touch -d "$day" {} +
  mkdir -p "$4"
  "$HELM" package "$work/chart" --version "$2" --app-version "$2" --destination "$4" > /dev/null
  chart=$4/fivenines-agent-$2.tgz
  render "$chart" > "$work/rendered"
  manifest "$chart" > "$4/kubernetes.yaml"
  # What was published, and nothing else.
  for file in "$work/rendered" "$4/kubernetes.yaml"; do
    named=$(sed -n 's/^ *image: "\(.*\)"$/\1/p' "$file")
    [ "$named" = "$1:$2@$3" ] || refuse "$file runs $named, not $1:$2@$3"
  done
}

what=${1-}
[ "$#" -eq 0 ] || shift
case $what:$# in
  release:4) release "$@" ;;
  manifest:0) manifest kubernetes/chart ;;
  check:0)
    made=$(manifest kubernetes/chart)
    printf '%s\n' "$made" | diff -u kubernetes/manifest.yaml - ||
      refuse "kubernetes/manifest.yaml is not what the chart gives: ci/kubernetes-chart.sh manifest > kubernetes/manifest.yaml"
    ;;
  *) usage ;;
esac
