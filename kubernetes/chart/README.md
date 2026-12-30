# Fivenines agent for Kubernetes

One pod that reads the state of the cluster it runs in and sends it to
[Fivenines](https://fivenines.io). It opens no port, changes nothing in the
cluster but its own Secret, may read no Secret, ConfigMap or log, and sends no
environment variable, argument, annotation or label. What it sends, and the
rights it has, are in
[the contract](https://github.com/Five-Nines-io/fivenines_agent/blob/main/docs/kubernetes-contract.md),
sections 4 and 6.

## Install

With Helm 3.14 or later, and the enrollment key of the page that adds a cluster:

    helm install fivenines-agent oci://ghcr.io/five-nines-io/charts/fivenines-agent \
      --namespace fivenines --create-namespace \
      --set apiUrl=https://api.fivenines.io --set enrollmentKey=KEY

`apiUrl` is the address of the server that gave the key, and the only one the
agent writes to. For a Fivenines server of your own, give its address there.

The key only serves to enroll. The agent then keeps the cluster's identity in the Secret
`fivenines-agent`, which no upgrade touches and `helm uninstall` leaves: installed
again under the same release name, it is the same cluster.

The key stays valid after that. It is still in your shell's history, in the
Secret `fivenines-key` and in Helm's history: `helm get values` and `helm get
manifest` show it to whoever can read the Secrets of the namespace. Helm also
prints it with `helm template`, `--dry-run` and `--debug`. So do `helm install`,
`helm upgrade` and `helm status` with `-o json` or `-o yaml`, even when the key is
not given again. `existingKeySecret` keeps it out of Helm.

For that, give `--set existingKeySecret=NAME` instead of `enrollmentKey` and
`apiUrl`. Then make the Secret, once `helm install` has made the namespace: the
pod waits for it.

    kubectl --namespace fivenines create secret generic NAME \
      --from-literal=api-url=https://api.fivenines.io --from-literal=key=KEY

`api-url` is the address of the key's server, as `apiUrl` above. The pod waits for
both fields. Keep that Secret for the agent alone, and write the two together: a
key goes to the address beside it. The first lines of the agent's log name the
server it writes to. To change it later, see "Another address".

If the certificate of that server comes from an authority of your own, add
`--from-file=ca.crt=AUTHORITY.pem`, or give it with `apiCa`, which wins over it.
The agent reads it at start: after a change, restart the deployment. Whatever its
server, it trusts what that field holds: let nobody write that Secret but who may
choose the authority. Versions up to 1.25.2 did not read the field: before you
update one, look whether a Secret that you made has it.

The key may be the one that your servers enroll with too. Revoke it only when
nothing else is to enroll with it: an agent that loses its Secret then needs a
new key.

Leave the Secret `fivenines-key` where it is, even with a key that you revoked:
the pod does not start without it, nor without the server's address, which it
holds in the field `api-url`.

Without that Secret, `kubectl --namespace fivenines get pods` shows the pod in
`ContainerCreating`, and `kubectl --namespace fivenines describe pod` a
`FailedMount` that ends with `secret "fivenines-key" not found`, sometimes after
one that says `failed to sync secret cache`, which is harmless. Create the Secret:
the pod then starts by itself, within about two minutes.

Give the agent a namespace of its own: whoever can create a pod there can run it
with the agent's account, and read all that the agent may read.

To remove everything, `helm uninstall` first, then the Secret that it leaves:

    helm uninstall fivenines-agent --namespace fivenines
    kubectl --namespace fivenines delete secret fivenines-agent

The namespace stays. Delete it only if it holds nothing else: everything in it
goes with it, your other applications and their volume claims included. Do it
after `helm uninstall`, since the agent's rights on the cluster are not in it.

One cluster has one agent: the names are fixed, and a second release in the same
cluster is refused.

## Upgrade

    helm upgrade fivenines-agent oci://ghcr.io/five-nines-io/charts/fivenines-agent \
      --namespace fivenines --reset-then-reuse-values

Keep that option whenever you give a value: without it, Helm forgets all the
others, and refuses the upgrade for want of a key or of its address. With another
key, check that the address kept is that of its server.

To replace the key you gave before by a Secret of your own, make it as "Install"
says, under another name than `fivenines-key`, which Helm deletes then. Then add
`--set existingKeySecret=NAME --set enrollmentKey= --set apiUrl=` to that command.
The earlier revisions in Helm's history still hold the key.

## Another address

The enrollment key and the cluster's secret each go to the server whose address
is kept beside them, in the field `api-url` of their Secret, and to no other. So an
agent that is given another address sends nothing, and says it in its log, with
both addresses. A secret without an address beside it goes nowhere.

**The same server under a new address:** give the agent that address, with
`apiUrl` in an upgrade, or in the Secret of your own and then
`kubectl --namespace fivenines rollout restart deployment/fivenines-agent`. Then
correct the one that is kept with the cluster's secret:

    kubectl --namespace fivenines patch secret fivenines-agent \
      -p '{"stringData": {"api-url": "https://new.example.com"}}'

The agent goes on by itself within about two minutes, as the same cluster. Do it
only when it is the same server: the agent then sends it the cluster's secret.

**Another server:** remove everything, as "Install" says, the Secret
`fivenines-agent` included, then install with that server's address and key.

## Settings

`values.yaml` explains each one. Those that some clusters need:

| Setting | When |
| --- | --- |
| `existingKeySecret` | The key is in a Secret of your own, in the field `key`, with the address of its server in the field `api-url`. `apiUrl` is then refused: that Secret holds it. |
| `apiCa` | You run your own Fivenines server, with an authority of your own: its certificate, in PEM. It is added to the usual public authorities, the image's own list included, which every agent trusts. |
| `httpsProxy` | The cluster reaches the Internet through a proxy. Whoever can read the Deployment reads it: rather a proxy without a password. Give a password in a file, with `-f`: Helm repeats a command line that it cannot read. |
| `kubeletInsecureSkipVerify` | The kubelets sign their own certificate (kubeadm's default) and you want disk usage. Without it, CPU and memory come from metrics-server. The agent's token then goes to whatever answers at a node's address. With it, one can read all that the agent may read, such as the pods and the environment variables written in them, and read or change the Secret that keeps the cluster's secret. |
| `podSecurityContext.fsGroup=null` | OpenShift, which chooses the group itself. |

An upgrade that replaces the objects (`--force` in Helm 3, `Replace=true` in Argo
CD) erases what the agent keeps. It then enrolls again, which needs the key, and
is the same cluster still.

## From a registry of your own

Copy the image with its digest, then name the copy:

    skopeo copy --all --preserve-digests \
      docker://ghcr.io/five-nines-io/fivenines-kubernetes-agent:VERSION \
      docker://registry.example.com/fivenines-kubernetes-agent:VERSION

    --set image.repository=registry.example.com/fivenines-kubernetes-agent

VERSION is the chart's. The chart names the image by its digest too, so the
cluster runs the bytes that were released or nothing. A copy that has another
digest (`docker pull` then `docker push` makes one, of one architecture) needs
`--set image.digest=none`: the tag of your registry is then all that says which
image runs.

## Without Helm

https://releases.fivenines.io/latest/kubernetes.yaml is the same thing for
`kubectl`: its first lines say how. Each release keeps its own, under
`https://releases.fivenines.io/vVERSION/kubernetes.yaml`. For a registry of your
own, change its one `image:` line.

Keep its namespace. The agent's rights on the cluster have one name: the file
applied with another namespace gives them to the agent there and takes them from
the first, and `kubectl delete` of the second does not give them back.

The image and the chart carry a build provenance attestation. This file has
none, and is not in the release's signed `SHA256SUMS`.

## Check the chart

This tells whether a release of this repository made it. Install the version you
checked, with `--version VERSION`:

    gh attestation verify oci://ghcr.io/five-nines-io/charts/fivenines-agent:VERSION \
      --repo Five-Nines-io/fivenines_agent \
      --signer-workflow Five-Nines-io/fivenines_agent/.github/workflows/build-release.yml \
      --source-ref refs/tags/vVERSION \
      --deny-self-hosted-runners
