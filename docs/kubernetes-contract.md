# The Kubernetes agent and the server: contract, version 1

The Kubernetes agent is one small pod in a cluster. Each minute it reads the cluster's API, keeps the fields named here and
sends them to the Fivenines server over HTTPS. This document says what the two tell each other.

The wire is defined by three JSON Schemas (draft 2020-12) in [`kubernetes/schemas/`](../kubernetes/schemas):

| File | What |
|---|---|
| `enroll.v1.json` | the body of `POST /kubernetes/v1/enroll` |
| `push.v1.json` | the body of `POST /kubernetes/v1/collect` |
| `answer.v1.json` | the bodies the server answers |
| `examples/` | one example per case; `broken.json` lists changes that turn a good example into a refused one |
| `blobs.txt` | the git blob SHA of each file above |

Where this document and a schema disagree, the schema wins. This repository owns the files; the server keeps byte-identical
copies, and both sides check `blobs.txt`. The server is deployed first when they change.

## 1. The two calls

`POST`, JSON in UTF-8, `Content-Type: application/json`, optionally `Content-Encoding: gzip`. **8 MB** (8,388,608 bytes) at
most, as sent and once inflated. The credential travels in `Authorization: Bearer <credential>` and nowhere else.

- `enroll` introduces the cluster, with the organization's **enrollment key**, and gets the cluster's own **secret**.
- `collect` is the **push**, with that secret: the state of the cluster now.

### 1.1 The answers

The HTTP status decides; the body's `status` and `error` make it precise.

| HTTP | Body | Calls | Means | What the agent does |
|---|---|---|---|---|
| 200 | `enrolled`, `secret`, `config` | enroll | the cluster is known | keeps the secret, pushes |
| 200 | `stored`, `config` | collect | stored | next push after `config.interval_seconds` (60) |
| 200 | `already_stored`, `config` | collect | this `seq` of this run was here already | the same |
| 200 | `superseded`, `config` | collect | a newer run reports for this cluster; nothing stored | the same |
| 202 | `pending`, `secret` | enroll | a copy: a person has to accept it | keeps the secret, then asks through `collect`, with an ordinary push, every 15 min |
| 202 | `pending` | collect | nobody has decided yet; nothing stored | the same push again in 15 min |
| 202 | `verifying` | both | another agent reports for this cluster, or did a moment ago; nothing stored, no secret | the same call again in 60 s |
| 400 | `bad_json` | both | the body is not JSON | logs it, tries again next minute |
| 401 | `unauthorized` | both | credential unknown or revoked | stops pushing, says so in its log, asks again each hour. **Never enrolls again by itself** |
| 402 | `subscription_inactive` | both | | asks again every 15 min |
| 403 | `disabled` | both | a person disabled this cluster | asks again every 15 min |
| 403 | `no_room` | collect | no room left for this cluster | asks again every 15 min |
| 409 | `copy` | collect | this cluster is a copy of another one | enrolls with its secret and `reason: "copy"` |
| 410 | `ignored` | both | a person ignored this cluster | asks again once a day |
| 413 | `too_large` | both | the body is past 8 MB | logs it, tries again next minute |
| 422 | `invalid`, `fields` | both | the body does not follow the schema: `fields` holds up to 5 JSON pointers, never a value | logs it, tries again next minute |
| 429 | `rate_limited` | both | | next minute, honouring `Retry-After` |
| 503 | `unavailable` | both | | next minute, honouring `Retry-After` |

"Asks again" is the same call, with the state of that moment. `message` is a sentence for a person, in English: it carries no
credential, no value of the request and no figure.

### 1.2 Rules for the agent

- **No queue.** A push that did not get through is dropped; the next one says the state of then.
- A network error, or any HTTP status outside the table, is handled as a 503. A redirect is never followed.
- `Retry-After` is read in seconds, never less than the next minute, never more than 1 hour; anything else in it is ignored.
- `config.interval_seconds` missing or outside 30 to 3600 reads as 60. A key of an answer the agent does not know is ignored. A
  202 whose body it cannot read is a `pending`.
- `run_id` is a UUID made when the process starts. `seq` starts at 1 and grows by at least 1 with each push of a run.
- An `enroll` whose answer was lost is asked again.
- The secret is opaque. The agent writes it to one Secret of its own namespace, which exists already and is empty. It tries that
  write **before** it enrolls; refused, it logs why and does not enroll. The answer to the write is never logged.
- The enrollment key serves only while that Secret is empty, never after a 401.
- An agent that cannot read the nodes or the `kube-system` namespace does not enroll: it logs the missing right.
- Neither credential ever reaches a log or a body.

## 2. Enrolling

`{contract: 1, sent_at, agent, cluster, nodes_total, nodes}`, and `reason: "copy"` after a 409.

| Field | Rule |
|---|---|
| `reason` | absent when `Authorization` carries the enrollment key; `"copy"`, its only value, when it carries the cluster's secret |
| `agent` | `version`, `chart_version` (null when not installed by the chart), `run_id`, `node`: the name of the node the pod runs on |
| `cluster.uid` | the uid of the `kube-system` namespace |
| `cluster.name` | what to call it: the name given at install, else the node's name when there is one node, else a description such as "k3s, 3 nodes". Sent here only |
| `cluster.git_version` | `v1.37.4+k3s1`; null when unknown |
| `nodes` | `uid`, `name`, `ready`, `internal_ip`, `machine_digest`, `boot_digest`, as in 4.1. 500 at most: the agent's own node first, then the oldest |
| `nodes_total` | how many nodes the cluster has |

## 3. The push

`{contract: 1, sent_at, agent, cluster}` and nine **sections**: `nodes`, `deployments`, `statefulsets`, `daemonsets`, `cronjobs`,
`jobs`, `pods`, `volumes`, `warnings`.

- `agent`: `version`, `chart_version`, `run_id`, `seq`, `node`.
- `cluster.uid`: kept beside the secret, so it is known when the API is down. `git_version`: null when unknown.
- `cluster.api_cert_not_after`: the end of the API server's certificate, from the agent's own TLS handshake; null when unknown.
- `cluster.api`: `{status, error}`. `ok` with a null error, `unreachable` (no HTTP answer, or only 5xx) or `refused` (401), with an
  error of 3.2. A `refused` API reads `forbidden` in the sections.

### 3.1 A section

Always one shape, `{status, read_at, total, error, items}`:

| What is sent | Means |
|---|---|
| the key is absent | not read this time: nothing is known, nothing changes |
| `status: "error"`, `items: null`, `total: null` | failed, refused or partial read; `error` says why. It proves nothing about what exists |
| `status: "ok"`, `items: []` | really empty |
| `status: "ok"`, rows | the whole list. What is not in it no longer exists |
| `status: "truncated"`, rows, `total` | cut: `total` rows existed. What is not in it may still exist |

- `read_at` is when that read ended, or failed. `total` counts the rows there would be without the cut, so it equals the number of
  rows when `status` is `ok`.
- **One failed page fails the whole section** for that minute: never a list with holes.
- `pods` and `jobs` carry a sixth key, `problems_complete`, and list what has a problem first (a failed job, a pod whose `problem`
  is not null). It is false when some of those were cut, true otherwise, null when the section is an error.
- `warnings` is the one exception: events live about an hour, so a warning missing from a whole list was not taken back.

| Section | Cap | Kept first when cut |
|---|---|---|
| `nodes` | 500 | the agent's own, then the oldest |
| `deployments`, `statefulsets`, `daemonsets`, `volumes` | 3,000 each | |
| `cronjobs` | 1,000 | |
| `jobs` | 1,000 | those with a problem |
| `pods` | 10,000 | those with a problem |
| `warnings` | 200 | the newest |

A body past 8 MB is cut further before it is sent: the healthy rows first, then the others, in every section but `nodes`, each
cut section saying `truncated`.

### 3.2 Why a read failed

| `error` | |
|---|---|
| `forbidden` | HTTP 401 or 403 |
| `not_found` | 404: this cluster does not serve that kind |
| `throttled` | 429 |
| `expired` | 410: the list changed too much between two pages |
| `http_error` | any other HTTP status that is not a success |
| `unreachable` | no connection: refused, reset, no route, a name that does not resolve |
| `tls_error` | the certificate could not be verified |
| `timeout` | no answer in time |
| `deadline` | not started, or cut, because the whole reading ran out of time |
| `bad_json` | the answer could not be read |
| `owners_unread` | `pods` and `cronjobs` only: the ReplicaSets or Jobs that name a row's workload could not be read |

### 3.3 In a row

- **Null means "unknown", never 0.** Kubernetes leaves out a counter that is 0: the agent writes the 0. Where null also means
  "there is none", the field's rule says so.
- Every key is always there, except `machine_digest` and `boot_digest`, absent when unknown, never null.
- A number out of range is null: counts and `cpu_millis` go from 0 to 2^31 - 1, bytes from 0 to 2^63 - 1. Quantities (`100m`,
  `1Gi`) are turned into integers: thousandths of a CPU, bytes.
- Times are UTC in whole seconds, `2026-12-23T10:00:00Z`.
- Strings are cut at 255 characters, messages at 300, counted in Unicode characters. The agent replaces control characters with
  blanks. An empty string is null.
- `uid` is the object's own, lower case.

### 3.4 What never leaves the cluster

Environment variables, arguments, annotations, labels and termination messages, in any field. A container's termination message
can hold the last lines of its log, so it is never read. ConfigMaps and Secrets are never read either.

- **The agent's side refuses every unknown field**, at every level of the schemas: there is no field that could carry one of them.
- **The server is tolerant**: it drops a field it does not know and a row it cannot read, and keeps the rest of the push. A section
  that lost a row that way is treated as cut.
- Two free texts exist, `problem.message` and `warnings.message`, each only for the reasons listed below; for any other the schema
  holds them to null. The agent removes user names, passwords and queries from their URLs, and long tokens, before it cuts them.

## 4. The rows

### 4.1 `nodes`

| Field | Rule |
|---|---|
| `uid`, `name`, `created_at` | |
| `ready` | `"true"`, `"false"` or `"unknown"` (the control plane lost the kubelet): the `Ready` condition |
| `ready_changed_at`, `ready_reason` | since when, and Kubernetes' word for it |
| `pressure` | `{memory, disk, pid}`, each true, false, or null: a dead node turns every condition Unknown |
| `unschedulable` | cordoned |
| `roles` | `control-plane`, `etcd`, `worker`, any other left out; from the presence of the label, whatever its value |
| `kubelet_version`, `os_image`, `kernel_version`, `container_runtime`, `arch`, `os` | from `nodeInfo` |
| `provider` | what stands before `://` in `providerID` (`k3s`, `aws`), never the rest; null when there is none |
| `internal_ip` | the first `InternalIP` |
| `machine_digest`, `boot_digest` | section 5 |
| `virtual` | true when no machine stands behind the node, as with a serverless provider that makes one per pod. Told by signs such as the node labels `eks.amazonaws.com/compute-type=fargate` and `type=virtual-kubelet` |
| `capacity`, `allocatable` | `{cpu_millis, memory_bytes, pods}` |
| `kubelet_cert_not_after` | from the handshake, once the certificate is verified; null otherwise |
| `usage` | always an object: `{source, error, cpu_millis, memory_bytes, disk_used_bytes, disk_capacity_bytes, image_disk_used_bytes, image_disk_capacity_bytes}` |

`usage.source` is `kubelet`, `metrics_api` or null (neither could be read: every figure is null). From `metrics_api` the four disk
figures are null. `error`, a word of 3.2, says why the kubelet was not used; null when it was.

### 4.2 `deployments`, `statefulsets`, `daemonsets`

| Field | Rule |
|---|---|
| `uid`, `namespace`, `name`, `created_at` | |
| `desired`, `ready`, `available`, `updated` | copies. The counters, never the `Available` condition, which can be true with no copy available |
| `images` | 5 at most |
| `paused` | false for a StatefulSet and a DaemonSet, which cannot be |
| `rollout` | `complete`, `progressing`, or `stuck` (`Progressing` is False), which only a Deployment can say |
| `settled` | false while the controller has not seen the last change: the counters are then the former version's |

### 4.3 `cronjobs` and `jobs`

Both carry `uid`, `namespace`, `name`, `images`. `jobs` lists only the Jobs no CronJob owns.

| `cronjobs` | Rule |
|---|---|
| `schedule`, `time_zone` | as written; `time_zone` null when none is set |
| `suspended`, `active` | `active`: runs in progress |
| `last_schedule_at`, `last_success_at` | null when it never happened |
| `last_run` | `{name, state, reason, started_at, finished_at}` of its Job that finished last, `state` being `complete` or `failed`; null when no finished run is kept. The end of a failed one is when it was declared failed |

| `jobs` | Rule |
|---|---|
| `state` | `active`, `suspended`, `complete`, `failed` |
| `reason` | Kubernetes' word for that state, or null |
| `started_at`, `finished_at` | null when it has not happened |

### 4.4 `pods`

Not listed, by definition: a pod that succeeded, and one that failed more than 24 h ago.

| Field | Rule |
|---|---|
| `uid`, `namespace`, `name`, `created_at` | |
| `node` | the node's name; null while it has none |
| `deleting_since` | when its deletion was asked for; null when it was not |
| `phase` | `Pending`, `Running`, `Failed`, `Unknown` |
| `ready` | the `Ready` condition |
| `owner` | `{kind, name, uid}` of its workload, through its ReplicaSet or Job. Null for a pod nobody owns, a static pod included. An owner gone between two reads keeps its `kind` and `uid`, `name` null |
| `restarts` | summed over its containers, init containers included |
| `requests`, `limits` | `{cpu_millis, memory_bytes}`, summed over its containers; no request counts as 0. A limit is null when one container has none |
| `usage` | `{cpu_millis, memory_bytes}`, or null when it was not read |
| `last_oom` | `{container, finished_at}` of its last kill for lack of memory, or null: one kill, one identity |
| `problem` | null, or `{code, container, reason, message, since, exit_code, memory_limit_bytes}` |

A pod whose deletion was asked for has one possible problem, `stuck_deleting`, else null: it is on its way out, whatever its
containers say. For any other, `problem.code` is the first of these that applies:

| Code | When | `message` |
|---|---|---|
| `unplaced` | `PodScheduled` is False, reason `Unschedulable` | the scheduler's sentence |
| `image` | a container waits on `ErrImagePull`, `ImagePullBackOff` or `InvalidImageName` | its text |
| `config` | a container waits on `CreateContainerConfigError` or `CreateContainerError` | the text of `CreateContainerConfigError`; null for the other, whose text comes from the container runtime and can quote the command line |
| `crash_loop` | a container waits on `CrashLoopBackOff`; or the pod is not ready, restarted at least once and last ended less than 10 min ago (between two waits a looping container reads `Running`) | null |
| `oom` | last ended by `OOMKilled` less than 1 h ago, and ready again | null |
| `stuck_deleting` | its deletion was asked for more than its grace period + 10 min ago | null |
| `not_ready` | anything else not ready for 10 min | null |

`container`, `reason` and `since` are null when they do not apply or are unknown; `exit_code` is that of the last end, and
`memory_limit_bytes` the limit of the container that was killed.

For a `crash_loop`, `reason` is the word of the last end (`Error`, `OOMKilled`, `StartError`), as `exit_code` is its code, and
`CrashLoopBackOff` only when no last end is known: between two waits the word would otherwise change every minute. `since` is the
moment the pod stopped being ready.

### 4.5 `volumes`

One row per PersistentVolumeClaim.

| Field | Rule |
|---|---|
| `uid`, `namespace`, `name` | |
| `phase` | `Pending`, `Bound`, `Lost` |
| `storage_class` | null when none is named |
| `requested_bytes` | what the claim asks for |
| `node` | a node it is mounted on; null when there is none, or when it is not known |
| `usage` | `{used_bytes, capacity_bytes, space}`, or null |
| `usage_missing` | null when `usage` is there; else `not_mounted`, `kubelet_unread` (its node's kubelet was not read) or `not_reported` (it was, and says nothing of this volume) |

`usage.space` says whose space the figures are, the first that applies: `node_disk` when the capacity is the size of one of that
node's own filesystems (k3s' `local-path`: the claim's size limits nothing); `own` when it is at most 1.2 times the claim; else
`shared`. Null when it cannot be told.

### 4.6 `warnings`

One row per (object, reason), from the events whose type is not `Normal`.

| Field | Rule |
|---|---|
| `kind`, `namespace`, `name` | the object; `namespace` null for one that has none, such as a node |
| `reason` | as written |
| `message` | only for `FailedScheduling`, `ErrImageNeverPull`, `InspectFailed`, `FailedMount`, `FailedAttachVolume`, `FailedMapVolume`, `FailedBinding`, `ProvisioningFailed`, and for `Failed` when it starts with `Failed to pull image `. Null for any other: the text of another `Failed` can quote a container's command line |
| `count` | how many times |
| `last_at` | the first present of `series.lastObservedTime`, `lastTimestamp`, `eventTime` |

## 5. The two digests

`machine_digest` and `boot_digest` let the server recognise a node that the Fivenines Linux agent also reports, without either raw
id leaving the machine. Both agents use one recipe:

1. Take the id: `nodeInfo.machineID` for the machine, `nodeInfo.bootID` for the boot. (The Linux agent reads the same two from
   `/etc/machine-id` and `/proc/sys/kernel/random/boot_id`.)
2. Strip the blanks around it, turn it to lower case, remove every `-`.
3. It must now be 32 hexadecimal digits and not 32 zeros. Otherwise, an empty string included, **the key is absent**: never null,
   never the hash of nothing.
4. SHA-256 of an ASCII prefix followed by those 32 digits, in lower-case hexadecimal.

| Digest | Prefix | Id | Result |
|---|---|---|---|
| `machine_digest` | `fivenines:machine-id:v1:` | `0123456789ABCDEF0123456789abcdef` | `8808804715966feb1181de66c6299d51d0e4cb6bdeb5b4424810891cd694834f` |
| `boot_digest` | `fivenines:boot-id:v1:` | `89abcdef-0123-4567-89ab-cdef01234567` | `a15f9690ee4aa3c0b9f202e17a90e6b4e8f2d272faad37ea547eade989c664ba` |

Another recipe would take another prefix and another key name.

## 6. What the agent may read

Read only, and nothing else:

```yaml
# ClusterRole
- {apiGroups: [""], resources: [nodes, pods, persistentvolumeclaims, events], verbs: [get, list]}
- {apiGroups: [""], resources: [namespaces], resourceNames: [kube-system], verbs: [get]}
- {apiGroups: [apps, batch], resources: [deployments, statefulsets, daemonsets, replicasets, jobs, cronjobs], verbs: [get, list]}
- {apiGroups: [metrics.k8s.io], resources: [nodes, pods], verbs: [get, list]}
- {apiGroups: [""], resources: [nodes/stats], verbs: [get]}
```

In its own namespace, a Role lets it `patch` the one Secret that keeps the cluster's secret, by name. It cannot read that Secret
through the API: it is mounted as a file. Never `nodes/proxy`, `exec`, ConfigMaps or any other Secret.

## 7. Changing the contract

- A field added within version 1 is optional in the schema, and its absence reads as null. A word added to a closed list is a
  change of schema too. The server is deployed first in both cases, then the agent.
- A field that changes meaning or goes away takes a new version: `contract: 2`, `push.v2.json`. The server accepts every version
  still in use.
- For whoever writes the schemas: no `format`, which a validator may ignore; no rule across two rows, since the server judges each
  row alone; a pattern ending in `$` always comes with a `maxLength`, because some engines let a final line break through.

## 8. The examples

| `examples/push/` | |
|---|---|
| `healthy.json` | three nodes, every kind of row, a pod owned by another kind of object |
| `problem_*.json` | one per problem code |
| `dead_node.json` | a node that stopped answering, and its pods |
| `refused_kind.json` | the right to list pods is missing |
| `api_down.json` | the cluster's API does not answer |
| `truncated.json` | cut lists. The rows are few to keep the file short: a real one holds the cap |
| `empty.json` | nothing but a node |
| `absent.json` | eight sections not read this time |
| `k3s_one_node.json` | `local-path` volumes, a pod nobody owns, no chart |
| `metrics_api.json` | kubelets whose certificate cannot be verified; a node without a machine id |

`examples/enroll/` has `with_key.json` and `copy.json`. Each file of `examples/answers/` is `{calls, http_status, headers, body}`:
only `body` is on the wire. Each entry of `broken.json` is `{name, base, at, value or remove, refused_at, keyword}`: put `value` at
the pointer `at` of the example `base` (or remove what is there), and the schema refuses it at `refused_at` by `keyword`, for that
reason alone.

## 9. The stub server

`tests/kubernetes_stub.py` plays the server for tests and local runs. It is not part of the agent.

```bash
poetry run python -m tests.kubernetes_stub --port 8089 --key example-key
poetry run python -m tests.kubernetes_stub --answer collect=403_no_room --answer collect=network_error
```

It validates each request against the schemas, holds a push to its own row counts, refuses a body past 8 MB, checks the
credential, and gives any answer of 1.1 on demand. Left alone it enrolls whoever holds the key and stores each push. What the
server decides from time and from the nodes (`verifying`, a 409) comes on demand only.

`tests/test_kubernetes_contract.py` holds this document, the schemas, the examples and the stub together. After a change, it
fails until `blobs.txt` says the new files:

```bash
cd kubernetes/schemas && find . -type f ! -name blobs.txt | cut -c3- | LC_ALL=C sort |
  while read -r f; do echo "$(git hash-object "$f")  $f"; done > blobs.txt
```
