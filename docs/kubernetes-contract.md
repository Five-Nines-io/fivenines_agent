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
| 200 | `already_stored`, `config` | collect | nothing was taken from this push: this `seq` of this run, or a later one, was here already, or something newer was decided or read since | the same |
| 200 | `superseded`, `config` | collect | a newer run reports for this cluster; nothing stored | the same |
| 202 | `pending`, `secret` | enroll | a copy: a person has to accept it | keeps the secret, then asks through `collect`, with an ordinary push, every 5 min |
| 202 | `pending` | collect | nobody has decided yet; nothing stored | a push again in 5 min |
| 202 | `verifying` | both | another agent reports for this cluster, or did a moment ago; nothing stored, no secret | the same call again in 60 s |
| 400 | `bad_json` | both | the body is not JSON | logs it, tries again next minute |
| 401 | `unauthorized` | both | credential unknown or revoked | says so in its log, asks again each hour, or as soon as it has another credential (1.3) |
| 402 | `subscription_inactive` | both | | asks again every 5 min |
| 403 | `disabled` | both | a person disabled this cluster | asks again every 5 min |
| 403 | `no_room` | collect | no room left for this cluster | asks again every 5 min |
| 409 | `copy` | collect | this cluster is a copy of another one | enrolls with its secret and `reason: "copy"` |
| 410 | `ignored` | both | a person ignored this cluster | asks again once a day, or as soon as it has another credential (1.3) |
| 413 | `too_large` | both | the body is past 8 MB | logs it, tries again next minute |
| 422 | `invalid`, `fields` | both | a push's envelope, or an `enroll`, does not follow the schema, unknown fields aside: `fields` holds up to 5 JSON pointers, never a value | logs it, tries again next minute |
| 429 | `rate_limited` | both | | next minute, honouring `Retry-After` |
| 503 | `unavailable` | both | | next minute, honouring `Retry-After` |

"Again" is always the same call with the state of that moment: a push has its own next `seq`. `message` is a sentence for a
person, in English: it carries no credential, no value of the request and no figure about the cluster or its organization.

### 1.2 Rules for the agent

- **One call a turn, and turns start a minute apart**, whatever the answers. A turn reads the cluster, then calls: two calls are
  less than a minute apart when the first one's reading took longer than the second's. The only exceptions are the first push,
  sent right after a successful enroll (or one whose secret found another in its place, 1.3), and a `config.interval_seconds`
  under 60. So after a 409 the copy enrolls at the next minute, and a 409 after that starts the same slow round, never a loop.
- **No queue.** A push that did not get through is dropped; the next one says the state of then. One the agent gave up on can
  still arrive late: the server stores nothing of it once a later `seq` is stored. A machine suspended between
  the reading and the push sends that reading once with the `sent_at` of its return; the next minute corrects it.
- A network error, or any HTTP status outside the table, is handled as a 503. A redirect is never followed.
- `Retry-After` is read in seconds, never less than the next minute, never more than 1 hour; anything else in it is ignored.
- `config.interval_seconds` missing or outside 30 to 3600 reads as 60. A key of an answer the agent does not know is ignored. A
  202 to `collect` whose body it cannot read is a `pending`.
- `run_id` is a UUID made when the process starts. `seq` starts at 1 and grows by at least 1 with each push of a run.
- An agent that cannot read the nodes or the `kube-system` namespace does not enroll: it logs the missing right.
- Neither credential ever reaches a log or a body.

### 1.3 The key and the secret

The secret is opaque. The agent keeps it in one Secret of its own namespace, in the field `secret`. What installs the agent makes
that Secret, mounted as files, with one field, `kept_for: fivenines-agent`, and **without `secret`**: applied again, or upgraded,
an install puts back each field it carries and leaves the others, so one that carried an empty `secret` would erase the cluster's.

**A cluster has no secret** when `secret` is missing and `kept_for` is there and says `fivenines-agent`, or when `secret` is there
and empty. `secret` missing without that `kept_for` says nothing: it may be another Secret, or a mount that failed.

Whatever else writes a secret there does it with a `patch`, as the agent does. After `kubectl create --dry-run | kubectl apply`,
the next `kubectl apply` of the manifest would take the field for one of its own that is gone, and delete it.

**Each credential goes to one server.** Beside the secret, in the field `api-url` of the same Secret and in the same write, the
agent keeps the address of the server that gave it; what installs the agent puts the server's address beside the key in the same
way, that of fivenines.io (`https://api.fivenines.io`) like any other. No address stands for one that is missing, neither in the
agent nor in what installs it. A credential whose address is missing, or is not the one the agent reports to, is never sent: the
agent reads both files again right before each call. Two spellings of one address (capitals, a slash at the end, the usual port)
are the same.

The field `ca.crt` of the key's Secret, when it is there, holds the authority of a server of a person's own, in PEM: the pod does not
wait for it, the agent reads it at start, and `API_CA_FILE`, when it is set, stands instead. It is the authority of the server whose
address stands in that Secret: when that one is not the address the agent reports to, the agent ends, and starts again with both.

- **The agent's Secret names another server, or an address that cannot be read, or holds a secret without `api-url`**: the agent
  calls no server, with no credential, not even with a secret it had before, and stays alive. The mounted file says so, or the
  API's answer to a write. It logs both addresses and what to do, and looks again each minute.
- **The key of an agent that has no secret yet is another server's**: a person changed both, in one write. The agent sends
  nothing. After 2 minutes, in which the file may be the one that is late, it ends, so that Kubernetes starts it again with the
  new address. An agent that has a secret does not read the key, and goes on with its own server until it is started again.
- **A person who gives the cluster a new secret** writes `secret` and `api-url` in one `patch`, as the agent does.

- **Before it enrolls**, the agent tries a real write, under a key of its own in that Secret: an empty one would pass on a Secret
  that cannot be changed. Refused, it logs why and does not enroll.
- **The answer to a write** is the whole object. When it holds a secret the agent does not have yet (the file is late),
  the agent uses it and does not enroll. The secret it has already, as a copy has the original's after a 409, stops nothing. It
  takes nothing else from that answer, and never logs it. An answer with neither `secret` nor `kept_for` does not say
  that the cluster has none: the agent does not enroll.
- **A lost answer** to `enroll` is a 200 or a 202 (but `verifying`) whose body cannot be read or lacks the secret, or no answer
  at all: the same enroll again next minute. Any other status keeps its own rule and delay, its body readable or not. Asking
  again is safe. The server knows the cluster by its uid and its nodes: it answers `verifying` until
  3 minutes have passed, then the same cluster with a new secret, and the former secret stops working. A copy that asks again
  gets its own row back, with a new secret. A restart in between, so another `run_id`, changes nothing to it.
- **The write fails after the enroll.** The agent goes on with the secret it has in memory and tries the write again each minute,
  also when the server refuses that secret meanwhile, since it can take it again.
- **A write never takes the place of a secret somebody put there meanwhile.** It names the `resourceVersion` the last answer
  showed, so Kubernetes refuses it (409) when anything changed since. The agent then writes under its own key, whose answer shows
  what is there now: a secret it never had is used, and stays; otherwise its own is written at once, over that version. Another
  agent of the same cluster can have put it there, and the server have replaced it since. So the agent asks with it at once, as
  after an enroll (at the next minute when a later write found it), whatever delay it was given: should the server refuse it
  (401 `unauthorized`) before any answer of 1.1 that knows it, the agent goes back to the one it was given, writes it at once
  and asks with it next minute.
- **At start, the agent reads the file.** It holds a secret: the agent pushes with it. There is none: the agent enrolls with the
  key, even if it had enrolled before and the write was lost, or the file is not up to date yet (a Secret mounted as a file is
  updated a little later): that is a lost answer. It cannot be read, or both fields are missing: that does not say that there is
  none. The agent logs it, does not enroll, and looks again next minute.
- A copy that restarts before its own secret is in the file finds the original's there: it gets a 409 and enrolls as the copy
  again.
- **The enrollment key is never used while the Secret holds a secret**, whatever the server answers.
- **After a 401 or a 410 the agent looks at its files again while it waits**, every 30 seconds: when the next call has another
  credential to carry than the one that was refused, it is made at once, by 1.2's turns. That is another secret in the Secret or,
  for an agent that never had a secret, another key. Nothing else shortens a wait: after any other answer, a 402, a 403 or a
  `pending` included, the server knows the secret, and the agent keeps it whatever the file holds.
- **A 401 to `enroll`** refuses the key: the same enroll again each hour, or at once with another key, so that a corrected key
  works without a restart.
- **A 401 to `collect`** says that the cluster was deleted or revoked: a push again each hour, with the same secret. The agent
  never enrolls again by itself. A person can give the cluster a new secret from its page: the command there writes it in that
  Secret, with the server's address, and restarts the agent.
- **A 401 to an `enroll` with `reason: "copy"`** refuses the secret, not the key: the agent does as for a 401 to `collect`, and
  does not read the key's file.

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
  error of 3.2: `forbidden` when `refused`, here and in the sections.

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
| `deployments`, `statefulsets`, `daemonsets`, `volumes` | 3,000 each | no order |
| `cronjobs` | 1,000 | no order |
| `jobs` | 1,000 | those with a problem |
| `pods` | 10,000 | those with a problem |
| `warnings` | 200 | the newest |

A body past 8 MB is cut further before it is sent: the pods and jobs without a problem first, then the other rows, in every
section but `nodes`, each cut section saying `truncated`.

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
| `owners_unread` | `pods` and `cronjobs` only: the ReplicaSets and Jobs that name a pod's workload, or the Jobs that are a CronJob's runs, could not be read. They are read after the pods |

### 3.3 In a row

- **Null means "unknown", never 0.** Kubernetes leaves out a counter that is 0: the agent writes the 0. Where null also means
  "there is none", the field's rule says so.
- Every key is always there, except `machine_digest` and `boot_digest`, absent when unknown, never null.
- A number out of range is null: counts and `cpu_millis` go from 0 to 2^31 - 1, bytes from 0 to 2^63 - 1. Quantities (`100m`,
  `1Gi`) are turned into integers, thousandths of a CPU and bytes: a sum is made first, then rounded up to the next one, as
  Kubernetes' own Quantity does.
- Times are UTC in whole seconds, `2026-12-23T10:00:00Z`.
- Strings are cut at 255 characters, messages at 300, counted in Unicode characters. The agent replaces control characters with
  blanks. An empty string is null.
- `uid` is the object's own, lower case: a UUID the API server made, a static pod's mirror included.
- The server reads an address or a date it cannot parse (a 31st of February has the right shape) as unknown.

### 3.4 What never leaves the cluster

Environment variables, arguments, annotations, labels and termination messages, in any field. A container's termination message
can hold the last lines of its log, so it is never read. ConfigMaps and Secrets are never read either.

- **The agent's side refuses every unknown field**, at every level of the schemas: there is no field that could carry one of them.
- **The server is tolerant**: it drops a field it does not know, in both calls (a newer agent must still enroll), and a row of a
  push it cannot read, and keeps the rest. A section that lost a row that way is treated as cut. A section whose own shape is
  wrong counts as absent.
- Two free texts exist, `problem.message` and `warnings.message`, each only for the reasons listed below; for any other the schema
  holds them to null. Before it cuts them, the agent removes tokens, and keeps nothing of what follows these, to the end of the
  text: a `?` or a `#`, which begin the query of a URL, but in a few forms that say where it ends (`Get "https://...?...": `);
  `password=` or the like, but for a few phrases of errors it knows (`token: unexpected status`); and the start of a PEM block,
  whatever its kind (`-----BEGIN`). Of a text with an `@` it
  keeps only a beginning it knows (`Failed to pull image`), since a password can stand before it; a mail address does the same,
  and only the `@` of a digest and of a Lustre server's network do not. A token is a long run without a break, or what a known
  service's prefix begins: a name, a path or a tag made of words joined by `-`, `_`, `.` or `/` stays, behind such a prefix too
  (a word is small letters, digits, or the first then the second).
- `images` are cleaned the same way: a workload can be created with a URL as its image, password included. A commit's id
  (40 or 64 hexadecimal digits) in a tag stays, though it looks like a long token: it says which version runs. Behind what
  begins a known service's tokens, only one of 40 digits does: some of these tokens are 64 hexadecimal digits. Behind `glptt-`
  none does: these tokens are 40 hexadecimal digits.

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

An answer of a kubelet over 4 MB, which some 450 pods on one node make, is not read, and `error` is `bad_json`. That node then has
the processor and memory figures of `metrics_api`, or none in a cluster without it, and never those of its disks; its volumes have
no `usage`, and `usage_missing` is `kubelet_unread`. The agent's own log names the node and gives the size as the reason.

`metrics_api` gives all the pods of a cluster in one answer, which has the same limit: past some 9,000 pods, those whose node's
kubelet is not read have no `usage`. It knows a pod by its name alone, so a figure from before the pod was created, that of the
pod it replaced, is not taken. When a pod is replaced under the same name during a read, one push can give the old pod the figure
of the new one; the next push corrects it.

The agent checks a kubelet's certificate against the cluster's CA before it sends its token. When that fails it sends nothing,
and `metrics_api` is used, if the cluster has it. One setting of its environment, off by default, drops that check:
`KUBELET_INSECURE_SKIP_VERIFY=true`. The agent's token then goes to whatever answers at a node's address. With it, one can read
all that section 6 lists, and read or change the Secret that keeps the cluster's secret.

### 4.2 `deployments`, `statefulsets`, `daemonsets`

| Field | Rule |
|---|---|
| `uid`, `namespace`, `name`, `created_at` | |
| `desired`, `ready`, `available`, `updated` | copies. The counters, never the `Available` condition, which can be true with no copy available |
| `images` | 5 at most, cleaned as in 3.4 |
| `paused` | false for a StatefulSet and a DaemonSet, which cannot be |
| `rollout` | `complete`: the last version was rolled out; a copy lost since then changes nothing. `stuck`: `Progressing` is False, which only a Deployment can say. `progressing`: neither. Null when it cannot be told, see below |
| `settled` | false while the controller has not seen the last change: the counters are then the former version's |

- A StatefulSet is `complete` as soon as Kubernetes has no other version on its way (`currentRevision` is `updateRevision`): also
  when a copy sits on a dead node, and when it is new or being scaled and its copies are not all there. The counters say that.
  With another version on its way, it is `complete` once every copy runs that version and is ready. With a `partition`, once the
  copies it lets change run it, ready or not: Kubernetes then keeps the two revisions apart, and a copy lost later is no rollout.
- A DaemonSet is `complete` once every copy runs the last version, ready or not: the counters and the pods' problems say the rest.
- With the update strategy `OnDelete`, a copy changes when a person deletes it: `rollout` is null until all run the last version,
  then `complete`, ready or not.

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

Not listed, by definition: a pod that succeeded, and one that failed more than 24 h ago; one that failed at a time nothing tells
is taken to be as old as the pod.

| Field | Rule |
|---|---|
| `uid`, `namespace`, `name`, `created_at` | |
| `node` | the node's name; null while it has none |
| `deleting_since` | when its deletion was asked for: `deletionTimestamp`, which is the deadline, minus `deletionGracePeriodSeconds`. Null when it was not |
| `phase` | `Pending`, `Running`, `Failed`, `Unknown` |
| `ready` | the `Ready` condition |
| `owner` | `{kind, name, uid}` of its workload, through its ReplicaSet or Job. Null for a pod nobody owns, a static pod included. An owner gone between two reads keeps its `kind` and `uid`, `name` null: it is no workload's copy, nor a pod of its own. An `ownerReference` can hold anything: an owner whose uid is not a UUID is read as no owner |
| `restarts` | summed over its containers, init containers included |
| `requests`, `limits` | `{cpu_millis, memory_bytes}`, summed over the containers that run together: its own and its sidecars, not the other init containers. No request counts as 0. A limit is null when one of them has none. What the pod itself asks for or is limited to, when it says so, takes the place of the sum |
| `usage` | `{cpu_millis, memory_bytes}`, the sum of its containers as `kubectl top pod` shows it, or null when it was not read |
| `last_oom` | `{container, finished_at}` of its last kill for lack of memory, or null: one kill, one identity |
| `problem` | null, or `{code, container, reason, message, since, exit_code, memory_limit_bytes}` |

A pod whose deletion was asked for has one possible problem, `stuck_deleting`, else null: it is on its way out, whatever its
containers say. For any other, `problem.code` is the first of these that applies:

| Code | When | `message` |
|---|---|---|
| `unplaced` | `PodScheduled` is False, reason `Unschedulable` | the scheduler's sentence |
| `image` | a container waits on `ErrImagePull`, `ImagePullBackOff`, `InvalidImageName`, `ErrImageNeverPull`, `ImageInspectError`, `RegistryUnavailable` or `SignatureValidationFailed` | its text |
| `config` | a container waits on `CreateContainerConfigError` or `CreateContainerError` | for `CreateContainerConfigError`, its text when it starts as below; else null |
| `crash_loop` | a container waits on `CrashLoopBackOff`; or the pod is not ready, restarted at least once and last ended less than 10 min ago (between two waits a looping container reads `Running`) | null |
| `oom` | last ended by `OOMKilled` less than 1 h ago, and ready again | null |
| `stuck_deleting` | its `deletionTimestamp`, the grace period included, is more than 10 min ago | null |
| `not_ready` | anything else not ready for 10 min | null |

The text of a `config` problem leaves the cluster only when it starts with one of these (the kubelet's words, read in Kubernetes
v1.38.0). Any other is null: that of `CreateContainerError` comes from the container runtime and can quote the command line, and
the kubelet quotes a `subPathExpr` with its environment variables expanded.

- `secret "NAME" not found`, `configmap "NAME" not found` (`secrets` and `configmaps` when the kubelet asks the API each time)
- `couldn't find key KEY in Secret `, `couldn't find key KEY in ConfigMap `
- `container has runAsNonRoot and `, `container's runAsUser breaks non-root policy `

- `container`: the first one the code applies to, init containers before the others; for a `crash_loop`, one that is not ready
  before one that is. Null for `unplaced`, for `stuck_deleting`,
  and when no container is to blame (a dead node).
- `reason`: Kubernetes' word, that of the waiting container or of the condition; null when there is none.
- `since`: when the pod stopped being ready; for `unplaced`, when `PodScheduled` changed; for `oom`, when the container was
  killed; for `stuck_deleting`, `deleting_since`. Null when unknown; the section's `read_at` when a node's clock says later, but
  never before the pod's `created_at`.
- `exit_code`: that of the last end. `memory_limit_bytes`: the limit of the container that was killed.

For a `crash_loop`, `reason` is the word of the last end (`Error`, `OOMKilled`, `StartError`), as `exit_code` is its code, and
`CrashLoopBackOff` only when no last end is known: between two waits the word would otherwise change every minute. A container
without a readiness probe is ready at each start: the agent keeps the first `since` in memory, so it can move once when the agent
restarts.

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
| `usage_missing` | null when `usage` is there; else `not_mounted`, `kubelet_unread` (its node's kubelet was not read, or the pods were not: nothing tells then which nodes mount it) or `not_reported` (it was, and says nothing of this volume) |

A pod that still waits for its volume does not mount it, nor does one that no container of it names: `node` is null and
`usage_missing` is `not_mounted`.

`usage.space` says whose space the figures are, the first that applies: `node_disk` when the capacity is the size of one of that
node's own filesystems (k3s' `local-path`: the claim's size limits nothing); `own` when it is at most 1.2 times the claim; else
`shared`. Null when it cannot be told.

### 4.6 `warnings`

One row per (object, reason), from the events whose type is not `Normal`. When several events make one row, `count` is their sum,
and the newest gives the rest. An event without a reason, or without an object, makes no row and is not counted in `total`.

The text of a failed mount quotes the command and its arguments, where `mountOptions` can hold a password (`mount failed: ...
Mounting command: ... Mounting arguments: ... Output: ...`). The agent takes out all that stands from `Mounting command:` or
`Unmounting arguments:` to `Output:`, before anything else is cut. The schema refuses a text that still has them. The text of a
disk that could not be formatted quotes the same options (`options:(...)`), and that of a Ceph volume its arguments
(`args: [...]`): the agent takes them out too. When what it takes out holds the start of a PEM block, that start stays, and
nothing that follows it is kept (3.4).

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

It also asks `/version`, which every service account may read unless an administrator took that away: read when allowed,
`git_version` null otherwise.

In its own namespace, a Role lets it `patch` the one Secret that keeps the cluster's secret, by name. It has no `get`: it
reads that Secret as a mounted file. But the answer to a `patch` shows the whole Secret, so nothing else may be kept in it but its
`kept_for` and the server's address, the enrollment key least of all. Never `nodes/proxy`, `exec`, ConfigMaps or any other Secret.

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
| `healthy.json` | three nodes, every kind of row but a warning, a pod owned by another kind of object |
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
poetry run python -m tests.kubernetes_stub --answer enroll=202_verifying
poetry run python -m tests.kubernetes_stub --answer collect=403_no_room
```

It validates each request against the schemas, holds a body to its own row counts, checks the credential, and gives any answer of
1.1 on demand. Left alone it enrolls whoever holds the key and stores each push; a cluster that enrolls again gets a new secret, and
the former one a 401. What the server decides from time and from the nodes (`verifying`, a 409) comes on demand only.

Where it differs from the server, on purpose:

- It is stricter. It answers 422 to a field or a row the server would drop, and 400 to a request without `Content-Type:
  application/json`, a body shorter than its `Content-Length`, or anything after the first gzip member: an agent that does so
  must not pass its tests.
- A forced answer changes nothing in its state, but one that stores a push or gives a secret.
- Its `superseded` is for good. The server takes a former run back once the other one has been silent for 3 minutes.

`tests/test_kubernetes_contract.py` holds this document, the schemas, the examples and the stub together. After a change, it
fails until `blobs.txt` says the new files:

```bash
cd kubernetes/schemas && find . -type f ! -name blobs.txt | cut -c3- | LC_ALL=C sort |
  while read -r f; do echo "$(git hash-object "$f")  $f"; done > blobs.txt
```
