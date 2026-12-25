{{/*
The names are the same in every cluster, whatever the release is called: our
server's pages give commands that use them, and Helm refuses a second agent in
the same cluster.
*/}}
{{- define "fivenines.labels" -}}
app.kubernetes.io/name: fivenines-agent
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}

{{/*
Its name, its version and its digest: a tag that somebody moves reaches nobody.
The digest is an annotation of the chart, not a value: "helm upgrade
--reuse-values" takes the values of the chart before, so it would run the image
before under the new version. ci/kubernetes-chart.sh writes it at release;
version 0.0.0 is the repository's.
*/}}
{{- define "fivenines.image" -}}
{{- $image := .Values.image -}}
{{- $digest := $image.digest -}}
{{- if not (or $digest $image.tag (eq .Chart.AppVersion "0.0.0")) -}}
{{- $digest = index (.Chart.Annotations | default dict) "fivenines.io/image-digest" | default "" -}}
{{- if not (regexMatch "^sha256:[0-9a-f]{64}$" $digest) -}}
{{- fail "This chart does not say the digest of its image: it was not packaged by ci/kubernetes-chart.sh." -}}
{{- end -}}
{{- end -}}
{{ $image.repository }}:{{ $image.tag | default .Chart.AppVersion }}
{{- if and $digest (ne $digest "none") }}@{{ $digest }}{{ end }}
{{- end }}

{{/*
Without the blanks around it: --set-file gives the line break that ends the
file. No message repeats a value here, since a refused install ends in logs.
*/}}
{{- define "fivenines.enrollmentKey" -}}
{{- $key := .Values.enrollmentKey | default "" | trim -}}
{{- if not (regexMatch "^[!-~]*$" $key) -}}
{{- fail "enrollmentKey is not an enrollment key: there is a blank, a line break or a character in it that no key has. Copy it again from the page that adds a cluster." -}}
{{- end -}}
{{ $key }}
{{- end }}

{{- define "fivenines.keySecret" -}}
{{- $key := include "fivenines.enrollmentKey" . -}}
{{- if and $key .Values.existingKeySecret -}}
{{- fail "Give enrollmentKey or existingKeySecret, not both. To replace the key given before by a Secret of yours, keep --reset-then-reuse-values and add --set enrollmentKey= --set apiUrl= once that Secret holds the address of your own server too, if you have one, in the field \"api-url\"." -}}
{{- else if not (or $key .Values.existingKeySecret) -}}
{{- fail "No enrollment key. To upgrade, add --reset-then-reuse-values: without it, Helm forgets every value that is not given again, apiUrl included, and the agent then writes to fivenines.io instead of your own server. To install, give the key with --set enrollmentKey=KEY, or the name of the Secret that holds it with --set existingKeySecret=NAME." -}}
{{- else if eq .Values.existingKeySecret "fivenines-agent" -}}
{{- fail "The Secret \"fivenines-agent\" is the one in which the agent keeps the cluster's identity. Put the enrollment key in another one, in the field \"key\", and give its name with --set existingKeySecret=NAME." -}}
{{- else if and .Values.existingKeySecret .Values.apiUrl -}}
{{- fail "Give apiUrl or existingKeySecret, not both. The agent reads the address of your own server beside the key: put it in that Secret, in the field \"api-url\", then add --set apiUrl=" -}}
{{- else if and $key .Values.apiCa (not .Values.apiUrl) -}}
{{- fail "apiCa goes with apiUrl, the address of your own server: the pod would wait for that address." -}}
{{- end -}}
{{ .Values.existingKeySecret | default "fivenines-key" }}
{{- end }}
