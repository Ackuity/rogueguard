{{/*
Chart name, release name and the labels every object carries.
*/}}
{{- define "rogueguard.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "rogueguard.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "rogueguard.serviceAccountName" -}}
{{- default (include "rogueguard.fullname" .) .Values.serviceAccount.name -}}
{{- end -}}

{{- define "rogueguard.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
app.kubernetes.io/name: {{ include "rogueguard.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "rogueguard.selectorLabels" -}}
app.kubernetes.io/name: {{ include "rogueguard.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/*
installMode, validated: "job" (one short Job per node) or "daemonset".
*/}}
{{- define "rogueguard.installMode" -}}
{{- $m := .Values.installMode | toString -}}
{{- if not (has $m (list "job" "daemonset")) -}}
{{- fail (printf "installMode must be \"job\" or \"daemonset\", got %q" $m) -}}
{{- end -}}
{{- $m -}}
{{- end -}}

{{/*
Nodes the Jobs run on, as a JSON array: job.nodes when set, otherwise every
node whose labels match job.nodeSelector, looked up at install/upgrade time.
`helm template` has no cluster to look up and returns an empty list.
*/}}
{{- define "rogueguard.nodes" -}}
{{- $nodes := list -}}
{{- if .Values.job.nodes -}}
{{- $nodes = .Values.job.nodes -}}
{{- else -}}
{{- $found := lookup "v1" "Node" "" "" -}}
{{- range $found.items -}}
{{- $labels := default dict .metadata.labels -}}
{{- $ok := true -}}
{{- range $k, $v := $.Values.job.nodeSelector -}}
{{- if ne (get $labels $k | toString) ($v | toString) -}}{{- $ok = false -}}{{- end -}}
{{- end -}}
{{- if $ok -}}{{- $nodes = append $nodes .metadata.name -}}{{- end -}}
{{- end -}}
{{- end -}}
{{- toJson $nodes -}}
{{- end -}}

{{/*
Resolver whose answers the sensor learns: loader.dns when set, otherwise the
ClusterIP of the kube-system Service kube-dns (or coredns), looked up at
install/upgrade time. `helm template` has no cluster to look up and returns
an empty string, so no --dns is passed.
*/}}
{{- define "rogueguard.dns" -}}
{{- if .Values.loader.dns -}}
{{- .Values.loader.dns -}}
{{- else -}}
{{- $svc := lookup "v1" "Service" "kube-system" "kube-dns" -}}
{{- if not $svc -}}{{- $svc = lookup "v1" "Service" "kube-system" "coredns" -}}{{- end -}}
{{- if $svc -}}{{- $svc.spec.clusterIP -}}{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Arguments of rogueguard-k8s (discovery.*), then `--` and the `rogueguard
serve` options (loader.*). Shared by the DaemonSet and the install Jobs so
both modes confine the same pods with the same policy.
*/}}
{{- define "rogueguard.args" -}}
- --label-selector={{ .Values.discovery.labelSelector }}
{{- with .Values.discovery.namespace }}
- --namespace={{ . }}
{{- end }}
{{- with .Values.discovery.deployments }}
- --deployments={{ join "," . }}
{{- end }}
{{- with .Values.discovery.statefulSets }}
- --statefulsets={{ join "," . }}
{{- end }}
{{- with .Values.discovery.agentLabelKey }}
- --agent-label-key={{ . }}
{{- end }}
{{- with .Values.discovery.skipContainers }}
- --skip-containers={{ join "," . }}
{{- end }}
{{- with .Values.discovery.requireContainer }}
- --require-container={{ . }}
{{- end }}
- --flags={{ .Values.discovery.flags }}
{{- with .Values.discovery.resync }}
- --resync={{ . }}
{{- end }}
- "--"
- --mode
- {{ .Values.loader.mode }}
{{- with include "rogueguard.dns" . }}
- --dns
- {{ . }}
{{- end }}
{{- range .Values.loader.allowFqdns }}
- --allow-fqdn
- {{ . | quote }}
{{- end }}
{{- with .Values.loader.fqdnMinTtl }}
- --fqdn-min-ttl
- {{ . | quote }}
{{- end }}
{{- range .Values.loader.allow }}
- --allow
- {{ . | quote }}
{{- end }}
{{- range .Values.loader.deny }}
- --deny
- {{ . | quote }}
{{- end }}
{{- range .Values.loader.extraArgs }}
- {{ . | quote }}
{{- end }}
{{- end -}}

{{/*
What the loader needs to load and pin: capabilities, AppArmor and the host
mounts. Shared by the sensor DaemonSet and the install/uninstall Jobs.
*/}}
{{- define "rogueguard.loaderSecurityContext" -}}
{{- if .Values.securityContext.appArmorUnconfined -}}
appArmorProfile:
  type: Unconfined
{{ end -}}
capabilities:
  drop: ["ALL"]
  add:
    {{- toYaml .Values.securityContext.capabilities | nindent 4 }}
{{- end -}}

{{- define "rogueguard.loaderVolumeMounts" -}}
- name: sys
  mountPath: /sys
  readOnly: true
- name: bpffs
  mountPath: /sys/fs/bpf
- name: debugfs
  mountPath: /sys/kernel/debug
- name: btf
  mountPath: /sys/kernel/btf
  readOnly: true
{{- end -}}

{{- define "rogueguard.loaderVolumes" -}}
- name: sys
  hostPath:
    path: {{ .Values.hostPaths.sys }}
- name: bpffs
  hostPath:
    path: {{ .Values.hostPaths.bpffs }}
    type: Directory
- name: debugfs
  hostPath:
    path: {{ .Values.hostPaths.debugfs }}
- name: btf
  hostPath:
    path: {{ .Values.hostPaths.btf }}
{{- end -}}

{{/*
Which pods are confined, in words, for NOTES.txt.
*/}}
{{- define "rogueguard.selection" -}}
{{- $parts := list -}}
{{- with .Values.discovery.labelSelector }}{{ $parts = append $parts (printf "matching %q" .) }}{{ end -}}
{{- with .Values.discovery.deployments }}{{ $parts = append $parts (printf "of Deployments %s" (join ", " .)) }}{{ end -}}
{{- with .Values.discovery.statefulSets }}{{ $parts = append $parts (printf "of StatefulSets %s" (join ", " .)) }}{{ end -}}
{{- join " or " $parts }}{{ with .Values.discovery.namespace }} in namespace "{{ . }}"{{ end -}}
{{- end }}
