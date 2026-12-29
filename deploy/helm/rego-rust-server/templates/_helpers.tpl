{{- define "server.name" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "server.selector" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "server.labels" -}}
{{ include "server.selector" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end -}}

{{- define "server.image" -}}
{{- $image := .Values.image -}}
{{- $repository := required "image.repository is required: the image isn't published" $image.repository -}}
{{- if $image.digest -}}
{{- printf "%s@%s" $repository $image.digest -}}
{{- else -}}
{{- printf "%s:%s" $repository ($image.tag | default .Chart.AppVersion) -}}
{{- end -}}
{{- end -}}

{{- define "server.pairs" -}}
{{- $folder := .folder -}}
{{- $pairs := list -}}
{{- range $name, $path := .pairs -}}
{{- if or (contains "," $name) (contains "=" $name) (contains "," $path) -}}
{{- fail (printf "%s=%s can't have a comma, or an equals sign in the name" $name $path) -}}
{{- end -}}
{{- $pairs = append $pairs (printf "%s=%s%s" $name $folder $path) -}}
{{- end -}}
{{- join "," $pairs -}}
{{- end -}}

{{- define "server.check" -}}
{{- $values := .Values -}}
{{- /* config/tests.rs compares these names with the settings of the server. */ -}}
{{- $numbers := list "body-timeout" "budget" "buffer-bytes" "bundle-download-bytes" "bundle-interval" "bundle-timeout" "connections" "connections-per-address" "data-bytes" "decision-timeout" "evaluation-bytes" "gzip-request-bytes" "gzip-response-bytes" "header-timeout" "long-call-bytes" "policy-bytes" "queue" "request-bytes" "response-bytes" "shutdown-delay" "shutdown-timeout" "threads" "watch-interval" -}}
{{- $others := list "allowed-host" "audit-include" "audit-log" "authentication" "authorization" "authzen-identifier" "authzen-rule" "bundle" "bundle-status" "bundle-verify-scope" "data-writes" "default-decision" "insecure-bundle-service" "log-format" "log-level" "log-policy-errors" "log-print" "network-host" "network-private" "policy" "policy-writes" "query-api" -}}
{{- range list "admin-listen" "audit-config" "bundle-ca" "bundle-cert" "bundle-cert-key" "bundle-download" "bundle-persist" "bundle-service" "bundle-token" "bundle-verify-key" "client-ca" "config" "health-check" "insecure-admin-listen" "insecure-listen" "listen" "metrics-listen" "policies" "tls-cert" "tls-key" "tokens" -}}
{{- if hasKey $values.settings . -}}
{{- fail (printf "settings can't have %s: the chart sets it from other values" .) -}}
{{- end -}}
{{- end -}}
{{- range list "network-ca" "runtime" -}}
{{- if hasKey $values.settings . -}}
{{- fail (printf "settings can't have %s: the chart has no value that mounts its file" .) -}}
{{- end -}}
{{- end -}}
{{- range $name, $value := $values.settings -}}
{{- if not (or (has $name $numbers) (has $name $others)) -}}
{{- fail (printf "settings can't have %s: the server has no such setting, or it's for a Unix socket" $name) -}}
{{- end -}}
{{- if eq (toString $value) "" -}}
{{- fail (printf "settings.%s is empty: leave it out for its default" $name) -}}
{{- end -}}
{{- if and (has $name $numbers) (kindIs "string" $value) (not (regexMatch "^[0-9]+$" $value)) -}}
{{- fail (printf "settings.%s must be a whole number" $name) -}}
{{- end -}}
{{- end -}}
{{- if and (hasKey $values.settings "network-host") $values.networkPolicy.enabled (not $values.networkPolicy.egress) -}}
{{- fail "networkPolicy.egress is required with settings.network-host, or the pods can't reach the hosts" -}}
{{- end -}}
{{- if and $values.autoscaling.enabled (gt (int64 $values.autoscaling.minReplicas) (int64 $values.autoscaling.maxReplicas)) -}}
{{- fail "autoscaling.minReplicas is more than autoscaling.maxReplicas" -}}
{{- end -}}
{{- if and (hasKey $values.podDisruptionBudget "minAvailable") (hasKey $values.podDisruptionBudget "maxUnavailable") -}}
{{- fail "podDisruptionBudget can't have both: with minAvailable, set maxUnavailable to null" -}}
{{- end -}}
{{- include "server.checkAudit" . -}}
{{- if and $values.policies.configMap $values.policies.volume -}}
{{- fail "set policies.configMap or policies.volume, not both" -}}
{{- end -}}
{{- $bundles := $values.policies.bundles -}}
{{- if not (or $values.policies.configMap $values.policies.volume $bundles.service) -}}
{{- fail "policies.configMap, policies.volume, or policies.bundles.service is required" -}}
{{- end -}}
{{- if $bundles.service -}}
{{- if not $bundles.downloads -}}
{{- fail "policies.bundles.downloads is required with policies.bundles.service" -}}
{{- end -}}
{{- if and $values.networkPolicy.enabled (not $values.networkPolicy.egress) -}}
{{- fail "networkPolicy.egress is required with policies.bundles.service, or the pods can't reach it" -}}
{{- end -}}
{{- else if or $bundles.downloads $bundles.tokenSecret $bundles.certSecret $bundles.caConfigMap $bundles.persistVolume -}}
{{- fail "the values of policies.bundles need policies.bundles.service" -}}
{{- end -}}
{{- if ne (empty $bundles.keys) (empty $bundles.keysConfigMap) -}}
{{- fail "set policies.bundles.keys and policies.bundles.keysConfigMap together" -}}
{{- end -}}
{{- if not $values.tls.secret -}}
{{- if or $values.tokens.secret $values.tls.clientCASecret -}}
{{- fail "tokens.secret and tls.clientCASecret need tls.secret" -}}
{{- end -}}
{{- if not $values.insecure -}}
{{- fail "tls.secret is required, or insecure: true to start without TLS" -}}
{{- end -}}
{{- else if $values.insecure -}}
{{- fail "insecure: true has no effect with tls.secret: remove one of them" -}}
{{- end -}}
{{- end -}}

{{- define "server.checkAudit" -}}
{{- $audit := .Values.audit -}}
{{- if $audit.config -}}
{{- range list "audit-include" "audit-log" -}}
{{- if hasKey $.Values.settings . -}}
{{- fail (printf "settings can't have %s with audit.config, which has all of the audit log" .) -}}
{{- end -}}
{{- end -}}
{{- else if or $audit.secret $audit.volume -}}
{{- fail "audit.secret and audit.volume need audit.config" -}}
{{- end -}}
{{- if hasKey $audit.volume "persistentVolumeClaim" -}}
{{- fail "audit.volume can't be a persistentVolumeClaim, which the pods would share: use ephemeral with a volumeClaimTemplate" -}}
{{- end -}}
{{- $secrets := list $audit.config.hash_key -}}
{{- range $index, $one := $audit.config.destinations -}}
{{- $name := printf "destination %d of audit.config" (add1 $index) -}}
{{- $secrets = concat $secrets (list $one.token $one.ca $one.cert $one.cert_key) (values ($one.header_files | default dict)) -}}
{{- range pick $one "spool" "refused_records" "path" -}}
{{- if or (not (hasPrefix "/audit/data/" (toString .))) (contains ".." (toString .)) -}}
{{- fail (printf "%s writes to %v: it must be a path below /audit/data/" $name .) -}}
{{- end -}}
{{- end -}}
{{- if and $one.path (not $audit.volume) -}}
{{- fail (printf "%s writes files, which need audit.volume" $name) -}}
{{- end -}}
{{- $address := lower (toString ($one.url | default $one.address)) -}}
{{- if contains "@" $address -}}
{{- fail (printf "the address of %s has an @: a password there would be in a ConfigMap, so set token or header_files" $name) -}}
{{- end -}}
{{- $isRemote := and (regexMatch "^[a-z]+://" $address) (not (regexMatch "^[a-z]+://(localhost|127[.][0-9.]+|[[]::1[]])([:/?#]|$)" $address)) -}}
{{- if and $isRemote $.Values.networkPolicy.enabled (not $.Values.networkPolicy.egress) -}}
{{- fail (printf "%s is another machine, which networkPolicy.egress doesn't allow" $name) -}}
{{- end -}}
{{- end -}}
{{- range $secrets -}}
{{- if and . (not (hasPrefix "/" (toString .))) -}}
{{- fail "token, header_files, hash_key, ca, cert, and cert_key in audit.config must be names of files, such as /audit/secrets/token: never write a credential there" -}}
{{- end -}}
{{- if and (hasPrefix "/audit/secrets/" (toString .)) (not $audit.secret) -}}
{{- fail (printf "%v in audit.config needs audit.secret" .) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- /* The bytes for the spools and refused records, with what the server needs beside spool_bytes. */ -}}
{{- define "server.auditBytes" -}}
{{- $bytes := 0 -}}
{{- range .Values.audit.config.destinations -}}
{{- if .spool -}}
{{- $bytes = add $bytes (int64 (.spool_bytes | default 268435456)) 4194304 -}}
{{- end -}}
{{- if .refused_records -}}
{{- $bytes = add $bytes (int64 (.refused_bytes | default 104857600)) -}}
{{- end -}}
{{- end -}}
{{- div (mul $bytes 9) 8 -}}
{{- end -}}
