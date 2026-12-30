#!/bin/bash
# Tests the chart and the manifests on a new kind cluster, which it deletes at the end.
#   bash deploy/test/kubernetes.sh <image> [<restarts under load, 2 by default>]
# Needs Docker, openssl, and kind, kubectl, helm, and kubeconform from tools.sh on the PATH.
set -euo pipefail
cd "$(dirname "$0")/../.."
image=$1
restarts=${2:-2}
chart=deploy/helm/rego-rust-server
cluster=rego-test-$$
python=python:3.14-slim-trixie
node=kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5
work=$(mktemp -d)
export KUBECONFIG=$work/kubeconfig
finish() {
  code=$?
  if [ "$code" != 0 ] && [ -s "$KUBECONFIG" ]; then
    kubectl get pods,events -A 2>&1 | tail -40 || true
    kubectl get events -A --field-selector reason=FailedScheduling 2>&1 || true
    kubectl logs -n pdp -l app.kubernetes.io/name=rego-rust-server --tail 20 --prefix 2>&1 || true
    kubectl logs -n pdp siem --tail 20 2>&1 || true
  fi
  kind delete cluster --name "$cluster" > /dev/null 2>&1 || true
  rm -r "$work"
  exit "$code"
}
trap finish EXIT
fail() { echo "FAILED: $*" >&2; exit 1; }
# quietly <command>...: shows the command's output only if the command fails
quietly() { "$@" > "$work/said" 2>&1 || { cat "$work/said"; fail "$*"; }; }
is() { [ "$2" = "$3" ] || fail "$1: '$2', not '$3'"; echo "ok: $1"; }
# until_is <what> <expected> <command>...: waits for up to 2 minutes
until_is() {
  local what=$1 expected=$2 now= end=$((SECONDS + 120))
  shift 2
  until now=$("$@"); [ "$now" = "$expected" ]; do
    [ $SECONDS -lt $end ] || fail "$what: '$now', not '$expected', after 2 minutes"
    sleep 2
  done
  echo "ok: $what"
}

echo "== Files"
helm lint --strict --quiet "$chart" --values deploy/kubernetes/values.yaml
sh deploy/render.sh --check
everything=(--set autoscaling.enabled=true --set metrics.enabled=true --set tls.clientCASecret=ca
  --set 'networkPolicy.metrics[0].namespaceSelector.matchLabels.name=monitoring' --set settings.budget=20000000
  --set policies.bundles.service=https://bundles.invalid --set policies.bundles.downloads.app=app.tar.gz
  --set policies.bundles.tokenSecret=a --set policies.bundles.certSecret=b --set policies.bundles.caConfigMap=c
  --set policies.bundles.keysConfigMap=d --set policies.bundles.persistVolume.persistentVolumeClaim.claimName=e
  --set policies.bundles.keys.release=release.pem
  --set 'networkPolicy.egress[0].ports[0].port=443')
helm template test "$chart" --values deploy/kubernetes/values.yaml "${everything[@]}" > "$work/everything.yaml"
kubeconform -strict -summary -kubernetes-version 1.37.0 deploy/kubernetes/{rego-rust-server,sidecar}.yaml "$work/everything.yaml"
grep -q 'value: "20000000"' "$work/everything.yaml" || fail "a large number"
refuses() {
  local message=$1
  shift
  if helm template test "$chart" "$@" > /dev/null 2> "$work/error"; then fail "no error: $message"; fi
  grep -q -- "$message" "$work/error" || fail "another error than '$message': $(cat "$work/error")"
}
some=(--set image.repository=server --set policies.configMap=policies)
refuses "image.repository is required" --set policies.configMap=policies --set insecure=true
refuses "policies.bundles.service is required" --set image.repository=server --set insecure=true
refuses "tls.secret is required" "${some[@]}"
refuses "need tls.secret" "${some[@]}" --set insecure=true --set tokens.secret=tokens
bundles=(--set image.repository=server --set insecure=true --set policies.bundles.service=https://bundles.invalid)
refuses "policies.bundles.downloads is required" "${bundles[@]}"
refuses "networkPolicy.egress is required" "${bundles[@]}" --set policies.bundles.downloads.app=app.tar.gz
refuses "need policies.bundles.service" "${some[@]}" --set policies.bundles.tokenSecret=token
refuses "keysConfigMap together" "${some[@]}" --set policies.bundles.keys.release=release.pem
refuses "settings can't have listen" "${some[@]}" --set insecure=true --set settings.listen=0.0.0.0:80
without_tls=("${some[@]}" --set insecure=true)
refuses "settings can't have bugdet" "${without_tls[@]}" --set settings.bugdet=5
refuses "settings can't have socket-mode" "${without_tls[@]}" --set settings.socket-mode=660
refuses "settings.budget must be a whole number" "${without_tls[@]}" --set settings.budget=1.5
refuses "settings.authzen-rule is empty" "${without_tls[@]}" --set settings.authzen-rule=
refuses "minReplicas is more" "${without_tls[@]}" --set autoscaling.enabled=true --set autoscaling.minReplicas=7
refuses "podDisruptionBudget can't have both" "${without_tls[@]}" --set podDisruptionBudget.minAvailable=1
refuses "settings can't have audit-config" "${without_tls[@]}" --set settings.audit-config=/a
refuses "audit.volume need audit.config" "${without_tls[@]}" --set audit.secret=siem
siem='{"type":"http","url":"https://siem.pdp.svc/","spool":"/audit/data/siem","token":"/audit/secrets/token"}'
siem=(--set-json "audit.config={\"destinations\":[$siem]}")
egress=(--set-json 'networkPolicy.egress=[{"ports":[{"port":443}]}]')
refuses "1 of audit.config is another machine" "${without_tls[@]}" "${siem[@]}" --set audit.secret=siem
# one <members>: the values for one destination
one() { echo "audit.config={\"destinations\":[{$1}]}"; }
refuses "is another machine" "${without_tls[@]}" --set-json "$(one '"type":"http","url":"HTTPS://siem.pdp.svc/"')"
for secret in '"token":"hunter2"' '"header_files":{"x-key":"hunter2"}' '"cert_key":"hunter2"'; do
  refuses "must be names of files" "${without_tls[@]}" "${egress[@]}" \
    --set-json "$(one "\"type\":\"http\",\"url\":\"https://siem.pdp.svc/\",$secret")"
  if grep -q hunter2 "$work/error"; then fail "a secret in an error"; fi
done
refuses "must be names of files" "${without_tls[@]}" --set-json 'audit.config={"destinations":[],"hash_key":"hunter2"}'
refuses "has an @" "${without_tls[@]}" "${egress[@]}" --set-json "$(one '"type":"http","url":"https://a:hunter2@siem.pdp.svc/"')"
if grep -q hunter2 "$work/error"; then fail "a password in an error"; fi
refuses "/audit/secrets/token in audit.config needs" "${without_tls[@]}" "${siem[@]}" "${egress[@]}"
refuses "settings can't have audit-log with" "${without_tls[@]}" "${siem[@]}" "${egress[@]}" --set settings.audit-log=json
refuses "can't be a persistentVolumeClaim" "${without_tls[@]}" "${siem[@]}" "${egress[@]}" --set audit.secret=siem \
  --set audit.volume.persistentVolumeClaim.claimName=audit
refuses "writes to /audit/data/../a" "${without_tls[@]}" \
  --set-json 'audit.config={"destinations":[{"type":"file","path":"/audit/data/../a"}]}'
refuses "which need audit.volume" "${without_tls[@]}" --set-json 'audit.config={"destinations":[{"type":"file","path":"/audit/data/a"}]}'
helm template test "$chart" "${without_tls[@]}" "${siem[@]}" "${egress[@]}" --set audit.secret=siem > "$work/audited.yaml"
kubeconform -strict -summary -kubernetes-version 1.37.0 "$work/audited.yaml"
# 256 MiB for the spool, 4 MiB that the server needs in addition, and an eighth more.
grep -q 'sizeLimit: 306708480$' "$work/audited.yaml" || fail "the size of the volume"
refuses "networkPolicy.egress is required with settings.network-host" "${without_tls[@]}" --set settings.network-host=siem.pdp.svc
refuses "settings can't have runtime" "${without_tls[@]}" --set settings.runtime=/policies/runtime.json
refuses "insecure: true has no effect" "${without_tls[@]}" --set tls.secret=tls
refuses "polices" "${some[@]}" --set insecure=true --set polices.configMap=policies
echo "ok: values that the chart refuses"
for size in "$chart"/sizes/*.yaml; do
  helm template test "$chart" "${without_tls[@]}" --values "$size" > "$work/size.yaml"
  kubeconform -strict -summary -kubernetes-version 1.37.0 "$work/size.yaml"
done

echo "== Cluster"
quietly kind create cluster --name "$cluster" --image "$node" --config deploy/test/kind.yaml --wait 120s
docker tag "$image" registry.invalid/rego-rust-server:0.3.0
docker image inspect "$python" > /dev/null 2>&1 || docker pull --quiet "$python"
# With containerd's image store, Docker lists every platform of an image but has the content of
# only one. kind asks for all platforms, so it gets an archive with this one. Older versions of
# Docker don't have the option.
platform=()
if docker save --help | grep -q -- --platform; then
  platform=(--platform "linux/$(docker version --format '{{.Server.Arch}}')")
fi
docker save "${platform[@]}" --output "$work/images.tar" registry.invalid/rego-rust-server:0.3.0 "$python"
quietly kind load image-archive --name "$cluster" "$work/images.tar"
rm "$work/images.tar"
docker rmi registry.invalid/rego-rust-server:0.3.0 > /dev/null

mkdir "$work/server" "$work/client" "$work/policies"
names=(rego-rust-server rego-rust-server.pdp rego-rust-server.pdp.svc)
sh deploy/compose/keys.sh "$work/server" "$work/client" "${names[@]}"
# As in docs/deployment.md: with "apply", the key of a deleted file would stay in the ConfigMap.
update() {
  kubectl create configmap rego-policies --from-file "$work/policies/" --dry-run=client -o yaml \
    | kubectl replace -n pdp -f - > /dev/null
}
policy() { sed "s/\"read\"/\"$1\"/" deploy/compose/policies/app.rego > "$work/policies/app.rego"; }
put() { kubectl create "$@" --dry-run=client --output yaml | kubectl apply --filename - > /dev/null; }
policy read
for space in pdp plain other; do
  kubectl create namespace "$space"
  kubectl label namespace "$space" pod-security.kubernetes.io/enforce=restricted > /dev/null
  kubectl create configmap rego-policies -n "$space" --from-file "$work/policies/" > /dev/null
  put secret tls -n "$space" rego-tls --cert "$work/server/tls.crt" --key "$work/server/tls.key"
  put secret generic -n "$space" rego-tokens --from-file "$work/server/tokens"
  put configmap -n "$space" client --from-file deploy/test/client.py
  put secret generic -n "$space" client --from-file "$work/client"
  kubectl apply -n "$space" --filename deploy/test/pods.yaml > /dev/null
done
for space in pdp plain other; do
  kubectl wait -n "$space" --for condition=Ready pod/client --timeout 120s > /dev/null
done
in_client() { local space=$1; shift; kubectl exec -n "$space" client -- "$@"; }
url=https://rego-rust-server.pdp:8181
ask() { in_client pdp python /script/client.py ask "$url" "$@"; }
# all <team> <action>: the different answers of all pods of the server
all() {
  local ip
  for ip in $(kubectl get pods -n pdp -l app.kubernetes.io/name=rego-rust-server \
    --field-selector status.phase=Running --output jsonpath='{.items[*].status.podIP}'); do
    in_client pdp env AT="$ip" python /script/client.py ask "$url" "$@"
  done | sort -u
}

echo "== Chart"
upgrade() {
  helm upgrade --install rego-rust-server "$chart" -n pdp --values deploy/kubernetes/values.yaml \
    --set image.repository=registry.invalid/rego-rust-server --set settings.watch-interval=1 --wait --timeout 3m "$@" > /dev/null
}
upgrade
is "ready pods" "$(kubectl get deployment -n pdp rego-rust-server --output jsonpath='{.status.readyReplicas}')" 2
is "a permit" "$(ask payments read)" "200 true"
is "a deny" "$(ask sales read)" "200 false"
is "no decision without a token" "$(in_client pdp env TOKEN=none python /script/client.py ask "$url" payments read)" "401 -"
is "nothing from another namespace" "$(in_client other python /script/client.py ask "$url" payments read)" TimeoutError
is "no token of a service account" "$(kubectl get pods -n pdp -l app.kubernetes.io/name=rego-rust-server \
  --output jsonpath='{.items[*].spec.volumes[*].projected}')" ""

echo "== Changes of mounted files"
policy write
update
until_is "the new policy in every pod" "200 true" all payments write
is "the old one in none" "$(all payments read)" "200 false"
printf 'package app\n\nallow if input.team == "sales"\n' > "$work/policies/sales.rego"
update
until_is "one more file with an allow rule" "200 true" all sales read
rm "$work/policies/sales.rego"
update
until_is "its rule is gone with the file" "200 false" all sales read
echo "package app allow" > "$work/policies/app.rego"
update
failed() { kubectl logs -n pdp -l app.kubernetes.io/name=rego-rust-server --tail -1 --prefix \
  | grep ERROR | cut -d' ' -f1 | sort -u | wc -l; }
until_is "a bad policy is an error in every pod" 2 failed
is "every pod keeps the policy before it" "$(all payments write)" "200 true"
mkdir "$work/other-server" "$work/other-client"
sh deploy/compose/keys.sh "$work/other-server" "$work/other-client" "${names[@]}"
put secret generic -n pdp rego-tokens --from-file "$work/other-server/tokens"
until_is "a removed token is refused, even with a bad policy" "401 -" all payments write
put secret generic -n pdp rego-tokens --from-file "$work/server/tokens"
policy read
update
until_is "a good policy after a bad one" "200 true" all payments read

echo "== Rolling update"
in_client pdp python /script/client.py load "$url" /tmp/stop > "$work/load" &
load=$!
sleep 3
upgrade --set settings.queue=200
for _ in $(seq "$restarts"); do
  kubectl rollout restart -n pdp deployment/rego-rust-server > /dev/null
  kubectl rollout status -n pdp deployment/rego-rust-server --timeout 3m > /dev/null
  # Gives the old pods time to end.
  sleep 12
done
in_client pdp touch /tmp/stop
wait "$load"
cat "$work/load"
if grep -v ': 200 true$' "$work/load"; then fail "requests failed during the update"; fi
echo "ok: an upgrade and $restarts restarts without a failed request"

echo "== Metrics"
# metrics <namespace>: whether its client can read the metrics of the newest pod
metrics() {
  local ip
  ip=$(kubectl get pods -n pdp -l app.kubernetes.io/name=rego-rust-server \
    --sort-by .metadata.creationTimestamp --output jsonpath='{.items[-1:].status.podIP}')
  in_client "$1" python -c "import urllib.request as r
try: print('rego_decisions_total' in r.urlopen('http://$ip:8383/metrics', timeout=5).read().decode())
except OSError as error: print('unreachable')"
}
upgrade --set metrics.enabled=true \
  --set 'networkPolicy.metrics[0].namespaceSelector.matchLabels.kubernetes\.io/metadata\.name=other'
until_is "metrics for the namespace that may read them" True metrics other
is "no metrics for the clients" "$(metrics pdp)" unreachable

echo "== Sizes"
for size in "$chart"/sizes/*.yaml; do
  # An update has three pods for a moment. Their CPU requests must fit on a machine with 2 CPUs.
  upgrade --values "$size" --set resources.requests.cpu=250m
  is "a permit with $(basename "$size")" "$(ask payments read)" "200 true"
done
upgrade

echo "== Audit log"
mkdir "$work/siem-server" "$work/siem-client"
sh deploy/compose/keys.sh "$work/siem-server" "$work/siem-client" siem.pdp.svc
put secret generic -n pdp siem-server --from-file "$work/siem-server" --from-file "$work/siem-client/token"
put secret generic -n pdp siem --from-file "$work/siem-client"
put configmap -n pdp siem --from-file deploy/test/siem.py
siem() {
  kubectl apply -n pdp --filename deploy/test/siem.yaml > /dev/null
  kubectl wait -n pdp --for condition=Ready pod/siem --timeout 120s > /dev/null
}
siem
cat > "$work/audit.yaml" <<YAML
audit:
  secret: siem
  config:
    destinations:
      - name: spooled
        type: http
        url: https://siem.pdp.svc:8443/spooled
        lines: true
        ca: /audit/secrets/ca.crt
        token: /audit/secrets/token
        on_full: stop
        spool: /audit/data/spooled
        spool_bytes: 16777216
      - name: direct
        type: http
        url: https://siem.pdp.svc:8443/direct
        lines: true
        ca: /audit/secrets/ca.crt
        token: /audit/secrets/token
        on_full: stop
        queue_records: 5
        batch_records: 1
networkPolicy:
  egress:
    - to: [{ podSelector: { matchLabels: { app: siem } } }]
      ports: [{ port: 8443 }]
    - to: [{ namespaceSelector: { matchLabels: { kubernetes.io/metadata.name: kube-system } } }]
      ports: [{ port: 53, protocol: UDP }, { port: 53, protocol: TCP }]
YAML
upgrade --values "$work/audit.yaml"
# While the old pods stop, they still answer for a while, without an audit log.
pods() { kubectl get pods -n pdp -l app.kubernetes.io/name=rego-rust-server --output name | wc -l; }
until_is "the pods before it are gone" 2 pods
decisions() { kubectl exec -n pdp siem -- sort -u "/tmp/$1" 2> /dev/null || true; }
count() { decisions "$1" | wc -l; }
is "a permit" "$(ask payments read)" "200 true"
until_is "its record at the receiver" 1 count spooled
until_is "and at the other destination" 1 count direct
decisions spooled > "$work/before"
kubectl delete pod -n pdp siem --now > /dev/null
echo "200 true" > "$work/asked"
for ip in $(kubectl get pods -n pdp -l app.kubernetes.io/name=rego-rust-server --output jsonpath='{.items[*].status.podIP}'); do
  for _ in $(seq 60); do
    answer=$(in_client pdp env AT="$ip" python /script/client.py ask "$url" payments read)
    echo "$answer" >> "$work/asked"
    [ "$answer" != "503 -" ] || break
  done
  is "no decision once a queue of the audit log is full" "$answer" "503 -"
done
ready() { kubectl get deployment -n pdp rego-rust-server --output jsonpath='{.status.readyReplicas}'; }
until_is "no pod is ready while the receiver is down" "" ready
# This is longer than the liveness probe needs to restart a container.
sleep 80
siem
until_is "both are ready when it's back" 2 ready
restarts() { kubectl get pods -n pdp -l app.kubernetes.io/name=rego-rust-server \
  --output jsonpath='{.items[*].status.containerStatuses[*].restartCount}'; }
is "none was restarted" "$(restarts)" "0 0"
arrived() { decisions spooled | sort -u - "$work/before" | wc -l; }
until_is "every decision has its record at the receiver" "$(grep -c '^200' "$work/asked")" arrived
upgrade

echo "== Data in a folder, without TLS"
mkdir "$work/with-data"
sed 's/== "payments"/in data.teams.readers/' deploy/compose/policies/app.rego > "$work/with-data/app.rego"
echo '{"readers": ["payments"]}' > "$work/data.json"
kubectl create configmap with-data -n other --from-file "$work/with-data/" > /dev/null
kubectl create configmap with-teams -n other --from-file "$work/data.json" > /dev/null
cat > "$work/values.yaml" <<YAML
image: { repository: registry.invalid/rego-rust-server }
insecure: true
replicas: 1
settings: { budget: 20000000, audit-log: json, watch-interval: 1 }
# As in docs/deployment.md
policies:
  volume:
    projected:
      sources:
        - configMap: { name: with-data }
        - configMap: { name: with-teams, items: [{ key: data.json, path: teams/data.json }] }
YAML
helm install pdp "$chart" -n other --values "$work/values.yaml" --wait --timeout 3m > /dev/null
in_other() { in_client other python /script/client.py ask http://pdp-rego-rust-server:8181 "$@"; }
# The node's proxy may learn of the first pod a moment after the pod is ready. After the first
# answer, no request may fail.
refused=0
until answer=$(in_other payments read); [ "$answer" = "200 true" ]; do
  refused=$((refused + 1))
  [ "$answer" = ConnectionRefusedError ] && [ $refused -lt 60 ] || fail "a permit: '$answer'"
  sleep 1
done
echo "ok: a permit, after $refused refused connections"
for _ in $(seq 20); do in_other payments read; done | sort | uniq -c | xargs > "$work/after"
is "20 more without a failure" "$(cat "$work/after")" "20 200 true"
is "a deny" "$(in_other sales read)" "200 false"
effects() { kubectl logs -n other deployment/pdp-rego-rust-server | grep '"type":"access.request.decide"' \
  | grep -o '"effect":"[a-z]*"' | cut -d'"' -f4 | uniq -c | xargs; }
until_is "all of them in the audit log" "21 permit 1 deny" effects
with_data() {
  kubectl create configmap with-data --from-file "$work/with-data/" --dry-run=client -o yaml \
    | kubectl replace -n other -f - > /dev/null
}
printf 'package app\n\nallow if input.team == "sales"\n' > "$work/with-data/sales.rego"
with_data
until_is "a file that the ConfigMap didn't have" "200 true" in_other sales read
rm "$work/with-data/sales.rego"
with_data
until_is "its rule is gone with the file" "200 false" in_other sales read
helm uninstall pdp -n other --wait > /dev/null

echo "== A bundle from a service"
mkdir "$work/bundle" "$work/service" "$work/service-client" "$work/www"
policy read
cp "$work/policies/app.rego" "$work/bundle/"
echo '{"revision": "one"}' > "$work/bundle/.manifest"
tar -czf "$work/www/app.tar.gz" -C "$work/bundle" .
sh deploy/compose/keys.sh "$work/service" "$work/service-client" bundles.other.svc
put configmap -n other bundles --from-file "$work/www"
put secret tls -n other bundles --cert "$work/service/tls.crt" --key "$work/service/tls.key"
put configmap -n other bundles-ca --from-file "$work/service-client/ca.crt"
put secret generic -n other bundles-token --from-file "$work/service-client/token"
cat > "$work/values.yaml" <<YAML
image: { repository: registry.invalid/rego-rust-server }
insecure: true
replicas: 1
settings: { bundle-interval: 1 }
policies:
  bundles:
    service: https://bundles.other.svc:8443
    downloads: { app: app.tar.gz }
    tokenSecret: bundles-token
    caConfigMap: bundles-ca
    persistVolume: { persistentVolumeClaim: { claimName: saved } }
networkPolicy:
  egress:
    - to: [{ podSelector: { matchLabels: { app: bundles } } }]
      ports: [{ port: 8443 }]
    - to: [{ namespaceSelector: { matchLabels: { kubernetes.io/metadata.name: kube-system } } }]
      ports: [{ port: 53, protocol: UDP }, { port: 53, protocol: TCP }]
YAML
server=(-n other -l app.kubernetes.io/instance=pdp)
# Waits until the pods of the previous installation are gone.
kubectl wait --for delete pods "${server[@]}" --timeout 60s > /dev/null
kubectl apply -n other --filename - > /dev/null <<YAML
apiVersion: v1
kind: PersistentVolumeClaim
metadata: { name: saved, annotations: { volumeType: local } }
spec: { accessModes: [ReadWriteOnce], resources: { requests: { storage: 1Mi } } }
YAML
# Kubernetes applies fsGroup to a volume of the type "local", but not to the default type,
# hostPath. This installation doesn't use --wait, because the pod can't be ready before the
# bundle service exists.
helm install pdp "$chart" -n other --values "$work/values.yaml" > /dev/null
until_is "a pod without its bundle has started" true \
  kubectl get pods "${server[@]}" --output 'jsonpath={.items[*].status.containerStatuses[*].started}'
is "it isn't ready" "$(kubectl get pods "${server[@]}" --output 'jsonpath={.items[*].status.containerStatuses[*].ready}')" false
kubectl apply -n other --filename deploy/test/bundles.yaml > /dev/null
kubectl wait -n other --for condition=Available deployment/pdp-rego-rust-server --timeout 180s > /dev/null
is "a permit of the bundle" "$(in_other payments read)" "200 true"
is "a deny of the bundle" "$(in_other sales read)" "200 false"
is "no restarts" "$(kubectl get pods "${server[@]}" --output 'jsonpath={.items[*].status.containerStatuses[*].restartCount}')" 0
kubectl delete -n other --wait --filename deploy/test/bundles.yaml > /dev/null
# When no pod is left, the volume is mounted again for the next pod.
kubectl scale -n other deployment/pdp-rego-rust-server --replicas 0 > /dev/null
kubectl wait --for delete pods "${server[@]}" --timeout 60s > /dev/null
kubectl scale -n other deployment/pdp-rego-rust-server --replicas 1 > /dev/null
kubectl wait -n other --for condition=Available deployment/pdp-rego-rust-server --timeout 180s > /dev/null
is "a new pod without the service: a permit of the saved bundle" "$(in_other payments read)" "200 true"
is "its deny" "$(in_other sales read)" "200 false"
kubectl logs "${server[@]}" | grep -q "saved copy of the bundle is in use" || fail "the log of the saved bundle"
is "the type of its volume" "$(kubectl get pv --output 'jsonpath={.items[*].spec.local.path}' | wc -w)" 1
kubectl apply -n plain --validate=strict --dry-run=server --filename "$work/everything.yaml" > /dev/null
echo "ok: the API server accepts every object of the chart"

echo "== Plain manifests"
sed "s|registry.example.com|registry.invalid|" deploy/kubernetes/rego-rust-server.yaml \
  | kubectl apply -n plain --validate=strict --filename -
kubectl rollout status -n plain deployment/rego-rust-server --timeout 3m > /dev/null
is "a permit" "$(in_client plain python /script/client.py ask https://rego-rust-server:8181 payments read)" "200 true"

echo "== Sidecar"
# sidecar <patch> <url>: the decision that the application gets
sidecar() {
  sed "s|registry.example.com/app:1.0|$python|; s|registry.example.com|registry.invalid|; s|# Your application.*|command: [sleep, infinity]|" \
    deploy/kubernetes/sidecar.yaml > "$work/sidecar.yaml"
  kubectl patch --local --filename "$work/sidecar.yaml" --patch "$1" --output yaml \
    | kubectl apply -n other --validate=strict --filename - > /dev/null
  kubectl wait -n other --for condition=Ready pod/app-with-pdp --timeout 120s > /dev/null
  kubectl exec -i -n other app-with-pdp -c app -- python - ask "$2" payments read < deploy/test/client.py
  kubectl delete pod -n other app-with-pdp > /dev/null
}
is "a permit over the loopback address" "$(sidecar '{}' http://127.0.0.1:8181)" "200 true"
is "a permit over a Unix socket" "$(sidecar "$(cat deploy/kubernetes/sidecar-socket.yaml)" unix:/run/rego/pdp.sock)" \
  "200 true"
echo "All passed"
