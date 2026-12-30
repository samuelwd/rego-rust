# Deployment

Docker, Docker Compose, and Kubernetes setups for [`rego-rust-server`](server.md). There is no published image: [build it](#image) first.

- [Image](#image)
- [Sizes](#sizes)
- [Docker Compose](#docker-compose)
- [Helm chart](#helm-chart)
- [Policies in Kubernetes](#policies-in-kubernetes)
- [Bundles from a service](#bundles-from-a-service)
- [Audit log in Kubernetes](#audit-log-in-kubernetes)
- [Updates and shutdown](#updates-and-shutdown)
- [Manifests without Helm](#manifests-without-helm)
- [Sidecar](#sidecar)
- [Tests](#tests)

## Image

Requires Docker with BuildKit.

```sh
git clone https://github.com/samuelwd/rego-rust.git
cd rego-rust
docker build -f crates/rego-rust-server/Dockerfile -t rego-rust-server .
mkdir -p image-policies
cp deploy/compose/policies/app.rego image-policies/
docker run --read-only --cap-drop ALL --memory 4g -p 127.0.0.1:8181:8181 \
  -v "$PWD/image-policies:/policies:ro" -e REGO_SERVER_INSECURE_LISTEN=true rego-rust-server
```

In another terminal:

```sh
curl http://127.0.0.1:8181/v1/data/app/allow -d '{"input": {"team": "payments", "action": "read"}}'
```

- **Platforms:** x86_64 and arm64. `docker build --platform linux/arm64` on an x86_64 machine cross-compiles, and doesn't need emulation.
- **Contents:** about 22 MB: the program, which is static and includes glibc, its settings file, the public CA certificates of Debian, and licenses. There's no shell, no policy, and no secret.
- **User:** 65532, who must be able to read `/policies` and the files with keys and tokens. A [Unix socket](server.md#unix-socket), [saved bundles](server.md#saved-bundles), and the files of an [audit log](audit-log.md#destinations) need a volume that this user can write to. The server writes no other files.
- **Address:** The server listens on port 8181 of all addresses of the container, so it needs [TLS](server.md#tls) or `--insecure-listen`. In this example, only the same machine can reach the published port. If browsers run on that machine, set [`--allowed-host`](server.md#host-names).
- **Health check:** `HEALTHCHECK` runs `/rego-rust-server --health-check live`, which asks the [listener for monitoring](server.md#monitoring) on `127.0.0.1:8383` in the container if the server runs. [`ready`](server.md#health) instead of `live` also fails while a bundle service or a receiver of the audit log is down. Some orchestrators replace a container then, which doesn't help. It doesn't see options that you add to the `docker run` command.
- **Settings:** `/etc/rego-rust-server.conf`, which `REGO_SERVER_CONFIG` names, has `policies = /policies`, `listen = 0.0.0.0:8181`, and `metrics-listen = 127.0.0.1:8383`. Mount your own [settings file](server.md#settings) in its place, or change single settings with variables.
- **Reload:** After a change of the mounted files, run `docker kill --signal HUP <container>`, or set `REGO_SERVER_WATCH_INTERVAL` to a number of seconds. See [Reload](server.md#reload).
- **Admin listener:** Off. To change policies or data from another container, set `REGO_SERVER_ADMIN_LISTEN=0.0.0.0:8282` and `REGO_SERVER_INSECURE_ADMIN_LISTEN=true`. It [has no authentication](server.md#admin-listener), so give both containers a network of their own, and don't publish the port.
- **Host names:** The hosts of [bundle services](server.md#download-bundles) and `--network-host` are looked up in `/etc/hosts` and with DNS. The image uses no other sources that `nsswitch.conf` can name, such as mDNS or LDAP.
- **Memory:** See [Sizes](#sizes). To use less memory at the cost of throughput, set [`MALLOC_ARENA_MAX`](server.md#memory). The Helm chart has no value for it.

Vulnerability scanners and SBOM tools find the crates in the program, and glibc and the CA certificates in `/var/lib/dpkg/status.d`. The CI job makes an SBOM in SPDX format for each platform. To make one yourself, run `sh deploy/test/sbom.sh rego-rust-server sbom.spdx.json`.

For fixes in glibc or a crate, or newer CA certificates, run `git pull` and build the image again.

For FIPS mode, build [`Dockerfile.fips`](fips.md#rego-rust-server).

## Sizes

The defaults are for 4 CPUs and 4 GiB of memory. Each other size has a file for Helm, and one for Docker and Compose. With the image and the folder `image-policies` from [Image](#image):

```sh
docker run --env-file deploy/sizes/2g.env --memory 2g --cpus 2 --read-only --cap-drop ALL \
  -p 127.0.0.1:8181:8181 -v "$PWD/image-policies:/policies:ro" \
  -e REGO_SERVER_INSECURE_LISTEN=true rego-rust-server
```

```sh
docker compose --env-file deploy/sizes/2g.env -f deploy/compose/compose.yaml up --build
```

```sh
helm upgrade --install rego-rust-server deploy/helm/rego-rust-server \
  --values deploy/helm/rego-rust-server/sizes/2g.yaml --values my-values.yaml
```

`my-values.yaml` has the image, policies, and Secrets from step 3 of [Helm chart](#helm-chart).

| Size | Settings that differ | Largest body | Evaluation | Calculated memory | Highest use measured | For |
|---|---|---|---|---|---|---|
| 1 GiB, 1 CPU | `threads=1`, `data-bytes=67108864`, `long-call-bytes=67108864` | 4 MiB | 64 MiB | 805 MiB | 534 MiB, 16 cores | A sidecar or a test. One slow evaluation holds up all others, for up to `--decision-timeout`. |
| 2 GiB, 2 CPUs | `threads=2`, `long-call-bytes=268435456` | 4 MiB | 64 MiB | 1,637 MiB | 728 MiB, 16 cores | One application |
| 4 GiB, 4 CPUs | None | 4 MiB | 64 MiB | 2,917 MiB | 2,902 MiB, 8 cores | Several applications |
| 8 GiB, 8 CPUs | `threads=8`, `connections=512`, `queue=512`, `buffer-bytes=134217728`, `data-bytes=1073741824`, `long-call-bytes=1879048192` | 4 MiB | 64 MiB | 6,351 MiB | 3,907 MiB, 8 cores | Large data, or slow policies |

- **Highest use measured:** `memory.peak` of the container at its limit, while 64 clients sent large and slow requests and closed most connections early, for 10 minutes with 4 GiB and 2 minutes with the others. The table has the highest figure and the number of cores that the container could run on. On 16 cores, with the CPU limit of the size, it was 534 MiB, 728 MiB, and 3,747 MiB with 1, 2, and 8 GiB. With 4 GiB, it was 2,803 MiB on 16 cores without a CPU limit, and 1,955 MiB on 4 cores.
- **Calculated memory:** The sum in [Memory](server.md#memory), with policies of 1 MB with ordinary rules. It's at most four fifths of the limit, as glibc keeps freed memory beside it. For an audit log, TLS, bundles, policies that clients can write, or a higher `--policy-bytes`, add what is listed there.
- **Without `--cpus`:** The server has a thread for each core of the host, at most 4, whatever `--memory` is. With less than 4 GiB, use the file of the size, which sets `threads`.
- **2 CPUs:** One client with slow requests can use both threads. With 3 or more threads, it gets the last one only if no other client is waiting at that moment.
- **`long-call-bytes`:** Lower than its default with 1, 2, and 8 GiB, to leave that fifth. It applies only while [abandoned calls](server.md#long-calls) are running.
- **More 503s than you want:** Raise `threads` and the CPUs first, and then the memory: each thread needs up to 512 MiB more. If the errors are `engine_busy`, clients leave slow calls behind: limit the length of the text in the policy, or raise `long-call-bytes`.

## Docker Compose

[`deploy/compose`](../deploy/compose/compose.yaml) has the server and a Python application that requests a decision before it shows a report:

```sh
docker compose -f deploy/compose/compose.yaml up --build --detach --wait
curl 'http://127.0.0.1:8000/report?user=alice'    # the report
curl 'http://127.0.0.1:8000/report?user=bob'      # forbidden
docker compose -f deploy/compose/compose.yaml down --volumes
```

- The application uses TLS and a [token](server.md#bearer-tokens). A third container makes both at the first start. In production, mount your own files.
- Only the application can reach the server, over a network without access to others.
- The server reloads `deploy/compose/policies` within a few seconds after a change.

## Helm chart

The chart is in [`deploy/helm/rego-rust-server`](../deploy/helm/rego-rust-server/values.yaml). It needs Kubernetes 1.29 or later.

1. Push the image to a registry that your cluster can pull from:

   ```sh
   docker tag rego-rust-server registry.example.com/rego-rust-server:0.4.0
   docker push registry.example.com/rego-rust-server:0.4.0
   ```

2. Create a ConfigMap with the policies, and Secrets with the certificate and the [tokens](server.md#bearer-tokens). The certificate must have the name that clients connect to, such as `rego-rust-server.default.svc`. The key in the Secret must be `tokens`.

   ```sh
   kubectl create configmap rego-policies --from-file policies/    # not its subfolders
   kubectl create secret tls rego-tls --cert server.pem --key server-key.pem
   kubectl create secret generic rego-tokens --from-file tokens=tokens.txt
   ```

3. Install the chart:

   ```sh
   helm install rego-rust-server deploy/helm/rego-rust-server \
     --set image.repository=registry.example.com/rego-rust-server \
     --set policies.configMap=rego-policies \
     --set tls.secret=rego-tls \
     --set tokens.secret=rego-tokens
   ```

4. Check that the server has loaded every file:

   ```sh
   kubectl logs deployment/rego-rust-server    # policies: loaded policies=1 data_files=0 bundles=0
   ```

Clients request decisions from `https://rego-rust-server.default.svc:8181/v1/data/<path of a rule>`, with the namespace in place of `default`. The certificate must have the name in the URL.

| Value | Meaning | Default |
|---|---|---|
| `image.repository` | Required | None |
| `image.tag`, `image.digest` | Version of the image. A digest replaces the tag. | `appVersion` of the chart |
| `image.pullPolicy`, `imagePullSecrets` | As in a pod | `IfNotPresent`, none |
| `policies.configMap` | Name of a [ConfigMap](#policies-in-kubernetes) with the policies | None |
| `policies.volume` | Another volume source with the policies | None |
| `policies.bundles` | [Bundles from a service](#bundles-from-a-service), instead of the two above or together with one | None |
| `tls.secret` | Name of a Secret with `tls.crt` and `tls.key` | None |
| `tls.clientCASecret` | Name of a Secret with `ca.crt`, for [client certificates](server.md#client-certificates) | None |
| `tokens.secret` | Name of a Secret with the file of `--tokens` in the key `tokens` | None |
| `insecure` | Starts without TLS | `false` |
| `settings` | Other [settings](server.md#settings) by their option names, such as `audit-log: json` or `authzen-rule: app/allow` | `watch-interval: 10`, `shutdown-delay: 5`, `shutdown-timeout: 5` |
| `replicas` | Number of pods, spread over the nodes. No effect with `autoscaling`. | `2` |
| `autoscaling.enabled` | HorizontalPodAutoscaler for the CPU, with `minReplicas`, `maxReplicas`, and `targetCPUUtilizationPercentage` | `false`, and 2, 6, and 70 |
| `podDisruptionBudget` | `maxUnavailable` or `minAvailable`. For the second, set the first to `null`. | `maxUnavailable: 1` |
| `service.type`, `service.port`, `service.annotations` | The Service | `ClusterIP`, `8181`, none |
| `metrics.enabled` | Lets [`networkPolicy.metrics`](server.md#monitoring) reach the metrics and health on port 8383 of the pods | `false` |
| `audit.config` | [Destinations of the audit log](#audit-log-in-kubernetes), and the other members of its file | None |
| `audit.secret` | Name of a Secret with tokens, keys, and CA certificates for them | None |
| `audit.volume` | Volume source for spools, files, and refused records | An `emptyDir` for spools and refused records |
| `networkPolicy.enabled` | Creates the NetworkPolicy | `true` |
| `networkPolicy.clients` | Who can request decisions, as a [`from` list](https://kubernetes.io/docs/concepts/services-networking/network-policies/) | All pods in the namespace |
| `networkPolicy.metrics` | Who can reach port 8383 with `metrics.enabled` | Nobody |
| `networkPolicy.egress` | What the pods can reach, as a list of [egress rules](https://kubernetes.io/docs/concepts/services-networking/network-policies/). Required for `policies.bundles`, a receiver in `audit.config`, and `network-host` in `settings`. | Nothing |
| `resources` | Requests and limits of the container. The server has a decision thread for each CPU in the limit, at most 4. For more, set `threads` in `settings`. | `requests`: 250m CPU, 256Mi. `limits`: 4 CPU, 4Gi. See [Sizes](#sizes). |
| `podLabels`, `podAnnotations`, `nodeSelector`, `tolerations`, `affinity`, `priorityClassName` | As in a pod | None |

Pass secrets by the name of a Secret. Unknown values and settings are errors, and so are `runtime` and `network-ca` in `settings`, as the chart can't mount their files.

- The pods run under the [Pod Security Standard](https://kubernetes.io/docs/concepts/security/pod-security-standards/) `restricted`, without a service account token.
- The NetworkPolicy has no effect if your network plugin doesn't enforce network policies.
- The probes run `/rego-rust-server --health-check` with `ready` for the readiness probe and `live` for the others, so a bundle service or a receiver that is down never restarts a pod. They ask from inside the container, so the [listener for monitoring](server.md#monitoring) stays on the loopback address of the pod.
- With `audit-log` in `settings`, the [audit log](audit-log.md) goes to the standard output of the pods, and the log to standard error. Let the log collector of your cluster forward it, or set [`audit.config`](#audit-log-in-kubernetes).
- The chart has no value for the [admin listener](server.md#admin-listener). Change the ConfigMap, the volume, or the bundle instead.
- If clients connect through a proxy or a service mesh, they share its address. Raise `connections-per-address` in `settings`.

## Policies in Kubernetes

With `policies.configMap`, each key of the ConfigMap is the name of a file in the root folder. The pods get all keys, so a new policy is loaded without a change to the chart's values. The [package of a policy](server.md#policies-and-data) doesn't depend on its folder, and a data file in the root folder can have all of `data`:

```text
policies/
  authz.rego
  data.json      {"teams": {...}, "limits": {...}}
```

To change the policies, change the ConfigMap:

```sh
kubectl create configmap rego-policies --from-file policies/ --dry-run=client -o yaml | kubectl replace -f -
```

> **Warning:** Don't use `kubectl apply` here. It keeps the keys of deleted files if the ConfigMap was made with `kubectl create`, so a deleted `allow` rule stays in use.

`--from-file` skips subfolders without a message, and a key can't contain `/`. For a data file in a subfolder, create a second ConfigMap, name the path in `items`, and mount both. Leave out `policies.configMap`:

```yaml
policies:
  volume:
    projected:
      sources:
        - configMap:
            name: rego-policies    # without items
        - configMap:
            name: rego-teams
            items:
              - key: data.json
                path: teams/data.json    # data.teams
```

> **Warning:** Don't use `items` for policies. Kubernetes mounts only the keys that `items` lists, and reports nothing for the others. A new policy with a `deny` rule that isn't listed is never loaded: decisions stay as they were, and `rego_last_load_failed` stays 0.

- Before you delete a key that `items` lists, remove it from `items`. While a listed key is missing, no change of either ConfigMap reaches the pods, and new pods don't start. The server reports nothing. Kubernetes has the event `FailedMount`, with `references non-existent config key`.
- A ConfigMap has at most 1 MiB. Use another volume for more, such as a `persistentVolumeClaim`, or [bundles](#bundles-from-a-service).
- Kubernetes changes the files in the pods [after up to a minute or more](https://kubernetes.io/docs/concepts/configuration/configmap/#mounted-configmaps-are-updated-automatically). The server reloads them after two checks, `watch-interval` seconds apart. Until then, some pods can use the old policies and some the new ones.
- Kubernetes replaces all files of a volume at once, so the server never reads a mix of two versions of a ConfigMap.
- If a policy is invalid, the pods keep the [policies in use](server.md#reload) and stay ready. Set an alert on `rego_last_load_failed`, or on `ERROR` in the logs. New pods don't start with an invalid policy.
- Tokens and certificates in Secrets are reloaded in the same way, even if a policy is invalid.

> **Warning:** A file that is mounted with `subPath` never changes in the container. The chart mounts whole folders.

## Bundles from a service

The pods can [download bundles](server.md#download-bundles) from an HTTPS server, such as a storage bucket:

```yaml
policies:
  bundles:
    service: https://bundles.example.com
    downloads:
      app: authz/app.tar.gz          # https://bundles.example.com/authz/app.tar.gz
    tokenSecret: bundles-token       # Secret with the bearer token in the key token
    keysConfigMap: bundle-keys       # ConfigMap with the public keys
    keys:
      release: release.pem           # key ID, and the key in the ConfigMap
networkPolicy:
  egress:
    - ports: [{ port: 443 }]
    - to:
        - namespaceSelector: { matchLabels: { kubernetes.io/metadata.name: kube-system } }
      ports: [{ port: 53, protocol: UDP }, { port: 53, protocol: TCP }]
```

- `tokenSecret`, `certSecret`, `caConfigMap`, and `keys` with `keysConfigMap` are optional. `certSecret` is a Secret with `tls.crt` and `tls.key`, for a service that needs a client certificate. `caConfigMap` is a ConfigMap with `ca.crt`, for a service with a private CA.
- Set `keys` so that the pods accept only [signed bundles](server.md#signed-bundles).
- A pod is ready after it has downloaded all bundles. If the service can't be reached, new pods wait without a restart, and pods that are ready keep their bundles.
- To start pods while the service is down, set `persistVolume` to a volume for [saved bundles](server.md#saved-bundles). An `emptyDir` survives only a restart of the container. For new pods, use a `persistentVolumeClaim` that all pods can mount, with the access mode `ReadWriteMany` if they run on several nodes. The server creates the folder `bundles` in it. Set `keys` too, or anyone who can write to the volume controls access.
- `bundle-interval` and the other settings for downloads go into `settings`.

## Audit log in Kubernetes

`audit.config` has the members of the [file of `--audit-config`](audit-log.md#destinations). This example sends each record to a SIEM in the namespace `siem`:

```yaml
audit:
  secret: pdp-siem    # with the keys ca.crt and token
  config:
    destinations:
      - type: splunk
        url: https://splunk.siem.svc:8088
        ca: /audit/secrets/ca.crt
        token: /audit/secrets/token
        spool: /audit/data/splunk
        on_full: stop
networkPolicy:
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: siem
      ports:
        - port: 8088
    - to:    # DNS
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
      ports:
        - port: 53
          protocol: UDP
        - port: 53
          protocol: TCP
```

- `audit.config` is stored in a ConfigMap. Never write a credential in it: put it in the Secret, and name its file.
- Spools, files, and refused records must be below `/audit/data`. By default, it's an `emptyDir` with a size limit for all `spool_bytes` and `refused_bytes`, [4 MB more for each spool](audit-log.md#when-records-cant-be-written), and an eighth on top. It survives a restart of the container, but not the deletion of the pod: if a receiver is down while pods are replaced, records in their spools are lost.
- `file` destinations need `audit.volume`. Each pod needs a volume of its own, so use `ephemeral` with a `volumeClaimTemplate`. Kubernetes deletes it with the pod, so collect the files before that.
- If you deploy without the chart or its manifest, and a volume with spools or saved bundles has an `fsGroup`, also set `fsGroupChangePolicy: OnRootMismatch`. Without it, Kubernetes can make the files writable by the group when it mounts the volume. The server then doesn't start, or doesn't use the saved bundle.
- With `on_full: stop`, a pod isn't ready while its spool is full. If all pods share a receiver that is down for that long, no client gets a decision.
- A change of `audit.config` replaces the pods. For some seconds after the new ones are ready, the old ones still answer requests, without the audit log or with the old configuration. The server reads changed files of the Secret without a restart.

## Updates and shutdown

A rolling update starts a new pod before it stops an old one, and the PodDisruptionBudget allows one pod less when nodes are drained.

- After `SIGTERM`, the server still accepts connections for `shutdown-delay`, while Kubernetes removes the pod from the Service. It closes each connection after its next response. Raise the delay if your load balancer needs longer.
- Then it finishes open requests for up to `shutdown-timeout`. The [audit log](audit-log.md) gets the same time again, but at least 5 seconds. The chart sets `terminationGracePeriodSeconds` to 5 seconds more than all of this together.
- A connection without a request during `shutdown-delay` is closed at its end. If a client sends a request at that moment, it gets no response, and must repeat the request on a new connection.

## Manifests without Helm

[`deploy/kubernetes/rego-rust-server.yaml`](../deploy/kubernetes/rego-rust-server.yaml) is rendered from the chart, with the ConfigMap and Secrets above. Set your image in it, and apply it:

```sh
kubectl apply -f deploy/kubernetes/rego-rust-server.yaml
```

For other values, change `deploy/kubernetes/values.yaml` and run `sh deploy/render.sh`.

## Sidecar

In the pod of an application, the server listens on the loopback address, which only this pod can reach. It needs no TLS and no tokens there. [`deploy/kubernetes/sidecar.yaml`](../deploy/kubernetes/sidecar.yaml) has a complete pod:

```yaml
initContainers:
  - name: pdp
    image: registry.example.com/rego-rust-server:0.4.0
    restartPolicy: Always
    env:
      - name: REGO_SERVER_LISTEN
        value: 127.0.0.1:8181
      - name: REGO_SERVER_WATCH_INTERVAL
        value: "10"
```

- An init container with `restartPolicy: Always` starts before the application, and stops after it.
- The application requests decisions from `http://127.0.0.1:8181`.
- The example has limits of 1 CPU and 2 GiB. For 1 GiB, also set the variables in [`deploy/sizes/1g.env`](../deploy/sizes/1g.env).
- For a [Unix socket](server.md#unix-socket), apply the patch [`sidecar-socket.yaml`](../deploy/kubernetes/sidecar-socket.yaml). `fsGroup` and `--socket-mode 660` let the application connect as another user.
- A service mesh can redirect connections to the loopback address. Exclude the port, or use a Unix socket.

## Tests

| Script | Tests | Needs |
|---|---|---|
| `sh deploy/test/image.sh rego-rust-server` | Files and user of the image, decisions with and without TLS, 401 without a token, exit code | Docker, curl, OpenSSL |
| `sh deploy/test/compose.sh` | The Compose example with the size of 1 GiB, and a change of its policy | Docker Compose, curl |
| `bash deploy/test/kubernetes.sh rego-rust-server` | The chart, the manifests, and the sidecar on a new [kind](https://kind.sigs.k8s.io) cluster: decisions, changes of the ConfigMap and the Secrets, an invalid policy, three rolling updates under load, each [size](#sizes), access to the metrics, a receiver of the audit log that goes down and comes back, and a bundle from a service that starts later, in namespaces that enforce `restricted` | Docker, OpenSSL, and the tools that `sh deploy/test/tools.sh <folder>` downloads |

CI runs them, the first one on x86_64 and arm64.
