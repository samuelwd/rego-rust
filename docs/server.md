# HTTP server

`rego-rust-server` evaluates Rego policies over HTTP. It has the paths and responses of [OPA's REST API](https://www.openpolicyagent.org/docs/rest-api) for decisions, queries, data, policies, and health. [Differences from OPA's server](#differences-from-opas-server) lists what it leaves out or does differently.

- [Run the server](#run-the-server)
- [Request a decision](#request-a-decision)
- [HTTP interface](#http-interface)
- [AuthZEN](#authzen)
- [Policies and data](#policies-and-data)
- [Settings](#settings)
- [Authentication and authorization](#authentication-and-authorization)
- [Unix socket](#unix-socket)
- [Admin listener](#admin-listener)
- [Monitoring](#monitoring)
- [Audit log](#audit-log)
- [Network access and runtime](#network-access-and-runtime)
- [Limits](#limits)
- [Logs](#logs)
- [Shutdown](#shutdown)
- [Differences from OPA's server](#differences-from-opas-server)

## Run the server

Requires Rust 1.100 or later, Linux or another Unix system, and a C compiler. For Docker, Docker Compose, and Kubernetes, see [Deployment](deployment.md). To use a FIPS 140-3 validated module, see [FIPS mode](fips.md#rego-rust-server).

```sh
git clone https://github.com/samuelwd/rego-rust.git
cd rego-rust
mkdir -p policies/teams
cat > policies/authz.rego <<'EOF'
package app.authz

default allow := false

allow if {
	input.action == "read"
	input.user in data.teams.payments
}
EOF
echo '{"payments": ["alice", "bob"]}' > policies/teams/data.json
```

```sh
cargo build --release --locked -p rego-rust-server
target/release/rego-rust-server --policies policies
```

```text
2026-12-25T01:35:04.788292Z  INFO policies: loaded policies=1 data_files=1 bundles=0
2026-12-25T01:35:04.788340Z  INFO memory for long calls (long-call-bytes) bytes=1073741824
2026-12-25T01:35:04.788387Z  INFO listening for decisions address=http://127.0.0.1:8181
```

## Request a decision

### curl

In another terminal:

```sh
curl --fail-with-body http://127.0.0.1:8181/v1/data/app/authz/allow \
  -H 'Content-Type: application/json' \
  -d '{"input": {"user": "alice", "action": "read"}}'
```

```json
{"result":true}
```

An undefined decision has status 200 and no `result`:

```sh
curl http://127.0.0.1:8181/v1/data/app/authz/missing
```

```json
{}
```

### Python

```python
import json
import urllib.request

OPA = "http://127.0.0.1:8181/v1/data/app/authz/allow"


def is_allowed(user, action):
    body = json.dumps({"input": {"user": user, "action": action}}).encode()
    request = urllib.request.Request(OPA, body, {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=2) as answer:
            return json.load(answer).get("result") is True
    except (OSError, ValueError, AttributeError):
        return False


print(is_allowed("alice", "read"))
```

> **Warning:** Status 200 means that the policy was evaluated, not that access is allowed. Grant access only if `result` is exactly `true`. Deny access for every other response, and if there's no response.

## HTTP interface

| Path | Method | Response |
|---|---|---|
| `/v1/data/<path>` | `GET`, `POST` | [Value of a document](https://www.openpolicyagent.org/docs/rest-api#data-api), as `result`. For all of `data`, it leaves out `data.system`. The input is the `input` parameter of a `GET`, or the `input` member of the body. A body without that member gets a `warning` with the code `api_usage_warning`. |
| `/v1/data/<path>` | `PUT`, `PATCH`, `DELETE` | [Changes data](#change-data). 403 unless `--data-writes` is set. |
| `/v1/policies`, `/v1/policies/<id>` | `GET`, `PUT`, `DELETE` | [Reads and changes policies](#change-policies). 403 unless `--policy-writes` is set. |
| `/v0/data/<path>` | `POST` | The value alone, or 404 if it's undefined. The body is the input. |
| `/` | `POST` | The same for the rule in `--default-decision` |
| `/v1/query` | `GET`, `POST` | [Result of a query](https://www.openpolicyagent.org/docs/rest-api#query-api) in `q`, or in `query` of the body. 403 unless [`--query-api on`](#queries) is set. |
| `/access/v1/evaluation`, `/access/v1/evaluations` | `POST` | [AuthZEN decisions](authzen.md). 404 unless `--authzen-rule` is set. |
| `/health` | `GET` | 200, or 503 before all bundles have been [downloaded](#download-bundles), while a [destination of the audit log](audit-log.md#when-records-cant-be-written) with `stop` takes no records, and from `SIGTERM` on. A failed [reload](#reload) or download doesn't change it. |
| `/health/<rule>` | `GET` | 200 if `data.system.health.<rule>` is `true`, or else 500. The input is always `{"plugins_ready":true,"plugin_state":{}}`. |

`/v1/compile`, `/v1/config`, and `/v1/status` have status 501.

> **Warning:** With `/v1/data`, a client can read all documents. To restrict the paths, use [`system.authz`](#authorization-by-policy).

The server speaks HTTP/1.1, and keeps connections open for further requests.

### Parameters

| Parameter | Effect |
|---|---|
| `pretty` | Indented JSON |
| `strict-builtin-errors` | An error of a built-in function ends the evaluation with status 500. The error can [quote values from the data](security.md#http-server). Only on `/v1/data`. |
| `metrics` | Adds `metrics` with OPA's names: `timer_server_handler_ns`, `timer_rego_input_parse_ns`, `timer_rego_query_compile_ns`, `timer_rego_query_eval_ns`, `timer_rego_module_compile_ns`, and `counter_server_query_cache_hit`, as far as the request has them. Not on `/v0/data` and `/`. |
| `provenance` | Adds the version of the server and the revisions of the bundles. Only on `/v1/data`. |

A parameter is on if it has no value, or the value `true`. `explain` and `instrument` are ignored.

### Queries

`/v1/query` is off by default. Decisions, and reading data, don't need it. With `--query-api on`, every client of the listener can:

- read all data. `system.authz` gets the path `/v1/query` and the text of the query, but not which documents it reads.
- call every built-in function, also `opa.runtime`, and `http.send` for the hosts in [`--network-host`](#network-access-and-runtime)
- choose how much work an evaluation is, within the [limits](#limits)

A query can have 64 KB.

### Bodies

- `POST` bodies are JSON, or YAML if `Content-Type` contains `yaml`. Bodies of `/v1/query` and of data changes are always JSON.
- `POST` bodies can be compressed with `Content-Encoding: gzip`.
- Responses of `/v1/data` and `/v0/data` are compressed from `--gzip-response-bytes` on, if `Accept-Encoding` has `gzip`.
- The only accepted values of `charset` are `utf-8` and `us-ascii`.

### Host names

A web page can point its own host name at a loopback address (DNS rebinding), and could then read decisions and data from a server on the user's machine. So:

- Every HTTP/1.1 request must have exactly one `Host` header.
- A listener on a loopback address accepts only an IP address, `localhost`, or a name in `--allowed-host` as the host, with any port. Set `--allowed-host` if a proxy on the same machine passes on the `Host` header of its clients.
- A listener on another address accepts any host, unless `--allowed-host` is set. Then the same rule applies to both listeners. Set it if a browser can reach the address, such as a container port that is published on `127.0.0.1`.
- A [Unix socket](#unix-socket) accepts any host.
- Requests with an `Origin` header, or with a `Sec-Fetch-Site` header other than `none` or `same-origin`, are rejected on every path. Browsers send `Origin` with every `POST`.

Chrome 76, Firefox 90, Safari 16.4, and later versions send `Sec-Fetch-Site` with every request to a loopback address or over HTTPS. With an older browser, or with plain HTTP on another address, a page can send `GET` requests, such as for an image. It can't read the responses, but can measure how long they take. To prevent that, set `--tokens`, or use a [Unix socket](#unix-socket).

### Status codes

Errors have a JSON body with `code` and `message`. Errors of an evaluation or a query also have `errors`, with OPA's error code and the location in the policy or query. Messages are cut after 400 characters, and `details.line` has at most 200 characters around the error:

```json
{
  "code": "invalid_parameter",
  "message": "error(s) occurred while parsing query",
  "errors": [
    {
      "code": "rego_parse_error",
      "message": "unexpected end of the query",
      "location": {
        "file": "",
        "row": 1,
        "col": 24
      },
      "details": {
        "line": "data.app.authz.allow = ",
        "idx": 23
      }
    }
  ]
}
```

| Status | `code` | Cause |
|---|---|---|
| 200 | | The policy was evaluated. On `/v1/data`, a missing `result` means undefined. |
| 204 | | The data was changed. 200 with the parameter `metrics`. |
| 304 | | `PUT` with `If-None-Match: *`, and the document exists |
| 400 | `invalid_parameter` | Invalid body, path, parameter, query, or patch, a body over `--request-bytes`, a change of data that a rule or a bundle defines, a policy with an error, or not exactly one `Host` header. No body if the request isn't valid HTTP. |
| 401 | `unauthorized` | No valid [token](#bearer-tokens) or client certificate, or `system.authz` refused the request |
| 403 | `unauthorized` | A change of data without `--data-writes`, `/v1/policies` without `--policy-writes`, `/v1/query` without `--query-api on`, or a change of `data.system` |
| 403 | `invalid_parameter` | A request [from a web page](#host-names) |
| 404 | `invalid_parameter` | Unknown path |
| 404 | `undefined_document` | On `/v0/data` and `/`: the decision is undefined |
| 404 | `resource_not_found` | There's no document at the path of a data change, or no policy with the ID |
| 404 | `resource_conflict` | The path of a data change can't have a document |
| 405 | `invalid_parameter` | The path doesn't have this method |
| 408 | `invalid_parameter` | The body took longer than `--body-timeout` |
| 409 | `invalid_parameter` | On the [admin listener](#admin-listener): another request waits for a reload |
| 421 | `invalid_parameter` | The [host name](#host-names) isn't allowed |
| 431 | No body | [Headers](#limits) are too large |
| 500 | `internal_error` | The evaluation failed: a conflict, an error in strict mode, or a [limit](#limits). The result, or the indented response with `pretty`, is over `--response-bytes`. `system.authz` is undefined, ended with an error, or reached a limit. |
| 501 | `unsupported` | A part of OPA's API that this server doesn't support |
| 501 | `invalid_parameter` | A `Transfer-Encoding` with another coding before `chunked` |
| 503 | `too_many_requests` | All threads are busy and the queue is full, the client has [half of the queue](#limits), no thread was free within `--decision-timeout`, `--buffer-bytes` are in use, too many [long calls](#long-calls) are running, a [destination of the audit log](audit-log.md#when-records-cant-be-written) with `stop` takes no records, not all bundles have been [downloaded](#download-bundles), or other policies are being loaded during a `PUT` or `DELETE` on `/v1/policies`. `Retry-After` is 1 second. |

[AuthZEN](authzen.md#errors) has other codes, and also returns 413 and 415. [`/health`](#health) and `/health/<rule>` have bodies of their own.

### Change data

`PUT`, `PATCH`, and `DELETE` on `/v1/data/<path>` change data in memory, as in [OPA's Data API](https://www.openpolicyagent.org/docs/rest-api#create-or-overwrite-a-document). The [admin listener](#admin-listener) always accepts them. The listener for decisions accepts them only with `--data-writes`, which needs tokens, client certificates, or `--authorization basic` if other machines can reach the listener.

```sh
curl -X PUT http://127.0.0.1:8282/v1/data/teams/support -d '["carol"]'
curl -X PATCH http://127.0.0.1:8282/v1/data/teams/payments \
  -d '[{"op": "add", "path": "/-", "value": "carol"}]'
```

- A decision is evaluated with the data before or after a change, never with a part of it. A `PATCH` is applied as a whole or not at all.
- A change can't set a value where a rule is, or below a root of a [bundle](#bundles).
- A change of `data.system` returns 403 on both listeners, also as part of a `PUT` or `PATCH` of `/v1/data`. The server uses it to decide who has access and what the audit log leaves out.
- All data together can take `--data-bytes` of memory. See [Limits](#limits).
- Changes aren't written to a file. They're lost when the server stops, and when a [reload](#reload) finds that a policy or data file has changed. The server then logs a warning.

### Change policies

The [admin listener](#admin-listener) has [OPA's Policy API](https://www.openpolicyagent.org/docs/rest-api#policy-api). The listener for decisions has it only with `--policy-writes`, which needs tokens, client certificates, or `--authorization basic` if other machines can reach the listener.

```sh
curl -X PUT http://127.0.0.1:8282/v1/policies/support.rego --data-binary @support.rego
curl http://127.0.0.1:8282/v1/policies/support.rego
curl -X DELETE http://127.0.0.1:8282/v1/policies/support.rego
```

- All policies together can have [`--policy-bytes`](#memory).
- A policy is compiled together with all others. If there's an error, the response has status 400, and nothing changes.
- `GET` returns the ID and the text of every policy, also of those from files and bundles.
- Policies from files and bundles can't be replaced or deleted. A package below or above a root of a [bundle](#bundles) can't be uploaded.
- Policies in the package `system` and below can't be uploaded, for the [same reason](#change-data).
- Uploaded policies are in memory. They stay after a [reload](#reload), and are lost when the server stops. If a new file has the ID of an uploaded policy, or a new bundle owns its package, the uploaded policy is removed, and the server logs a warning.
- A reload or a new bundle fails if it doesn't compile together with the uploaded policies.
- There can be 10,000 uploaded policies, with IDs of up to 1,024 bytes. The body can have `--request-bytes`, and can't be compressed.

## AuthZEN

`--authzen-rule` turns on the Access Evaluation API and the Access Evaluations API of the [OpenID AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0.html), and names the rule that answers. See [AuthZEN](authzen.md).

## Policies and data

`--policies` names a folder:

```text
policies/
  authz.rego            policy
  limits.json           data
  teams/
    data.json           data.teams
    eu/
      members.yaml      data.teams.eu
```

- `*.rego` files are policies. Their folder has no effect on their package.
- `*.json`, `*.yaml`, and `*.yml` files are data. The folders above the file are the path of its content in `data`, and the name of the file isn't part of it, as with `opa run <folder>`.
- Objects at the same path in two files are merged. Any other value at the same path is an error.
- Other files, and names that start with `.`, are ignored. The files in a Kubernetes volume aren't read twice.
- Symbolic links are followed, also out of the folder.
- A folder can have 100,000 files and 32 levels of folders.
- A folder without policies isn't an error. Every decision is then undefined. The server logs what it has loaded: `policies: loaded policies=1 data_files=3 bundles=0`.

`--policy` adds single policy and data files. A data file is then the root of `data`. It must contain an object.

Only Rego v1 is supported. The server doesn't start if a policy has an error, or if a rule and a data file define the same path.

### Bundles

`--bundle` loads a [bundle](https://www.openpolicyagent.org/docs/management-bundles#bundle-file-format) from a `.tar.gz` file or an unpacked folder. It can be repeated.

- The server checks that policies and data are below the `roots` in `.manifest`, and that the roots of two bundles don't overlap. Without `roots`, the bundle owns all of `data`.
- `revision` is in the responses with `provenance`, and in the [audit log](audit-log.md).
- The name of the file or folder is the name of the bundle.
- These are load errors: a bundle with signatures if `--bundle-verify-key` isn't set, WebAssembly, delta bundles, `rego_version` 0, and a policy or data file that is a link in the archive.
- A bundle can have 100,000 files, 32 levels of folders, a manifest of 1 MB, and signatures of 8 MB. The manifest and the data files can't be longer than `--data-bytes` together. Other files that are signed can have 16 MB together, and files that aren't read 1 GB.

To replace a file, write the new one next to it, rename it, and [reload](#reload).

### Download bundles

`--bundle-service` is the URL of an HTTPS server, and each `--bundle-download` is the name of a bundle and its path below that URL:

```sh
target/release/rego-rust-server --bundle-service https://bundles.example.com/opa \
  --bundle-download app=app.tar.gz --bundle-token /secrets/bundle-token \
  --bundle-verify-key main=verify.pem --admin-listen 127.0.0.1:8282
```

- The server downloads each bundle when it starts, after a [reload](#reload), and then every `--bundle-interval` seconds plus a random time of up to half of that. It sends the `ETag` of the bundle in use in `If-None-Match`, so that the service can return 304.
- Until every bundle has been downloaded once, all requests on the listener for decisions return 503, including `/health`. With `--authorization basic`, requests on the admin listener do too. Otherwise, a policy could permit what a rule in the missing bundle denies.
- A new bundle is checked and compiled together with all other policies and data before it replaces the old one. After any error, the old one stays in use, and the server tries again after 1 second, then 2, 4, and so on, up to `--bundle-interval`.
- Each new error is logged once. The [metrics](#monitoring) `rego_bundle_last_download_failed` and `rego_bundle_last_check_timestamp_seconds` show whether a bundle in use is out of date.
- [Changes to data](#change-data) outside the roots of the bundle stay. Inside the roots of the new bundle, they're replaced.
- `--bundle-token`, `--bundle-ca`, `--bundle-cert`, and `--bundle-cert-key` are read again for each download.
- The server follows no redirects, and ignores `HTTP_PROXY` and `HTTPS_PROXY`.
- Bundles are downloaded one after the other, so a service that doesn't respond delays the next one by up to `--bundle-timeout`.
- With `--bundle-status`, the server sends a [status event](https://www.openpolicyagent.org/docs/management-status) to `/status` below the URL of the service, with the same token and certificates. It has the active revision of each bundle, the times of the last request, download, and activation, and the message of the last error. It's sent when a bundle was loaded or an error began, changed, or ended, and after 10 minutes without a change. If the service doesn't take it, the server tries again after 1 second, then 2, 4, and so on. `labels.id` is also in the records of the [audit log](audit-log.md), as `service.instance`.

Set `--bundle-verify-key`, or anyone who can write to the service controls access. [Security](security.md#http-server) has the risks that remain with it.

### Saved bundles

With `--bundle-persist <folder>`, the server can start while the bundle service is down. It saves each downloaded bundle as `<folder>/<name>.tar.gz` after it's in use:

```sh
target/release/rego-rust-server --bundle-service https://bundles.example.com/opa \
  --bundle-download app=app.tar.gz --bundle-verify-key main=verify.pem \
  --bundle-persist /var/lib/rego
```

- The server uses the copy only at the start, if its first download fails. A service that doesn't respond fails after `--bundle-timeout`.
- The copy has to pass every check of a download, such as the signature with its `exp`, the sizes, and the roots. If it doesn't, the server logs the reason and waits for the service.
- While a copy is in use, `saved_copy_at` in [`/health`](#health), in the status event, and the [metric](#monitoring) `rego_bundle_saved_copy_in_use` say so. The next download that succeeds replaces it.
- The file is replaced as a whole and has mode 600. The server creates the folder with mode 700 if it isn't there.
- A copy is refused if it's a symbolic link, belongs to another user, has a second hard link, or can be written by its group or others.
- The folder isn't used if it belongs to a user other than the server's or root, or if others can write to it and it isn't sticky, as `/tmp` is. If its group can write to it, the server logs a warning. The server doesn't check the folders above it.
- If a bundle can't be saved, such as on a full disk, decisions and downloads go on. The server logs the error, sets `rego_bundle_last_save_failed`, keeps the compressed bundle in memory, and tries again.
- Servers with the same bundles can share a folder. Give all others a folder of their own.

> **Warning:** While a copy is in use, a right that was taken away since it was saved is back. Anyone who can block the connection to the service while the server starts can cause that. See [Security](security.md#http-server).

### Signed bundles

With `--bundle-verify-key`, every bundle must have a [signature](https://www.openpolicyagent.org/docs/management-bundles#signing) from one of the keys. `opa build` signs the bundle that it writes, with the key ID `default`:

```sh
openssl ecparam -name prime256v1 -genkey -noout -out sign.pem
openssl pkey -in sign.pem -pubout -out verify.pem
opa build --bundle app/ --signing-alg ES256 --signing-key sign.pem --output app.tar.gz
target/release/rego-rust-server --bundle app.tar.gz --bundle-verify-key default=verify.pem
```

`opa sign` signs a folder. Run it inside the folder, as the names in the signature must be those in the bundle:

```sh
(cd app && opa sign --signing-alg ES256 --signing-key ../sign.pem --bundle .)
target/release/rego-rust-server --bundle app --bundle-verify-key main=verify.pem
```

- The algorithm of the signature must go with the kind of the key:

  | Key | Algorithms |
  |---|---|
  | RSA, 2048 to 8192 bits | `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512` |
  | EC on P-256, P-384, P-521 | `ES256`, `ES384`, `ES512` |
  | Ed25519 | `EdDSA` |

- If the token has a `kid` in its header or a `keyid` in its payload, that is the ID of the key. Without one, there must be only one `--bundle-verify-key`.
- `scope` in the payload must be the value of `--bundle-verify-scope`. Without that setting, the payload can't have one.
- `exp` and `nbf` are checked when the bundle is loaded. A bundle that's in use stays in use after `exp`, but can't be loaded again.
- Every file in the bundle must be in the signature with its hash, and every file in the signature in the bundle. This includes files that the server doesn't use, such as a `README.md`. In a folder, names that start with `.` don't count, except `.manifest`.
- File hashes are SHA-256, SHA-384, or SHA-512.
- `--policies` and `--policy` load files without a signature.

### Reload

The server reads all policies, data, bundles, TLS files, and tokens again:

- After `SIGHUP`
- After `POST /reload` to the [admin listener](#admin-listener)
- With `--watch-interval`, after a file has changed

It loads four parts, each by itself. An error in one doesn't stop the others:

| Part | Files | Applies to |
|---|---|---|
| `tokens` | `--tokens` | The next request, on open connections too |
| `server_certificate` | `--tls-cert`, `--tls-key` | New connections |
| `client_ca` | `--client-ca` | New connections. Open ones with a client certificate are [closed](#client-certificates) at their next request if the file has other certificates than before. |
| `policies` | `--policies`, `--policy`, `--bundle`, `--bundle-verify-key`, `--runtime`, `--network-ca` | The next request |

- A valid part replaces the one in use. A request is evaluated with either the old policies and data or the new ones.
- An invalid part leaves the one in use. A wrong policy file doesn't keep a removed token valid. The error is logged, `/health` on the [listener for monitoring](#monitoring) has `"last_reload":"failed"` for the part, `rego_last_load_failed` is 1, and `rego_failed_loads_total` increases.
- A part that isn't loaded after 60 seconds, for example because a network folder doesn't respond, has failed too. If the load still succeeds later, the new part is used. A reload during that load waits for it, and fails after 60 seconds without reading any files. The part then stays `failed` until another reload succeeds, because the files in use can be older than the ones it was for.
- When the server starts, an error in any part ends it.

The settings themselves aren't read again.

> **Warning:** Until a reload succeeds, removed tokens and old policies stay in use. Set an alert on `rego_last_load_failed`.

With `--watch-interval`, the server compares paths, link targets, lengths, and modification times at that interval. Names that start with `.` don't count. It reloads:

- When two comparisons in a row see the same new state
- After 5 comparisons that each see another state, with a warning in the log. A file that changes all the time can't hold off a new policy.
- After a failed reload, even without a change: after 1 interval, then 2, 4, and so on, up to 60

If you change several files one after the other, a reload in between can read some old files and some new ones. Replace them as a whole instead: write a new folder, and point a symbolic link to it. Kubernetes does that for a mounted ConfigMap or Secret.

## Settings

The command line takes precedence over the environment, and the environment over the file of `--config`:

```text
# Names are those of the options, without the dashes.
policies = /policies
listen = 0.0.0.0:8443
tls-cert = /tls/tls.crt
tls-key = /tls/tls.key
tokens = /secrets/tokens
audit-log = json
```

A value is the rest of the line. Repeat the line for settings that can be repeated. Options without a value are `true` or `false` in the file and in variables.

An unknown name in the file, an unknown option, or an unknown variable that starts with `REGO_SERVER_` is an error. The exceptions are `REGO_SERVER_SERVICE_*` and `REGO_SERVER_PORT*`, which Kubernetes sets for a service named `rego-server`.

| Option | Variable | Value | Default |
|---|---|---|---|
| `--config` | `REGO_SERVER_CONFIG` | File with settings. It can't have `config` or `health-check`. | None |
| `--policies` | `REGO_SERVER_POLICIES` | [Folder of policies and data](#policies-and-data) | None |
| `--policy` | `REGO_SERVER_POLICY` | Policy or data file. Can be repeated. Separate files with `:` in the variable. | None |
| `--bundle` | `REGO_SERVER_BUNDLE` | [Bundle](#bundles): a `.tar.gz` file or a folder. Can be repeated. Separate files with `:` in the variable. | None |
| `--bundle-service` | `REGO_SERVER_BUNDLE_SERVICE` | URL of the service to [download bundles](#download-bundles) from. It must have `https`, except for a service on the same machine. | None |
| `--insecure-bundle-service` | `REGO_SERVER_INSECURE_BUNDLE_SERVICE` | Allows `http` for a service on another machine, without `--bundle-token` | Off |
| `--bundle-download` | `REGO_SERVER_BUNDLE_DOWNLOAD` | `<name>=<path>`: name of a bundle, and its path below the URL of the service. Can be repeated, up to 32 times. Separate bundles with `,` in the variable. | None |
| `--bundle-status` | `REGO_SERVER_BUNDLE_STATUS` | Sends the [status of the bundles](#download-bundles) to `/status` below the URL of the service | Off |
| `--bundle-token` | `REGO_SERVER_BUNDLE_TOKEN` | File with the bearer token for the service | None |
| `--bundle-ca` | `REGO_SERVER_BUNDLE_CA` | PEM file with CA certificates that the server trusts for the service instead of the system's | None |
| `--bundle-cert` | `REGO_SERVER_BUNDLE_CERT` | PEM file with the client certificate chain for the service | None |
| `--bundle-cert-key` | `REGO_SERVER_BUNDLE_CERT_KEY` | PEM file with its private key | None |
| `--bundle-interval` | `REGO_SERVER_BUNDLE_INTERVAL` | Seconds between two downloads of a bundle, plus up to half of that | `60` |
| `--bundle-timeout` | `REGO_SERVER_BUNDLE_TIMEOUT` | Seconds for one download, including the connection | `60` |
| `--bundle-download-bytes` | `REGO_SERVER_BUNDLE_DOWNLOAD_BYTES` | Size of a compressed bundle. Its data also counts toward `--data-bytes`, unpacked and in memory. | `67108864` |
| `--bundle-persist` | `REGO_SERVER_BUNDLE_PERSIST` | Folder for a [copy of each downloaded bundle](#saved-bundles), so that the server can start while the service is down | None |
| `--bundle-verify-key` | `REGO_SERVER_BUNDLE_VERIFY_KEY` | `<id>=<file>`: PEM file with a public key or certificate that [signs bundles](#signed-bundles). Can be repeated. Separate keys with `,` in the variable. | None |
| `--bundle-verify-scope` | `REGO_SERVER_BUNDLE_VERIFY_SCOPE` | `scope` that the signatures must have | None |
| `--default-decision` | `REGO_SERVER_DEFAULT_DECISION` | Path of the rule for `POST /` | `system/main` |
| `--authzen-rule` | `REGO_SERVER_AUTHZEN_RULE` | Path of the rule that answers [AuthZEN](authzen.md) requests, such as `app/access/decision` | None |
| `--authzen-identifier` | `REGO_SERVER_AUTHZEN_IDENTIFIER` | URL that AuthZEN clients use for the server, for the [metadata](authzen.md#paths): `https`, or `http` with a loopback address | None |
| `--watch-interval` | `REGO_SERVER_WATCH_INTERVAL` | Seconds between checks for changed files, to [reload](#reload) them | Off |
| `--listen` | `REGO_SERVER_LISTEN` | IP address and port for decisions, or `unix:` and the path of a [Unix socket](#unix-socket) | `127.0.0.1:8181` |
| `--insecure-listen` | `REGO_SERVER_INSECURE_LISTEN` | Allows an address in `--listen` that other machines can reach without [TLS](#tls) | Off |
| `--admin-listen` | `REGO_SERVER_ADMIN_LISTEN` | IP address and port, or Unix socket, of the [admin listener](#admin-listener) | Off |
| `--metrics-listen` | `REGO_SERVER_METRICS_LISTEN` | IP address and port for [monitoring](#monitoring) | Off |
| `--insecure-admin-listen` | `REGO_SERVER_INSECURE_ADMIN_LISTEN` | Allows an address in `--admin-listen` that other machines can reach | Off |
| `--socket-mode` | `REGO_SERVER_SOCKET_MODE` | File mode of the Unix socket for decisions, octal | `600` |
| `--admin-socket-mode` | `REGO_SERVER_ADMIN_SOCKET_MODE` | File mode of the Unix socket of the admin listener, octal | `600` |
| `--allowed-host` | `REGO_SERVER_ALLOWED_HOST` | [Host name](#host-names) without a port that requests can have. Can be repeated. Separate names with `:` in the variable. | None |
| `--tls-cert` | `REGO_SERVER_TLS_CERT` | PEM file with the server's certificate chain | None |
| `--tls-key` | `REGO_SERVER_TLS_KEY` | PEM file with the server's private key | None |
| `--client-ca` | `REGO_SERVER_CLIENT_CA` | PEM file with CA certificates for [client certificates](#client-certificates) | None |
| `--tokens` | `REGO_SERVER_TOKENS` | File with [bearer tokens](#bearer-tokens) of clients | None |
| `--authentication` | `REGO_SERVER_AUTHENTICATION` | `token` passes the bearer token to [`system.authz`](#authorization-by-policy), or `off` | `off` |
| `--authorization` | `REGO_SERVER_AUTHORIZATION` | `basic` asks [`system.authz`](#authorization-by-policy) about each request, or `off` | `off` |
| `--policy-writes` | `REGO_SERVER_POLICY_WRITES` | Lets clients of `--listen` [read and change policies](#change-policies) | Off |
| `--data-writes` | `REGO_SERVER_DATA_WRITES` | Lets clients of `--listen` [change data](#change-data) | Off |
| `--query-api` | `REGO_SERVER_QUERY_API` | `on` to answer [`/v1/query`](#queries), or `off` | `off` |
| `--threads` | `REGO_SERVER_THREADS` | Requests evaluated at once | Number of cores, at most 4. A lower CPU limit of the container counts instead, rounded down to at least 1. |
| `--queue` | `REGO_SERVER_QUEUE` | Requests that wait for a thread | `256` |
| `--connections` | `REGO_SERVER_CONNECTIONS` | Open connections. The process must be allowed to open 150 files more than this ([`ulimit -n`](#open-files)), or it doesn't start. | `256` |
| `--connections-per-address` | `REGO_SERVER_CONNECTIONS_PER_ADDRESS` | Open connections of one client address. All clients behind a proxy or NAT have the same one, and so do those in an IPv6 `/64` network. | Half of `--connections` |
| `--header-timeout` | `REGO_SERVER_HEADER_TIMEOUT` | Seconds to receive the headers of the next request, or to finish a TLS handshake. Also closes idle connections. | `30` |
| `--body-timeout` | `REGO_SERVER_BODY_TIMEOUT` | Seconds to receive a body, and to send a response | `10` |
| `--decision-timeout` | `REGO_SERVER_DECISION_TIMEOUT` | Seconds to wait for a thread, and then to evaluate a request | `5` |
| `--shutdown-delay` | `REGO_SERVER_SHUTDOWN_DELAY` | Seconds after `SIGTERM` in which the server still accepts connections | `0` |
| `--shutdown-timeout` | `REGO_SERVER_SHUTDOWN_TIMEOUT` | Seconds after that to finish open requests | `5` |
| `--budget` | `REGO_SERVER_BUDGET` | [Evaluation steps](reference.md#evaluation-limits) per request | `100000000` |
| `--evaluation-bytes` | `REGO_SERVER_EVALUATION_BYTES` | [Size](reference.md#evaluation-limits) of the values that an evaluation creates | `67108864` |
| `--long-call-bytes` | `REGO_SERVER_LONG_CALL_BYTES` | Memory for [long calls](#long-calls) while abandoned ones are running | 4 × `--threads` × `--evaluation-bytes` |
| `--request-bytes` | `REGO_SERVER_REQUEST_BYTES` | Size of a request body | `4194304` |
| `--gzip-request-bytes` | `REGO_SERVER_GZIP_REQUEST_BYTES` | Size of a compressed body after decompression | `8388608` |
| `--response-bytes` | `REGO_SERVER_RESPONSE_BYTES` | Size of the result as JSON, before compression. The other members of a response, such as `metrics` and `provenance`, don't count. With `pretty`, the limit is for the whole indented response. | `4194304` |
| `--policy-bytes` | `REGO_SERVER_POLICY_BYTES` | Size of all policies together, in files, bundles, and uploads. At most `16777216`. To load policies takes [many times their size](#memory). | `1048576` |
| `--data-bytes` | `REGO_SERVER_DATA_BYTES` | Memory that all data can take, in files and after a change. It's an estimate, and JSON takes [several times its length](#limits). | `268435456` |
| `--gzip-response-bytes` | `REGO_SERVER_GZIP_RESPONSE_BYTES` | Smallest response that is compressed | `1024` |
| `--buffer-bytes` | `REGO_SERVER_BUFFER_BYTES` | Request bodies, responses, and inputs and results for the audit log in memory at once. Must be at least four times `--request-bytes`, `--gzip-request-bytes`, and `--response-bytes`. | `67108864` |
| `--audit-log` | `REGO_SERVER_AUDIT_LOG` | Writes a [record of each decision](audit-log.md) to standard output: `json`, `opa`, `ocsf`, `ecs`, `cef`, or `leef` | Off |
| `--audit-include` | `REGO_SERVER_AUDIT_INCLUDE` | Path of a [value that these records have too](audit-log.md#what-records-leave-out), such as `/decision/input/user`. Can be repeated. The variable is a list with `,` between. | None |
| `--audit-config` | `REGO_SERVER_AUDIT_CONFIG` | JSON file with the [destinations](audit-log.md#destinations) of the audit log. Replaces the two options above. | None |
| `--runtime` | `REGO_SERVER_RUNTIME` | JSON file with the object that [`opa.runtime`](#network-access-and-runtime) returns | None |
| `--network-host` | `REGO_SERVER_NETWORK_HOST` | Host that [`http.send`](#network-access-and-runtime) can reach. Can be repeated. Separate hosts with `,` in the variable. | None |
| `--network-private` | `REGO_SERVER_NETWORK_PRIVATE` | Range of private addresses that these hosts can have, such as `10.1.0.0/16`. Can be repeated. Separate ranges with `,` in the variable. | None |
| `--network-ca` | `REGO_SERVER_NETWORK_CA` | PEM file with CA certificates that `http.send` trusts instead of the system's | None |
| `--log-print` | `REGO_SERVER_LOG_PRINT` | Logs the messages of `print` | Off |
| `--log-format` | `REGO_SERVER_LOG_FORMAT` | `text` or `json` | `text` |
| `--log-level` | `REGO_SERVER_LOG_LEVEL` | `error`, `warn`, `info`, or `debug` | `info` |
| `--log-policy-errors` | `REGO_SERVER_LOG_POLICY_ERRORS` | Logs the text of load errors, which can quote a policy | Off |
| `--health-check` | `REGO_SERVER_HEALTH_CHECK` | Asks a running server with the same settings if it's `live` or `ready`, and exits with [0 or 1](#health) | None |

An empty value is an error, and so is a setting that has no effect beside the others, such as `--socket-mode` without a Unix socket. To leave a variable unset, remove it.

If a file with a secret can't be found, the error has the name of the setting and not the value, in case it's the secret itself.

Exit codes: 0 after `SIGTERM` or `SIGINT`, 2 for an invalid option, variable, or `--audit-config` file, and 1 for any other error at the start, such as an invalid policy or token file.

## Authentication and authorization

Without `--tokens`, `--client-ca`, or `--authorization`, everyone who can reach the server can request decisions and read all data.

If other machines can reach `--listen`, the server doesn't start without TLS unless `--insecure-listen` is set. With tokens, it requires TLS even then. If there's no authentication or authorization, it logs a warning. In that case, restrict access with a firewall, a network policy, or a proxy that authenticates clients.

`/health` needs no token. If client certificates are the only way to authenticate, it needs one.

### TLS

`--tls-cert` and `--tls-key` turn on TLS 1.2 and 1.3. A [reload](#reload) replaces the server's certificate for new connections. Open connections stay until the client closes them or they're idle for `--header-timeout`.

### Client certificates

```sh
target/release/rego-rust-server --policies policies --listen 0.0.0.0:8443 \
  --tls-cert server.pem --tls-key server-key.pem --client-ca client-ca.pem
```

- A client needs a certificate from a CA in `--client-ca` with the extended key usage `clientAuth`. Certificates without an extended key usage are rejected. Without `--tokens`, the handshake fails if the client has none.
- Every certificate from that CA is accepted, whatever its name. To accept only some names, use [`system.authz`](#authorization-by-policy).
- Revocation isn't checked, and neither is the expiry of the CA certificate itself. Use client certificates with a short lifetime, or replace the CA and reload.
- The server checks at each request that the client's certificates haven't expired, and that the certificates in `--client-ca` are still those of the handshake. Otherwise, it returns 401 and closes the connection. Clients that keep connections open must connect again and repeat the request.
- TLS sessions aren't resumed, so every connection has a full handshake.

### Bearer tokens

`--tokens` names a file with a name and a token on each line:

```text
# openssl rand -hex 32
shop 5f0c...
billing 9a41...
```

A client sends its token as [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750#section-2.1) defines it: `Authorization: Bearer <token>`.

- A token has at least 32 characters, from `A-Z`, `a-z`, `0-9`, and `-._~+/=`. Generate it at random.
- A name can have several tokens. To rotate one, add the new token and reload, change the client, then remove the old token and reload.
- A reload applies to the next request, on open connections too.
- The server keeps only SHA-256 hashes of the tokens in memory, and never logs a token.
- With `--client-ca` too, one of both is enough, but a client that sends an invalid one is refused even if the other is valid.

### Authorization by policy

`--authorization basic` evaluates `data.system.authz.allow` before each request on the listener for decisions and the admin listener, as [OPA does](https://www.openpolicyagent.org/docs/security#authentication-and-authorization). This includes `/health` and unknown paths.

```rego
package system.authz

default allow := false

# Everyone may ask for the health and for one decision.
allow if input.path == ["health"]

allow if {
	input.method == "POST"
	input.path == ["v1", "data", "app", "authz", "allow"]
}

# The client with the token named "billing" may read all data.
allow if {
	input.method == "GET"
	input.path[0] == "v1"
	input.path[1] == "data"
	input.identity == "billing"
}
```

| Member of `input` | Value |
|---|---|
| `path` | Names of the path, decoded |
| `method` | HTTP method |
| `params` | Parameters, each with a list of values |
| `headers` | Headers, each with a list of values, with names such as `X-Request-Id`. They include `Authorization`. |
| `body` | Body of a `POST`. Not of a data change. |
| `identity` | Name of the token in `--tokens`, or subject of the client certificate. With `--authentication token`: the bearer token itself. |

- The request is allowed only if the rule is `true`, or an object with `allowed` set to `true`. Otherwise, the status is 401, with the text in `reason` as the message if the object has one.
- If the rule is undefined, ends with an error, or reaches a limit, the status is 500 (503 for `engine_busy`), and the request is refused.
- A built-in function that fails is only undefined, as in OPA, and `not` can turn that into `true`: with `allow if not is_old` and `is_old if time.parse_rfc3339_ns(input.headers["X-Day"][0]) < 0`, the header `X-Day: nonsense` is allowed.
- With `--authentication token`, only the policy checks the token. It can't be combined with `--tokens`, needs `--authorization basic`, and needs TLS if other machines can reach the listener.

[`--health-check`](#health) sends no token. Without `--metrics-listen`, the policy must allow `GET /health` for `ready`.

## Unix socket

`--listen unix:/run/rego/decisions.sock` listens on a Unix socket, for applications on the same machine or in the same pod:

```sh
curl --unix-socket /run/rego/decisions.sock http://localhost/v1/data/app/authz/allow \
  -d '{"input": {"user": "alice", "action": "read"}}'
```

`--socket-mode` sets who can connect. The default, `600`, allows only the user of the server. If the admin listener is a Unix socket too, `--admin-socket-mode` sets its mode, so access to decisions doesn't include changes of data.

The server must be able to write to the socket's folder. It replaces a socket only if a connection to it is refused, which means that no program listens. For any other file, it doesn't start. It removes the socket when it stops.

## Admin listener

`--admin-listen 127.0.0.1:8282` opens a second listener:

| Path | Method | Response |
|---|---|---|
| `/v1/data/<path>` | `PUT`, `PATCH`, `DELETE` | [Changes data](#change-data) |
| `/v1/policies`, `/v1/policies/<id>` | `GET`, `PUT`, `DELETE` | [Reads and changes policies](#change-policies) |
| `/reload` | `POST` | 200 after a [reload](#reload), 500 if any part failed, 409 if another request waits for one. The body has a line for each part. |
| `/metrics`, `/health` | `GET` | The same as on the [listener for monitoring](#monitoring) |
| `/health/<rule>` | `GET` | The same as on the listener for decisions |

It has no TLS and no authentication, so keep it on the loopback address, a Unix socket, or a network that only administrators can reach. An address that other machines can reach requires `--insecure-admin-listen`. [`system.authz`](#authorization-by-policy) applies to it too. `/reload` and `/metrics` don't exist on the listener for decisions.

It has 32 connections and one thread for changes of policies and data, and closes each connection after its response. When all are in use, a new one takes the place of the oldest, except for the at most 18 that wait for a reload or a change with a complete request.

## Monitoring

`--metrics-listen 127.0.0.1:8383` opens a listener with two paths:

| Path | Method | Response |
|---|---|---|
| `/metrics` | `GET` | Metrics in the Prometheus text format |
| `/health` | `GET` | The status of `/health` on the listener for decisions, with [details](#health) |

All other paths return 404. No request there reads or changes policies or data, or evaluates anything. So it has no `/health/<rule>`, and [`system.authz`](#authorization-by-policy) isn't asked.

It has no TLS and no authentication, and other machines can reach it if you give it such an address. They see the names of downloaded bundles and of the destinations of the audit log, when policies, tokens, and certificates were loaded, what failed, and the numbers in the table below.

It has 32 connections, and closes each after its response. When all are in use, a new one takes the place of the oldest.

| Metric | Counts |
|---|---|
| `rego_decisions_total{result="..."}` | Decisions and queries: `defined`, `undefined`, or `error` |
| `rego_http_responses_total{code="..."}` | HTTP responses of all listeners by status |
| `rego_refused_connections_total` | Connections closed because of `--connections`, `--connections-per-address`, or the limits of the other listeners |
| `rego_failed_tls_handshakes_total` | Failed TLS handshakes |
| `rego_unlogged_decisions_total` | Decisions and changes that got 503 because they [couldn't be recorded](audit-log.md#when-records-cant-be-written) |
| `rego_audit_events_total{result="..."}` | Events for the [audit log](audit-log.md): `accepted`, `dropped`, or `refused` with `stop` |
| `rego_audit_omitted_records_total` | Records of batches that were [left out](audit-log.md#when-records-cant-be-written) |
| `rego_audit_records_total{destination="...",result="..."}` | Records by destination: `sent`, `dropped`, `refused` by the receiver, or `skipped` because the format has no form for them |
| `rego_audit_waiting_records{destination="..."}` | Gauge: records that wait |
| `rego_audit_oldest_record_seconds{destination="..."}` | Gauge: age of the oldest of these |
| `rego_audit_failing{destination="..."}` | Gauge: 1 while the destination can't be written or reached |
| `rego_failed_loads_total{part="..."}` | Failed reloads by [part](#reload) |
| `rego_last_load_failed{part="..."}` | Gauge: 1 if the last reload of the part failed, else 0 |
| `rego_bundle_active{bundle="..."}` | Gauge: 1 if the bundle has been [downloaded](#download-bundles) and is in use, else 0 |
| `rego_bundle_failed_downloads_total{bundle="..."}` | Failed downloads, including bundles that are invalid |
| `rego_bundle_last_download_failed{bundle="..."}` | Gauge: 1 if the last download failed, else 0 |
| `rego_bundle_last_check_timestamp_seconds{bundle="..."}` | Gauge: Unix time of the last download that succeeded or returned 304 |
| `rego_bundle_saved_copy_in_use{bundle="..."}` | Gauge: 1 while a [saved copy](#saved-bundles) is in use, else 0. This metric and the next two only with `--bundle-persist`. |
| `rego_bundle_saved_copy_timestamp_seconds{bundle="..."}` | Gauge: Unix time when the copy in use was written, 0 if none is |
| `rego_bundle_last_save_failed{bundle="..."}` | Gauge: 1 if the bundle couldn't be saved, else 0 |
| `rego_bundle_last_status_failed` | Gauge: 1 if the service didn't take the last status, else 0. Only with `--bundle-status`. |

### Health

`/health` on this listener and on the admin listener returns the state of each part, with Unix times:

```json
{
  "tokens": {"loaded_at": 1798190137, "last_reload": "ok"},
  "policies": {"loaded_at": 1798190137, "last_reload": "failed", "last_reload_failed_at": 1798193737},
  "bundles": {
    "app": {"active": true, "last_download": "failed", "checked_at": 1798190137, "last_download_failed_at": 1798193737}
  },
  "audit_log": "ok",
  "audit_destinations": {
    "splunk": {"failing": true, "last_error": "connect", "last_error_at": 1798193737}
  }
}
```

- `tokens`, `server_certificate`, `client_ca`, and `policies` are the [parts](#reload) that are set.
- `bundles` has each [downloaded bundle](#download-bundles). `last_download` is `none` before the first one, and `saved_copy_at` is there while a [saved copy](#saved-bundles) is in use.
- `audit_log` is `failed` while clients get 503 because of the audit log.
- `last_error` is `write`, `spool_full`, `spool_damaged`, `spool_unreadable`, `connect`, `timeout`, `tls`, `credential`, `unauthorized`, `redirect`, `busy`, `settings`, `refused`, `unconfirmed`, or `answer`. [Failures](../vendor/audit-log/docs/audit-log.md#failures) has the cause of each.

`--health-check` asks a running server with the same settings, and exits with 0 or 1:

| Value | Exits with 0 if | Use it for |
|---|---|---|
| `live` | `/health` responds, with any status | The liveness and startup probes, and Docker's `HEALTHCHECK` |
| `ready` | `/health` returns 200 | The readiness probe |

It asks the address of `--metrics-listen`, without it that of `--admin-listen`, and without both that of `--listen`. With TLS, it needs one of the first two.

> **Warning:** Don't use the status of `/health` for a liveness probe. While a bundle service or a receiver of the audit log doesn't respond, the orchestrator would restart the container over and over. If it can't run `--health-check live`, use a TCP probe.

Set `--metrics-listen` for probes. Probes on the listener for decisions fail when authenticated clients use all its connections, and need a client certificate if `--client-ca` is set without `--tokens`.

## Audit log

`--audit-log json` writes a record of each decision, each refused caller, and each load or change of policies and data to standard output. `--audit-config` names a file with other destinations, such as files, syslog, or an HTTP service. [Audit log](audit-log.md) describes the records, what they leave out, and what happens if they can't be written.

## Network access and runtime

`http.send` and `net.lookup_ip_addr` can reach only the hosts in `--network-host`. A policy that uses them doesn't load without it.

```sh
target/release/rego-rust-server --policies policies \
  --network-host directory.example.com:443 --network-private 10.1.0.0/16
```

- With `--query-api on`, every client can send requests to these hosts with `/v1/query`.
- Connections to private addresses are refused unless `--network-private` has them. [Network access](security.md#network-access) has all rules.
- `--decision-timeout` includes the time of these requests.

> **Warning:** The server has no setting for strict mode, so a failed request is undefined, and `not` turns undefined into `true`. With `allow if not blocked` and `blocked if http.send(...).body.blocked`, a host that is down or not in `--network-host` allows everything. Set `raise_error` to `false` and require a good response: `resp.status_code == 200; not resp.body.blocked`.

`opa.runtime` returns the object in the file of `--runtime`. Without it, a policy that calls `opa.runtime` doesn't load. The server never puts its environment variables or settings into it.

## Limits

| When | The server |
|---|---|
| `--connections` are open | Closes the oldest unknown connection of the address with the most unknown ones. If there are none, closes the new one. A connection is known from its first complete request to a path other than `/health` on, which must have a token or certificate if the server asks for one, and be allowed by `system.authz` with `--authorization basic`. |
| An address has `--connections-per-address` | The same, among the connections of that address |
| A client has half of `--connections`, or of `--connections-per-address` if that is less, as known connections | Its other connections count as unknown |
| `--threads` and `--queue` are full | Returns 503 |
| A client has half of `--threads` and `--queue` together | Returns 503 to that client |
| All threads are busy | Gives the next free one to the client that has waited longest since its last turn |
| No thread is free within `--decision-timeout` | Returns 503 |
| An evaluation takes `--decision-timeout`, `--budget`, or `--evaluation-bytes` | Returns 500 with the code [`cancelled`, `budget_exceeded`, or `size_exceeded`](reference.md#evaluation-errors) in `errors` |
| A client has `--threads` + 2 [long calls](#long-calls) at the same time | Returns 503 with `engine_busy` in `errors` |
| Abandoned long calls are running, and the next one would take more than what is left of `--long-call-bytes` | The same |
| Headers or a TLS handshake are too slow | Closes the connection |
| Headers are over 64 KiB, or more than 100 | Closes the connection or returns 431. Up to about twice as much can pass if it arrives at once. |
| A body is too large | Returns 400, or 413 to an AuthZEN client. Reads the rest of up to 256 KB and drops it, or else closes the connection. |
| The values in a body need more memory than `--evaluation-bytes`, such as 4 MB of empty arrays, or nest deeper than 1,000 levels | Returns 400 |
| `--buffer-bytes` are in use, or a client has half of them | Returns 503. The first 8 KB of a body, a response, or an input for the audit log don't count, so most requests still get in. A response counts until it's sent or the connection is closed. |
| With `--authorization basic`, connections that the policy hasn't let in yet have half of `--buffer-bytes` together, or one address has a quarter | Returns 503 to such connections |
| A client doesn't read its response within `--body-timeout` | Closes the connection |

A client is the subject of a certificate or the name of a token. For threads and `--buffer-bytes`, an address is a client too if it has neither. With both `--client-ca` and `--tokens`, a client can have two names, so each gets a third instead of half. An eighth of `--buffer-bytes` is for the admin listener alone.

All clients share the threads. When a thread gets free, it goes to the client that has waited longest since its last turn, so a client waits for at most one evaluation of each other client. From 3 threads on, a client that has all threads but one gets the last one only if no other client is waiting at that moment. The evaluation then keeps that thread until it ends, so requests that come later can wait for up to `--decision-timeout`. Several clients with slow evaluations can hold all threads together.

With 4 threads and 64 other clients whose evaluations took about 0.25 seconds, the median time of a small request was 3.8 seconds. Two things help:

- **A lower `--budget`:** with `--budget 200000`, those evaluations ended early, and the small request took less than 1 ms. By the [steps](reference.md#steps) that work takes, this budget has no room for parsing more than 200 KB of JSON or 50 KB of YAML in a policy, for more than 200,000 iterations, or for more than two calls of `http.send`. Such evaluations return 500 with `budget_exceeded`. Measure your policies, and set the budget above what they need.
- **A limit on the requests of each client,** in front of the server.

If many clients also abandon [long calls](#long-calls), the long calls of other clients get 503 with `engine_busy`. In an attack by 64 clients on a server with 4 threads, 83% of the requests that parsed 40 KB of YAML got 503 on 4 cores, 86% on 8 cores, and 14% on 16 cores: most with `engine_busy`, the others because `--buffer-bytes` were in use. The engine runs at most [4 long calls for each core](reference.md#cancellation), or 16 if that is more. No request with a small body and without a long call got 503.

The network threads don't evaluate policies, so slow decisions don't delay other connections. If a client disconnects, its evaluation ends, unless the client has already sent more after its request.

### Open files

Set the limit of open files (`ulimit -n`) much higher than the required `--connections` + 150. In a flood of new connections, connections that the server has closed still count until they end. At the limit, it logs a warning, waits 50 ms, and then accepts connections again.

### File sizes

| File | At most |
|---|---|
| `--tokens`, `--audit-config` | 1 MB |
| `--runtime`, `--network-ca`, and each PEM file for TLS | 4 MB |
| `--bundle-token`, `--bundle-verify-key` | 64 KB |

### Long calls

Some calls can't be interrupted: a search with a large pattern in a long text, such as `regex.match`, parsing of a long text, such as `json.unmarshal`, and network requests and lookups of `http.send` and `net.lookup_ip_addr`. If a client disconnects or an evaluation takes `--decision-timeout`, such a call is abandoned: it runs on without its evaluation, and keeps its memory until it ends. The server limits their number and their memory, and returns 503 with `engine_busy` for the next one:

| Limit | One client | All clients |
|---|---|---|
| Searches and parsing at the same time | `--threads` + 2 | 16, or 4 for each core if that is more. A lower CPU limit of the container counts instead of the cores. |
| Network requests and lookups at the same time | Together with the calls above | 256 |
| Memory of all long calls, only while abandoned ones are running | Half of `--long-call-bytes` | `--long-call-bytes` |

- A call counts with the most that it can take, from the length of its text, before it starts.
- Without abandoned calls, no evaluation gets 503 because of `--long-call-bytes`, however many clients send the largest bodies.
- The default of `--long-call-bytes` is 4 × `--threads` × `--evaluation-bytes`, 1 GiB with 4 threads. The server logs the value when it starts. `--threads` is at most 4 by default, so the value doesn't grow with more cores.
- 503 with `engine_busy` in a policy is an error of the whole evaluation, never undefined.

A client is the subject of a certificate, the name of a token, or else an address, so set [`--tokens`](#bearer-tokens) or `--client-ca` if clients can have several addresses.

If a policy uses a costly pattern on text from `input`, an abandoned search can run for minutes. Then these limits matter:

- **A gateway with one token is one client, and all of its users share its limit.** With 4 threads, one or two abandoned searches take no place from its other requests. With three, only three places are left for four threads: in a test with 80 KB of YAML in each request, 80% of the gateway's requests got 503. Requests without a long call aren't affected.
- **A few clients can take the places of all.** With 4 threads and up to 4 cores, 3 clients with 6 abandoned searches each fill all 16 places. Until one ends, every client gets 503 for requests that need a long call.

Limit the length of the text in the policy, before the pattern: `count(input.path) < 1000`. Give each application its own token instead of one for the gateway, if the gateway can pass them on.

### Memory

`--data-bytes` counts the memory of the data, not the length of its JSON:

| JSON | Memory |
|---|---|
| `{"id":"user-1234","roles":["admin","dev"]}` | 13 times its length |
| `"user-1234",` | 6 times |
| `1234,` | 5 times |
| `[],` | 40 times |

`--policy-bytes` counts the text of all policies. Memory of the server with one policy file of the largest size:

| `--policy-bytes` | Ordinary rules, after an upload | Ordinary rules, at most | Worst policy measured, at most |
|---|---|---|---|
| `1048576` | 76 MiB | 123 MiB | 758 MiB |
| `4194304` | 265 MiB | 470 MiB | 3,007 MiB |

The highest values are from uploads of a small policy beside the large one, and from a reload. The worst policy has comprehensions nested 60 deep. Plan for it if clients can write policies. If you raise `--policy-bytes`, raise the memory of the container too.

The most that the server holds is the sum of these parts. [Sizes](deployment.md#sizes) has the sum and the measured peak for ready-made settings.

| Part | At most | With the defaults and 4 threads |
|---|---|---|
| Running evaluations, with the values of their inputs | `--threads` × 4 × `--evaluation-bytes`, and with an admin listener 4 × `--evaluation-bytes` more | 1,024 MiB |
| Long calls, while abandoned ones are running | `--long-call-bytes` | 1,024 MiB |
| Bodies and responses | `--buffer-bytes` | 64 MiB |
| Connections | `--connections` × 88 KB, and another 80 KB with TLS | 42 MiB |
| Data | `--data-bytes`, twice during a [reload](#reload) or a download | 512 MiB |
| Policies | See the table above | 123 MiB for ordinary rules |
| Compiled patterns, JSON schemas, GraphQL schemas, and caches of searches in schemas | 32 MiB each | 128 MiB |
| Sum | | 2,917 MiB |

- The memory of a long call that hasn't been abandoned is in both of the first two rows, so the sum is higher than what can happen.
- An evaluation counts twice for its input and twice for what it creates, as `--evaluation-bytes` is an estimate. A [test](testing.md#limits-and-memory) checks this for every built-in function, with the settings of the server.
- In the kernel: `--connections` × 512 KB, for what clients send faster than the server reads, or read slower than it sends.
- With an [audit log](audit-log.md): 32 MB for events, 32 MB for each destination, and 64 MB if inputs or results are included.
- With `cache` or `force_cache` in `http.send`: 100 responses of up to 1 MiB each.
- During a [download](#download-bundles): the compressed bundle and its unpacked files, of up to `--data-bytes` and 40 MB. With `--bundle-persist`, each compressed bundle until it's saved.

The sum is what the server holds. glibc keeps freed memory beside it, in up to 8 arenas for each core that the process can run on, so the container can use more than the sum. A CPU quota, such as `--cpus` or the CPU limit of a pod, doesn't lower the number of arenas. Highest use of the container (`memory.peak`) under an attack by 64 clients:

| Threads | Cores | By default | With `MALLOC_ARENA_MAX=2` |
|---|---|---|---|
| 1 | 16, with a CPU limit of 1 | 534 MiB in 2 minutes | Not measured |
| 2 | 16, with a CPU limit of 2 | 728 MiB in 2 minutes | Not measured |
| 4 | 4 | 1,955 MiB in 10 minutes | 1,115 MiB in 10 minutes |
| 4 | 8 | 2,902 MiB in 10 minutes | 1,276 MiB in 10 minutes |
| 4 | 16 | 2,803 MiB in 10 minutes | Not measured |
| 8 | 8 | 3,907 MiB in 2 minutes | 2,158 MiB in 2 minutes |
| 8 | 16, with a CPU limit of 8 | 3,747 MiB in 2 minutes | Not measured |

The clients sent requests of up to 4 MB for policies with `yaml.unmarshal`, `json.unmarshal`, regular expressions, JSON schemas, and other slow functions, and closed most connections before the response. The container had 1 GiB for each thread, with the settings of its [size](deployment.md#sizes).

To use less memory, set the environment variable `MALLOC_ARENA_MAX=2`. The Helm chart has no value for it. With 4 threads on 4 cores, it cost 13% of the throughput for small requests, and up to two thirds for large ones.

## Logs

The server logs to standard error, one line per event, as text or as JSON with `--log-format json`: startup, reloads, changes of data, shutdown, and refused connections and requests. File names and the paths of changed data are logged. Policy content is logged only with `--log-policy-errors`, and messages of `print` only with `--log-print`. Both can contain secrets. Input, results, and tokens are never logged here, only in the [audit log](audit-log.md).

If a program reads standard error through a pipe and stops reading, the server waits as soon as the pipe is full, and doesn't answer.

Lines that a client can cause, such as for failed TLS handshakes or missing tokens, are limited to one of each kind in 10 seconds. `left_out` is the number of events since the last one.

## Shutdown

After `SIGTERM` or `SIGINT`:

1. `/health` returns 503. The server still accepts connections for `--shutdown-delay`, and closes each after its next response, with `Connection: close`. A second signal ends the delay.
2. The server closes its listener for decisions and idle connections, and finishes open requests. The other listeners stay open.
3. After `--shutdown-timeout`, it closes the remaining connections.
4. The audit log gets `--shutdown-timeout`, but at least 5 seconds, to write the records that wait. If some are lost, a warning says how many.

A connection that stays idle for the whole delay is closed at its end. A request that a client sends on it at that moment gets no response, so clients should send it again on a new connection.

## Differences from OPA's server

Compared with OPA 1.22.2. [Testing](testing.md#http-server) has the comparison. The [differences of the engine](differences.md) apply too.

### Settings of OPA

The options of `opa run --server` and members of its configuration file that have a counterpart:

| OPA | This server |
|---|---|
| Paths on the command line | `--policies`, `--policy` |
| `--bundle` | `--bundle` for each |
| `--addr`, `--unix-socket-perm` | `--listen`, `--socket-mode` |
| `--diagnostic-addr` | [`--metrics-listen`](#monitoring). `/health/<rule>` isn't there, and `system.authz` isn't asked. |
| `--tls-cert-file`, `--tls-private-key-file`, `--tls-ca-cert-file` | `--tls-cert`, `--tls-key`, `--client-ca` |
| `--authentication token` | The same, or `--tokens` |
| `--authentication tls` | `--client-ca` |
| `--authorization basic` | The same |
| `--watch` | `--watch-interval` |
| `--shutdown-wait-period`, `--shutdown-grace-period` | `--shutdown-delay`, `--shutdown-timeout` |
| `--verification-key`, `--verification-key-id`, `--scope` | `--bundle-verify-key`, `--bundle-verify-scope` |
| `services.<name>`: `url`, `credentials.bearer`, `credentials.client_tls`, `tls.ca_cert` | `--bundle-service`, `--bundle-token`, `--bundle-cert` and `--bundle-cert-key`, `--bundle-ca` |
| `bundles.<name>`: `resource`, `polling`, `size_limit_bytes` | `--bundle-download`, `--bundle-interval`, `--bundle-download-bytes` |
| `bundles.<name>.persist`, `persistence_directory` | [`--bundle-persist`](#saved-bundles), for all bundles. The copy is used only after the first download has failed. |
| `status` | `--bundle-status` |
| `decision_logs.console` | `--audit-log opa` with `--audit-include /decision/input`, `/decision/result`, and `/details/query`. The text of a `/v1/query` is in `audit_log.details.query`, not in `query`. |
| `decision_logs.service` | A destination of the type [`opa`](audit-log.md#destinations) in `--audit-config` |
| `labels` | `labels` in `--audit-config` |
| `default_decision` | `--default-decision` |
| `server.decoding.max_length`, `server.decoding.gzip.max_length` | `--request-bytes`, `--gzip-request-bytes` |

OPA has no counterpart for `--policy-bytes`. If your policies have more than 1 MB together, raise it, or the server doesn't start. To allow what OPA allows by default, set `--query-api on`, `--policy-writes`, and `--data-writes`.

### Not supported

- Compile API and data filters, Config API, and Status API. They return 501.
- `explain`, and `stack_trace` in errors
- Discovery, delta bundles, long polling, several bundle services, and credentials of cloud providers and OAuth 2.0 for a service
- `data.system.version`
- Bundle signatures with HMAC, `exclude_files`, and file hashes with MD5 or SHA-1
- Metrics and the state of plugins in the status event for the bundle service
- OPA's configuration file and command-line options
- Rego v0, disk storage, and OpenTelemetry. The trace ID of a request is in the [audit log](audit-log.md).

### Different behavior

OPA has no [AuthZEN](authzen.md) paths. The README of the [server suite](../crates/rego-rust-server-suite/README.md#details-of-http) has the details of HTTP that differ.

| Subject | This server | OPA |
|---|---|---|
| Data changes on the listener for decisions | 403 without `--data-writes` | Allowed |
| `/v1/query` | 403 without `--query-api on`. A query can have 64 KB. | Allowed |
| Listening on an address that other machines can reach | Needs TLS or `--insecure-listen` | Allowed |
| `Host`, `Origin`, and `Sec-Fetch-Site` | [Checked](#host-names) | Not checked |
| Before all bundles have been downloaded | 503 | Decisions are undefined, and `/health` returns 200 without `?bundles` |
| Bundle signatures | `exp` and `nbf` are checked. The header of the token selects the algorithm among those for the key. | `exp` and `nbf` aren't checked. The configuration has the algorithm. |
| Unsigned bundles with a verification key | Refused | A downloaded one is loaded if the bundle has no `signing` configuration |
| Redirects of the bundle service | Not followed | Followed |
| `/metrics` and details in `/health` | On the listener for [monitoring](#monitoring) and the admin listener | On every listener |
| Limits on bodies, responses, and evaluations | [On by default](#limits). A body can have 4 MB. | A body can have 256 MB. No limit on responses and evaluations. |
| `http.send` in `/v1/query` | Allowed for the hosts in `--network-host` | Refused as unsafe |
| `data.system` in the result of a query for all of `data` on `/v1/query` | Included | Left out |
| Size of all policies | [`--policy-bytes`](#memory), 1 MB by default | No limit |
| Text of a `/v1/query` in a decision log event | `audit_log.details.query` | `query` |
| Package path that leads through an array in the data | Error when the policies are loaded | Allowed |
| Paths with `//`, `.`, `..`, or `/` at the end | 400 | Redirect to the path without them |
| Nesting of JSON and YAML | 1,000 levels, including the object around `input` | 10,000 levels |
| `charset` other than `utf-8` and `us-ascii` | 400 | Ignored |
| `INPUT` or `Input` in a body | Not the input | The input |
| Errors in a query | The first one, with fewer details for type errors | All |
| A single expression in `/v1/query` that is false and has a variable, `_`, or a comprehension | No solution: `{}` | One solution: `{"result":[{}]}` |
| Policy API on the listener for decisions | 403 without `--policy-writes` | Allowed |
| Changes of `data.system`, and policies in the package `system` | 403. They can only come from files and bundles. | Allowed |
| `ast` in the responses of the Policy API | Left out | The syntax tree of the policy |
| `PUT` or `DELETE` of a policy from a file | 400 | Changes the policy until OPA restarts |
| `007`, `+7`, or `-0` in a path | A string. Only an integer without a plus or leading zeros is the index of an item or a number key, so `system.authz` and the evaluation see the same name. | Also an integer |
| `PUT` with the index of an array item | 404. Use `PATCH`. | Inserts an item |
| `path` in a `PATCH` | A [JSON Pointer](https://www.rfc-editor.org/rfc/rfc6901). `path` and `value` are required. | Also accepts percent-encoding, and paths without the first `/` |
| Dot files in a folder | Ignored | Read |
| Input and result in the decision log | Left out [unless the settings include them](audit-log.md#what-records-leave-out) | Logged |
| Message of an error in the decision log, if a mask applies | Removed | Logged |
| Input and result in the decision log, if `system.log.drop` fails | Removed | Logged |
| Location of a call in a template string | Has one | Has none |
| Two `input` or two `q` parameters | 400 | The last one counts |
| Errors of `system.authz` | The response has only the code | Has the message and the location |
| Body of HTTP errors | JSON, or empty if the request can't be read | Plain text |
