# Security

Report vulnerabilities as described in [SECURITY.md](../SECURITY.md).

- [Deployment](#deployment)
  - [HTTP server](#http-server)
- [Hostile policies, data, and input](#hostile-policies-data-and-input)
- [Network access](#network-access)
- [Tokens, certificates, and keys](#tokens-certificates-and-keys)

## Deployment

- **Default deny:** Allow a request only if the result is exactly `true`. Deny it for an empty result and for every `EvalError`.
- **Misspelled keys:** A key that `input` or `data` doesn't have is undefined, and `not` turns undefined into `true`. As an argument of a call or of `in`, such a key makes the whole body undefined, also below `not`: `deny if not input.user in data.alowed` never denies. Put the check into a rule of its own, `allowed if input.user in data.allowed`, and use `not allowed`. The [type check](reference.md#type-checking) finds a misspelled key only in the value of a rule.
- **Input length:** Limit the length of data and input before you call `json::parse` or `parse_yaml`.
- **Steps:** Set `Limits::steps` from your latency budget.
- **Time:** Set a [deadline](reference.md#cancellation) with `Options::with_deadline`. It has no default. The `steps` limit alone allows evaluations of a minute or more. After a deadline, [abandoned calls](reference.md#cancellation) can still use CPU. An `Engine` runs at most 4 long calls at a time for each processor, or 16 if that is more, including abandoned ones.
- **Callers that share an `Engine`:** They also share its limits on [long calls and requests](reference.md#cancellation). While one caller's calls reach a limit, the evaluations of the others that need such a call return `engine_busy` at once instead of waiting until their deadline. To keep callers apart, set [`Options::with_long_calls`](reference.md#cancellation) for each.
- **Memory:** Limit the memory of the process, and set `Limits::size` well below that. `size` is an estimate, and doesn't include the policy, the data, the input, or the [lookup tables](lookups.md). A process that runs out of memory aborts, along with all its other requests.
- **Untrusted policies:** Limit their length, and evaluate them in a separate process.
- **Untrusted queries:** A query can do everything that a policy can, and read all of the data. Preparing one can take as long as loading a policy of the same length: up to 4 seconds and 0.6 GB of memory for 1 MB, and 33 seconds and 10 GB for the maximum of 16 MiB, on an Intel Xeon Platinum 8375C. Limit the length, and prepare the query with a deadline: [`Engine::query_with`](reference.md#cancellation).
- **Result length:** Serialize results with [`json::to_json_within`](reference.md#values). The JSON of a small value can take gigabytes.
- **Private keys:** Don't log or return the results of `crypto.parse_private_keys`, `crypto.x509.parse_rsa_private_key`, and `crypto.x509.parse_keypair`. They contain the private key.
- **Custom functions:** Return `FunctionError::halt` if an undefined call could allow a request, as in `not acme.is_blocked(input.user)`. Set a timeout on everything that a [custom function](reference.md#custom-functions) waits for: its time doesn't count toward `steps`.
- **`print`:** Messages can contain secrets from the input and data, and any text that a client sends, including line breaks that forge log lines. One evaluation can print [100,000 messages and 16 MiB](reference.md#print) with the default limits. Don't set `Host::with_print` in production, or escape the messages, be careful where you log them, and set lower limits.
- **Random values:** Don't generate secrets with `rand.intn` or `uuid.rfc4122`.

### HTTP server

See [HTTP server](server.md) for the settings.

Clients:

- **Authenticate clients:** Set `--client-ca`, `--tokens`, or `--authorization basic`, or restrict access to the port. Without them, anyone who can reach the server can read all data, evaluate queries, and use up the connections and the queue. The server listens on the loopback address by default, and doesn't start on another one without TLS unless `--insecure-listen` is set.
- **Restrict the paths:** A client with a certificate or token can read every document under `/v1/data`. Allow only the paths that it needs in [`system.authz`](server.md#authorization-by-policy). Keep [`--query-api`](server.md#queries) off: `system.authz` can't see which documents a query reads.
- **Refuse `strict-builtin-errors` if clients may not see all data:** As in OPA, any client can add the parameter to a request on `/v1/data`. The error of a built-in function can then quote values from the data. Refuse it in `system.authz` with a condition such as `not input.params["strict-builtin-errors"]`.
- **Restrict `--policy-writes` and `--data-writes`:** With them, authenticated clients can add rules and change data everywhere except in `data.system`. If `system.authz` uses rules or data of another package, they can change who has access. Allow these methods only for the clients that need them. Also limit data changes to paths that no bundle will own: a new bundle with a rule at such a path fails to load, and the old one stays in use.
- **Verify the input in the client:** The server evaluates the input that the client sends. A client can claim any user.
- **Set `--allowed-host` if a browser can reach the server:** On a loopback address, the server already rejects other host names than `localhost`. See [Host names](server.md#host-names).
- **Reload to revoke access:** To revoke a token, remove it and reload. To revoke a client certificate before it expires, replace the CA and reload. Both apply to the next request on open connections.

Network and process:

- **Keep the admin listener private:** It has no authentication of its own. Anyone who reaches it can change the policies and the data that decide access.
- **Restrict access to `--metrics-listen`:** It has no authentication either. It shows the names of bundles and audit destinations, what failed, and the [metrics](server.md#monitoring).
- **Protect the token file and private key:** Only the server's user should be able to read them. The server doesn't check their file modes.
- **Raise `--connections-per-address` behind a proxy or NAT:** All its clients have one address. One client can hold at most half of its connections, or a third with both `--client-ca` and `--tokens`.
- **Limit new connections in front of the server:** Someone who opens thousands of connections per second from the address of your clients, or from hundreds of networks, can keep out clients that are just connecting. Connections that already had a valid request stay open.
- **Limit the memory of the process:** See [Sizes](deployment.md#sizes) and [Memory](server.md#memory).

Policies and bundles:

- **Check that every policy is loaded:** A missing file with a `deny` rule isn't an error, and a request that it would deny can be allowed. In Kubernetes, `items` and subfolders can [leave out files without a message](deployment.md#policies-in-kubernetes). The server logs how many files it has loaded.
- **Make the policy folder read-only for the server:** Anyone who can write to it controls access. The server follows symbolic links out of the folder.
- **Sign bundles that the server downloads:** Set `--bundle-verify-key`. Without it, anyone who can write to the bundle service controls access. A signature doesn't show which of two bundles is newer, so the service can offer an old one again. Set an `exp` in the signature to limit how long. See [Signed bundles](server.md#signed-bundles).
- **Set `--bundle-verify-key` with `--bundle-persist`:** Without it, anyone who can write files as the user of the server, or as root, controls access after the next start without the service. With it, they can still put back an old signed bundle until its `exp`. So can any other user who can write to the [folder with saved bundles](server.md#saved-bundles) or to a folder above it, by renaming files. Give only the server the right to write there.
- **Decide whether an old policy is better than none:** With `--bundle-persist`, anyone who can block the connection to the bundle service while the server starts brings back rights that were taken away while it was off. After a bundle couldn't be saved, the copy can be older still. Set an `exp` soon after the time of signing, which is checked only when the copy is loaded, and an alert on `rego_bundle_saved_copy_in_use`. Or leave the option off.

Alerts and records:

- **Set an alert on `rego_last_load_failed`:** After a failed reload, the old policies, data, tokens, or certificates stay in use. A removed token stays valid if the token file has an error.
- **Set an alert on `rego_bundle_last_check_timestamp_seconds`:** If the bundle service fails or withholds a new bundle, the old one stays in use. Set one on `rego_bundle_last_download_failed` too: it's 1 if the new bundle is invalid.
- **Include only the values that you need in the audit log:** [`--audit-include`](audit-log.md#what-records-leave-out) `/decision/input` writes the whole input. Name single members, or remove others with `system.log.mask`.
- **Set `on_full` to `stop` if no decision may lack a record:** By default, decisions go on while the [audit log](audit-log.md#when-records-cant-be-written) can't be written, and the records are lost. With `stop`, one client can fill the queue while a receiver is slow, and all others get 503 too. Set a `spool`, so that records wait on disk instead. Set an alert on `rego_audit_failing` and on dropped records.

Protections in the server:

- Every error has a status and a body without `result`. An undefined decision has no `result`, so it differs from `false`.
- If `system.authz` is undefined, ends with an error, or reaches a limit, the request is refused. A built-in function that fails is only [undefined](server.md#authorization-by-policy), as in OPA, and `not` can turn that into `true`.
- With `on_full` `stop`, clients get status 503 instead of decisions while the audit log can't be written. Records are written after the response, so [those that wait in memory are lost](audit-log.md#when-records-cant-be-written) if the process is killed.
- Records leave out the input, the result, and the attributes of AuthZEN unless a setting names them. If a mask fails, the record has neither input nor result.
- The size of a body, the time to send it and to read the response, the time and memory of an evaluation, and the number of connections and waiting requests are limited.
- A client that hasn't authenticated, or that `system.authz` refuses, can't keep others out by holding connections open: when all are in use, the oldest of these is closed, from the address that has the most.
- An authenticated client gets at most half of the connections of its address and of the queue, and one client at most half of the memory for bodies. With both `--client-ca` and `--tokens`, it's a third for each of the two names that a client can have. The threads go to the waiting clients [in turn](server.md#limits).
- The expiry of a client certificate and the client CA are checked at every request, not only at the handshake.
- Requests from web pages are rejected by their `Origin` or `Sec-Fetch-Site` header, and on a loopback address by their `Host` header. [Older browsers](server.md#host-names) don't send `Sec-Fetch-Site`.
- Tokens, the server certificate, the client CA, and the policies are reloaded separately. One that fails, or takes more than 60 seconds, stays as it was and is reported, and doesn't stop the others.
- With `--bundle-verify-key`, a bundle that isn't signed with the key, or has a file that differs from the signed one, is never used. The algorithm must go with the kind of the key.
- No decision is made before every bundle has been downloaded.
- `http.send`, `net.lookup_ip_addr`, and `opa.runtime` are off until you [configure them](server.md#network-access-and-runtime).

## Hostile policies, data, and input

- **File, environment, and network access:** Policies can't read files or environment variables. A policy that calls `http.send`, `net.lookup_ip_addr`, or `opa.runtime` fails to load unless you [configure the function](reference.md#network-configuration). A [custom function](reference.md#custom-functions) gives a policy access to whatever its closure can reach.
- **Denial of service:** Every evaluation has [limits](reference.md#evaluation-limits) on steps, size, and depth, and an optional [deadline](reference.md#cancellation). Reaching one ends the whole evaluation, so `not` can't turn it into `true`.
- **Recursion:** A rule that depends on itself fails to load with `rego_recursion_error`.
- **ReDoS:** Regular expressions match without backtracking. Finding one match takes time linear in the length of the text. Finding all matches can take quadratic time, and counts toward `steps`.
- **Hash flooding:** [Lookup](lookups.md) tables use a randomly seeded hash.
- **YAML alias expansion:** `parse_yaml` returns `size_exceeded` when the expanded document needs more than 1 GiB.
- **Invalid UTF-8:** Functions that can't read a string that isn't UTF-8 as OPA does [end the evaluation](differences.md#strings-that-arent-utf-8).
- **Cache growth:** An `Engine` caches at most 1,000 compiled patterns, 1,000 JSON schemas, and 1,000 GraphQL schemas, of about 32 MiB each in total. What a search builds is kept only for the small patterns of JSON schemas, up to another 32 MiB.
- **Abandoned calls:** A long call of a built-in function that can't be interrupted runs on after its evaluation was cancelled. [`LongCalls`](reference.md#cancellation) limits their number and their memory, for each caller too.
- **JSON Patch:** [`apply_patch`](reference.md#change-data) returns `size_exceeded` for a patch that would move more than 100,000,000 members of arrays and objects, or that has very many long paths. It has no deadline, so limit the length of a patch that a client sends. It can change all of the data, so check who can send one.
- **Memory safety:** The workspace sets `unsafe_code = "forbid"`. Some dependencies contain `unsafe` code.

### What one call can take

Steps and size are estimates, so a call to a built-in function can use more memory than the size limit. A [test](testing.md#limits-and-memory) calls every built-in function that doesn't need a `Host`, with long, nested, and repeated arguments of up to about 100 KB each, a size limit of 4 MiB, and a step limit of 1,000,000. All its calls stay within these bounds:

| Resource | Bound for one call |
|---|---|
| Memory | Twice the size limit, plus twice the length of the arguments, plus 8 MiB |
| Time for each step | 1 µs. Most functions take less than 0.3 µs. |
| Time not counted as steps | 0.1 ms. A call that ends with `size_exceeded` can take another 10 ns for each byte of the size limit. |

The bound on memory also holds for arguments of 4 MB, with a size limit of 64 MiB and a step limit of 100,000,000, which are the defaults of [`rego-rust-server`](server.md#settings). The bounds on time held for arguments of 1 MB, with a size limit of 32 MiB and a step limit of 20,000,000. Extrapolated to the default limits of the library, one call can take about 0.5 GB and 100 seconds. The slowest calls found in testing took about 25 seconds. All times are from one machine.

Other arguments can exceed the bounds, which also don't cover:

- **Rules and comprehensions that collect values:** In [tests](testing.md#limits-and-memory) with the default limits, an evaluation used at most 1.3 times the size limit.
- **Loading:** The worst policy measured, with comprehensions nested 60 deep, used 600 bytes of memory for each byte of source: 0.6 GB for 1 MB, and 10 GB for the maximum of 16 MiB. A small policy can use more for each byte, up to about 0.15 GB in all.

## Network access

These rules apply to `http.send` and `net.lookup_ip_addr` once you [configure a `Network`](reference.md#network-configuration):

- **Allowed hosts:** A policy can reach only the hosts in `Network::hosts`. The check applies to every redirect.
- **Server-side request forgery (SSRF):** A connection to a loopback, private, link-local, cloud metadata, or other reserved address is refused, unless the address is in `hosts` or `private`. If a name resolves to several addresses, only the allowed ones are used.
- **DNS rebinding:** The connection uses the address that was checked. The name isn't resolved again.
- **Virtual hosts:** A `Host` header or `tls_server_name` must also be in `hosts`, for the port of the connection, unless you set `allow_other_names`.
- **TLS verification:** `tls_insecure_skip_verify` fails unless you set `allow_unverified_tls`.
- **Credentials on redirects:** `Authorization`, `Cookie`, and the client certificate are dropped on a redirect to another scheme, host, or port.
- **Proxies and local files:** Proxy environment variables are ignored. `http.send` options that read a file, an environment variable, or a Unix socket end the evaluation.

> **Warning:** A disallowed host or address fails only the call, as in OPA. The call is undefined, and `not` turns undefined into `true`. Use [strict mode](reference.md#strict-mode) to end the evaluation instead. The HTTP server has no setting for strict mode: set `raise_error` to `false` there and require a good response, `resp.status_code == 200; not resp.body.blocked`. With `raise_error` set to `false`, the policy gets a response with `status_code` `0` in both modes.

Reaching `max_requests`, `time`, or `max_body` ends the evaluation, even with `raise_error` set to `false`.

Remaining risks:

- **Input in a URL:** `../` in the input changes the path of a URL that a policy builds, and `?` or `&` its query. Call `urlquery.encode` for each value from the input, and refuse `.` and `..`, which it doesn't change.
- **Data exfiltration:** A policy can send any data and input to every host in `hosts`.
- **Other headers:** Headers such as `X-Forwarded-Host` aren't checked, so a policy can spoof them to a server or proxy that trusts them.
- **API keys on redirects:** Headers other than the ones above, such as `X-Api-Key`, follow a redirect to another host in `hosts`. The body does too, for status codes 307 and 308.
- **Redirects from `https` to `http`:** To prevent them, list the host with port 443.
- **Cached responses:** With `cache` or `force_cache`, the `Engine` caches up to 100 responses with bodies of up to 1 MiB each. A later evaluation that sends the same request, including its credentials, gets the cached response.
- **Unresponsive DNS server:** A lookup that times out keeps its thread until the operating system gives up. An `Engine` runs at most 64 lookups at a time, and others wait within their own timeout.
- **Server certificates:** `rustls-webpki` verifies them, and accepts some chains that OPA rejects. For example, it doesn't check the validity dates of a trusted CA certificate.
- **CA certificates:** They come from the system, or from `SSL_CERT_FILE` and `SSL_CERT_DIR`. To use neither, set `authorities`.

## Tokens, certificates, and keys

- **Cryptography:** `aws-lc-rs` creates and verifies all signatures, and compares HMACs in constant time. With the [`fips` feature](fips.md), an OpenSSL FIPS module does.
- **Algorithm confusion:** `io.jwt.decode_verify` never uses a public key as an HMAC secret, and rejects `alg: none`. The `io.jwt.verify_hs*` functions [can't make that distinction](#checks-to-make-in-your-policy).
- **Keys in the token:** The `jwk`, `jku`, `x5u`, and `x5c` headers are ignored.
- **Error messages:** They never contain a key or a secret that you pass to a function for tokens, certificates, or signatures. They can contain other values from the data and input. The messages of [`uri.parse`](reference.md#evaluation-errors) and `http.send` contain the whole URL if it's invalid, with a password in it. Those of `http.send` always contain the query, such as `?key=...`. So put credentials into a header.
- **Certificate chains:** `crypto.x509.parse_and_verify_certificates` follows the rules of Go's `crypto/x509`, as OPA does, not those of `rustls-webpki`. See [how it's tested](testing.md#generated-certificate-chains).
- **Key material in memory:** The signing functions clear their copies of private keys and secrets. These copies remain:
  - The key in your policy, data, or input
  - The results of `crypto.parse_private_keys`, `crypto.x509.parse_rsa_private_key`, and `crypto.x509.parse_keypair`, and the numbers computed for them
  - The numbers computed for an RSA JSON Web Key (JWK) without `dp`, `dq`, or `qi`. The computation isn't constant-time either, so use a key that has all three.
  - Strings with an escape, such as `\/` or `\u0041`, in a JWK that you pass as JSON to `io.jwt.encode_sign_raw`

### Checks to make in your policy

These functions behave as in OPA, and accept some tokens and certificates that a policy should reject.

[`io.jwt.decode_verify`](https://www.openpolicyagent.org/docs/policy-reference/builtins/tokens) checks only the constraints that you set:

| Case | Result |
|---|---|
| No `alg` constraint | Accepts every algorithm that fits the key. Always set `alg`. |
| No `iss` constraint | Accepts every issuer. |
| No `aud` constraint | Accepts a token without `aud`, and rejects a token that has it. |
| No `exp` in the token | Accepts the token, which never expires. Check that `exp` exists. |

- **`io.jwt.verify_*`:** Checks only the signature, not `alg`, `crit`, `exp`, or any other claim. Use `io.jwt.decode_verify`.
- **`io.jwt.verify_hs256`, `io.jwt.verify_hs384`, and `io.jwt.verify_hs512`:** Accept any string as the secret, including an empty one or a public key. Don't let the token or the caller select the function.
- **`kid`:** A key that matches the token's `kid` is used for every algorithm that fits it, even if the `alg` of the key is different.
- **Elliptic curves:** The curve doesn't have to match the algorithm. For example, an ES256 signature by a P-521 key is valid.
- **RSA key size:** Keys of 1,024 bits can verify signatures, except with the [`fips` feature](fips.md#what-fips-mode-refuses).
- **Certificates as token keys:** The dates and issuer of the certificate aren't checked. Verify it first with `crypto.x509.parse_and_verify_certificates_with_options`.
- **`crypto.x509.parse_and_verify_certificates`:** Trusts the first certificate in the list. Don't take that one from the caller.
- **`DNSName`:** Without this option, the name in the certificate isn't checked.
- **Revocation:** Isn't checked.
- **`providers.aws.sign_req`:** The headers in the request can replace `host` and `x-amz-date` in the signature. Don't pass headers from the caller.
