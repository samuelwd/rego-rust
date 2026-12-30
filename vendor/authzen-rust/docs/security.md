# Security

## Trust

| Source | Trusted | Consequence |
|---|---|---|
| PEP, after `Pdp::authenticate` | Yes | `PdpService` doesn't verify subjects or properties ([section 11.4](https://openid.net/specs/authorization-api-1_0.html#section-11.4)). |
| Structure and size of requests | No | Malformed and oversized requests are rejected. |
| `Pdp` | Yes | It runs in your process. |
| PDP, after TLS verification | Yes | The client uses its decisions. Malformed responses are errors. |
| PDP metadata | Partly | Endpoints of another origin are rejected, because the client sends its credentials there. |

## Security considerations of the specification

| Section | Server | Client |
|---|---|---|
| [11.1](https://openid.net/specs/authorization-api-1_0.html#section-11.1) Integrity and confidentiality | TLS is the task of your HTTP server or proxy. | `https` only, with certificate verification. `allow_http_on_loopback` permits `http` for loopback addresses. |
| [11.2](https://openid.net/specs/authorization-api-1_0.html#section-11.2) Sender authentication | `Pdp::authenticate` is required, and runs before the body is read. | Bearer tokens, headers, and client certificates |
| [11.3](https://openid.net/specs/authorization-api-1_0.html#section-11.3) Authentication failure | 401 with `WWW-Authenticate` | `ErrorKind::Status(401)` |
| [11.4](https://openid.net/specs/authorization-api-1_0.html#section-11.4) Trust | The PDP trusts the values of the PEP. | |
| [11.5](https://openid.net/specs/authorization-api-1_0.html#section-11.5) JSON payloads | [Strict parsing](reference.md#strict-parsing) of requests | The same for responses |
| [11.6](https://openid.net/specs/authorization-api-1_0.html#section-11.6) Response integrity | Not supported: responses aren't signed. | Not supported |
| [11.7](https://openid.net/specs/authorization-api-1_0.html#section-11.7) Denial of service | [Limits](reference.md#server-limits). There is no rate limit. | Limits on time and response size |
| [11.8](https://openid.net/specs/authorization-api-1_0.html#section-11.8) Signed metadata | Publishes a JWT that you signed | [Verifies it](guide.md#verify-signed_metadata), or rejects the metadata |
| [11.9](https://openid.net/specs/authorization-api-1_0.html#section-11.9) Metadata caching | `Cache-Control: max-age` | `Client::metadata_max_age` |

## Server protections

### Failed evaluations

- Each call to the `Pdp` runs in its own task. A panic is a 500, or a denial for one evaluation of a batch.
- An answer after the deadline is discarded, even if it's a permit.
- If your HTTP server drops a request because the PEP disconnected, the task is aborted. A blocking method runs until it returns.
- With `permit_on_first_permit`, an error counts as a denial, so a later permit can still end the batch. With `deny_on_first_deny`, an error ends it.

### Requests

- Authentication comes before the media type and the body, so `PdpService` never reads the body of an unauthenticated request. The metadata, 404, 405, and 503 come before authentication.
- Batch evaluations share the default `subject`, `action`, `resource`, and `context`. A large default isn't copied for each evaluation.
- Each thread of a `BlockingPdp` counts toward `max_concurrent_requests` until its method returns, even after the deadline. Requests over the limit get a 503.
- A batch has at most `concurrent_evaluations` threads. If all of them miss their deadline, the other evaluations wait for a thread, and are denied when their own deadline passes.
- An invalid page token is rejected before the search starts.
- An evaluation with `null` in the place of a default value is denied without a call to the `Pdp`. Using the default could permit what the PEP didn't ask for.

### Information in responses

- `Error::message` goes to the PEP. The source of the error doesn't.
- Parse errors contain the path or byte offset of the error, but no text from the request.
- The PEP can decode the cursor of `Found::page` from a page token. Don't put secrets in it.

## Client protections

- `Client::evaluate` returns `Ok` with a permit only for a response with status 200, one `Content-Type: application/json`, the `X-Request-ID` of the request (unless `request_id_check` accepts less), and a document with `"decision": true`.
- `Decision` and `Result` are `#[must_use]`. The compiler warns about an unread decision.
- `is_unconditional_permit` is `false` for a permit with a `context` that isn't empty, because it can contain an obligation.
- Redirects aren't followed, so credentials aren't sent to another address.
- Proxies of the environment, such as `HTTPS_PROXY`, are ignored without `use_system_proxy`. A proxy is never used for an `http` URL, because it would see the token.
- `localhost` is `127.0.0.1` or `[::1]` with `allow_http_on_loopback`, whatever DNS returns.
- TLS is rustls, even if another crate enables `native-tls` in `reqwest`.
- Compressed responses aren't decompressed, even if another crate enables this in `reqwest`.
- A request that failed isn't sent again. The only exception is a pooled connection that was closed before any of the request was sent.
- `Debug` and `Display` of `Client`, `ClientBuilder`, and `Error` don't show tokens, headers, keys, or the text of a response. `Error::source` can have bytes that the PDP sent, such as the debug data of an HTTP/2 `GOAWAY` frame. `Debug` shows the error of your `bearer_token_with` function, so keep the token out of it.

### `signed_metadata`

- Accepted algorithms: `ES256`, `ES384`, `EdDSA` (Ed25519), `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, and `PS512`. The key determines which of them are allowed. In [FIPS mode](fips.md#what-is-refused), RSA keys that the module doesn't approve are skipped.
- `iss` must be the issuer that you configured. `exp` is required, unless you call `accept_metadata_that_never_expires`. `exp` and `nbf` have a tolerance of 60 seconds. `aud` isn't checked.
- JWTs with a `crit` header, a MAC, or a `signed_metadata` claim are rejected.
- Only the claims count. A JWT without `policy_decision_point` or `access_evaluation_endpoint` is rejected, and so is one with a `typ` other than `JWT` or `application/jwt`, such as an access token of the same issuer. An endpoint or a capability that is only in the plain metadata is ignored.
- The result goes through the same validation: `policy_decision_point`, URL scheme, and origin.
- `exp` is checked only during `discover`. `Client::metadata_max_age` ends with it, whatever `Cache-Control` says.

## Your responsibilities

### PDP

- **Use TLS:** Terminate it in your HTTP server, or in a proxy on the same machine or a trusted network.
- **Authenticate every PEP:** A PEP that can ask any question can find out your policies ([section 11.2](https://openid.net/specs/authorization-api-1_0.html#section-11.2)). Compare API keys in constant time, or compare their hashes.
- **Limit the rate:** `Limits` restricts concurrent requests, not requests per second. Return `ErrorCode::TooManyRequests` from `authenticate`, or use a proxy.
- **Limit each PEP:** All PEPs share the limits. One of them can take all places of `max_concurrent_requests` or `max_concurrent_searches`, and the others get a 503. If several PEPs use your PDP, [limit each of them](guide.md#limit-each-pep). A proxy can do this only if it can tell them apart.
- **Limit slow requests:** A request takes its place before `authenticate`, also without valid credentials. It can hold it for `authentication_timeout`, and then for `body_timeout` while the body arrives. Lower both, or have the proxy receive the whole request first.
- **Limit connections, streams, and headers:** `Limits` doesn't include what the HTTP server reads and buffers. [Set its own limits](guide.md#set-the-limits-of-the-http-server), such as 16 streams for each HTTP/2 connection.
- **Plan the memory:** Up to `max_concurrent_requests` parsed bodies are in memory at the same time. With the default `max_values`, the worst body took 6.5 MB (measured on x86-64 Linux), which is 1.7 GB for 256 requests. A search can hold its body twice. Lower `max_concurrent_requests` or `max_values` if that's too much.
- **Plan for slow readers:** A request keeps its places in `max_concurrent_requests` and `max_concurrent_searches` until its response is sent, for at most `response_timeout`. This limits the memory for unsent responses to `max_concurrent_searches` pages of `max_page_size` results, and `max_concurrent_requests` decisions or batches. A PEP that doesn't read its responses can take all places until then, so limit each PEP. Lower `response_timeout` if the network to your PEPs is fast.
- **Keep errors short:** Don't put host names, queries, or user data in `Error::message`.
- **Sign metadata with `exp`:** `Client` rejects a JWT without it. It would stay valid after you replace it, so whoever can change the response could return an old one.
- **Protect `page_token_key`:** Whoever has it can create page tokens for any caller. PDPs with neither an `identifier` nor a `base_path` need different keys, because a token of one is valid at the other. Your `Pdp` must still check what the caller may see.

### PEP

- **Allow access only for a permit:** Deny it for `Ok` with a denial and for every `Err`.
- **Read the `context` of a permit:** If you don't recognize something in it, deny access. If you don't expect a context, use `is_unconditional_permit`.
- **Keep `RequestIdCheck::Required`:** With `IfPresent` or `Off`, a proxy that mixes up responses can return the answer to another request, such as a permit for another user. The PDP itself must return the header. A proxy that writes it makes every response look right.
- **Use a new ID for each `with_request_id`:** Two requests with the same `X-Request-ID` have no protection from mixed-up responses. An ID from a user's request isn't unique, because the user can choose it.
- **Send verified values:** Get the subject from an authenticated session, not from the request of the user.
- **Evaluate before access:** Search results can be outdated. Use them to build a list, not to grant access.
- **Treat `Error::message` as untrusted:** The PDP wrote it. Escape it before you log or show it.

## Report a vulnerability

See the [security policy](../SECURITY.md). Don't open a public issue.
