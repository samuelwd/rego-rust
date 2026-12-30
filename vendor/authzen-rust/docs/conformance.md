# Conformance

- [OpenID AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0.html), Final, January 11, 2026
- Its errata of December 3, 2026: [pull request 792](https://github.com/openid/authzen/pull/792) of the AuthZEN Working Group, which isn't in the Final text

## Coverage

| Section | Server | Client |
|---|---|---|
| [5](https://openid.net/specs/authorization-api-1_0.html#section-5) Information model: `Subject`, `Resource`, `Action`, `Context`, `Decision` | Yes | Yes |
| [6](https://openid.net/specs/authorization-api-1_0.html#section-6) Access Evaluation API | Yes | Yes |
| [7.1](https://openid.net/specs/authorization-api-1_0.html#section-7.1) Access Evaluations API | Yes | Yes |
| [7.1.1](https://openid.net/specs/authorization-api-1_0.html#section-7.1.1) Default values | Yes | Yes |
| [7.1.2](https://openid.net/specs/authorization-api-1_0.html#section-7.1.2) `evaluations_semantic` | Yes | Yes |
| [7.2.1](https://openid.net/specs/authorization-api-1_0.html#section-7.2.1) Errors in a batch | Yes | Yes |
| [8.2](https://openid.net/specs/authorization-api-1_0.html#section-8.2) Pagination | Yes | Yes |
| [8.4](https://openid.net/specs/authorization-api-1_0.html#section-8.4), [8.5](https://openid.net/specs/authorization-api-1_0.html#section-8.5), [8.6](https://openid.net/specs/authorization-api-1_0.html#section-8.6) Subject, Resource, and Action Search | Yes, if your `Pdp` implements them | Yes |
| [9.1](https://openid.net/specs/authorization-api-1_0.html#section-9.1) Metadata, with `capabilities` | Yes | Yes |
| [9.1.3](https://openid.net/specs/authorization-api-1_0.html#section-9.1.3) `signed_metadata` | Publishes your JWT | Yes, except with a MAC |
| [9.2](https://openid.net/specs/authorization-api-1_0.html#section-9.2) Well-known path and validation | Yes | Yes |
| [10.1](https://openid.net/specs/authorization-api-1_0.html#section-10.1) HTTPS binding, errors, `X-Request-ID` | Yes, without TLS | Yes |
| [11](https://openid.net/specs/authorization-api-1_0.html#section-11) Security considerations | [By section](security.md#security-considerations-of-the-specification) | [By section](security.md#security-considerations-of-the-specification) |

## Errata

| Section | Change | Behavior |
|---|---|---|
| [5.1](https://openid.net/specs/authorization-api-1_0.html#section-5.1), [5.2](https://openid.net/specs/authorization-api-1_0.html#section-5.2), [5.3](https://openid.net/specs/authorization-api-1_0.html#section-5.3) | `type`, `id`, and `name` must not be empty | 400. An `Err` in the client for a search result. |
| [7.1.2.1](https://openid.net/specs/authorization-api-1_0.html#section-7.1.2.1) | An unknown `evaluations_semantic` must be rejected | 400 |
| [8.2](https://openid.net/specs/authorization-api-1_0.html#section-8.2), [8.2.1](https://openid.net/specs/authorization-api-1_0.html#section-8.2.1) | A page request with a changed entity or parameter must be an error | 400, also if `page.limit` is missing and the first request had one |
| [8.2.1](https://openid.net/specs/authorization-api-1_0.html#section-8.2.1) | A page must not have more results than `limit` | `Found::all` is cut into pages. If `Found::page` has more results, the response is a 500. |
| [9.1.3](https://openid.net/specs/authorization-api-1_0.html#section-9.1.3) | Required parameters must be in the plain metadata, even with `signed_metadata` | The client rejects metadata without them. |
| [9.1.3](https://openid.net/specs/authorization-api-1_0.html#section-9.1.3) | Signed metadata can have any subset of the parameters, and doesn't need to repeat a plain one | [Stricter in the client](#metadata): the signed metadata must have `policy_decision_point` and `access_evaluation_endpoint`, and an endpoint that isn't signed isn't used. |
| [10.1](https://openid.net/specs/authorization-api-1_0.html#section-10.1) | `application/json` with parameters must be accepted | Accepted. A `charset` other than UTF-8 is a 415. |
| [10.1](https://openid.net/specs/authorization-api-1_0.html#section-10.1) | The default path applies if there's no metadata, not if an endpoint is missing | `ErrorKind::NotOffered` for a missing endpoint |
| [10.1.1](https://openid.net/specs/authorization-api-1_0.html#section-10.1.1) | Fields that aren't defined for the request or response must be ignored | Ignored, also if they're defined for another one, such as `evaluations` in a single evaluation. They're still parsed strictly. |
| [11.5](https://openid.net/specs/authorization-api-1_0.html#section-11.5) | A property with the value `null` must be accepted | [The same as no property](reference.md#strict-parsing) for an optional member. For a required member, 400. |

## Conformance suite

[`authzen-rust-conformance`](../crates/authzen-rust-conformance/README.md) tests a server over HTTP, and a client against a server that also sends wrong responses. [requirements.md](../crates/authzen-rust-conformance/requirements.md) lists the 90 requirements of the Final text, with the cases for each.

Run it against the server, the client, and the blocking client of this repository:

```sh
cargo test -p authzen-rust --features server,signed-metadata --test conformance -- --nocapture
```

`scripts/check.sh` runs it too. A warning fails the test, like a failure, except for the known difference below.

| Run | Cases | Passed | Failed | Not run |
|---|---|---|---|---|
| Server over HTTPS, with `Found::all` | 188 | 187 | 0 | 1: `AR-T11` needs an `http` address |
| Server over HTTP, with `Found::page` | 188 | 188 | 0 | 0 |
| Server over HTTP, with `Found::all` and a `page_size` of 10 | 188 | 188 | 0 | 0 |
| `Client` | 83 | 83 | 0 | 0 |
| `blocking::Client` | 83 | 83 | 0 | 0 |

80 of the 188 server cases are the AuthZEN Working Group's [certification scenario](https://github.com/openid/authzen/blob/main/certification/authorization-api-1_0-scenario.md).

The [OpenID Foundation's conformance suite](openid-suite.md) also runs against the server: 4,033 tests, none failed.

To test another server with `authzen-rust-conformance`, load it with the suite's [policies and data](../crates/authzen-rust-conformance/README.md#testing-a-server), and run:

```sh
cargo run -p authzen-rust-conformance -- server https://pdp.example.com
```

### Known difference

| Case | Section | The suite expects | authzen-rust |
|---|---|---|---|
| `AR-CT05`: the server closes an idle connection | [10.1](https://openid.net/specs/authorization-api-1_0.html#section-10.1) | A decision for the next request | `ErrorKind::Transport` if the server closes the connection while the request is on its way. In all other cases the client opens a new connection. [RFC 9110, section 9.2.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.2.2) advises against an automatic retry of a POST. The case then ends with a warning, which the tests accept for `Client`. |

## Not covered

| Feature | Section | Behavior |
|---|---|---|
| Signed authorization responses | [11.6](https://openid.net/specs/authorization-api-1_0.html#section-11.6) | Responses are never signed. The client ignores a signature. |
| `signed_metadata` with a MAC | [9.1.3](https://openid.net/specs/authorization-api-1_0.html#section-9.1.3) | The client rejects it. A party that can verify a MAC can also create it. |
| Other members of `options` | [7.1.2](https://openid.net/specs/authorization-api-1_0.html#section-7.1.2) | `EvaluationsRequest::options` has them. `PdpService` ignores them and doesn't pass them to the `Pdp`. |
| Other members of `page` | [8.2.1](https://openid.net/specs/authorization-api-1_0.html#section-8.2.1) | Ignored. `page.properties` is passed to the `Pdp`. |
| Transitive search | [8.1](https://openid.net/specs/authorization-api-1_0.html#section-8.1) | Recommended by the specification. It depends on your `Pdp`. |
| Other transports | [10](https://openid.net/specs/authorization-api-1_0.html#section-10) | HTTPS with JSON only |

## Choices

Where the specification permits several behaviors, or two passages differ:

### Requests and responses

| Subject | Section | Behavior |
|---|---|---|
| `null` for an optional member of the specification, such as `"context": null` | [11.5](https://openid.net/specs/authorization-api-1_0.html#section-11.5) | The same as no member. `null` inside `properties` and `context` is kept. |
| `null` for a required member | [11.5](https://openid.net/specs/authorization-api-1_0.html#section-11.5) | 400, and an `Err` in the client |
| Empty `type`, `id`, or `name` | [5](https://openid.net/specs/authorization-api-1_0.html#section-5) | 400, and an `Err` in the client |
| Integers outside 64 bits, fractions with more than 17 digits | [11.5](https://openid.net/specs/authorization-api-1_0.html#section-11.5) | 400, and an `Err` in the client. Integers of 64 bits are exact, although a double has only 53. |
| Error body | [10.1.1](https://openid.net/specs/authorization-api-1_0.html#section-10.1.1), [10.1.2](https://openid.net/specs/authorization-api-1_0.html#section-10.1.2) | A JSON object with `code` and `error`. Section 10.1.2 describes an error message string, and section 10.1.1 requires an object. The client accepts any body with an error status. |
| Statuses that section 10.1.2 doesn't list | [10.1.2](https://openid.net/specs/authorization-api-1_0.html#section-10.1.2) | 404, 405, 408, 413, 415, 429, 501, and 503, as defined by HTTP |
| Response without `X-Request-ID` | [10.1.3](https://openid.net/specs/authorization-api-1_0.html#section-10.1.3) | `ErrorKind::NoRequestId`. The PDP must return the identifier, and the header is the recommended way. `RequestIdCheck::IfPresent` accepts the response. |

### Batches

| Subject | Section | Behavior |
|---|---|---|
| `evaluations` in a request to `/access/v1/evaluation` | [6.1](https://openid.net/specs/authorization-api-1_0.html#section-6.1) | Ignored, like other unknown members |
| Empty or missing `evaluations` | [7.1](https://openid.net/specs/authorization-api-1_0.html#section-7.1) | The server returns a single `decision`. The client returns `ErrorKind::Request` without sending it. |
| An incomplete default that every evaluation overrides | [7.1.1](https://openid.net/specs/authorization-api-1_0.html#section-7.1.1) | 400 |
| An evaluation without a `subject`, `action`, or `resource`, also by default | [7.1.1](https://openid.net/specs/authorization-api-1_0.html#section-7.1.1) | 400 for the whole request |
| `null` for a `subject`, `action`, `resource`, or `context` with a default value | [7.1.1](https://openid.net/specs/authorization-api-1_0.html#section-7.1.1), [11.5](https://openid.net/specs/authorization-api-1_0.html#section-11.5) | A denial of this evaluation, with status 400 in `context.error`. The errata say that `null` must be accepted, but not whether the default applies, and a permit with the default could permit what the PEP didn't ask for. `AR-B04` notes this answer. The client returns `ErrorKind::Request` without sending such a batch. |
| Decision that ends a short-circuit batch | [7.1.2.1](https://openid.net/specs/authorization-api-1_0.html#section-7.1.2.1) | Returned without a `reason` that names the semantic. The examples have one. |
| Batch response that is shorter than the request | [7.2](https://openid.net/specs/authorization-api-1_0.html#section-7.2) | [Accepted only](reference.md#batch-responses) if it ends where the semantic ends |
| `decision` next to `evaluations` in a response | [7.2](https://openid.net/specs/authorization-api-1_0.html#section-7.2) | The server doesn't send it, and the client ignores it. |

### Searches

| Subject | Section | Behavior |
|---|---|---|
| `page.token` is `""` | [8.2.1](https://openid.net/specs/authorization-api-1_0.html#section-8.2.1) | First page |
| The same `next_token` on several pages | [8.2](https://openid.net/specs/authorization-api-1_0.html#section-8.2) | The client accepts it, unless the results are the same too. |
| More results than `page.limit` in a response | [8.2.1](https://openid.net/specs/authorization-api-1_0.html#section-8.2.1) | The client accepts them, because a PDP without pagination ignores `page`. |
| `page.limit` is 0 | [8.2.1](https://openid.net/specs/authorization-api-1_0.html#section-8.2.1) | No results, and a `next_token` if there are any |
| `page.limit` above `max_page_size` | [8.2.1](https://openid.net/specs/authorization-api-1_0.html#section-8.2.1) | `max_page_size` results |
| `page` in a response | [8.2.2](https://openid.net/specs/authorization-api-1_0.html#section-8.2.2) | The server always sends it, with `count`, and `total` if it's known. |
| `page` without `next_token` in a response | [8.2.2](https://openid.net/specs/authorization-api-1_0.html#section-8.2.2), [8.3](https://openid.net/specs/authorization-api-1_0.html#section-8.3) | `Err` in the client. Section 8.2.2 requires `next_token`. The errata add it to the example in section 8.3. |
| `page.count` that isn't the number of results | [8.2.2](https://openid.net/specs/authorization-api-1_0.html#section-8.2.2) | `Err` in the client |

### Metadata

| Subject | Section | Behavior |
|---|---|---|
| An endpoint that isn't in the metadata | [9.1.1](https://openid.net/specs/authorization-api-1_0.html#section-9.1.1), [10.1](https://openid.net/specs/authorization-api-1_0.html#section-10.1) | `ErrorKind::NotOffered`, because section 9.1.1 says that the PDP doesn't have the API. The Final text of section 10.1 recommends the default path, which `assume_default_endpoints` uses. |
| Endpoints of another origin | [9.1.1](https://openid.net/specs/authorization-api-1_0.html#section-9.1.1) | The client rejects the metadata. `allow_endpoints_at` permits an origin. |
| `signed_metadata`, and no keys | [9.1.3](https://openid.net/specs/authorization-api-1_0.html#section-9.1.3) | The client rejects the metadata. `ignore_signed_metadata` uses the plain values, which the specification permits. |
| `signed_metadata` without `policy_decision_point` or `access_evaluation_endpoint` | [9.1.3](https://openid.net/specs/authorization-api-1_0.html#section-9.1.3) | The client rejects the metadata. Section 9.1.3 permits a JWT with only some of the parameters. The client can't tell it from another JWT of the same issuer. |
| `signed_metadata` without `exp` | [9.1.3](https://openid.net/specs/authorization-api-1_0.html#section-9.1.3) | The client rejects the metadata. Section 9.1.3 requires only `iss`. `accept_metadata_that_never_expires` accepts it. |
| An endpoint that is only in the plain metadata, with `signed_metadata_keys` | [9.1.3](https://openid.net/specs/authorization-api-1_0.html#section-9.1.3) | `ErrorKind::NotOffered`. Section 9.1.3 says only that signed values take precedence. |
| `policy_decision_point` with a trailing slash | [9.2.3](https://openid.net/specs/authorization-api-1_0.html#section-9.2.3) | Identifiers are compared byte for byte. |
