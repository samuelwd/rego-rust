# AuthZEN

With `--authzen-rule`, [`rego-rust-server`](server.md) also implements the [OpenID AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0.html), on the listener for decisions and with the same policies as `/v1/data`.

- [Request a decision](#request-a-decision)
- [Paths](#paths)
- [Request mapping](#request-mapping)
- [Decision mapping](#decision-mapping)
- [Batches](#batches)
- [Limits and authentication](#limits-and-authentication)
- [Errors](#errors)
- [Conformance](#conformance)

## Request a decision

Save this policy as `policies/access.rego`, beside the [files of the example](server.md#run-the-server):

```rego
package app.access

default decision := false

decision if {
	input.action.name == "read"
	input.resource.type == "record"
	input.subject.id in data.teams.payments
}
```

`--authzen-rule` names the rule that answers:

```sh
target/release/rego-rust-server --policies policies --authzen-rule app/access/decision
```

In another terminal:

```sh
curl http://127.0.0.1:8181/access/v1/evaluation -H 'Content-Type: application/json' -d '{
  "subject": {"type": "user", "id": "alice"},
  "action": {"name": "read"},
  "resource": {"type": "record", "id": "123"}
}'
```

```json
{"decision":true}
```

With the [Helm chart](deployment.md#helm-chart), set `settings.authzen-rule`.

## Paths

| Path | Method | API |
|---|---|---|
| `/access/v1/evaluation` | `POST` | [Access Evaluation](https://openid.net/specs/authorization-api-1_0.html#section-6) |
| `/access/v1/evaluations` | `POST` | [Access Evaluations](https://openid.net/specs/authorization-api-1_0.html#section-7), with all three semantics |
| `/.well-known/authzen-configuration` | `GET` | [Metadata](https://openid.net/specs/authorization-api-1_0.html#section-9), only with `--authzen-identifier` |

- `--authzen-identifier` is the URL that clients use for the server, such as `https://pdp.example.com`. It must be `https`, or `http` with a loopback address.
- If the URL has a path, a proxy must remove the path from requests to `/access/v1/`, and pass on those for the metadata unchanged.
- The [Search APIs](https://openid.net/specs/authorization-api-1_0.html#section-8) aren't supported, and return 404.

## Request mapping

`input` is the request: `subject`, `action`, `resource`, and `context` if the request has one. In a batch, the rule is evaluated for each evaluation, with the defaults of the batch filled in.

## Decision mapping

| Value of the rule | Response |
|---|---|
| `true` | `{"decision":true}` |
| Object whose `decision` is `true` | `{"decision":true}`, with the `context` of the object if it has one. Other members aren't sent. |
| Any other value, or undefined | `{"decision":false}`, with the `context` if the value is an object that has one |
| Error, or a `context` that isn't an object | Status 500 or 503. In a batch, `"decision":false` with the status and a message in `context.error`. |

- Numbers in `context` are 64-bit integers or doubles.

> **Warning:** A `context` can have conditions for a permit, such as a required second factor. The client has to know and enforce them.

## Batches

- A request to `/access/v1/evaluations` can have 100 evaluations. The server evaluates them one after the other on one thread, with the same policies and data even if a reload happens in between.
- All evaluations of a request together have `--decision-timeout`. Those that are left after it have the decision `false` and an error. `--budget` and `--evaluation-bytes` apply to each.
- The `context` of all decisions together can have `--response-bytes`.

## Limits and authentication

[Authentication and authorization](server.md#authentication-and-authorization), [host names](server.md#host-names), [limits](server.md#limits), and [shutdown](server.md#shutdown) are the same as for `/v1/data`. The metadata requires a token too if the server asks for one. In addition:

- `system.authz` gets the whole request as `body`. For a batch, it's asked once.
- A request can have 256 KB, or `--request-bytes` if that is less, 10,000 values, and 64 levels.

## Errors

```json
{"code":"unauthorized","error":"A valid token is required"}
```

| Status | `code` | Cause beside those of [`/v1/data`](server.md#status-codes) |
|---|---|---|
| 400 | `bad_request` | A member that the specification requires is missing or has another type |
| 401 | `unauthorized` | |
| 403 | `forbidden` | |
| 404 | `not_found` | |
| 405 | `method_not_allowed` | |
| 408 | `request_timeout` | |
| 413 | `content_too_large` | The body has more than 256 KB or `--request-bytes` |
| 415 | `unsupported_media_type` | `Content-Type` isn't `application/json`, or the body is compressed |
| 500 | `internal` | The `context` of the rule isn't an object, or is over `--response-bytes` |
| 503 | `unavailable` | |

Each response has the `X-Request-ID` of its request. Responses with decisions also have a `Decision-Id` if there's an [audit log](audit-log.md). There, a batch has a record for each evaluation, and `details.answer` is the decision that the client got.

## Conformance

The server passes the cases for evaluations, batches, and unsigned metadata of the AuthZEN working group's [certification scenario](https://github.com/openid/authzen/blob/main/certification/authorization-api-1_0-scenario.md).
