# Audit log of the HTTP server

[`rego-rust-server`](server.md) can record each decision, each refused caller, and each load or change of policies and data. It's off without `--audit-log` or `--audit-config`. Then responses have no decision ID, and `system.log` isn't evaluated.

- [Records](#records)
- [What records leave out](#what-records-leave-out)
- [Destinations](#destinations)
- [When records can't be written](#when-records-cant-be-written)

```sh
target/release/rego-rust-server --policies policies --audit-log json \
  --audit-include /decision/input/user --audit-include /decision/input/action
```

```json
{"v":1,"time":"2026-12-25T05:38:51.594901Z","id":"fe7ab332-b345-4081-86da-99dc25311048","type":"access.request.decide","outcome":"success","severity":"info","service":{"host":"pdp-1","instance":"287f2c68-8226-4e09-9ba7-a71668526347","name":"rego-rust-server","version":"0.1.0"},"address":"127.0.0.1:60374","details":{"decision_id":"fe7ab332-b345-4081-86da-99dc25311048","revision":"sha256:31f51ecbbb509841511e7db9df77314fa61c0ef924ba4edfa8eccf4a6bc7dfa4"},"decision":{"duration_ns":74100,"effect":"permit","input":{"action":"read","user":"alice"},"path":"app/authz/allow"},"withheld":["/decision/result"]}
```

`--audit-log` writes to standard output, a line for each record:

| Format | |
|---|---|
| `json` | The [record](../vendor/audit-log/docs/audit-log.md#the-record), with all members |
| `opa` | [OPA's decision log event](https://www.openpolicyagent.org/docs/management-decision-logs) for the console. Only decisions. The ID of the record is `audit_log.id`. Use it to find duplicates, as all decisions of a batch have the same `decision_id`. |
| `ocsf`, `ecs`, `cef`, `leef` | For a SIEM: [what each leaves out](../vendor/audit-log/docs/audit-log.md#formats) |

## Records

| `type` | When |
|---|---|
| `access.request.decide` | A decision of `/v1/data`, `/v0/data`, `/`, `/v1/query`, or [AuthZEN](authzen.md). A batch has one for each evaluation. |
| `access.caller.refuse` | A request without a valid token or certificate, a failed TLS handshake, or a refusal by [`system.authz`](server.md#authorization-by-policy). `reason` is `unauthenticated`, `certificate_ended`, `handshake`, `unauthorized`, or `authorization_failed`. Equal ones of a minute are one record with a `count`. |
| `policy.set.load` | Policies and data were loaded from files (`source` is `files`), a downloaded bundle (`bundle:<name>`), or its [saved copy](server.md#saved-bundles) (`saved:<name>`), or couldn't be |
| `server.files.load` | Tokens, the server's certificate, or the client CA were loaded, or couldn't be. `part` is the [part](server.md#reload). |
| `policy.document.update`, `policy.document.delete` | A client is about to [change a policy](server.md#change-policies) |
| `policy.data.update` | A client is about to [change data](server.md#change-data) |
| `access.records.omit` | Records of a batch were [left out](#when-records-cant-be-written) |
| `server.process.start`, `server.process.stop` | `settings` has the names of the options that are set, not their values. Those that decide about access come first, as the text is cut after 512 bytes. |

Changes through the [admin listener](server.md#admin-listener) have an `address` and no `actor`, as it doesn't authenticate clients. To record who changed something, use `--data-writes` or `--policy-writes` on the listener for decisions with `--tokens` or `--client-ca`.

Invalid requests, overload, `/health/<rule>`, and reads of policies have no record. The [metrics](server.md#monitoring) count responses by status.

A record says that something was decided or was about to change. It doesn't say that the client got the response: the client can close the connection, or a batch can end with 503 after some of its records were written.

A decision has:

| Member | Value |
|---|---|
| `details.decision_id` | Also in the response, as the `Decision-Id` header, and as a member on `/v1/data`. All records of a batch have the same. |
| `details.index` | Place in the batch, from 0. Only in a batch. |
| `decision.effect` | `permit` for `true`, `deny` for `false`, `undefined`, `indeterminate` after an error, and `other` for any other value. For AuthZEN, that of `decision` if the value is an object. |
| `outcome` | `failure` for `indeterminate`, or else `success`, also for `deny`. For alerts on denied requests, use `decision.effect`. |
| `details.answer` | For AuthZEN: whether the client was told `true` or `false`. Missing if it got an error. |
| `decision.reasons` | Code of an error. For AuthZEN also `undefined`, or `not_a_decision` for a value that is no decision. |
| `decision.path`, `details.query` | The rule, or the text of a query |
| `decision.revisions`, `details.revision` | Revisions of the bundles, and the hash of all policies in use |
| `decision.input`, `decision.result`, `details.error` | The input, the value of the rule, and the message of an error |
| `decision.subject`, `decision.action`, `decision.resource` | For AuthZEN |
| `actor`, `address` | Name of the token or subject of the certificate, and where the connection came from |
| `request_id`, `trace_id`, `span_id` | From `X-Request-ID` if it's visible ASCII of at most 256 bytes, and from `traceparent` |

`details.revision` depends only on the text of the policies. For the files in `policies`:

```sh
find policies -name '*.rego' -exec sha256sum {} + | cut -d' ' -f1 | sort | sha256sum
```

## What records leave out

`input`, `result`, `subject`, `action`, `resource`, `query`, and `error` are left out, and `withheld` names them. `--audit-include` writes the value at a path in the record and below it. `*` stands for any name:

```text
audit-include = /decision/input/user
audit-include = /decision/input/resources/*/id
audit-include = /details/query
```

- Values with a name such as `password`, and most tokens and keys, are [replaced with `[secret]`](../vendor/audit-log/docs/audit-log.md#secrets). Short ones are written as sent: after `Bearer` with fewer than 8 characters, or a key with fewer than 16 after its prefix. `labels` and `instance` aren't searched for secrets.
- In the format `opa`, the text of a query of `/v1/query` is in `audit_log.details.query`. OPA has it in `query`.
- Records have at most 64 KB. In an input or result, a text has at most 1,024 bytes, an object or array 256 members, and values nest at most 14 levels. Queries and messages of errors have at most 4,096 bytes. `cut` names what was shortened. The crate has [all limits](../vendor/audit-log/docs/audit-log.md#log).
- An input or result counts for `--buffer-bytes` until its record is made. If there's no memory for it, the record doesn't have it, and `withheld` names it.

[`data.system.log.mask` and `data.system.log.drop`](https://www.openpolicyagent.org/docs/management-decision-logs#masking-sensitive-data) apply before a record is made, and can only take away:

```rego
package system.log

mask contains "/input/user/email"

mask contains {"op": "upsert", "path": "/input/user/id", "value": "***"} if input.input.user.id

drop if input.path == "app/health"
```

- `withheld` and `masked` have the paths that were removed and replaced. In the format `opa` that's `erased` and `masked`.
- An array item that is removed becomes `null`, so the others keep their index.
- If `mask` isn't empty, the message of an error is removed too, as it can quote values.
- If the evaluation of `mask` or `drop` fails, `drop` isn't a Boolean, or an element of `mask` isn't a valid mask, the record has neither input, result, query, nor the message of an error.
- `mask` is evaluated only if the settings include one of these values.
- The masks of a request, such as a [batch](authzen.md#batches), have `--decision-timeout` together. After that, the records that are left have neither input, result, query, nor the message of an error.
- `mask` and `drop` are evaluated in [strict mode](reference.md#strict-mode), so an error of a built-in function counts as a failed evaluation. In OPA, a mask whose condition fails is left out.
- A path removes every key that is written the same, such as the number `1` and the string `"1"`.
- The effect of a decision is always written, also if `mask` removes `/result`.

## Destinations

`--audit-config` names a JSON file with any number of destinations. It replaces `--audit-log` and `--audit-include`, and is read when the server starts. An invalid setting in it ends the server with exit code 2, and a destination that can't be opened with 1:

```json
{
  "destinations": [
    {"type": "file", "path": "/var/log/pdp/audit.log", "chain": true, "keep": 90, "on_full": "stop"},
    {"type": "syslog", "address": "tls://siem.example.com:6514", "ca": "/tls/siem-ca.pem", "format": "ocsf", "spool": "/var/lib/pdp/siem"}
  ],
  "include": ["/decision/input/user", "/decision/action"],
  "hash": ["/decision/subject/id"],
  "hash_key": "/run/secrets/audit-hash-key",
  "labels": {"environment": "production"}
}
```

| Member | Value | Default |
|---|---|---|
| `destinations` | See below | Required |
| `include`, `mask`, `hash` | Paths whose values are [written, replaced with `[masked]`, or hashed](../vendor/audit-log/docs/audit-log.md#privacy). `mask` wins over `hash`, and `hash` over `include`. | |
| `hash_key` | File with the key for `hash`, of at least 32 bytes. Required for `hash`. | |
| `labels`, `instance` | Up to 16 labels, and the name of this server, for each record | None, a random ID |
| `record_bytes` | Longest record, 4 KB to 1 MB | 64 KB |
| `text_bytes` | Longest text in an input or result, 1 byte to 64 KB | 1024 |
| `queue_records` | Events that can wait to become records, 1 to 1,048,576 | 8192 |
| `queue_bytes` | Their size, 64 KB to 4 GB | 32 MB |

Sizes and times are numbers of bytes and seconds. A member that has no effect for the type is an error. Members of a destination:

| `type` | Members |
|---|---|
| All | `name`, in metrics and logs: 1 to 100 of `A-Z a-z 0-9 - . _`, another one for each destination (default: the type); `format` as for `--audit-log` (default: `json`, `opa` for `opa`, and `ecs` for `elasticsearch`); `on_full`: [`drop`](#when-records-cant-be-written) (default) or `stop`; `queue_records` (8192; 1 to 1,048,576); `queue_bytes` (32 MB; 1 KB to 1 GB) |
| `stdout` | |
| `file` | `path`; `rotate_bytes` (100 MB; at least 64 KB); `rotate_seconds`, at least 1 (never); `keep`, the number of old files (all); `sync_seconds`, the time between two `fdatasync`, which can take 0.25 seconds longer (1; 0 to 3600, and 0 for each write); `chain` for a [hash chain](../vendor/audit-log/docs/audit-log.md#hash-chain). Its checkpoints don't go to a destination with the format `opa`. |
| All that follow | `spool`, a folder where records wait while the receiver is down; `spool_bytes` (256 MB; at least 1 MB; the volume needs [4 MB more](#when-records-cant-be-written)); `sync_seconds` for the spool, as for `file`; `batch_records` (500; 1 to 100,000); `batch_bytes` (1 MB; at most 64 MB); `timeout_seconds` (10; 1 to 3600); `refused_records`, a file for what the receiver refuses; `refused_bytes` (100 MB); `ca`; `cert` and `cert_key` for a client certificate |
| `opa` | `url` of a service with OPA's decision log API; `token`, a file with a bearer token |
| `http` | `url`; `token`; `lines`: `true` for JSON lines instead of an array |
| `otlp` | `url` of an OpenTelemetry collector; `token` |
| `splunk` | `url` of the HTTP Event Collector; `token`, a file with its token; `index`; `source`; `source_type` |
| `elasticsearch` | `url`; `token`, a file with an API key; `data_stream` |
| `syslog` | `address`: `tls://<host>:<port>`, `tcp://<host>:<port>`, or `unix:<path>`; `facility` (13; 0 to 23); `message_bytes` (8000; 2048 to 2 MB); `server_name`, the name in the certificate (the host) |

- A query in `url` is sent as it is. Never write a key into it: use `token` or `header_files`.
- Members with `url` can also have `header_files`: an object with names of headers, and files with their values.
- Without `ca`, `https` and `tls` use the CA certificates of the system. If there are none, the server doesn't start.
- `http` and `tcp` to another machine require `"insecure": true`. The option `insecure` isn't allowed with `https` or `tls`.
- Files with credentials are read again for each connection or request, so you can replace them.
- [How each destination confirms and repeats](../vendor/audit-log/docs/audit-log.md#delivery) is in the documentation of the crate `audit-log`.

## When records can't be written

Other threads write the records, usually after the response. What happens if a destination can't keep up depends on its `on_full`:

| `on_full` | |
|---|---|
| `drop` | Decisions go on. Records without room are dropped and counted, and a record `audit_log.records.drop` says how many, except in the format `opa`. |
| `stop` | Clients get status 503 and no decision, changes of policies and data aren't made, and `/health` returns 503. A receiver with a `spool` counts as full only if its spool is, or if the folder can't be written. |

With `stop`, a record has a place in the queue or spool, but the receiver can still refuse it. If a receiver refuses a record for good, such as with status 400, decisions go on. The server logs `audit records were dropped or refused` with their number within 5 seconds, `rego_audit_records_total{result="refused"}` counts them, and `refused_records` names a file that keeps them.

If a receiver fails over a single record, the server sets the record aside, sends the others, and tries it again. With a `spool`, such records take up to 4 MB of the folder beside `spool_bytes`. In a container, give the volume of the folder that much more than `spool_bytes`.

At shutdown, a warning in the [log](server.md#logs) says how many records each destination hadn't taken in time, added up, and how many drops or changed files the audit log has no record of.

If the process is killed, records that wait in memory are lost, also with `stop`. So are `syslog` records that the receiver hasn't read yet, also with a `spool`: syslog has no confirmation, so a record leaves the spool once the operating system has it.

An [AuthZEN batch](authzen.md#batches) can have 100 evaluations. So that its records don't push out those of other clients, a batch has no more room when:

- A queue is half full. A destination with a `spool` doesn't count. If any destination has `stop`, only those with `stop` count. Otherwise, one destination with room is enough.
- The inputs and results of the batch have a quarter of the smallest `queue_bytes`, which is 8 MB with the defaults

Then its remaining records are left out, and `access.records.omit` says how many. With `stop`, the batch gets status 503 instead, also if other records of it were already written. If you use `stop` and include `/decision/input`, raise `queue_bytes` or send smaller batches.

The server logs when a destination fails, when it works again, and how many records were dropped. The [listener for monitoring](server.md#monitoring) has the state and the metrics of each destination.
