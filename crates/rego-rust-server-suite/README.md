# Server suite

Requests to a policy server that has OPA's [REST API](https://www.openpolicyagent.org/docs/rest-api), with the answers that OPA 1.22.2 gave. The program sends the requests to a running server and compares the status, the headers that a client can act on, and the body. For development only.

## Run the cases

Start the server with the policies and data of `folders/main`, then run:

```sh
cargo run -p rego-rust-server-suite -- run --main http://127.0.0.1:8181
```

The server has to read the folder as `opa run --server <folder>` does. Some cases need a second and a third server:

| Option | The server has | Cases without it |
|---|---|---|
| `--main` | `folders/main` | Skipped |
| `--bare` | `folders/bare`: no policies and no data | Skipped |
| `--configured` | `folders/configured`, and settings with the same meaning as `folders/configured.yaml` | Skipped |
| `--admin` | The address for `PUT`, `PATCH`, and `DELETE`, if it isn't the one of `--main` | Sent to `--main` |

Other options:

| Option | Effect |
|---|---|
| `--only <text>` | Runs the cases whose name or area contains the text |
| `--seed <number>` | Shuffles the cases that don't depend on others |
| `--rounds <number>` | Repeats the run on the same servers |
| `--strict` | Needs OPA's answer in every case, whatever its kind |

The exit code is 0 if no case failed, 1 if one did, and 2 if the run couldn't start or no case was run. The program reads plain HTTP only.

## Kinds of cases

| Kind | A server passes with |
|---|---|
| `exact` | OPA's answer |
| `by-design` | OPA's answer, or the other one that `allow` names. `why` has the reason. |
| `documents` | Any answer. The case shows what OPA does. |

`allow` is one of these:

- `refusal`: an error from 400 to 499, or 501, whose body has a `code` and a `message`. The case ends there.
- `lacking`: OPA's answer without the members that `may_lack` names. It lists JSON pointers, and `*` stands for any member or item.
- `status`: OPA's status, with any headers and body.

## Details of HTTP

rego-rust-server and OPA's server also differ in these details:

| Subject | rego-rust-server | OPA |
|---|---|---|
| `"` in a URL | 400. Write `%22`. | Allowed |
| Error of `/health/<rule>` | Indented JSON | Compact JSON |
| `#` in the request line | 400, except in a pipelined request | Part of the path |
| Requests with both `Content-Length` and `Transfer-Encoding` | The connection is closed after the response | The connection stays open |
| Folded headers | 400 | Accepted |
| `Expect` with an unknown value | Ignored | 417 |
| `Transfer-Encoding` without `chunked`, and an unknown HTTP version | 400 | 501, and 505 |
| `GET /`, and `OPTIONS *` | 405, and 404 | An HTML page, and 200 |

## Check or record OPA's answers

With OPA 1.22.2, start all three servers and check every case strictly:

```sh
cargo run -p rego-rust-server-suite -- opa <path to opa> --seed 1 --rounds 2
```

To write OPA's answers into the case files, use `record` instead of `opa`. Recording the same version again changes nothing. Read the changes before you commit them: the program records whatever OPA answers.

## Add a case

Each file in `cases/` is one area. A case looks like this:

```json
{
  "name": "post-allow",
  "about": "Asks for a decision with an input.",
  "source": "https://www.openpolicyagent.org/docs/rest-api#get-a-document-with-input",
  "kind": "exact",
  "steps": [
    {
      "request": {
        "method": "POST",
        "target": "/v1/data/app/allow",
        "headers": ["Content-Type: application/json"],
        "body": {"json": {"input": {"user": "alice"}}}
      }
    }
  ]
}
```

1. Write the case without `answers`, then record it with `--only <name>`.
2. Set `source` to the page of OPA's documentation. If the documentation doesn't say it, use `seen`.
3. If the case writes data, use a path of its own below `/v1/data/store`, and remove it in the last step. If it changes what other cases read, set `alone`.
4. If a part of the answer differs from run to run, name it in `varying`. If a text is OPA's own wording, such as the message of a parser, name it in `wording`: another server then needs some text there.

The steps of a case share one connection. [`src/case.rs`](src/case.rs) describes every member, such as `at_once` for several connections and `raw` for bytes that aren't a valid request.

## What it doesn't cover

- TLS, client certificates, and authentication.
- How long an answer takes, beyond the 20 seconds that the program waits.
- Bundles, decision logs, and the status of plugins.
- Headers that aren't in the list in `src/case.rs`, such as `Date`.
