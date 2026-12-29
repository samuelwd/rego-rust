# OpenID conformance suite

`conformance/openid/run.sh` runs the AuthZEN test plans of the [OpenID Foundation's conformance suite](https://gitlab.com/openid/conformance-suite) against `PdpService`, with the policy and the users of the [certification scenario](https://openid.github.io/authzen/authorization-api-1_0-certification-scenario.html). authzen-rust isn't certified by the OpenID Foundation.

## Result

Suite release-v5.3.6 (`20a8e959`), authzen-rust `99017b4`, December 25, 2026:

| Plan | Runs | Tests | Passed | Warnings | Failed | Skipped |
|---|---|---|---|---|---|---|
| `evaluation` | 18 | 698 | 616 | 82 | 0 | 0 |
| `evaluations` | 16 | 620 | 616 | 4 | 0 | 0 |
| `evaluations-comprehensive` | 18 | 788 | 696 | 92 | 0 | 0 |
| `subject-search` | 18 | 653 | 576 | 77 | 0 | 0 |
| `resource-search` | 18 | 653 | 576 | 77 | 0 | 0 |
| `action-search` | 18 | 617 | 544 | 73 | 0 | 0 |
| `discovery` | 4 | 4 | 4 | 0 | 0 | 0 |
| All | 110 | 4,033 | 3,628 | 405 | 0 | 0 |

`evaluations-comprehensive` has the tests of `evaluations` and more. It isn't one of the certification plans.

Each plan except `discovery` runs with its variants `pdp_server_metadata` (`static`, `discovery`) and `authzen_support` (`core`, `properties`) against the first four configurations. The last one runs with `discovery` only, and without the plan `evaluations`:

| Configuration | `pdp_auth_type` | Metadata |
|---|---|---|
| No authentication | `none` | With `signed_metadata` |
| Bearer token, identifier with a path (`/tenant-1`) | `api_key` | With `signed_metadata` |
| HTTP Basic | `client_secret_basic` | Yes |
| Client certificate | `mtls` | Yes |
| Key in `X-API-Key` | `api_key` | None, so the suite uses the default paths |

## Warnings

| Condition | Times | Cause |
|---|---|---|
| `WarnPDPAcceptsUnauthenticatedRequests` | 24 | The first configuration has no authentication ([section 11.2](https://openid.net/specs/authorization-api-1_0.html#section-11.2)). |
| `WarnPDPPublishesNoMetadata` | 381 | The last configuration has no metadata. The suite warns in each test. |

## What the suite detects

`certification-pdp --fault <name>` answers wrongly on purpose. `accept-any-key` is a `certification-pdp` without `--api-key`. Failed or unfinished tests with `authzen_support` `properties` and no metadata:

| Fault | `evaluation` | `evaluations` | `evaluations-comprehensive` | The three search plans |
|---|---|---|---|---|
| Permits every evaluation (`permit-all`) | 3 of 40 | 15 of 40 | 18 of 45 | 0 of 106 |
| Denies every evaluation (`deny-all`) | 16 of 40 | 18 of 40 | 21 of 45 | 0 of 106 |
| Decides for `alice`, whoever the subject is (`ignore-subject`) | 1 of 40 | 11 of 40 | 14 of 45 | 0 of 106 |
| Ignores `properties` in the request (`ignore-properties`) | 1 of 40 | 0 of 40 | 0 of 45 | 0 of 106 |
| Ignores the default values of a batch (`ignore-defaults`) | 0 of 40 | 18 of 40 | 22 of 45 | 0 of 106 |
| Ignores `evaluations_semantic` (`ignore-semantic`) | 0 of 40 | 0 of 40 | 3 of 45 | 0 of 106 |
| Returns the decisions of a batch in reverse order (`reverse-batch`) | 0 of 40 | 15 of 40 | 17 of 45 | 0 of 106 |
| Returns denied entities in search results (`search-all`) | 0 of 40 | 0 of 40 | 0 of 45 | 31 of 106 |
| Ignores `page.limit` (`ignore-limit`) | 0 of 40 | 0 of 40 | 0 of 45 | 0 of 106 |
| Returns 200 with a denial in place of a 400 (`deny-invalid`) | 17 of 40 | 16 of 40 | 17 of 45 | 49 of 106 |
| Returns no `X-Request-ID` (`drop-request-id`) | 20 of 40 | 19 of 40 | 20 of 45 | 52 of 106 |
| Returns `"decision": "true"` (`decision-as-string`) | 19 of 40 | 20 of 40 | 24 of 45 | 3 of 106 |
| Accepts requests without a valid API key (`accept-any-key`) | 2 of 41 | 2 of 41 | 2 of 46 | 6 of 109 |

12 of the 13 faults make at least one test fail. By plan:

- **Decisions:** With `authzen_support` `core`, 1 of the 36 tests of `evaluation` fails for a PDP that permits everything.
- **`properties`:** 1 test of `evaluation` fails for a PDP that ignores them, and none in a batch.
- **`evaluations_semantic`:** Only `evaluations-comprehensive` tests `deny_on_first_deny` and `permit_on_first_permit`.
- **`page.limit`:** The suite skips 2 tests of each search plan if a PDP returns all results at once, because paging is optional ([section 8.2](https://openid.net/specs/authorization-api-1_0.html#section-8.2)). [Tests of the library](testing.md#injected-faults) cover the limit.

## Run it

Needs Docker with Compose, OpenSSL, Cargo, and 3 GB of memory:

```sh
sh conformance/openid/run.sh
```

It takes about 5 minutes, and exits with 1 if a test fails or doesn't finish. `sh conformance/openid/run.sh faults` runs the suite against the faults above, writes to `target/openid-suite-faults/results`, and exits with 1 if a fault other than `ignore-limit` made no test fail. `target/openid-suite/results/summary.md` has the counts, and `results.json` the HTTP messages of every test with a finding.

The suite runs in containers without internet access, from the images that its own pipeline publishes. `compose.yaml` pins their digests. `PDP=<file>` uses a `certification-pdp` that you built for Linux, instead of building it.

## Interop scenarios

`conformance/interop/run.sh` sends the requests of the working group's [interop scenarios](https://github.com/openid/authzen/tree/a73f46c17b648cb3b72a8a1e1eb37f3a72a892b2/interop) and compares the responses:

| Scenario | API | Requests | Same as expected |
|---|---|---|---|
| Todo, draft 00 | Access Evaluation | 40 | 40 |
| Todo, draft 01 | Access Evaluation | 40 | 40 |
| Todo, draft 02 | Access Evaluation | 40 | 40 |
| Todo, draft 02 | Access Evaluations | 3 | 3 |
| API gateway | Access Evaluation | 25 | 25 |
| Search | Subject Search | 60 | 60 |
| Search | Resource Search | 18 | 18 |
| Search | Action Search | 120 | 120 |
| Identity provider | Resource Search | 6 | 6 |

It needs curl, Python 3, and Cargo. It downloads the files, because some have no license. In draft 00, the owner of a todo is in an `ownerID` member outside `properties`, which `Resource` ignores: the policy looks the owner up by the todo's `id`.
