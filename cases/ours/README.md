# rego-rust test cases

61 test cases in OPA's format, for behavior that OPA's own cases don't cover. **They aren't OPA's cases**, which aren't in this repository. The conformance program counts the two separately.

The expected results come from OPA 1.22.2. Each name begins with `RR-` and says what the case tests.

## Run the cases

`cargo test` includes them. To run them alone, from the root of the repository:

```sh
cargo test -p rego-rust-bench
```

## Add a case

Add a case only for behavior that neither OPA's cases nor another test covers.

1. Take the expected result from OPA 1.22.2, not from rego-rust.
2. Start the name with `RR-`.
3. In a comment at the top of the file, link the source of the behavior, and say why the case is needed.
