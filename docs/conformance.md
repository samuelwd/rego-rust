# Conformance

rego-rust passes all 2,400 Rego v1 test cases of [Open Policy Agent](https://www.openpolicyagent.org/) (OPA) 1.22.2.

The cases don't cover all of Rego. [Differences from OPA](differences.md) lists the known differences, and [Testing](testing.md) describes the other tests.

## Comparison rules

No case is skipped. Results are compared by these rules:

- **Order:** results are compared as a set, because OPA doesn't guarantee their order. If a case sets `sort_bindings`, lists inside the results are sorted first.
- **Errors:** if a case expects an error, any error passes. The message and code can differ.
- **Result and error:** if a case expects both, only the error is checked, because OPA returns it in strict mode.

The test program differs from the library in these ways:

- **Data at the path of a rule:** `baseandvirtualdocs/base/virtual: conflicts` has data at the path of a rule and expects the data to take precedence. OPA's test runner allows this, and so does this one. `Engine::eval` always returns [`data_conflict`](reference.md#data-at-the-place-of-a-rule).
- **`test.sleep`:** exists only in OPA's test runner. It is replaced with a function that takes about as long.
- **`opa.runtime`:** returns an empty object.
- **Network:** enabled for the local machine. No case connects to another machine.

## Run the cases

1. Clone [OPA](https://github.com/open-policy-agent/opa) at the tag `v1.22.2`:

   ```sh
   git clone --depth 1 --branch v1.22.2 https://github.com/open-policy-agent/opa.git <opa>
   ```

2. From the root of the rego-rust repository:

   ```sh
   REGO_CASES=<opa>/v1/test/cases/testdata/v1 \
     cargo run --release -p rego-rust-bench --bin conformance
   ```

The program fails if a case doesn't pass.

To print the cases whose name contains a text, add `-- --show <text>`.
