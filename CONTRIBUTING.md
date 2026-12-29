# Contributing

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## Bug reports

[Open an issue](https://github.com/samuelwd/rego-rust/issues) with the crate version, a minimal policy, data, and input, and the output from both rego-rust and OPA.

## Pull requests

For a large change, open an issue first to agree on the approach.

1. Add a test that fails without your change.
2. If the change affects a decision, include OPA's result.
3. If the behavior differs from OPA, add it to [Differences from OPA](docs/differences.md).
4. Run the checks:

   ```sh
   sh scripts/check.sh
   ```

`check.sh` doesn't compare rego-rust with OPA. If you change evaluation or a built-in function, also run [OPA's compliance tests](docs/conformance.md#run-the-cases) and the [differential tests](docs/testing.md#run-the-comparisons).

## License

By contributing, you agree that your contribution is licensed under the [Apache License 2.0](LICENSE).
