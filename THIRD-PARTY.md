# Third-party notices

This page names the projects whose code some files of the evaluator follow, to give the same answers as Open Policy Agent (OPA). Each file was written in Rust for this project. The dependencies aren't listed here, because each crate carries its own license.

`scripts/third-party.sh`, which the project's check runs, reads the comment at the top of each source file. It fails when a file names one of these projects and isn't on this page, or when the page names a file that isn't there.

## Files that follow another project's code

The following table lists the files that keep the order of steps, the rules or the messages of another project's source. The paths are under `crates/rego-rust/src`:

| Follows | Files |
|---|---|
| OPA 1.22.2: `v1/topdown`, `internal/providers/aws`, `v1/ast`, `v1/types` | `builtins/crypto/aws.rs`, `builtins/crypto/jwt.rs`, `builtins/crypto/x509.rs`, `builtins/graph.rs`, `builtins/graphql.rs`, `builtins/network.rs`, `builtins/network/address.rs`, `builtins/network/cache.rs`, `builtins/network/request.rs`, `builtins/network/response.rs`, `builtins/network/send.rs`, `builtins/rego.rs`, `builtins/rego/annotations.rs`, `builtins/rego/module.rs`, `builtins/time.rs`, `eval/kept.rs`, `eval/print.rs`, `types.rs`, `types/check.rs`, `types/declared.rs`, `types/form.rs`, `types/order.rs`, `types/reads.rs`, `types/rules.rs`, `types/tree.rs`, `types/turns.rs`, `types/write.rs` |
| `gojsonschema`, as OPA 1.22.2 includes it | `builtins/jsonschema.rs`, `builtins/jsonschema/compile.rs`, `builtins/jsonschema/formats.rs`, `builtins/jsonschema/pool.rs`, `builtins/jsonschema/validate.rs` |
| `gqlparser` 2.5.58 | `builtins/graphql/build.rs`, `builtins/graphql/judge.rs`, `builtins/graphql/lexer.rs`, `builtins/graphql/parser.rs`, `builtins/graphql/shape.rs`, `builtins/graphql/values.rs` |
| `glob-intersection` 0.2.0 | `builtins/globs.rs` |
| `gobwas/glob` | `builtins/glob.rs` |
| `lestrrat-go/jwx` 3.3 | `builtins/crypto/jwk.rs` |
| `go.yaml.in/yaml/v3` | `yaml/scalar.rs`, `yaml/write.rs` |
| Go's `crypto/x509`, `encoding/asn1`, `encoding/pem` and `cryptobyte` | `builtins/crypto/cert.rs`, `builtins/crypto/chain.rs`, `builtins/crypto/constraints.rs`, `builtins/crypto/der.rs`, `builtins/crypto/extensions.rs`, `builtins/crypto/keys.rs`, `builtins/crypto/pem.rs`, `builtins/crypto/policies.rs` |
| Go's `encoding/json` | `builtins/crypto/cert_json.rs`, `json.rs` |
| Go's `net/url` | `builtins/gourl.rs`, `builtins/uri.rs` |
| Go's `net/mail` | `builtins/jsonschema/mail.rs` |
| Go's `fmt`, `strconv` and `math/big` | `builtins/sprintf.rs`, `builtins/jsonschema/decimal.rs`, `number/float.rs` |
| Go's `regexp`, `regexp/syntax` and `unicode` | `builtins/regexes.rs`, `builtins/regexes/syntax.rs`, `builtins/regexes/unicode.rs`, `builtins/regexes/names.rs`, written from Go's tables by `examples/names/main.rs` |
| Go's `text/template` | `builtins/template.rs`, `builtins/template/exec.rs`, `builtins/template/functions.rs`, `builtins/template/lex.rs`, `builtins/template/parse.rs` |
| Go's `time` | `builtins/time/layout.rs`, and durations and dates in `builtins/time.rs` |

`builtins/time.rs` also follows `icza/gox`, whose `timex.Diff` OPA includes. The JSON Schema meta-schemas `builtins/jsonschema/draft4.json`, `builtins/jsonschema/draft6.json` and `builtins/jsonschema/draft7.json` are copies.

## Files that follow OPA's design

The following files name OPA for the behavior that they give, or for a design that they share with it, and have code of their own: `builtins.rs`, `builtins/crypto.rs`, `builtins/raw.rs`, `error.rs`, `index.rs`, `lib.rs`, `lower.rs`, `lower/early.rs`, `lower/exact.rs`, `lower/expand.rs`, `lower/guards.rs`, `lower/inline.rs`, `number.rs`, `parser.rs`, `program/given.rs`, `program/recursion.rs`, `runes.rs`, `value.rs` and `value/change.rs`.

## Copyright and licenses

The following table gives each project's copyright and license. The folder [licenses](licenses) has the full texts. The projects under Apache-2.0 use the text of this project's own [LICENSE](LICENSE):

| Project | Copyright | License | Text |
|---|---|---|---|
| OPA | The OPA Authors | Apache-2.0 | [LICENSE](LICENSE) |
| `gojsonschema` | xeipuuv and The OPA Authors | Apache-2.0 | [LICENSE](LICENSE) |
| `glob-intersection` | Yashtewari | Apache-2.0 | [LICENSE](LICENSE) |
| `icza/gox` | 2021 icza | Apache-2.0 | [LICENSE](LICENSE) |
| `gqlparser` | 2018 Adam Scarr | MIT | [gqlparser.txt](licenses/gqlparser.txt) |
| `gobwas/glob` | 2016 Sergey Kamardin | MIT | [gobwas-glob.txt](licenses/gobwas-glob.txt) |
| `lestrrat-go/jwx` | 2015 lestrrat | MIT | [jwx.txt](licenses/jwx.txt) |
| `go.yaml.in/yaml/v3` | 2006-2011 Kirill Simonov and 2011-2016 Canonical Ltd. | MIT and Apache-2.0 | [go-yaml.txt](licenses/go-yaml.txt), [go-yaml-NOTICE.txt](licenses/go-yaml-NOTICE.txt) |
| Go | 2009 The Go Authors | BSD-3-Clause | [go.txt](licenses/go.txt) |
| JSON Schema meta-schemas | 2022 JSON Schema Specification Authors | BSD-3-Clause or AFL-3.0 | [json-schema.txt](licenses/json-schema.txt) |
| Unicode data, in the tables that come from Go | 1991-2026 Unicode, Inc. | Unicode-3.0 | [unicode.txt](licenses/unicode.txt) |
