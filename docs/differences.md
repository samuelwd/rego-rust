# Differences from OPA

Known differences between rego-rust and Open Policy Agent (OPA) 1.22.2. The list isn't complete, so test your own policies in both. [HTTP server](server.md#differences-from-opas-server) has those of the server.

- [Before you move a policy to rego-rust](#before-you-move-a-policy-to-rego-rust)
- [Policies that only OPA refuses](#policies-that-only-opa-refuses)
- [Policies that only rego-rust refuses](#policies-that-only-rego-rust-refuses)
- [Language](#language)
- [Changing data](#changing-data)
- [Built-in functions](#built-in-functions)
- [Strings that aren't UTF-8](#strings-that-arent-utf-8)

## Before you move a policy to rego-rust

1. Load the policy with `Engine::load`. The error names any [feature that rego-rust doesn't support](reference.md#unsupported-language-features).
2. Evaluate the policy with `opa eval` and with rego-rust, on your own data and input, and compare the results. Include requests that must be denied.

If rego-rust can't compute OPA's result, the evaluation ends with an [error](reference.md#evaluation-errors), usually `eval_internal_error`. The expression isn't `false` or undefined, because `not` would turn either into `true`. Deny the request for every error.

## Policies that only OPA refuses

`Engine::load` [checks types](reference.md#type-checking) as OPA does. It still loads these policies, which OPA rejects:

- A value of an object with several computed keys, used as a type that only some of the values have: `lower(x.foo)`, with `x := {input.a: "x", input.b: 1}`. OPA uses the type of one of them.
- `u.b.c["x"]`, with rules `u.b[k]`, `u[k][k].a`, and `u[k].c[input.k]`, and similar uses of a rule with several keys in its name. The two engines infer different types for it.
- A template string with an expression such as `$"{[x]}"`, where `x` comes from `some x in [input.xs[_]]`
- `some input.xs[y] in input.ys` in the body of `every y in input.zs`
- A call of a function in the policy before `in`, such as `some f(input.a) in xs` or `some {"id": f(1)} in xs`
- Rules under `# METADATA` with `schemas`. The annotation is ignored, so `input` and `data` keep the type `any`.
- `every` with a body under `with f as h`, where `f` is a function in the policy
- A computed key in a `:=` pattern, such as `{input.f: v} := input.o`
- `data.example[input.name]`, where `input.name` could select a function that depends on the same rule. rego-rust never returns a function there.
- `y := y` or `y := [y]` in the body of an `every`, if a reference gave the outer `y` its value: `input.xs[y]; every x in input.zs { x == 1; y := y }`
- With a list of [allowed functions](reference.md#allowed-functions) without `eq`, a policy that has no `=` of its own, such as `p := input.xs[input.i]`. OPA adds one when it compiles the policy.
- Some rules that OPA rejects because of the order of their statements

## Policies that only rego-rust refuses

`Engine::load` returns an error with the location. Most of these can be rewritten.

| Unsupported | Example |
|---|---|
| A second rule body in braces, or a body in braces after a term | `p if input.a { true }` |
| A function with neither a value nor a body | `f(x)` on its own line |
| A call of a function without parameters | `f()`, with `f() := input.x` |
| A default rule without a value | `default allow` |
| A comma before the first item of a list | `[, 1]` |
| Calling a function through brackets, or calling `eq` or `assign` by name | `(count)(input.xs)`, `eq(1, 1)` |
| A variable named `contains` | |
| Importing `input` or `data` under its own name | `import input.input`, `import data.data` |
| `input` in a pattern that declares other variables | `[input, x] := [1, 2]` |
| A variable that never gets a value, in a statement with a comprehension that reads another variable of the same body (`x`): as an argument, in a `with` value, or beside another such variable, or if the rule's head reads it although nothing makes it equal to a value | `y in [1 \| x]`, `z == [y, [1 \| x]]`, or `[y, [1 \| x]]` with `p := y` |
| `input` or `data` in a key of a reference before `in`, if what follows `in` is under the same root (`data`, which includes rules, or `input`) as the reference. Leave out `some`. | `some data.b[input.id] in xs`, `some input.b[data.id] in input.xs` |
| A variable that selects a rule in the same package, followed by a key | `data.example[n].a` |
| A package without rules, below a rule of another package | `package example.u.z`, where `example` has a rule `u` |
| A variable that only its own statement could bind | `every x in input.b[x] { x == 1 }`, `z = {z: 1}` |
| `some i`, where only a comprehension uses `i`, and only as a key | |
| `with` that changes an item of an array | |
| `with` that replaces a comparison function: `equal`, `neq`, `lt`, `lte`, `gt`, or `gte` | `input.a > 2 with gt as g` |
| A reference to a function without a call | |
| `with` that replaces a function with one that takes a different number of arguments. OPA doesn't reject it in the body of `every`, or if the replacement depends on the function. | `every x in xs { r with startswith as f }`, with `f(x) := x` |
| A use of a rule for which OPA infers a wider type because of another rule | `abs(r)`, with `r[x][x] := [] if x := "c"`, `q := r if input.a`, and `q := v if some v in {r, r.a}` |
| A query with a variable in a `with` value of an inner body, if a later `some` declares it | `[1 \| input.a with input as x.b]; some x in [input.c]` |
| A variable in an inner body of an `every`, if a later `some` in the `every` declares it | `every x in xs { count([y \| x]) > 0; some y in ys }` |
| A type error in the `with` of `not true`, as the only statement of a comprehension | `[input.xs[_] \| not true with input as config.admn]`, with `config := {"admin": "alice"}` |
| Rules of one name that read each other through different keys | `q.b.c := 1 if q.a`, with `q[x] := 1 if some x in input.xs` |

A policy can also fail with `policy_too_large` if its rules refer to very many other rules by keys that are only known at evaluation.

## Language

### Conflicting values

The evaluation ends with `eval_conflict_error` in these cases:

- Two rules set the same key to different values, or one sets it to an object and the other to a non-object.
- An object literal has two values for one key, such as `{"admin": false, input.k: true}` when `input.k` is `"admin"`.
- Two keys of an object pattern are equal at evaluation, and the object has as many members as the pattern.

A conflict on a key that the query doesn't ask for can also cause the error in [strict mode](reference.md#strict-mode), or when a complete rule with a fixed key conflicts with itself.

### Data at the path of a rule

Every evaluation ends with [`data_conflict`](reference.md#data-at-the-place-of-a-rule). OPA rejects the policy or the data when it loads them.

A rule path that ends with a number doesn't conflict: `a[1] := 1` loads with any data at `a`. If that data isn't an object, `data.example.a` is the data, and `data.example.a[1]` is the rule's value.

### Numbers as keys

- In a rule such as `q[i] := v if some i, v in data.list`, the keys are numbers: `q["1"]` is undefined, and `q[1e0]` is `q[1]`. In OPA, `q["1"]` is `q[1]`, and `q[1e0]` is undefined.
- `walk` with a number in a path into a set returns the number as the set has it. `[x | walk({1.0}, [[1], x])]` is `[1.0]`, but `[1]` in OPA.

### Function calls as statements

If `with` replaces a function with a rule, a call on its own line succeeds only if the value of the rule is defined and isn't `false`. With `r := false`, `[1 | f(1) with f as r]` is `[]`, but `[1]` in OPA.

If `with` replaces a function with a rule that calls the function itself, the evaluation ends with `eval_internal_error` or `depth_exceeded`. For example, `is_string("a") with is_string as r`, with `r if is_string("a")`. OPA can return a result.

### Repeated function calls

- `1` and `1.0` are different arguments. With `f(x) := x`, `[f(1), f(1.0)]` is `[1, 1.0]`, but OPA reuses the first result: `[1, 1]`.
- A rule that both a replacement function and the policy read can have a different value in each, if the rule depends on a [nondeterministic function](reference.md#nondeterministic-functions) or on a function that the same statement replaces using `with`. OPA uses the first value for both.
- A nondeterministic call in a statement with `with` has one result for all parts of the statement, except for direct calls of built-in functions. If `f` calls such a function, `[f(1) == f(1)] with input as {}` is `[true]`. In OPA, it can also be `[false]`.

### Errors and order

- An evaluation error in a statement ends the evaluation, even if a later statement in the same rule would be false, or if a reference in the same statement or in the rule's head is undefined. OPA's index can skip such a rule. With `p if { to_number(input.a) > 0; input.id == 1 }` in strict mode, `{"a": "x", "id": 7}` ends the evaluation with `eval_builtin_error`, but `p` is undefined in OPA.
- For `roles.admin` or `roles["admin"]`, OPA evaluates only the definitions of a partial set or object that match the key. rego-rust can evaluate all of them, and then ends with the error of any of them.
- A loop over a set with computed members, such as `some x in {input.a, input.b}`, can take them in another order. If one member ends the loop and another one causes an error, the evaluation can end with that error in only one of the two engines. An array that the loop creates can also have another order. With `p := [x | some x in {input.a, 2, 0}]` and `{"a": 1}`, `p` is `[0, 1, 2]`, but `[0, 2, 1]` in OPA.
- Comprehensions are always evaluated, so an evaluation error in one ends the evaluation.
- In strict mode, OPA can end the evaluation with the error of a call in a comprehension that comes after a false comparison with a variable from outside. With `r := [1 | data.rows[_] == x; count(x) > 0] if x := input.user`, rows that are numbers, and a user that is an object, `r` is `[]`, but OPA ends with `eval_type_error`.
- If more than one built-in function call fails in strict mode, the error code can be that of a different call than in OPA.
- The column of an error's [location](reference.md#location-of-an-error) counts bytes. OPA counts characters.
- An error in a call inside a template string has a location. OPA reports none.
- With [`Host::with_print`](reference.md#print), some policies print more messages than in OPA. If OPA's index skips a rule, the rules that it refers to print nothing, but rego-rust can evaluate them. A function that is called twice with the same arguments prints twice, but OPA evaluates it once. rego-rust also evaluates it once if it can reach a [call that can give another result each time](reference.md#nondeterministic-functions). For `roles.admin`, rego-rust can also print the messages of definitions with another key.
- In strict mode, a `print` argument in which a built-in function fails is `<undefined>` as a whole. OPA can print the rest of the argument.
- A rule that ends with `eval_conflict_error` can print its messages once where OPA prints them twice.
- In strict mode, if a built-in function in an argument of `print` fails, the evaluation ends after that message. OPA evaluates and prints what follows, and ends with the error later.
- A `print` call in a loop over a set with computed members can print them in another order.
- `print(v)` in a comprehension can load where OPA reports `var v is undeclared`, if the comprehension is in a rule's head, or is nested in the head of another comprehension or in the domain of `every x in …`. An example is `p := [1 | print(v)] if v := 1`.
- In a `print` message, a byte that isn't valid UTF-8 is U+FFFD. OPA prints the byte.

## Changing data

[`set_path` and `apply_patch`](reference.md#change-data) return an error for these requests, which OPA's Data API accepts:

| Request | Example |
|---|---|
| `PUT` on an array item. Use `add` or `replace` in a patch. | `PUT /v1/data/list/0` |
| An operation without a `value` | `{"op": "add", "path": "/a"}` |
| A `path` with `%`. OPA decodes percent-encoded characters. Use `set_path` or `remove_path` for a key with `%`. | `/a%2Fb` |
| A `path` that starts or ends with an empty key, or that doesn't start with `/`. OPA ignores slashes at both ends. | `/a/`, `//a`, `a/b` |
| A `path` with `~` that isn't part of `~0` or `~1` | `/a~b` |

A patch also has [limits](reference.md#fixed-limits) on its operations and on the members that it moves.

A conflict between the changed data and a rule is reported by [the next evaluation](#data-at-the-path-of-a-rule), and not by the change.

## Built-in functions

### Limits

The functions for strings, JSON, YAML, units, templates, schemas, tokens, and Rego modules have fixed limits on nesting, size, and number of digits. Past a limit, the evaluation ends with `depth_exceeded` or `size_exceeded`.

### Arrays and sets

- `object.subset` with an array and a set returns `true` only if every member of the set is in the array, however often the array has an item. `object.subset(["a", "a"], {"a", "b"})` is `false`. OPA 1.22.2 returns `true`.

### Numbers

- Numbers with an extreme exponent are rejected in policies, data, and input. A function that parses one ends the evaluation with `size_exceeded` or `depth_exceeded`. `json.match_schema` and `json.verify_schema` parse any number, but can't compare one with an exponent above 1,000,000.
- `to_number("1_000")` returns `1000`, and `to_number("0x1p4")` returns `16`. OPA returns equal numbers in their original notation.
- `to_number` ends with `size_exceeded` for a hexadecimal string of more than 16,384 digits, or a power of two past 16,384.
- `sprintf("%p")` with an integer that doesn't fit in 64 bits ends with `eval_internal_error`.

### Regular expressions

| Pattern | Error |
|---|---|
| Compiles to more than 10 MiB, such as `\pL{1000}` | `size_exceeded` |
| Could exceed the size or nesting limits of Go's `regexp` package | `size_exceeded` |
| Has many groups and is used where their text is needed: in `regex.find_all_string_submatch_n`, or in `regex.replace` with a `$` in the replacement. The number of groups × the compiled size must be less than the [`size` limit](reference.md#evaluation-limits). At 64 MiB, `([^,]*),` can repeat 240 times, and `(\w+),` 500 times. | `size_exceeded` |
| Combines `\p{LC}` and `(?i)` | `eval_internal_error` |

### JSON

- `json.patch` can't move a value into itself. For an array item, the evaluation ends with `eval_internal_error`. For an object member, the call is undefined.
- `json.match_schema` and `json.verify_schema` end with `size_exceeded` for a string with a malformed number, such as `"1e1.5"`.
- `json.match_schema` returns its errors in a fixed order. OPA's order is random.
- A remote `$ref` in a schema is never fetched.

### YAML

- Anchors can have any characters, such as `&é`. OPA accepts only ASCII letters, digits, `_`, and `-`.
- A document can start with a `...` line.
- A key can be longer than 1,024 characters. U+0085, U+2028, and U+2029 don't end a line.
- The last digit of a 17-digit number can differ. Both forms parse to the same 64-bit float. A fractional number as a key is rounded to 32 bits, and can round the other way.
- `!!timestamp` ends the evaluation with `eval_internal_error`.

### Time

- The time zone `"Local"` is UTC. OPA uses the time zone of its machine. Use a named zone, such as `"America/New_York"`.
- `time.format` writes a period before the fractional seconds, even if the layout has a comma, as in `15:04:05,000`.

### Networks

`net.cidr_merge` with several networks ends with `eval_internal_error` if one is an IPv4 network in IPv6 notation.

### GraphQL

- The evaluation ends with `eval_internal_error` if a schema extends a built-in type that begins with `__`, or if the root type of a query is an enum, a scalar, or an input type.
- The evaluation ends with `depth_exceeded` for documents nested more than 200 levels deep, or for more than about 100 fragments that use one another.

### Templates and modules

- `strings.render_template` ends with `eval_internal_error` for a complex number, or for a template that splits a UTF-8 character.
- `rego.parse_module` accepts some modules that OPA rejects, such as two rules on one line separated by `;`. For a module that only OPA can parse, it ends with `eval_internal_error`. The syntax trees differ for an `else` with variables in its head, and for a minus sign before a bracket.

### `http.send` and `net.lookup_ip_addr`

Both functions are off until you [configure the network](reference.md#network-configuration).

| Subject | rego-rust |
|---|---|
| Protocol | HTTP/1.1 only, without compression. Each request opens a new connection. |
| Unsupported options | Options that read a file or an environment variable, `unix://` URLs, and hosts with an IPv6 zone or non-ASCII characters end the evaluation with `eval_internal_error`. |
| `Host` header and `tls_server_name` | Must be in `Network::hosts`, unless you set `allow_other_names`. |
| Redirects | Credentials are dropped on a redirect to another scheme, host, or port, including a subdomain. `Referer` is never sent. |
| Caching | A cached response is used until it expires. There is no revalidation: the full request is sent again. |
| Response encoding | A body or header that isn't UTF-8 ends the evaluation with `eval_internal_error`. |
| `status` | Has the standard reason phrase for the code, not the server's. |
| Error messages | Don't include the location in the policy, and some of the wording differs. |

### Custom functions

Compared with `rego.Function` in OPA's Go API:

| Subject | rego-rust |
|---|---|
| Repeated calls | The result is reused within an evaluation, unless you set `with_nondeterministic`. In OPA, `Memoize` turns this on. |
| Argument of another type than declared | Both reject the policy if the type is known when it loads. Otherwise the call is undefined, or an error in strict mode. OPA calls the function. |
| Result of another type than declared | Ends the evaluation with `eval_internal_error`. OPA doesn't check it. |
| Name of a built-in function | Fails to load with `invalid_function`. |
| Data of the evaluation | The function gets only its arguments, not a `BuiltinContext`. |

### Tokens, certificates, and keys

These end the evaluation with `eval_internal_error` if the result depends on them:

| Key or header | Operation |
|---|---|
| P-224 key | Verifying, and parsing the private key |
| RSA key of more than 8,192 bits | Verifying and signing |
| RSA key of 1,024 to 2,047 bits | Signing, and verifying RS384 and PS signatures |
| EC key whose curve doesn't match the algorithm, except P-521 | Signing |
| EC key in a JSON Web Key (JWK) whose `d` doesn't match `x` and `y` | Signing |
| Ed25519 key | Signing with an HS algorithm |
| Ed25519 public key in a non-canonical encoding | Verifying |
| JWK with both `kty` and `Kty` | All |
| Key or header with an unpaired surrogate, such as `\ud800` | All |
| Header with a malformed number or escape | `io.jwt.encode_sign_raw` |

With a [FIPS feature](fips.md#what-fips-mode-refuses), so do HMAC keys of less than 14 bytes, all RSA keys of less than 2,048 bits or with an odd number of bits, and X25519 private keys. A policy that calls `crypto.md5` or `crypto.hmac.md5` fails to load.

Other differences:

- A PS signature is valid only if its salt is as long as the hash.
- A key or token text of more than 1 MiB, an integer of more than 16,384 bits, or a JWK member of more than 16,384 characters ends the evaluation with `size_exceeded`. JSON in a token or key that is nested more than 1,000 levels deep ends it with `depth_exceeded`. See the [limits for tokens, certificates, and keys](reference.md#tokens-certificates-and-keys).
- An RSA-PSS certificate is rejected if its signature parameters end with an element whose ASN.1 tag is above 30.
- A certificate chain with about 10,000 different name constraints, and as many names in one certificate, can reach the step limit.

## Strings that aren't UTF-8

A Rego string can hold arbitrary bytes, such as a digest from `base64.decode`.

### Functions that read these strings

| Reads | Functions |
|---|---|
| Bytes | Comparisons, sorting, `concat`, `contains`, `startswith`, `endswith`, `split`, `replace`, `trim_prefix`, `trim_suffix`, and the encoding, digest, and HMAC functions |
| Characters, with U+FFFD for each invalid byte | `count`, `upper`, `lower`, `indexof`, `substring`, `regex.match`, `glob.match`, `json.marshal`, `json.unmarshal` |

> **Warning:** The functions that read characters can't tell two such strings apart. For example, `lower(x) == lower(y)` is true for the bytes `ff` and `fe`. To compare digests or keys, use `==` or `crypto.hmac.equal`, or encode them with `hex.encode` first.

### Functions that don't read these strings

These functions end the evaluation with `eval_internal_error` if any argument contains such a string:

- `graphql.*`, `json.match_schema`, `json.verify_schema`, and `rego.parse_module`
- `io.jwt.*`, `crypto.parse_private_keys`, `crypto.x509.*`, and `providers.aws.sign_req`
- `http.send`
- `uri.parse`, `uri.is_valid`, `net.cidr_contains_matches`, `net.cidr_merge`, and `net.lookup_ip_addr`
- `regex.globs_match`, and the `time.*` functions except `time.parse_ns`, `time.parse_rfc3339_ns`, and `time.parse_duration_ns`

These functions end it only in some cases:

| Function | Case |
|---|---|
| `regex.template_match`, `strings.render_template` | The pattern or template is such a string. |
| `glob.match` | A delimiter is such a string, or the pattern contains U+FFFD. |
| `time.parse_ns`, `json.marshal_with_options` | The layout or an option is such a string. |
| `yaml.unmarshal`, `yaml.is_valid` | The text contains `---` or `...`, or starts like UTF-16. |
| `yaml.marshal` | Two keys of an object are equal after each invalid byte becomes U+FFFD. |
