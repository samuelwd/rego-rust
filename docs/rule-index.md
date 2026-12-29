# Rule index

rego-rust indexes the definitions of a rule by the constants that they compare with `input`, and evaluates only the definitions that can match. OPA has a similar [rule index](https://www.openpolicyagent.org/docs/policy-performance#use-indexed-statements).

A rule or function is indexed when it has four or more definitions, and at least four of them compare the same path in `input`, or the same function argument, with a constant:

```rego
allow if {
	input.action == "invoices:read"
	"accounting" in input.user.teams
}

allow if {
	input.action == "invoices:delete"
	"admin" in input.user.roles
}

# ...
```

Put the comparisons with constants first in the body. A definition is always evaluated if [a statement before the comparison can end the evaluation with an error](#errors).

## Indexed expressions

`x` is a path into `input` with constant keys, such as `input.resource.kind`, a function argument, or a variable that holds one of these.

| Expression | Example |
|---|---|
| Equality | `x == "read"`, `x = "read"`, or a constant in a function's head |
| Membership in constants | `x in {"read", "list"}`, up to 100 constants |
| Membership in the input | `"admin" in x`, `x[_] == "admin"`, or `some role in x; role.name == "admin"` |
| Prefix | `startswith(x, "/users/")` |
| Suffix | `endswith(x, ".pdf")` |
| Substring | `contains(x, ":admin:")` |
| Glob | `glob.match("user:*", [":"], x)`, if `*` is the only special character |
| Pattern matching | `["users", id] = x` or `{"kind": "file", "id": id} = x` |

If the definitions compare different paths, the index uses the most selective ones, up to eight.

A definition with `else` is indexed only if its body and every `else` compare the same path with a constant.

## Expressions that aren't indexed

- `not`, `!=`, `<`, `<=`, `>`, `>=`, and `every`
- Comparisons with `data` or with another path in `input`, such as `input.user.id == input.document.owner`
- Regular expressions, and functions of the value, such as `lower(x) == "read"`. Normalize the value before you pass it as input, and compare it directly.
- Statements with `with`
- Glob patterns with `?`, `[`, `]`, `{`, `}`, or `\`, or of more than 256 bytes
- Comparisons after a `print` call in the same body, if [`Host::with_print`](reference.md#print) is set
- `contains` with a string of more than 4,096 bytes, or beyond 1 MiB of such strings in one policy

## Errors

Indexing doesn't suppress evaluation errors. A definition is evaluated even if its comparison can't match in these cases:

- An earlier statement can end the evaluation with an error, such as `eval_conflict_error`.
- In [strict mode](reference.md#strict-mode), an earlier built-in function can fail, or `startswith`, `endswith`, `contains`, or `glob.match` gets a value that isn't a string.
- One of these four functions gets a string that isn't valid UTF-8.

While `with` replaces a function, no rule uses its index.

## Steps

Skipped definitions don't count toward the [`steps` limit](reference.md#evaluation-limits). An index lookup counts one step for each path that it reads, one for each member if the value is a list, and more for a long string. A policy can therefore reach `budget_exceeded` later than it would without the index, or not at all.

[Speed improvements](speed-improvements.md#rule-index) has the measured gain, and the cost in load time and memory.
