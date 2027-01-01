# Speed improvements

How rego-rust makes evaluation faster, and where each optimization doesn't help. [Benchmarks](speed.md) has the times. Tests compare the results with [the index and lookups disabled](testing.md#index-and-lookups-disabled), and [with OPA](testing.md#differential-testing-against-opa).

- [Rule index](#rule-index)
- [Lookups in long lists](#lookups-in-long-lists)
- [String fingerprints](#string-fingerprints)
- [Fewer allocations](#fewer-allocations)
- [Direct JSON parsing](#direct-json-parsing)
- [Early exit](#early-exit)
- [Number range checks](#number-range-checks)

## Rule index

The [rule index](rule-index.md) finds the rules that can match an input, so the others aren't evaluated. It covers up to eight paths in `input`, and has one structure per kind of comparison:

- `==` and `in`: a hash map from the constant to its rules.
- `startswith`, `endswith`, and globs: a sorted array of the prefixes, or of the reversed suffixes, with a binary search. Each entry links to the longest other entry that is a prefix of it.
- `contains`: an Aho-Corasick automaton, which finds the substrings of all rules in one pass over the input string.

A rule is skipped only if its body is certain to fail, and if no statement before the deciding comparison can end the evaluation with an error. The remaining rules run in source order.

There is no gain for rules with fewer than four definitions, for [expressions that aren't indexed](rule-index.md#expressions-that-arent-indexed), or when most definitions match the input.

## Lookups in long lists

Loops with `==` conditions, and `x in list`, use a [hash table](lookups.md) of the compared values, built after repeated scans of the same list. Every member that the table returns is still checked against all conditions, so a hash collision can't change a result.

A table for 10,000 members takes 103 KB, which the `size` limit doesn't count. Each table hashes with its own random key, which prevents hash flooding but is slower than an unkeyed hash.

There is no gain for lists with fewer than 32 members, lists in an input that is new for each evaluation, or conditions such as `<` and `startswith`.

## String fingerprints

Each string stores a 32-bit fingerprint of its length and its first and last eight bytes. Strings with different fingerprints are unequal and aren't read. Strings with equal fingerprints are compared in full. This makes searches in lists of strings with a common prefix faster.

The cost is four bytes per string and a few operations when a string is created. Strings with the same length and the same first and last eight bytes gain nothing.

## Fewer allocations

These mostly help small evaluations:

- Calls with one or two arguments don't allocate a `Vec`.
- The values of the first 16 rules are stored in a `Vec` and searched linearly. A hash map replaces it from the 17th rule on.
- State for `with` is allocated when a policy first uses `with`.
- `x in list` doesn't clone operands that are already evaluated.

## Direct JSON parsing

A `serde` visitor builds `rego_rust::Value` directly from JSON, without a `serde_json::Value` in between. Inputs built from Rust values gain nothing.

## Early exit

If all definitions of a rule have the same constant value, as in several `allow if { ... }`, evaluation stops at the first definition that succeeds. Within a body, it stops at the first set of bindings that meets every condition.

OPA has the same [early exit](https://www.openpolicyagent.org/docs/policy-performance#early-exit-in-rule-evaluation). Where OPA continues, for example because `p[k]` could define another value for `p.a`, rego-rust stops only if nothing in the remaining definitions can end the evaluation with an error.

## Number range checks

To check that a number such as `1e19000` is in OPA's range, rego-rust uses its base-2 logarithm instead of its full value, which has 63,000 bits. Comparison goes by digits and exponent. Equal numbers with different literals, such as `1` and `1.0`, compare as equal.

A number whose logarithm is within one billionth of the end of the range is rejected as out of range.
