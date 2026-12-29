# Speed improvements

- [Rule index](#rule-index)
- [Lookups in long lists](#lookups-in-long-lists)
- [String fingerprints](#string-fingerprints)
- [Fewer allocations](#fewer-allocations)
- [Direct JSON parsing](#direct-json-parsing)
- [Early exit](#early-exit)
- [Number range checks and comparison](#number-range-checks-and-comparison)
- [Slow inputs](#slow-inputs)
- [Cost of limits and fixes](#cost-of-limits-and-fixes)

Median time per evaluation in µs for four versions of rego-rust, on the [benchmark workloads](speed.md#workloads):

| Workload | Baseline | Rule index | All optimizations | Current | Speedup |
|---|---|---|---|---|---|
| `team` | 0.85 | 0.85 | 0.50 | 0.56 | 1.5x |
| `list`, same input | 63.5 | 69.1 | 0.47 | 0.51 | 124x |
| `list`, new input | 63.5 | 69.1 | 9.26 | 9.42 | 6.7x |
| `rbac` | 162 | 157 | 1.51 | 1.58 | 102x |
| `rules` | 0.51 | 0.51 | 0.41 | 0.47 | 1.0x |
| `prefixes` | 134 | 0.62 | 0.57 | 0.59 | 227x |
| `scan` | 138 | 0.63 | 0.54 | 0.58 | 237x |

- **Baseline:** before any of these optimizations. It already indexed `==` and `in`, so `rules` gained little.
- **Rule index:** with the [extended rule index](#rule-index).
- **All optimizations:** also with [lookups](#lookups-in-long-lists), [fingerprints](#string-fingerprints), [fewer allocations](#fewer-allocations), and [direct JSON parsing](#direct-json-parsing).
- **Current:** also with the present [limits and correctness fixes](#cost-of-limits-and-fixes).

Each version ran alone for 10 seconds per workload, in the [same run](speed.md#machine) as the benchmarks. Load times on this page are from the run for [Policy loading](speed.md#policy-loading). Every optimization is measured on all workloads, because it can slow down another one: the rule index alone took `list` from 63.5 to 69.1 µs, although `list` has no rules to index.

## Rule index

The baseline indexed only constants compared with `==` or `in`, at one path in `input`. It evaluated 1,000 rules with `startswith` or `contains` one after another.

The [rule index](rule-index.md) now covers up to eight paths, and one structure per kind of comparison:

- `==` and `in`: a hash map from the constant to its rules.
- `startswith`, `endswith`, and globs: a sorted array of the prefixes, or of the reversed suffixes, with a binary search. Each entry links to the longest other entry that is a prefix of it.
- `contains`: an Aho-Corasick automaton, which finds the substrings of all rules in one pass over the input string.

`prefixes` went from 134 to 0.62 µs (216x), and `scan` from 138 to 0.63 µs (219x).

With 1,000 rules, loading `prefixes` took 8.5 ms instead of 7.3 ms, and `scan` 8.8 ms instead of 7.3 ms. The process used about 1 MB more memory. The index is about 1,400 lines of code.

A rule is skipped only if its body is certain to fail, and if no statement before the deciding comparison can end the evaluation with an error. Otherwise it is evaluated, which costs some speed for rules that first call a function that can fail. The remaining rules run in source order. The comments in `index.rs` and `index/noise.rs` have the argument for each case.

`the_index_changes_no_answer` compares 800 generated policies with and without the index, and `the_index_hides_no_error_and_keeps_the_order` tests errors and order. `cargo test` runs both. There are also [longer runs](testing.md#index-and-lookups-disabled).

There is no gain for rules with fewer than four definitions, for [expressions that aren't indexed](rule-index.md#expressions-that-arent-indexed), or when most definitions match the input.

## Lookups in long lists

The baseline scanned the list in every loop. `rbac` read 5,000 role bindings per evaluation.

Loops with `==` conditions, and `x in list`, now use a [hash table](lookups.md) of the compared values, built after repeated scans of the same list. Each bucket chains the indexes of its members in list order. Every member that the table returns is still checked against all conditions, so a hash collision can't change a result.

`rbac` went from 157 to 1.51 µs, and `list` with the same input from 69.1 to 0.47 µs. These figures include the next three optimizations, but nearly all of the gain is from the lookups. The first `rbac` evaluation with new data takes 0.2 ms, and the one that builds the table 0.5 ms.

A table for 10,000 members takes 103 KB, which the `size` limit doesn't count. Each table hashes with its own random key, which prevents hash flooding but is slower than an unkeyed hash.

`a_lookup_ends_as_the_plain_loop_does` generates 3,200 rules, evaluates each 12 times, and compares every result and error with the full scan. For a quarter of the rules it also compares the number of steps, which is the same with [one exception](lookups.md#steps). `other_data_never_meets_the_table_of_the_data_before` tests new data and `with`. Loops are also [compared with OPA](testing.md#differential-testing-against-opa). The comments in `lookup.rs` and `lower/guards.rs` explain why no matching member is missed.

There is no gain for lists with fewer than 32 members, lists in an input that is new for each evaluation, or conditions such as `<` and `startswith`.

## String fingerprints

Comparing two strings of the same length used to read both up to the first difference, which is slow for lists of strings with a common prefix.

Each string now stores a 32-bit fingerprint of its length and its first and last eight bytes. Strings with different fingerprints are unequal and aren't read. Strings with equal fingerprints are compared in full. Objects with up to 32 keys are searched linearly by fingerprint instead of with a binary search.

This wasn't measured separately. `list` with new input, which gets no table, went from 69.1 to 9.26 µs with this optimization and the next one.

The cost is four bytes per string and a few operations when a string is created. Strings with the same length and the same first and last eight bytes gain nothing.

`a_lookup_ends_as_the_plain_loop_does` and OPA's compliance tests cover this. They fail if the comparison trusts equal fingerprints.

## Fewer allocations

Small evaluations spent much of their time in the allocator: a `Vec` for the arguments of each function call, and hash maps per evaluation that usually stayed empty.

- Calls with one or two arguments no longer allocate a `Vec`.
- The values of the first 16 rules are stored in a `Vec` and searched linearly. A hash map replaces it from the 17th rule on.
- State for `with` is allocated when a policy first uses `with`.
- `x in list` doesn't clone operands that are already evaluated.

Together with the fingerprints, this took `team` from 0.85 to 0.50 µs (1.7x), and `rules` from 0.51 to 0.41 µs (1.2x). Evaluations of tens of microseconds or more gain little. The code has a few more cases.

No test targets this alone. OPA's compliance tests and the [differential tests](testing.md#differential-testing-against-opa) run through this code.

## Direct JSON parsing

JSON was parsed into `serde_json::Value` and then converted. A `serde` visitor now builds `rego_rust::Value` directly. `serde_json` still does the parsing and error detection, and numbers keep their literal text.

This wasn't measured separately. Parsing the input and evaluating takes 1.35 µs for `team` and 457 µs for `list` in the current version. The visitor is about 100 lines of code, and part of its gain went to the [limits](#cost-of-limits-and-fixes) added later. Inputs built from Rust values gain nothing.

Tests: `a_number_keeps_its_text_and_an_object_its_only_key`, `what_is_no_document_is_refused`, and `json_is_read_and_written_as_go_does`, which compares with results recorded from OPA. The fuzz target `parse` checks that a value survives a round trip through JSON.

## Early exit

If all definitions of a rule have the same constant value, as in several `allow if { ... }`, evaluation stops at the first definition that succeeds. Within a body, it stops at the first set of bindings that meets every condition. The baseline evaluated all of them.

OPA has the same [early exit](https://www.openpolicyagent.org/docs/policy-performance#early-exit-in-rule-evaluation). Stopping in other cases could hide an evaluation error, and with it a denial. Where OPA continues, for example because `p[k]` could define another value for `p.a`, rego-rust stops only if nothing in the remaining definitions can end the evaluation with an error. The cases `RR-error-behind-the-first-way-through` and `RR-error-beside-a-rule-with-any-key` in [`cases/ours`](../cases/ours/README.md) test this.

The gain wasn't measured separately. The cost is a comparison of the constant values at load time.

## Number range checks and comparison

To check that a number is in OPA's range, the baseline computed its full value: `1e19000` is seven characters, but 63,000 bits. It compared long numbers by converting them to strings.

The range check now uses the base-2 logarithm, and comparison goes by digits and exponent. Parsing 20,000 numbers such as `1e19000` takes 3.5 ms instead of 2.3 s, measured as in [Slow inputs](#slow-inputs). Integers of up to 64 bits, which were already fast, gain nothing.

A number whose logarithm is within one billionth of the end of the range is rejected as out of range. Equal numbers with different literals, such as `1` and `1.0`, still compare as equal.

Tests: `range_and_grammar_are_opas`, `long_and_extreme_numbers_compare_by_value`, and `numbers_with_large_exponents_are_read_quickly`. The [differential tests](testing.md#differential-testing-against-opa) include long and extreme numbers.

## Slow inputs

These inputs took time out of proportion to their size, which an attacker who controls the policy or input could use for denial of service:

| Input | Before | After | Test |
|---|---|---|---|
| Policy with 12,000 rules that can each read 12,000 others | 9.6 s | 0.28 s | `rules_that_read_many_others_load_quickly` |
| `yaml.is_valid` on one line of 400 KB | 86 s | 0.08 s | `a_long_line_of_yaml_is_read_once` |
| `trim` with a long string and a long cutset, 800 KB in all | 10.1 s | 1.4 ms | `work_on_two_long_texts_counts_both` |
| JSON array of 20,000 numbers such as `1e19000` | 2.3 s | 3.5 ms | `numbers_with_large_exponents_are_read_quickly` |

"Before" is the version just before each fix. Each figure is the median of three runs on the [benchmark machine](speed.md#machine). To time the current version:

```sh
cargo run --release -p rego-rust-bench --bin slow
```

The fixes remove repeated work, so results don't change:

- **Policy loading:** the dependency graph for recursion checks has one node for a group of rules, instead of an edge to each rule in the group.
- **YAML:** the start of each line is scanned once, instead of once per element on the line.
- **`trim`:** the cutset is sorted once, and each character is found by binary search.
- **Numbers:** see [Number range checks and comparison](#number-range-checks-and-comparison).

A policy that takes too many attempts to order its expressions, or too many steps in the recursion check, is now rejected with `policy_too_large`.

The same kind of fault was fixed for these inputs, which weren't timed. Each test fails if the work grows too fast or isn't counted as steps:

| Input | Test |
|---|---|
| Policy with 60 nested brackets around an unsafe variable | `a_nested_term_with_an_unsafe_variable_is_refused_at_once` |
| Certificate chain with one very long name constraint and many names | `a_long_name_constraint_is_read_once` |
| Certificate request with thousands of extensions | `a_request_with_very_many_extensions_is_read_at_once` |
| JWT with thousands of names in `crit` and in its header | `a_long_list_of_critical_names_is_read_at_once` |
| Certificate with very many wildcard names, checked against a long `DNSName` | `a_long_name_is_held_against_many_wildcards_at_once` |
| RSA private key with primes far longer than its modulus | `an_rsa_key_is_charged_for_its_primes` |

## Cost of limits and fixes

After the optimizations, rego-rust got fixes for wrong results and for inputs that took gigabytes of memory or many seconds, and it counts more [steps and size](reference.md#evaluation-limits). In µs, "before" is the "All optimizations" version of the first table:

| Workload | Evaluation, before | Evaluation, current | JSON parsing and evaluation, before | JSON parsing and evaluation, current |
|---|---|---|---|---|
| `team` | 0.50 | 0.56 | 1.22 | 1.35 |
| `list` | 0.47 | 0.51 | 504 | 457 |
| `rbac` | 1.51 | 1.58 | 1.75 | 1.90 |
| `rules` | 0.41 | 0.47 | 0.91 | 1.05 |
| `prefixes` | 0.57 | 0.59 | 0.89 | 0.98 |
| `scan` | 0.54 | 0.58 | 0.87 | 0.97 |

- Evaluation is 4% to 15% slower, and 9% to 15% slower with parsing of a small JSON input. The long input of `list` is 9% faster.
- Loading 1,000 rules takes 62% to 74% longer, for example 17.9 ms instead of 11.0 ms for `rules`. About a fifth of the loading time is the [type check](reference.md#type-checking), which the version before didn't have.
- Peak memory is 2 to 4 MB higher.

The current version also has more built-in functions, which accounts for part of the difference.

These checks run on every evaluation. The [limits](reference.md#evaluation-limits) can be changed, but the checks can't be turned off.

- **Serialized size:** each array, object, and set stores the size that it would have when written out, and counts a repeated part each time. A policy that wrote a string of 1 MB 1,500 times used 2.9 GB before it reached the limit, and now uses 8 MB.
- **Error order:** expressions in a statement that can end the evaluation with an error run in OPA's order, so that no error is lost. This adds steps only to statements where the order is observable.
- **JSON and YAML in policies:** the whole string counts toward `steps`, and parsing stops at the `size` limit. `json::parse` in the Rust API has no size limit and counts nothing, which keeps small documents about as fast to parse as before the fixes.
- **Regex cache:** an engine caches at most 1,000 compiled patterns and about 32 MiB of them, where it used to cache 1,000 of any size. One case that held 1.9 GB now holds 7 MB. A policy with more patterns recompiles some of them.
- **`data_conflict`:** each evaluation checks that `data` has no value [at the path of a rule](reference.md#data-at-the-place-of-a-rule).
