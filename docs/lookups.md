# Loops and lookups

A loop that compares each member of a collection with a known value uses a hash lookup after the collection has been read [often enough](#when-a-table-is-built):

```rego
allow if {
	some binding in data.bindings
	binding.user == input.user
	binding.role == "admin"
}
```

After that, this rule reads only the bindings of `input.user` with the role `admin`. [Speed improvements](speed-improvements.md#lookups-in-long-lists) describes how this works.

## Conditions that use a lookup

| Condition | Example |
|---|---|
| A field, at any depth | `binding.user.id == input.user` |
| The member itself | `some group in input.groups; group == "admins"` |
| The key | `some id, user in data.users; id == input.user` |
| A variable that holds part of the member | `owner := document.owner; owner == input.user` |
| Part of an array | `[input.user, role] = data.pairs[_]` |
| Membership | `input.user in data.members` |

The other operand can be a constant, a variable, or a path into `input` or `data`, on either side of `==`. It can also be the value of a rule, if that comparison comes directly after the loop. One lookup combines up to eight `==` conditions.

Put these conditions directly after the start of the loop. Conditions after the first statement that calls a function or starts another loop aren't used for the lookup. Comparisons such as `<` and functions such as `startswith` never are.

## When a table is built

Comparisons with the key, or with the members of a set, use binary search from the first evaluation and need no table. For the other conditions, a table is built when loops have read eight times as many members as the collection has. For a collection in `data`, that's about eight evaluations, or more if the loops stop early. The evaluation that builds the table [takes longer](speed.md#first-evaluations-with-new-data).

No table is built for:

- Collections with fewer than 32 members.
- Collections where the compared part of a member is larger than 128 bytes on average.
- Lists in an input that is new for each evaluation, unless the policy loops over the same list many times. If a list doesn't change between requests, put it in `data`.

A table belongs to one version of one collection. Parse `data` once and reuse the `Value`: a newly parsed document, or a collection that `with` replaces, starts without tables.

To update `data`, [change a part of it](reference.md#change-data) instead of parsing it again. The changed collection, and the collections that contain it, start without tables. All others keep theirs: after `set_path(["users", "alice"], …)`, a table for `data.bindings` is still used.

If several threads use the same data, one thread builds the table while the others scan the collection.

## Memory

A table takes 8 to 12 bytes for each member. One collection has at most eight tables, one for each combination of conditions. They are freed with the collection. The [`size` limit](reference.md#evaluation-limits) doesn't count them, because it covers only the values that an evaluation creates.

## Steps

A lookup returns the same results and errors as the full scan, in the same order, and counts the same steps: one for each member of the collection. A policy that compares two long lists can therefore reach the [`steps` limit](reference.md#evaluation-limits) although it runs fast. Raise `steps` for such a policy.

The step count differs in one case. If the loop compares a value of 256 bytes or more before the `==` that the lookup uses, a full scan counts that comparison for each member, and a lookup only for the members that it finds. Such a policy can end with `budget_exceeded` until the table exists, and return a result afterwards. To avoid this, put the `==` with the short value first.
