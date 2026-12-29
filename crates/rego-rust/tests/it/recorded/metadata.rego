# METADATA
# scope: subpackages
# description: |
#   two
#   lines
# organizations: [x, 5, y]

# METADATA
# title: pkg
# custom: {a: [1, 2.50, null], "b": x}
# labels:
#   team: z
# entrypoint: true
package calls

import data.x

# METADATA
# title: one
# authors:
# - A  B <a@b>
# - {name: " N ", email: e}
# - <only@mail>
# related_resources:
# - https://x/ü?q=1 2
# - {ref: "http://h", description: " d "}
# schemas:
# - input: schema.input
# - data.a["b c"].d: {type: string}
# - input.x: schema["y z"]
c0[x] := r if {
	x := "k"
	r := {"c": rego.metadata.chain(), "r": rego.metadata.rule()}
}

# METADATA
# title: 12
# scope: rule
# METADATA
# title: near
# scope: rule
c1 := rego.metadata.chain() if { false } else := rego.metadata.chain() if { false } else := [rego.metadata.chain(), rego.metadata.rule()]

# METADATA
# scope: document
# entrypoint: true
# title: doc
ff(x) := [y | some y in [rego.metadata.chain(), rego.metadata.rule()]]
c2 := ff(1)
default c3 := 7
# METADATA
# title: member
c4 contains rego.metadata.rule() if true
c4 contains rego.metadata.chain()
c5 := rego.metadata.rule()
