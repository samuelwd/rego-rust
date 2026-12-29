package app

default allow := false

allow if input.user == "alice"

# Undefined for everybody else.
maybe if input.user == "alice"

given := input

user := input.user

listed if input.user in data.members

roles contains role if some role in ["b", "c", "a"]

sets := {
	"numbers": {3, 1, 2, 10},
	"empty": set(),
	"mixed": {"a", 1, null, true, [2], {"k": 1}, {2}},
}

keys := {1: "number", true: "boolean", null: "null", [1, "a"]: "array", {"b", "a"}: "set", "text": "string"}

grants[name] := role if some name, role in {"alice": "admin", "bob": "reader"}

double(x) := x * 2

no := false

nothing := null
