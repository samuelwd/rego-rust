package errors

complete := input.a

complete := input.b

partial[key] := value if {
	key := "same"
	some value in input.values
}

pick(x) := x

pick(_) := input.other

function := pick(1)

default with_default := "default"

with_default := 1 / input.by

divide := 1 / input.by

number := to_number(input.text)

both := [1 / input.by, to_number(input.text)]

list := [value | some x in input.divisors; value := 10 / x]

negated if not to_number(input.text)
