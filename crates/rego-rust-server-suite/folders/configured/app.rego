package app

decision := {"allow": input.user == "alice"} if input.user != "error"

decision := input.values[_] if input.user == "error"

short := "short"

long := concat("", [text | some _ in numbers.range(1, 60); text := "a"])
