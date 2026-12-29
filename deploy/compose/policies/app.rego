package app

default allow := false

# The payments team can read reports.
allow if {
	input.action == "read"
	input.team == "payments"
}
