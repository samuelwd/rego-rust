package system

# What `POST /` answers.
main := {"allow": input.user == "alice", "user": input.user}
