package authzen

users := {"alice": "", "bob": "admin"}

records := {"record-1": "active", "record-2": "archived"}

default allow := false

allow if permitted(input.subject, input.action, input.resource)

permitted(subject, action, resource) if {
	known(subject, resource)
	action.name == "read"
}

permitted(subject, action, resource) if {
	known(subject, resource)
	action.name == "write"
	status(resource) == "archived"
	object.get(subject, ["properties", "role"], users[subject.id]) == "admin"
}

permitted(subject, action, resource) if {
	known(subject, resource)
	action.name == "write"
	status(resource) != "archived"
	subject.id == "alice"
}

permitted(subject, action, resource) if {
	known(subject, resource)
	action.name == "delete"
	action.properties.soft == true
	status(resource) != "archived"
	subject.id == "alice"
}

known(subject, resource) if {
	subject.type == "user"
	subject.id in object.keys(users)
	resource.type == "record"
	resource.id in object.keys(records)
}

status(resource) := object.get(resource, ["properties", "status"], records[resource.id])

subjects contains {"type": "user", "id": id} if {
	some id, _ in users
	permitted(object.union(input.subject, {"id": id}), input.action, input.resource)
}

resources contains {"type": "record", "id": id} if {
	some id, _ in records
	permitted(input.subject, input.action, object.union(input.resource, {"id": id}))
}

actions contains {"name": name} if {
	some name in {"read", "write", "delete"}
	permitted(input.subject, {"name": name}, input.resource)
}
