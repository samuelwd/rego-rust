"""Checks that each PDP returns the expected decisions, and writes the request bodies and
the URLs for the measurements to /work."""

import json
import pathlib
import sys
import time
import urllib.error
import urllib.request

WORK = pathlib.Path("/work")
ids = json.loads((WORK / "pdps.json").read_text())
base = {
    "floor": "http://floor:8080",
    "authzen-rust": "http://authzen-rust:8080",
    "cerbos": "http://cerbos:3592",
    "openfga": f"http://openfga:8080/stores/{ids['openfga']}",
    "topaz": "http://topaz:9393",
    "opa": "http://opa:8181",
    "keycloak": "http://keycloak:8080/realms/suite/authzen",
    "authzforce": "http://authzforce:8080",
    "xacml-rust-server": "http://xacml-rust-server:8080",
    "rego-rust-server": "http://rego-rust-server:8181",
}
# The APIs that a PDP doesn't have.
missing = {
    "cerbos": ["search"],
    "keycloak": ["search"],
    "authzforce": ["evaluations", "search"],
    "xacml-rust-server": ["search"],
    "rego-rust-server": ["search"],
}
paths = {
    "evaluation": "/access/v1/evaluation",
    "evaluations": "/access/v1/evaluations",
    "search": "/access/v1/search/resource",
}


def evaluation(user, action, record):
    return {
        "subject": {"type": "user", "id": user},
        "action": {"name": action},
        "resource": {"type": "record", "id": record},
    }


writers = [("alice", "record-1"), ("bob", "record-2")]
expected = [
    (evaluation(user, action, record), action == "read" or (user, record) in writers)
    for user in ("alice", "bob")
    for action in ("read", "write")
    for record in ("record-1", "record-2")
]
batch = [expected[i % 8] for i in range(50)]
others = [
    (evaluation("carol", "read", "record-1"), False),
    (evaluation("alice", "read", "record-3"), False),
    (evaluation("alice", "delete", "record-2"), False),
]
bodies = {
    "evaluation": expected[0][0],
    "evaluations": {"evaluations": [request for request, _ in batch]},
    "search": {
        "subject": {"type": "user", "id": "alice"},
        "action": {"name": "read"},
        "resource": {"type": "record"},
    },
}


def post(name, api, body):
    headers = {"Content-Type": "application/json"}
    if name == "keycloak":
        headers |= ids["keycloak"]
    end = time.time() + 60
    while True:
        try:
            request = urllib.request.Request(base[name] + paths[api], json.dumps(body).encode(), headers)
            with urllib.request.urlopen(request, timeout=20) as response:
                return json.load(response)
        except urllib.error.HTTPError as error:
            return {"error": f"{error.code} {error.read()[:300]}"}
        except OSError:
            if time.time() > end:
                raise
            time.sleep(1)


def same(got, expected):
    # Python treats 1 and True as equal, so `==` would accept a number as a decision.
    return len(got) == len(expected) and all(a is b for a, b in zip(got, expected))


wrong = []
for name in base:
    if name == "floor":
        continue
    for request, permit in expected + others:
        answer = post(name, "evaluation", request)
        if answer.get("decision") is not permit:
            wrong.append((name, request, permit, answer))
    if "evaluations" not in missing.get(name, []):
        answer = post(name, "evaluations", bodies["evaluations"])
        decisions = [item.get("decision") for item in answer.get("evaluations", [])]
        if not same(decisions, [permit for _, permit in batch]):
            wrong.append((name, "batch", answer))
    if "search" not in missing.get(name, []):
        answer = post(name, "search", bodies["search"])
        if sorted(r["id"] for r in answer.get("results", [])) != ["record-1", "record-2"]:
            wrong.append((name, "search", answer))
if wrong:
    sys.exit("\n".join(map(str, wrong)))
print("every PDP returns the expected decisions")
for api, body in bodies.items():
    (WORK / f"{api}.json").write_text(json.dumps(body, separators=(",", ":")))
urls = {
    name: {api: base[name] + path for api, path in paths.items() if api not in missing.get(name, [])}
    for name in base
}
(WORK / "urls.json").write_text(json.dumps(urls))
