"""Waits for OpenFGA, Keycloak, Cerbos, and OPA, loads the data into OpenFGA, and gets a
token from Keycloak."""

import json
import pathlib
import time
import urllib.error
import urllib.parse
import urllib.request

FORWARDED = {"X-Forwarded-Proto": "https", "X-Forwarded-Host": "pdp.example.com"}


def call(method, url, body=None, **headers):
    if body is not None and not isinstance(body, bytes):
        body = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    end = time.time() + 240
    while True:
        try:
            request = urllib.request.Request(url, body, headers, method=method)
            with urllib.request.urlopen(request, timeout=20) as response:
                return response.read()
        except urllib.error.HTTPError as error:
            raise SystemExit(f"{url}: {error} {error.read()[:600]}")
        except OSError:
            if time.time() > end:
                raise
            time.sleep(1)


openfga = "http://openfga:8080/stores"
store = json.loads(call("POST", openfga, {"name": "bench"}))["id"]
model = json.loads(pathlib.Path("/openfga/model.json").read_text())
call("POST", f"{openfga}/{store}/authorization-models", model)
allowed = [("alice", "read", 1), ("alice", "read", 2), ("bob", "read", 1), ("bob", "read", 2)]
allowed += [("alice", "write", 1), ("bob", "write", 2)]
tuples = [
    {"user": f"user:{user}", "relation": relation, "object": f"record:record-{record}"}
    for user, relation, record in allowed
]
call("POST", f"{openfga}/{store}/write", {"writes": {"tuple_keys": tuples}})

form = {
    "grant_type": "client_credentials",
    "client_id": "pep",
    "client_secret": "suite-pep-secret",
}
token = call(
    "POST",
    "http://keycloak:8080/realms/suite/protocol/openid-connect/token",
    urllib.parse.urlencode(form).encode(),
    **FORWARDED,
    **{"Content-Type": "application/x-www-form-urlencoded"},
)
for url in ("http://cerbos:3592/_cerbos/health", "http://opa:8181/health"):
    call("GET", url)
headers = {"Authorization": "Bearer " + json.loads(token)["access_token"], **FORWARDED}
ids = {"openfga": store, "keycloak": headers}
pathlib.Path("/work/pdps.json").write_text(json.dumps(ids))
