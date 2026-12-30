"""An application that asks the PDP before it shows a report: GET /report?user=alice"""

import http.server
import json
import ssl
import urllib.parse
import urllib.request

PDP = "https://pdp:8181/v1/data/app/allow"
TEAMS = {"alice": "payments", "bob": "sales"}
TLS = ssl.create_default_context(cafile="/keys/ca.crt")


def is_allowed(team, action):
    body = {"input": {"team": team, "action": action}}
    try:
        with open("/keys/token", encoding="ascii") as file:
            token = file.read().strip()
        request = urllib.request.Request(PDP, json.dumps(body).encode(), {
            "Content-Type": "application/json", "Authorization": f"Bearer {token}"})
        with urllib.request.urlopen(request, timeout=2, context=TLS) as answer:
            # There's no result if the rule is undefined.
            return json.load(answer).get("result") is True
    except (OSError, ValueError) as error:
        print(f"no decision: {error}", flush=True)
        return False


class App(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        # To keep this example short, the URL names the user. Your application
        # takes the user from its session.
        user = urllib.parse.parse_qs(url.query).get("user", [""])[0]
        if url.path != "/report":
            status, text = 404, "not found\n"
        elif is_allowed(TEAMS.get(user, ""), "read"):
            status, text = 200, "the report\n"
        else:
            status, text = 403, "forbidden\n"
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(text)))
        self.end_headers()
        self.wfile.write(text.encode())


http.server.ThreadingHTTPServer(("0.0.0.0", 8000), App).serve_forever()
