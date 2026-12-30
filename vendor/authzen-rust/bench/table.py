"""Prints the tables of a benchmark, or writes them into pages.

    table.py <folder of run.sh> [docs/speed.md] [README.md]
"""

import json
import pathlib
import re
import statistics
import sys
from fractions import Fraction

SERVERS = {
    "floor": "HTTP only",
    "authzen-rust": "authzen-rust",
    "authzforce": "AuthzForce",
    "cerbos": "Cerbos",
    "keycloak": "Keycloak",
    "opa": "OPA",
    "openfga": "OpenFGA",
    "rego-rust-server": "rego-rust-server",
    "topaz": "Topaz",
    "xacml-rust-server": "xacml-rust-server",
}
APIS = {
    "evaluation": "Evaluation",
    "evaluations": "Batch of 50",
    "search": "Resource search",
}
folder = pathlib.Path(sys.argv[1])
rows = [json.loads(line) for line in (folder / "rounds.jsonl").open()]


def text(value):
    # Three digits that count.
    digits = 0 if value >= 100 else 1 if value >= 10 else 2
    return f"{value:,.{digits}f}"


def cell(values, spread=True):
    middle = text(statistics.median(values))
    if not spread or len(values) == 1:
        return middle
    return f"{middle} ({text(min(values))} to {text(max(values))})"


def mebibytes(size):
    number, unit = re.fullmatch(r"([\d.]+)([KMG])iB", size).groups()
    return float(number) * {"K": 1 / 1024, "M": 1, "G": 1024}[unit]


def servers():
    parts = []
    for api, title in APIS.items():
        lines = [
            f"### {title}\n",
            "| Server | Requests/s | CPU per request, µs | Median, ms | p99, ms | Memory, MiB |",
            "|---|---|---|---|---|---|",
        ]
        for name, shown in SERVERS.items():
            of = [row for row in rows if (row["pdp"], row["api"]) == (name, api)]
            if not of:
                continue
            if not all(row["warm_up"]["steady"] for row in of):
                lines.append(f"| {shown} | NOT STEADY | | | | |")
                continue
            cells = [
                cell([row["most"]["rate"] for row in of]),
                cell([row["most"]["cpu_us"] for row in of]),
                cell([row["steady"]["ms"]["p50"] for row in of]),
                cell([row["steady"]["ms"]["p99"] for row in of]),
                cell([mebibytes(row["memory"]) for row in of], spread=False),
            ]
            lines.append(f"| {shown} | " + " | ".join(cells) + " |")
        parts.append("\n".join(lines))
    return "\n\n".join(parts)


def conditions():
    count = len({row["round"] for row in rows})
    others = max(row["others"] for row in rows)
    full = [row["most"]["cpu"] for row in rows if row["pdp"] == "floor"]
    longest = max(row["warm_up"]["seconds"] for row in rows)
    return (
        f"- **Rounds:** {count}. Each round measures every server once, and starts with a different one.\n"
        f"- **Other work:** With all servers paused, the machine used at most {others:.2f} of its CPUs.\n"
        f"- **Warm-up:** Before each measurement, loads of 5 seconds with 32 connections until three in a row "
        f"differed by less than 5%. For the servers on a JVM (AuthzForce and Keycloak), at least 60 seconds, and until "
        f"the mean of those three was less than 2% above the mean of the three before. "
        f"The longest warm-up was {longest:.0f} seconds.\n"
        f"- **Load generator:** \"HTTP only\" used {min(full):.0%} to {max(full):.0%} of its CPU at the highest rate."
    )


# Servers that use `PdpService`, each beside the product that has the same policy.
SAME_POLICY = [("Rego", "rego-rust-server", "opa"), ("XACML", "xacml-rust-server", "authzforce")]
# Those that both of a pair have.
SHARED_APIS = {"Rego": ("evaluation", "evaluations"), "XACML": ("evaluation",)}


def summary():
    """Requests per second with the same policy, for the README."""
    lines = ["| Requests per second over HTTP | With authzen-rust | Compared with | Speedup |", "|---|---|---|---|"]
    for language, ours, other in SAME_POLICY:
        for api, title in APIS.items():
            pair = [[row for row in rows if (row["pdp"], row["api"]) == (name, api)] for name in (ours, other)]
            if not any(pair) or api not in SHARED_APIS[language]:
                continue
            if not all(pair):
                sys.exit(f"no figures of {ours} or {other} for {title}")
            title = f"{title}, {language} policy"
            if not all(row["warm_up"]["steady"] for of in pair for row in of):
                lines.append(f"| {title} | NOT STEADY | | |")
                continue
            first, second = (text(statistics.median(row["most"]["rate"] for row in of)) for of in pair)
            # From the figures as they are shown, rounded down.
            tenths = int(Fraction(first.replace(",", "")) * 10 / Fraction(second.replace(",", "")))
            lines.append(
                f"| {title} | {first} ({SERVERS[ours]}) | {second} ({SERVERS[other]}) | {tenths / 10:.1f}x |"
            )
    return "\n".join(lines)


found = {"servers": servers(), "conditions": conditions(), "summary": summary()}
cost = folder / "cost.md"
if cost.exists():
    found["library"] = cost.read_text()[cost.read_text().index("| Call") :].strip()
    calls = [line for line in found["library"].splitlines() if line.startswith("| `PdpService`")]
    calls = ["| Call | Median, µs | 99th percentile, µs |", "|---|---|---|", *calls]
    # Without the spread, which is in docs/speed.md.
    found["calls"] = re.sub(r" \([^|]*\)(?= \|)", "", "\n".join(calls))
if len(sys.argv) == 2:
    print("\n\n".join(found.values()))
    sys.exit()
for page in map(pathlib.Path, sys.argv[2:]):
    content = page.read_text()
    for name, table in found.items():
        begin, end = f"<!-- {name}: written by bench/table.py -->\n", f"\n<!-- end of {name} -->"
        if begin in content:
            before, rest = content.split(begin)
            content = before + begin + table + end + rest.split(end, 1)[1]
    page.write_text(content)
