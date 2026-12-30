"""Measures each PDP once: round.py <folder> <number of the round> <seconds>"""

import json
import os
import pathlib
import subprocess
import sys
import time

OHA = "ghcr.io/hatoo/oha@sha256:9e8cd7468794d692acda410de42738aa1d2fa0268a5c56d1d58581874ee2b0eb"
PROJECT = "authzen-rust-bench"
# Requests per second for the latency measurements: less than half of what each PDP can serve.
RATE = {"evaluation": 250, "evaluations": 50, "search": 250}

work, number = pathlib.Path(sys.argv[1]), int(sys.argv[2])
seconds = float(sys.argv[3])
urls = json.loads((work / "urls.json").read_text())
headers = {"keycloak": json.loads((work / "pdps.json").read_text())["keycloak"]}


def docker(*arguments):
    run = subprocess.run(["docker", *arguments], capture_output=True, text=True)
    if run.returncode:
        sys.exit(f"docker {arguments[0]}: {run.stderr}")
    return run.stdout.strip()


def cpu_seconds(container):
    of = docker("inspect", "--format", "{{.Id}}", container)
    for path in (f"system.slice/docker-{of}.scope", f"docker/{of}"):
        file = pathlib.Path("/sys/fs/cgroup", path, "cpu.stat")
        if file.exists():
            return int(file.read_text().split()[1]) / 1e6
    sys.exit("no cpu.stat of the container")


def busy_cpus():
    """How many CPUs the machine uses while every PDP is paused."""

    def used():
        fields = pathlib.Path("/proc/stat").read_text().splitlines()[0].split()[1:9]
        return sum(map(int, fields)) - int(fields[3]) - int(fields[4])

    before, start = used(), time.monotonic()
    time.sleep(3)
    return (used() - before) / os.sysconf("SC_CLK_TCK") / (time.monotonic() - start)


def load(name, api, length, *options):
    """Runs oha for `length` seconds. Returns the requests per second, the latencies in ms, the
    average number of CPUs that the PDP used, and its CPU time per request in microseconds."""
    container = f"{PROJECT}-{name}-1"
    sent = [part for pair in headers.get(name, {}).items() for part in ("-H", ": ".join(pair))]
    before = cpu_seconds(container)
    out = docker(
        *["run", "--rm", "--cpuset-cpus", os.environ["LOAD_CPUS"], "--network", f"{PROJECT}_bench"],
        *["-v", f"{work}:/work:ro", OHA, "--no-tui", "--output-format", "json", "-z", f"{length:g}s"],
        *["-m", "POST", "-T", "application/json", "-D", f"/work/{api}.json", *sent, *options],
        urls[name][api],
    )
    used = cpu_seconds(container) - before
    out = json.loads(out)
    # oha cuts off the requests that are still running when the time is up, and reports them as
    # errors that contain "deadline".
    errors = {k: v for k, v in out["errorDistribution"].items() if "deadline" not in k}
    statuses = out["statusCodeDistribution"]
    if errors or set(statuses) != {"200"}:
        sys.exit(f"{name} {api}: {statuses} {errors}")
    return {
        "rate": out["summary"]["requestsPerSec"],
        "ms": {p: out["latencyPercentiles"][p] * 1000 for p in ("p50", "p99")},
        "cpu": used / length,
        "cpu_us": used * 1e6 / statuses["200"],
    }


def warm_up(name, api):
    """Sends requests until the rates of three loads in a row differ by less than 5%, or for
    60 loads. A JVM must also meet the conditions below. Returns the duration of all loads and of
    each load in seconds, and whether the rates became steady."""
    # A JVM's JIT compiler can stay at one speed for a while before it finishes, or make the server
    # a little faster with each load. So a JVM gets at least 12 loads, which take a minute if each
    # takes 5 seconds, and the last three must not be much faster than the three before.
    jvm = name in ("keycloak", "authzforce")
    rates, steady = [], False
    while not steady and len(rates) < 60:
        rates.append(load(name, api, seconds, "-c", "32")["rate"])
        last, before = rates[-3:], rates[-6:-3]
        steady = len(rates) >= (12 if jvm else 3) and max(last) / min(last) < 1.05
        if jvm and steady:
            steady = sum(last) / sum(before) < 1.02
    shown = " ".join(f"{rate:,.0f}" for rate in rates)
    print(f"{name} {api}: {shown}{'' if steady else ' NOT STEADY'}", flush=True)
    return {"seconds": seconds * len(rates), "load": seconds, "steady": steady}


names = list(urls)
names = names[number % len(names) :] + names[: number % len(names)]
docker("pause", *(f"{PROJECT}-{name}-1" for name in names))
others = busy_cpus()
with (work / "rounds.jsonl").open("a") as results:
    for name in names:
        container = f"{PROJECT}-{name}-1"
        docker("unpause", container)
        for api in urls[name]:
            result = {"round": number, "pdp": name, "api": api}
            result["warm_up"] = warm_up(name, api)
            result["most"] = load(name, api, seconds, "-c", "32")
            rate = ["-c", "16", "-q", str(RATE[api]), "--latency-correction"]
            result["steady"] = load(name, api, seconds, *rate)
            stats = docker("stats", "--no-stream", "--format", "{{.MemUsage}}", container)
            result["memory"] = stats.split(" /")[0]
            result["others"] = others
            results.write(json.dumps(result) + "\n")
            results.flush()
        docker("pause", container)
docker("unpause", *(f"{PROJECT}-{name}-1" for name in names))
print(f"round {number}: done", flush=True)
