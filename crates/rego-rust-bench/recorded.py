"""Compares the answers in the test data with those of OPA 1.22.2.

    OPA=<path> python3 crates/rego-rust-bench/recorded.py [--write] [file ...]

The program reads the recorded calls (`crates/rego-rust/tests/it/recorded`) and our
own cases (`cases/ours`), prints the answers that differ from OPA's (for `metadata.json`,
only that it differs), and exits with 1 if there are any. With `--write`, it writes OPA's
answers into the recorded files instead. The files of `cases/ours` are still only
compared, because writing them would remove their comments. To record a new call, add the
line `{"call": "..."}`, or `{"policy": "..."}` in `custom.jsonl`, `print.jsonl`,
`repeated.jsonl`, and `locations.jsonl`, and run the program with `--write`.
"""

import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RECORDED = ROOT / "crates/rego-rust/tests/it/recorded"
CASES = ROOT / "cases/ours"
OPA = os.environ["OPA"]
# The input of the policies in `custom.jsonl`, `print.jsonl`, `repeated.jsonl`, and
# `locations.jsonl`.
INPUT = '{"id": 7}'


class Number(str):
    """A JSON number, kept as text so that `1.0` and `1` stay different."""


def read(text):
    return json.loads(text, parse_int=Number, parse_float=Number)


def same(value):
    """Returns the value as JSON for a comparison: with sorted keys, and with each number as
    it was written."""
    if isinstance(value, dict):
        parts = sorted(f"{json.dumps(k)}:{same(v)}" for k, v in value.items())
        return "{" + ",".join(parts) + "}"
    if isinstance(value, list):
        return "[" + ",".join(map(same, value)) + "]"
    return str(value) if isinstance(value, Number) else json.dumps(value)


def spaced(value):
    """Returns the value as JSON with OPA's spaces after `,` and `:`. The keys keep their
    order, and each number stays as it was written."""
    if isinstance(value, dict):
        return "{" + ", ".join(f"{json.dumps(k)}: {spaced(v)}" for k, v in value.items()) + "}"
    if isinstance(value, list):
        return "[" + ", ".join(map(spaced, value)) + "]"
    return str(value) if isinstance(value, Number) else json.dumps(value)


def ask(folder, query, *options):
    """Returns the JSON that `opa eval` prints. If the output isn't JSON, returns an error with
    the first 200 characters of the output. OPA gets at most about 16 GB of memory and
    120 seconds."""
    command = [OPA, "eval", "--format", "json", "--disable-indexing", *options, query]
    limited = ["sh", "-c", 'ulimit -v 16000000 2>/dev/null; exec timeout 120 "$@"', "sh"]
    done = subprocess.run(
        limited + command, cwd=folder, capture_output=True, text=True, errors="surrogateescape",
        env={**os.environ, "TZ": "UTC"}, check=False,
    )
    try:
        return read(done.stdout)
    except ValueError:
        return {"errors": [{"message": (done.stdout + done.stderr)[:200]}]}


def calls(folder, some):
    """Returns a pair for each call: whether OPA has an answer, and the answer or `None`. An
    error in one call fails the whole policy, so this function then asks for each half of
    the calls separately."""
    policy = "package t\n" + "".join(f"c{at} := {call}\n" for at, call in enumerate(some))
    (folder / "t.rego").write_text(policy)
    answer = ask(folder, "data.t", "-d", "t.rego")
    if "errors" not in answer:
        value = answer["result"][0]["expressions"][0]["value"]
        return [(f"c{at}" in value, value.get(f"c{at}")) for at in range(len(some))]
    if len(some) == 1:
        return [(False, None)]
    half = len(some) // 2
    return calls(folder, some[:half]) + calls(folder, some[half:])


def recording(folder, path, write):
    # `splitlines` also splits at characters such as U+2028, which a call may contain.
    lines = path.read_text().rstrip("\n").split("\n")
    known = [read(line) for line in lines]
    found = calls(folder, [call["call"] for call in known])
    wrong = 0
    for at, (call, (has, answer)) in enumerate(zip(known, found)):
        if has == ("answer" in call) and (not has or same(answer) == same(call["answer"])):
            continue
        wrong += 1
        if write:
            text = json.dumps(call["call"])
            line = f'{{"call": {text}, "answer": {same(answer)}' if has else f'{{"call": {text}'
            # `ends` isn't OPA's. It is the error of our engine, which the tests check.
            lines[at] = line + (f', "ends": {json.dumps(call["ends"])}}}' if "ends" in call else "}")
        else:
            print(f"{path.name}:{at + 1}: OPA gives {same(answer) if has else 'no value'}")
    if write and wrong:
        path.write_text("\n".join(lines) + "\n")
    print(f"{path.name}: {len(lines)} calls, {wrong} {'written' if write else 'differ'}")
    return 0 if write else wrong


def policy(folder, text, *options):
    """Returns OPA's value of `data.t.p`, "undefined", or the code of the first error, and with
    it the output of `print`. Unlike `ask`, this function leaves OPA's rule indexing on,
    because the indexing affects which rules print."""
    (folder / "t.rego").write_text(f"package t\n{text}")
    (folder / "input.json").write_text(INPUT)
    command = [OPA, "eval", "--format", "json", "-d", "t.rego", "-i", "input.json"]
    done = subprocess.run(
        ["sh", "-c", 'ulimit -v 16000000 2>/dev/null; exec timeout 120 "$@"', "sh"]
        + [*command, *options, "data.t.p = x"],
        cwd=folder, capture_output=True, text=True, errors="surrogateescape",
        env={**os.environ, "TZ": "UTC"}, check=False,
    )
    answer = read(done.stdout)
    if "errors" in answer:
        return answer["errors"][0]["code"], done.stderr
    values = [row["bindings"]["x"] for row in answer.get("result", [])]
    return (spaced(values[0]) if values else "undefined"), done.stderr


KEY = """{"kty": "EC", "crv": "P-256",
    "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
    "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
    "d": "jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"}"""


def signing(text):
    """Replaces each `acme.next(x)`, a function that OPA doesn't have, with a call that signs
    a token containing `x`. An ES256 signature also differs with each call. The key is that
    of RFC 7515, appendix A.3."""
    sign = r'io.jwt.encode_sign({"alg": "ES256"}, {"a": \1}, data.key)'
    return re.sub(r"acme\.next\(([^()]*)\)", sign, text)


def repeated(folder, path, write):
    """Compares or writes the answers to policies with a call whose result differs each
    time. Returns the number of differences, or 0 if it writes them."""
    lines = path.read_text().rstrip("\n").split("\n")
    wrong = 0
    (folder / "key.json").write_text(f'{{"key": {KEY}}}')
    for at, line in enumerate(lines):
        known = json.loads(line)
        answer, _ = policy(folder, signing(known["policy"]), "-d", "key.json")
        found = {"policy": known["policy"], "answer": answer}
        if found == known:
            continue
        wrong += 1
        if write:
            lines[at] = json.dumps(found)
        else:
            print(f"{path.name}:{at + 1}: OPA gives {json.dumps(found)}")
    if write and wrong:
        path.write_text("\n".join(lines) + "\n")
    print(f"{path.name}: {len(lines)} policies, {wrong} {'written' if write else 'differ'}")
    return 0 if write else wrong


def policies(folder, path, write):
    """Compares or writes the answers to whole policies, both by default and with
    `--strict-builtin-errors`. Returns the number of differences, or 0 if it writes them."""
    lines = path.read_text().rstrip("\n").split("\n")
    wrong = 0
    for at, line in enumerate(lines):
        known = json.loads(line)
        found = {"policy": known["policy"]}
        for key, options in (("", ()), ("strict", ("--strict-builtin-errors",))):
            answer, printed = policy(folder, known["policy"], *options)
            found[key or "answer"] = answer
            if path.stem == "print":
                found[f"{key}_printed".strip("_")] = printed
        if found == known:
            continue
        wrong += 1
        if write:
            lines[at] = json.dumps(found)
        else:
            print(f"{path.name}:{at + 1}: OPA gives {json.dumps(found)}")
    if write and wrong:
        path.write_text("\n".join(lines) + "\n")
    print(f"{path.name}: {len(lines)} policies, {wrong} {'written' if write else 'differ'}")
    return 0 if write else wrong


def locations(folder, path, write):
    """Compares or writes the code and the place, such as `t.rego:3:1`, of the first error of
    each policy with `--strict-builtin-errors`. Returns the number of differences, or 0 if it
    writes them."""
    lines = path.read_text().rstrip("\n").split("\n")
    wrong = 0
    (folder / "input.json").write_text(INPUT)
    for at, line in enumerate(lines):
        known = json.loads(line)
        found = {key: known[key] for key in ("policy", "query", "other") if key in known}
        (folder / "t.rego").write_text(f"package t\n{known['policy']}")
        options = ["-d", "t.rego", "-i", "input.json", "--strict-builtin-errors"]
        if "other" in known:
            (folder / "other.rego").write_text(known["other"])
            options += ["-d", "other.rego"]
        answer = ask(folder, known.get("query", "data.t.p = x"), *options)
        error = answer.get("errors", [{}])[0]
        found["error"] = error.get("code", "none")
        if place := error.get("location"):
            found["at"] = f"{place['file']}:{place['row']}:{place['col']}"
        if found == known:
            continue
        wrong += 1
        if write:
            lines[at] = json.dumps(found)
        else:
            print(f"{path.name}:{at + 1}: OPA gives {json.dumps(found)}")
    if write and wrong:
        path.write_text("\n".join(lines) + "\n")
    print(f"{path.name}: {len(lines)} policies, {wrong} {'written' if write else 'differ'}")
    return 0 if write else wrong


def case(folder, one):
    """Returns OPA's answer to a case in the form that `cases` compares: the code or message
    of the first error, or the bindings of all results as JSON."""
    options = []
    for at, module in enumerate(one.get("modules") or []):
        (folder / f"m{at}.rego").write_text(module)
        options += ["-d", f"m{at}.rego"]
    (folder / "data.json").write_text(same(one.get("data") or {}))
    options += ["-d", "data.json"]
    if one.get("input") is not None:
        (folder / "input.json").write_text(same(one["input"]))
        options += ["-i", "input.json"]
    if one.get("strict_error"):
        options.append("--strict-builtin-errors")
    answer = ask(folder, one["query"], *options)
    if "errors" in answer:
        return answer["errors"][0].get("code") or answer["errors"][0]["message"]
    return same([row["bindings"] for row in answer.get("result", [])])


def cases(folder, path):
    whole = ask(path.parent, "data.cases", "-d", path.name)
    listed = whole["result"][0]["expressions"][0]["value"]
    wrong = 0
    for one in listed:
        want = one["want_error_code"] if "want_error_code" in one else same(one["want_result"])
        got = case(folder, one)
        if got != want:
            wrong += 1
            print(f"{path.name}: {one['note']}: OPA gives {got}")
    print(f"{path.name}: {len(listed)} cases, {wrong} differ")
    return wrong


def metadata(path, write):
    """Compares or writes `metadata.json`, which has OPA's answer to the policy
    `metadata.rego`. Returns 1 if the answer differs, or 0 if it's the same or written."""
    asked = ask(path.parent, "data.calls", "-d", path.with_suffix(".rego").name)
    answer = asked["result"][0]["expressions"][0]["value"]
    wrong = same(answer) != same(read(path.read_text()))
    if write and wrong:
        path.write_text(same(answer) + "\n")
    print(f"{path.name}: 1 answer, {int(wrong)} {'written' if write else 'differ'}")
    return 0 if write else int(wrong)


def main():
    write = "--write" in sys.argv
    named = [Path(name).resolve() for name in sys.argv[1:] if name != "--write"]
    paths = named or sorted(RECORDED.glob("*.jsonl")) + sorted(CASES.glob("*.yaml"))
    paths += [] if named else [RECORDED / "metadata.json"]
    wrong = 0
    (ROOT / ".local").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / ".local") as folder:
        for path in paths:
            if path.stem in ("custom", "print"):
                wrong += policies(Path(folder), path, write)
            elif path.stem == "repeated":
                wrong += repeated(Path(folder), path, write)
            elif path.stem == "locations":
                wrong += locations(Path(folder), path, write)
            elif path.suffix == ".jsonl":
                wrong += recording(Path(folder), path, write)
            elif path.suffix == ".json":
                wrong += metadata(path, write)
            else:
                wrong += cases(Path(folder), path)
    return 1 if wrong else 0


sys.exit(main())
