"""Asks OPA 1.22.2 again for the answers that the tests hold.

    OPA=<path> python3 crates/rego-rust-bench/recorded.py [--write] [file ...]

It reads the recorded calls (`tests/it/recorded` of the core) and our
own cases (`cases/ours`), and says which answers are not OPA's. With `--write`
it puts OPA's answers into the recorded calls: write a new line as
`{"call": "..."}`, or `{"policy": "..."}` in `custom.jsonl`, `print.jsonl`,
`repeated.jsonl`, and `locations.jsonl`, and its answer is filled in. The answers of `cases/ours`
are only compared, so that the comments in those files stay.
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
# What the policies of `custom.jsonl` and `print.jsonl` get.
INPUT = '{"id": 7}'


class Number(str):
    """A number as it is written: `1.0` is not `1`."""


def read(text):
    return json.loads(text, parse_int=Number, parse_float=Number)


def same(value):
    """The value as text, with each number as written and no order of keys."""
    if isinstance(value, dict):
        parts = sorted(f"{json.dumps(k)}:{same(v)}" for k, v in value.items())
        return "{" + ",".join(parts) + "}"
    if isinstance(value, list):
        return "[" + ",".join(map(same, value)) + "]"
    return str(value) if isinstance(value, Number) else json.dumps(value)


def spaced(value):
    """The same with OPA's spaces between the parts."""
    if isinstance(value, dict):
        return "{" + ", ".join(f"{json.dumps(k)}: {spaced(v)}" for k, v in value.items()) + "}"
    if isinstance(value, list):
        return "[" + ", ".join(map(spaced, value)) + "]"
    return str(value) if isinstance(value, Number) else json.dumps(value)


def ask(folder, query, *options):
    """What `opa eval` prints, and the text of it. No answer needs much
    memory or time."""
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
    """OPA's answers to these calls, `None` where it has none. OPA refuses a
    policy as a whole, so one that it refuses is asked in two halves."""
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
    # Not `splitlines`: a call may hold one of the characters it parts at.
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
            lines[at] = f'{{"call": {text}, "answer": {same(answer)}}}' if has else f'{{"call": {text}}}'
        else:
            print(f"{path.name}:{at + 1}: OPA gives {same(answer) if has else 'no value'}")
    if write and wrong:
        path.write_text("\n".join(lines) + "\n")
    print(f"{path.name}: {len(lines)} calls, {wrong} {'written' if write else 'differ'}")
    return 0 if write else wrong


def policy(folder, text, *options):
    """What OPA gives for `data.t.p`, or its first error's code, and what it
    prints. Its index stays on: which rules print hangs on it."""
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
    """`acme.next(x)` as a signature of `x`, which differs with each call. The key is
    that of RFC 7515, appendix A.3."""
    sign = r'io.jwt.encode_sign({"alg": "ES256"}, {"a": \1}, data.key)'
    return re.sub(r"acme\.next\(([^()]*)\)", sign, text)


def repeated(folder, path, write):
    """The answers to policies with a call that gives something else each time."""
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
    """The answers to whole policies, by default and in strict mode."""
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
    """Where the first error of each policy is in strict mode: `t.rego:3:1`."""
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
    """OPA's answer to a case, in the case's own words."""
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
    """The one answer that is a file of its own, to the policy beside it."""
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
