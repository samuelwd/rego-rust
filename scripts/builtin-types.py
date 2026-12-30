"""Writes the types of OPA's built-in functions, one function a line.

    OPA=<path to opa> python3 scripts/builtin-types.py          # writes the table
    OPA=<path to opa> python3 scripts/builtin-types.py --check  # compares it

The table is crates/rego-rust/src/types/builtins.txt, which is compiled into the
engine and parsed when a type is first needed. The types come from
`opa capabilities --current`, and are written as OPA writes them:
`count(any<string, array[any], object[any: any], set[any]>) number`.
"""

import json
import os
import pathlib
import subprocess
import sys

TABLE = pathlib.Path(__file__).parent.parent / "crates/rego-rust/src/types/builtins.txt"


def write(kind):
    name = kind["type"]
    if name == "array":
        fixed = ", ".join(write(item) for item in kind.get("static", []))
        rest = kind.get("dynamic")
        return name + (f"<{fixed}>" if fixed else "") + (f"[{write(rest)}]" if rest else "")
    if name == "object":
        fixed = ", ".join(
            f"{json.dumps(entry['key'])}: {write(entry['value'])}" for entry in kind.get("static", [])
        )
        rest = kind.get("dynamic")
        rest = f"[{write(rest['key'])}: {write(rest['value'])}]" if rest else ""
        return name + (f"<{fixed}>" if fixed else "") + rest
    if name == "set":
        return name + (f"[{write(kind['of'])}]" if "of" in kind else "")
    if name == "any":
        some = ", ".join(write(one) for one in kind.get("of", []))
        return name + (f"<{some}>" if some else "")
    if name in ("null", "boolean", "number", "string"):
        return name
    sys.exit(f"unknown type {name}")


def line(function):
    kind = function["decl"]
    arguments = [write(argument) for argument in kind.get("args", [])]
    if "variadic" in kind:
        arguments.append(write(kind["variadic"]) + "...")
    result = " " + write(kind["result"]) if "result" in kind else ""
    return f"{function['name']}({', '.join(arguments)}){result}\n"


def main():
    opa = os.environ.get("OPA", "opa")
    known = json.loads(subprocess.check_output([opa, "capabilities", "--current"]))
    table = "".join(line(function) for function in known["builtins"])
    if sys.argv[1:] == ["--check"]:
        if TABLE.read_text() != table:
            sys.exit(f"{TABLE} differs from OPA's")
        return
    TABLE.write_text(table)


main()
