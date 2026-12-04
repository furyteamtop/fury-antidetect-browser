#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright 2026 Bogdan Shapovalov and the Fury authors
"""Check an automation package before you submit it.

    python3 examples/automations/check.py automations/my-automation/
    python3 examples/automations/check.py my-automation.fury

Checks what Fury itself will look at: the manifest's fields and their form,
that the entry script is inside the package, and the things that make Fury
refuse to run a package (links) or ask for approval again after every run
(files written into the package). Passing means the package is well formed,
not that it is reviewed or safe: that is what the pull request review is for.

Standard library only, Python 3.9+. Exits 1 if anything is wrong.
"""

import json
import re
import sys
import tempfile
import zipfile
from pathlib import Path, PurePosixPath

# The automation API this checker knows, the same numbers as AUTOMATION_API and
# OLDEST_AUTOMATION_API in desktop/src-tauri/src/automations.rs (a test there
# keeps them equal). docs/26-creating-automations.md says what the API covers.
AUTOMATION_API = 1
OLDEST_AUTOMATION_API = 1

DRIVES = {"local-api", "mcp", "cdp", "playwright", "puppeteer", "selenium"}
RUNTIMES = {"python", "node"}
FURY = re.compile(r"^(>=)?\s*\d+(\.\d+){0,2}$")
ID = re.compile(r"^[a-z0-9][a-z0-9-]*$")
# Files a run or an editor leaves behind. They would be part of the approval,
# so a package that ships them is asked about again as soon as they change.
LEFTOVERS = {"__pycache__", ".venv", "venv", "node_modules", ".DS_Store", ".git"}


def check(root: Path) -> list:
    problems = []
    say = problems.append

    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        if path.is_symlink():
            say(f"{rel}: a symbolic link. Fury does not run a package with links in it.")
        if path.name in LEFTOVERS or path.suffix == ".pyc":
            say(f"{rel}: leave this out of the package (build output or a local environment).")

    manifest_file = root / "automation.json"
    if not manifest_file.is_file():
        return problems + ["automation.json is missing from the top of the package."]
    try:
        m = json.loads(manifest_file.read_text(encoding="utf-8"))
    except (ValueError, UnicodeDecodeError) as e:
        return problems + [f"automation.json is not valid JSON: {e}"]
    if not isinstance(m, dict):
        return problems + ["automation.json must be an object."]

    for field in ("name", "summary", "author", "entry", "licence", "fury"):
        if not isinstance(m.get(field), str) or not m[field].strip():
            say(f'"{field}" is required and must be a non-empty string.')

    if "id" in m and (not isinstance(m["id"], str) or not ID.match(m["id"])):
        say('"id" must be lower case letters, digits and hyphens, like "warm-up-news-sites".')

    entry = m.get("entry")
    if isinstance(entry, str) and entry:
        parts = PurePosixPath(entry).parts
        if entry.startswith("/") or "\\" in entry or ".." in parts:
            say(f'"entry" ({entry}) must be a path inside the package, with forward slashes.')
        elif not (root / entry).is_file():
            say(f'"entry" names {entry}, which is not in the package.')

    runtime = m.get("runtime")
    if runtime is not None and runtime not in RUNTIMES:
        say(f'"runtime" is "python" or "node", not {runtime!r}.')
    if isinstance(entry, str) and runtime is None and not entry.endswith((".py", ".js", ".mjs")):
        say('Set "runtime" to "python" or "node": the entry script\'s extension does not say which.')

    drives = m.get("drives", [])
    if not isinstance(drives, list) or not all(isinstance(d, str) for d in drives):
        say('"drives" must be a list of strings.')
    else:
        for d in drives:
            if d not in DRIVES:
                say(f'"drives" has {d!r}; use any of {", ".join(sorted(DRIVES))}.')

    requires = m.get("requires", [])
    if not isinstance(requires, list) or not all(isinstance(r, str) for r in requires):
        say('"requires" must be a list of strings, like ["python>=3.9", "playwright"].')

    if not isinstance(m.get("inputs", []), list):
        say('"inputs" must be a list.')

    fury = m.get("fury")
    if isinstance(fury, str) and fury.strip() and not FURY.match(fury.strip()):
        say(f'"fury" is the oldest Fury the package needs, like ">=0.7.9"; {fury!r} is not one.')

    if "api" not in m:
        say(f'"api" is missing. Add "api": {AUTOMATION_API}, the automation API this package is written for.')
    else:
        api = m["api"]
        if not isinstance(api, int) or isinstance(api, bool):
            say(f'"api" is a whole number, like {AUTOMATION_API}.')
        elif api > AUTOMATION_API:
            say(f'"api" is {api}, but the newest automation API is {AUTOMATION_API}.')
        elif api < OLDEST_AUTOMATION_API:
            say(f'"api" is {api}; Fury no longer runs packages older than API {OLDEST_AUTOMATION_API}.')

    return problems


def main(args: list) -> int:
    if not args:
        print(__doc__.strip().split("\n\n")[1])
        return 2
    failed = False
    for arg in args:
        path = Path(arg)
        if path.is_file() and path.suffix in (".fury", ".zip"):
            with tempfile.TemporaryDirectory() as tmp:
                with zipfile.ZipFile(path) as z:
                    links = [i.filename for i in z.infolist() if (i.external_attr >> 16) & 0o170000 == 0o120000]
                    bad = [n for n in z.namelist() if n.startswith("/") or ".." in PurePosixPath(n).parts]
                    if bad or links:
                        problems = [f"{n}: not allowed in a package" for n in bad + links]
                    else:
                        z.extractall(tmp)
                        problems = check(Path(tmp))
        elif path.is_dir():
            problems = check(path)
        else:
            problems = ["not a package folder or a .fury file"]
        if problems:
            failed = True
            print(f"{arg}:")
            for p in problems:
                print(f"  - {p}")
        else:
            print(f"{arg}: ok")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
