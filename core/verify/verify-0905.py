#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright 2026 Bogdan Shapovalov and the Fury authors
"""The profile badge in the tab strip does not break the strip's child list.

GetChildrenInZOrder() of the tab strip region has to name every child, and
views checks the count at each paint. Until 0.11.0 the badge was a child it did
not name: a window with a profile name wrote "Check failed: children_.size()
== children.size() (6 vs. 5)" and a crash report per start, and Chromium 163
turns that check into a crash. Checked here, from the core's own log:

  * a window with a profile name opens and paints with no failed check;
  * a second window of the same profile too;
  * control: the log is really written, and a profile without a name, which has
    no badge, logs no failed check either.

That the badge is drawn is not checked here: nothing outside the browser's own
UI can see it.

Usage: core/verify/verify-0905.py <core binary>
"""

import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from harness import Claims, launch  # noqa: E402

CORE = sys.argv[1]


def failed_checks(config):
    """(log size, the lines about failed checks) after two painted windows."""
    log = os.path.join(tempfile.mkdtemp(prefix="fury-verify-0905-"), "core.log")
    flags = ("--enable-logging", f"--log-file={log}")
    with launch(CORE, config, page="data:text/html,one", extra_args=flags) as s:
        s.ws.call("Target.createTarget",
                  {"url": "data:text/html,two", "newWindow": True})
        time.sleep(4)
    text = open(log, errors="replace").read() if os.path.exists(log) else ""
    return len(text), [l for l in text.splitlines() if "Check failed" in l]


def main():
    claims = Claims("0905 — the profile badge and the child list", CORE)
    size, lines = failed_checks({"window": {"profileName": "Verify 0905"}})
    for line in lines[:5]:
        print("      " + line)
    claims.check(size and not lines,
                 f"two windows with a profile name: {len(lines)} failed checks")
    size, lines = failed_checks({"window": {}})
    for line in lines[:5]:
        print("      " + line)
    claims.control(size and not lines,
                   f"without a name, a log of {size} bytes and "
                   f"{len(lines)} failed checks")
    return claims.done()


if __name__ == "__main__":
    sys.exit(main())
