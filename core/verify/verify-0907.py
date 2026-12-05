#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright 2026 Bogdan Shapovalov and the Fury authors
"""The extensions Google Chrome puts in a new profile by itself.

Google Chrome installs Docs Offline (ghbmnnjooekpmoecnnnilnnbdlolhkhi) and
Chrome Web Store Payments (nmmhkkegccagdldgiimedpiccmgmieda) from the Web Store
within a minute of creating a profile. Any page can fetch Docs Offline's
page_embed_script.js; fingerprint-scan.com scores a "Chrome" without it.
Checked here, with --disable-background-networking as the agent passes it:

  * a new profile with a Fury config gets both, and a page sees Docs Offline;
  * they are recorded the way Chrome records them (from the Web Store,
    installed by default);
  * a phone persona gets neither (Chrome on Android has no extensions);
  * a launch with no config stays Chromium: nothing is installed.

Needs the Web Store to be reachable. Takes a few minutes.

Usage: core/verify/verify-0907.py <core binary>
"""

import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from harness import Claims, launch  # noqa: E402

CORE = sys.argv[1]
DOCS = "ghbmnnjooekpmoecnnnilnnbdlolhkhi"
PAYMENTS = "nmmhkkegccagdldgiimedpiccmgmieda"
FLAGS = ("--disable-background-networking",)
WAIT = 150

PROBE = (
    "fetch('chrome-extension://%s/page_embed_script.js')"
    ".then(() => true, () => false)" % DOCS
)


def wait_for_docs(s):
    deadline = time.time() + WAIT
    while time.time() < deadline:
        if s.js(PROBE):
            return True
        time.sleep(5)
    return False


def installed(profile_dir):
    """The extensions the profile recorded, from its prefs files."""
    found = {}
    for name in ("Secure Preferences", "Preferences"):
        path = os.path.join(profile_dir, "Default", name)
        try:
            settings = json.load(open(path))["extensions"]["settings"]
        except (OSError, KeyError, ValueError):
            continue
        for ext_id in (DOCS, PAYMENTS):
            if ext_id in settings:
                found[ext_id] = settings[ext_id]
    return found


def main():
    claims = Claims("0907 — Chrome's default extensions", CORE)

    with launch(CORE, {"locale": {"timezone": "Europe/Berlin"}}, extra_args=FLAGS) as s:
        seen = wait_for_docs(s)
        # Prefs are written on a timer (ImportantFileWriter, 10 s).
        time.sleep(15)
        got = installed(s.dir)
    print(f"  configured: page sees Docs Offline {seen}; recorded {sorted(got)}")
    claims.check(seen, f"a page can fetch Docs Offline's page_embed_script.js within {WAIT} s")
    claims.check(PAYMENTS in got, "Chrome Web Store Payments is installed too")
    for ext_id, rec in got.items():
        claims.check(rec.get("from_webstore") is True and rec.get("was_installed_by_default") is True,
                     f"{ext_id} is recorded as Chrome records it: from the Web Store, "
                     f"installed by default (got from_webstore={rec.get('from_webstore')}, "
                     f"was_installed_by_default={rec.get('was_installed_by_default')})")

    with launch(CORE, {"mobile": {"enabled": True}, "navigator": {"maxTouchPoints": 5}},
                extra_args=FLAGS) as s:
        time.sleep(60)
        phone = installed(s.dir)
    print(f"  phone persona: recorded {sorted(phone)}")
    claims.check(not phone, "a phone persona gets neither")

    with launch(CORE, None, extra_args=FLAGS) as s:
        time.sleep(60)
        bare = installed(s.dir)
    print(f"  unconfigured: recorded {sorted(bare)}")
    claims.control(not bare, "a launch with no config installs nothing, as Chromium")

    return claims.done()


if __name__ == "__main__":
    sys.exit(main())
