#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright 2026 Bogdan Shapovalov and the Fury authors
"""--disable-extensions-except keeps the profile's other extensions on.

The agent loads a profile's own extensions with --load-extension and
--disable-extensions-except naming the same list. Upstream, the second switch
also turns off every extension it does not name: what the user installed from
the Web Store, and Docs Offline (patch 0907). Checked here:

  * with a Fury config, an unpacked extension that --load-extension names but
    --disable-extensions-except does not still runs (it stands in for any
    extension the profile already has);
  * the named one runs too;
  * Docs Offline still arrives in a new profile launched that way (needs the
    Web Store; up to 150 s);
  * control: with no config the unnamed extension stays off, as upstream.

Usage: core/verify/verify-0908.py <core binary>
"""

import json
import os
import shutil
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from harness import Claims, launch  # noqa: E402

CORE = sys.argv[1]
DOCS = "ghbmnnjooekpmoecnnnilnnbdlolhkhi"
WAIT = 150

PROBE = (
    "fetch('chrome-extension://%s/page_embed_script.js')"
    ".then(() => true, () => false)" % DOCS
)
MARKS = ("JSON.stringify(['named', 'other'].map("
         "n => document.documentElement.getAttribute('data-fury-' + n)))")


def extension(root, name):
    """An unpacked extension whose content script marks every page it runs on."""
    path = os.path.join(root, name)
    os.makedirs(path)
    json.dump({
        "manifest_version": 3,
        "name": "fury verify " + name,
        "version": "1.0",
        "content_scripts": [{"matches": ["<all_urls>"], "js": ["c.js"],
                             "run_at": "document_start"}],
    }, open(os.path.join(path, "manifest.json"), "w"))
    open(os.path.join(path, "c.js"), "w").write(
        "document.documentElement.setAttribute('data-fury-%s', '1');" % name)
    return path


def marks(s):
    """Which of the two extensions ran on the page, reloading until both or 30 s."""
    got = [None, None]
    for _ in range(10):
        got = json.loads(s.js(MARKS))
        if all(got):
            break
        s.js("location.reload(), true")
        time.sleep(3)
    return [bool(x) for x in got]


def main():
    claims = Claims("0908 — --disable-extensions-except keeps the rest", CORE)
    root = tempfile.mkdtemp(prefix="fury-verify-ext-")
    named, other = extension(root, "named"), extension(root, "other")
    flags = (
        "--disable-background-networking",
        f"--disable-extensions-except={named}",
        f"--load-extension={named},{other}",
    )
    try:
        with launch(CORE, {"locale": {"timezone": "Europe/Berlin"}}, extra_args=flags) as s:
            ran = marks(s)
            docs = False
            deadline = time.time() + WAIT
            while time.time() < deadline and not docs:
                docs = s.js(PROBE) is True
                if not docs:
                    time.sleep(5)
        print(f"  configured: named ran {ran[0]}, other ran {ran[1]}, Docs Offline {docs}")
        claims.check(ran[0], "the extension --disable-extensions-except names runs")
        claims.check(ran[1], "an extension it does not name runs too")
        claims.check(docs, f"Docs Offline arrives within {WAIT} s beside them")

        with launch(CORE, None, extra_args=flags) as s:
            ran = marks(s)
        print(f"  unconfigured: named ran {ran[0]}, other ran {ran[1]}")
        claims.control(ran[0] and not ran[1],
                       "with no config only the named extension runs, as upstream")
    finally:
        shutil.rmtree(root, ignore_errors=True)

    return claims.done()


if __name__ == "__main__":
    sys.exit(main())
