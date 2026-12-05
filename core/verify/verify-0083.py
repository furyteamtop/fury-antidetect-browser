#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright 2026 Bogdan Shapovalov and the Fury authors
"""document.lastModified, the clock 0080 did not reach.

Blink formats it with base::Time::LocalExplode, which asks the OS. With the
profile in another zone than the machine, the string came out hours away from
Date, and fingerprint-scan.com scores exactly that difference. Checked here:

  * parsed back by Date (which reads it as profile-local time), it lands on
    now: the two clocks are one;
  * its hour is the profile zone's hour, not this machine's;
  * unconfigured, the build still answers from the OS (and agrees with Date
    there too, because both are the host's).

Usage: core/verify/verify-0083.py <core binary>
"""

import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from harness import Claims, launch  # noqa: E402

CORE = sys.argv[1]

# No daylight saving, and far from wherever this runs: Honolulu is UTC-10.
# Anywhere east of UTC-6 or west of UTC+14 is several hours from it.
ZONE = "Pacific/Honolulu"

READ = """
(() => {
  const lm = document.implementation.createHTMLDocument('').lastModified;
  const now = Date.now();
  return JSON.stringify({
    lm,
    delta: Math.round((Date.parse(lm) - now) / 60000),
    lmHour: Number(lm.split(' ')[1].split(':')[0]),
    zoneHour: Number(new Intl.DateTimeFormat('en-US', {
      timeZone: %s, hour: '2-digit', hourCycle: 'h23'}).format(new Date(now))),
  });
})()
"""


def main():
    claims = Claims("0083 — document.lastModified", CORE)
    host_hour = time.localtime().tm_hour

    with launch(CORE, {"locale": {"timezone": ZONE}}) as s:
        got = json.loads(s.js(READ % json.dumps(ZONE)))
        print(f"  measured: {got}, this machine's hour {host_hour}")
        claims.check(abs(got["delta"]) <= 1,
                     f"Date.parse(lastModified) is now, within a minute "
                     f"(got {got['delta']} min; -720 was the bug)")
        claims.check(got["lmHour"] == got["zoneHour"],
                     f"its hour is {ZONE}'s hour (got {got['lmHour']}, "
                     f"zone {got['zoneHour']})")
        claims.check(got["lmHour"] != host_hour,
                     f"and not this machine's ({host_hour}); run where the host "
                     f"is not on UTC-10")

    with launch(CORE, None) as s:
        bare = json.loads(s.js(READ % json.dumps(ZONE)))
        print(f"  unconfigured: {bare}")
        claims.control(bare["lmHour"] == host_hour and abs(bare["delta"]) <= 1,
                       f"an unconfigured build answers from the host's clock "
                       f"(hour {bare['lmHour']}, host {host_hour})")

    return claims.done()


if __name__ == "__main__":
    sys.exit(main())
