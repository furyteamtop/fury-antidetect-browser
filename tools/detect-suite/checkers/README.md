# checkers — every public detector, Fury next to real Chrome

The question a bug report about a checker needs answered first is not "what
does Fury show" but **"what does real Google Chrome show on the same machine,
through the same exit"**. A flag that real Chrome also gets is the checker's,
and no Fury release fixes it. A flag only Fury gets is ours.

```bash
FURY_BOX=root@<box> tools/detect-suite/checkers/run.sh   # Chrome, then Fury, then the diff
FURY_BOX=root@<box> tools/detect-suite/checkers/run.sh 0812 windows-11-rtx4060-1920x1080 31
```

It runs on the Windows build box (real Intel UHD 630, Chrome installed),
through this Mac's IP as the exit (reverse SOCKS over SSH), with the profile's
zone set to the exit's. Nothing opens on the Mac. About 25 minutes. The last
step prints every checker's verdict for both browsers and marks with `!!` the
flags only Fury has. **A release with a `!!` line is not done.**

| File | What it does |
|---|---|
| `sites.py` | The checkers and how long each needs before it has a verdict |
| `sweep.py` | Opens each one over CDP (Page.navigate + Runtime.evaluate only, never Runtime.enable) and saves the page text to `out/<run>/` |
| `verdict.py` | Pulls the verdict out of each page and diffs Fury against Chrome |
| `box-launch.sh` | Box side: real Chrome on a throwaway profile, or `fury-agent launch` with the packaged core (`FURY_BOX_CORE` in run.sh names another, e.g. a build under test) |
| `run.sh` | Tunnel, both launches, both sweeps, the diff |

A site that changes its page breaks only its parser in `verdict.py`; the raw
text stays in `out/`, so read it before deciding a checker went quiet.

## Fires on real Chrome too: not a Fury defect

Measured 05.12.2026, box, Google Chrome 158.0.8127.91, clean profile, no
extensions, residential exit. Do not "fix" these: making Fury differ from
Chrome to please one checker is what the serious ones look for.

| Checker | What it flags | Why real Chrome gets it |
|---|---|---|
| pixelscan.dev/bot | "Headless Mode: Detected" | Its rule (bundle 645febefb52a53c3.js) is `window.chrome && !window.chrome.runtime`. Stock Chrome 158 has `chrome` = {loadTimes, csi, app} and no `runtime` on an ordinary site: Chromium gives a page `chrome.runtime` only when an installed extension names that site in `externally_connectable` |
| ipfighter.com/bot-detection | "chrome.runtime: Missing" | Same rule |
| scrapfly.io automation-detector | "chrome.runtime: SUSPICIOUS" | Same rule |
| rebrowser bot-detector | 🟡 `headless`, "No pointing device" | Box has no mouse (`any-pointer: none`); a desktop PC with a mouse passes |
| bot.incolumitas.com | `"WEBDRIVER": "FAIL"` (fp-scanner block) | Same line on stock Chrome 158 |
| creepjs | "31% like headless" | A score, not a verdict: stock Chrome 158 read 31% here; "0% headless, 0% stealth" are the ones that matter |
| fingerprint.com playground | "Proxy Detection: residential proxy" | IP reputation for the exit, nothing in the browser |

## Found only in Fury

05.12.2026, Fury 0.8.2 (agent) on the 0.8.1 core, persona windows-11-rtx4060, against the Chrome column above:

| What | Seen by | State |
|---|---|---|
| Window frame from the persona: outer = inner + (0, 139), the persona's maximized window, added to any window. A 988x653 viewport read outer 988x792 on a 768-high screen; Chrome read 1004x748 | fingerprint-scan.com (bot score 98 "Looks like a bot" against Chrome's 34); `verdict.py` "page values" | Agent: where the host draws the persona's OS, the real frame is reported (`overrides.rs`, `WINDOW_CHROME_KEYS`, marker `screen.window = "real"`). Cross-OS keeps the persona's |
| `document.lastModified` in the machine's zone, not the profile's: Blink formats it with `base::Time::LocalExplode` (the OS), patch 0080 moves only ICU/V8. Profile Asia/Tbilisi on a Pacific box: 12 h from `Date` | fingerprint-scan.com `lastModifiedTimezoneDelta` -720, browser +16 (Chrome with the same zone: 0); `verdict.py` "clock lastModified-Date" | Core: patch 0083. Only visible when the profile's zone differs from the host's, so a box on the exit's zone hides it: keep the box on Pacific |
| No Google Docs Offline (`ghbmnnjooekpmoecnnnilnnbdlolhkhi`) or Web Store Payments (`nmmhkkegccagdldgiimedpiccmgmieda`): Chrome installs both into a new profile by itself within minutes, and any page can fetch Docs Offline's `page_embed_script.js` | fingerprint-scan.com `defaultChromeExtension` (Chrome true once installed, Fury always false) | Open |

How the +16 was found, for the next one: fingerprint-scan.com encrypts what it
sends (AES-GCM in `crypto.subtle.encrypt`); a hook on that call before the page
loads gives the plaintext, ~34 KB of labelled values, and diffing that between
Fury and Chrome **set to the same zone** (`tzutil /s` on the box, then back)
left one line. Each experiment was one key at a time through
`FURY_TMP_CONFIG_PATCH`; the zone itself was the one that moved the score.

Not Fury, but the harness: the bare `fury-agent launch` gathered no WebRTC candidates (no exit IP, so patch 0071 announced nothing) and had no Widevine CDM for its first minute (the app stages Chrome's at startup). The CLI now takes `--exit-ip` and stages the CDM the way the app does, so the sweep sees what a user's profile shows.

## Where checkers get the exit's location

The profile's clock comes from DB-IP City Lite (agent `geodb.rs`), with
ipinfo.io's zone offered beside it when the two disagree (0.8.2). Checkers use
other databases, so for an exit the databases disagree on, **no single zone
satisfies all of them**. What each one uses, read from its own traffic on
05.12.2026 on a residential exit that ipinfo, ip-api, ipwho.is and geojs put
in one city and MaxMind GeoIP2 in another, ~300 km away:

| Checker | Source | How we know |
|---|---|---|
| pixelscan.net | MaxMind GeoIP2 (paid: `userType`, `staticIPScore`, `isAnonymousVpn` in `/s/api/ci`) | Names MaxMind's city where every free DB names the other |
| fv.pro | ipinfo.io | Shows ipinfo's exact coordinates |
| browserscan.net | not MaxMind | The free DBs' city and postcode |
| fingerprint.com | its own | The free DBs' city |

"Proxy detected" on pixelscan.net is MaxMind's anonymous-IP flags for the
exit. It is about the proxy, and only another proxy changes it.
