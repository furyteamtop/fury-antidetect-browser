#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright 2026 Bogdan Shapovalov and the Fury authors

"""What each checker concluded, one run per column-block, and the flags only Fury has.

usage: verdict.py <chrome run> <fury run> [more runs]
A line marked !! is a flag in a Fury run that the real-Chrome run (the first
argument) does not have: that is a defect. A flag both have is the checker's,
not ours (see README, "Fires on real Chrome too").
"""
import re, sys, os, json
HERE = os.path.dirname(os.path.abspath(__file__))
def lines(t): return [l.strip() for l in t.split("\n") if l.strip()]
def after(L, key, n=1):
    for i,l in enumerate(L):
        if key in l: return " ".join(L[i:i+1+n])
    return "-"
def flags_after(L, bad, window=4, names_back=3):
    out=[]
    for i,l in enumerate(L):
        if l in bad: out.append(" / ".join(L[max(0,i-names_back):i]) + " => " + l)
    return out
def pixelscan_net(L):
    i=next((k for k,l in enumerate(L) if l.startswith("Your Browser Fingerprint is")),None)
    if i is None: return ["no verdict"]
    v=[L[i]+" "+L[i+1]]
    for key in ("Browser","Location","Proxy","Fingerprint","Bot check"):
        for k in range(i, min(i+40,len(L))):
            if L[k]==key: v.append(f"{key}: {L[k-1]}"); break
    return v
def dev_bot(L):
    v=[after(L,"signals triggered",0)]
    for i,l in enumerate(L):
        if l=="Detected": v.append("DETECTED "+L[i-2])
    return v
def dev_cons(L):
    v=[after(L,"checks passed",0)]
    for i,l in enumerate(L):
        if l=="FAIL": v.append("FAIL "+L[i-3]+" | "+(L[i+1][:140] if i+1<len(L) else ""))
    return v
def iphey(L): return [after(L,"Your Digital Identity",1)] + [f"{k}: {after(L,k,1).split(' ',1)[-1]}" for k in ("HARDWARE","SOFTWARE","LOCATION")] + [next((L[i-1]+" MX" for i,l in enumerate(L) if l=="MX SCORE"),"-")]
def bscan(L):
    v=[after(L,"Browser fingerprint authenticity",0)]
    for i,l in enumerate(L):
        if re.fullmatch(r"-\d+%",l): v.append(l+" "+L[i-1])
    return v
def bscan_bot(L):
    v=["Test Results: "+after(L,"Test Results:",1).split(" ",2)[-1]]
    for i,l in enumerate(L):
        if l in ("Abnormal","Detected","Robot","Yes") : v.append("BAD "+L[i-1])
    return v
def fvpro(L):
    return [l for l in L if re.fullmatch(r"\d+%",l)][:4] + [l for l in L if "not the latest" in l or "Timezone" in l][:4]
def creep(L):
    return [l for l in L if "headless" in l.lower() or "stealth" in l.lower() or l.startswith("lies") or "trash" in l.lower()][:8]
def fp(L):
    v=[]
    for k in ("Bot","VPN","Browser Tampering","Virtual Machine","Developer Tools","Privacy Settings","Incognito Mode","Suspect Score","Proxy Detection","Confidence Score"):
        for l in L:
            parts=l.split("\t")
            if parts[0].strip()==k:
                i=L.index(l); rest=parts[1].strip() if len(parts)>1 else ""
                v.append(k+": "+(rest or L[i+1])[:90]); break
    return v
def sanny(L): return [l for l in L if "failed" in l.lower() or "\tWARN" in l or "\tFAIL" in l][:10] or ["no failed"]
def dabi(L): return [after(L,"Are you a bot?",1)] + [l for l in L if l.endswith(": true,") or l.endswith(": true")]
def rebrowser(L): return [l[:140] for l in L if l.startswith("🔴") or l.startswith("🟡")] or ["no red"]
def incol(L): return [l[:140] for l in L if re.search(r"\bFAIL\b",l)][:15] or ["no FAIL"]
def ipf(L):
    v=[after(L,"Human Score",0)]
    for i,l in enumerate(L):
        if l in ("Missing","Detected","Flagged","Suspicious","Mismatch","Failed","Anomaly","Not native","Inconsistent","Tampered"): v.append("FLAG "+L[i-2]+" => "+l)
    return v
def scrap(L):
    v=[" ".join(L[i-1:i+1]) for i,l in enumerate(L) if l in ("DETECTED SIGNALS","SUSPICIOUS SIGNALS")]
    for i,l in enumerate(L):
        if l in ("SUSPICIOUS","DETECTED"): v.append(l+" "+L[i-1]+" = "+(L[i+1] if i+1<len(L) else ""))
    return v
def fpscan(L):
    i=next((k for k,l in enumerate(L) if l=="Bot score"),None)
    v=[f"Bot score {L[i+1]} {L[i+3]}" if i is not None and i+3<len(L) else "Bot score -"]
    for i,l in enumerate(L):
        if re.fullmatch(r"\+\d+",l): v.append(L[i-1]+" "+l+" "+L[i+1])
    return v
P={"pixelscan-net":pixelscan_net,"pixelscan-dev-bot":dev_bot,"pixelscan-dev-cons":dev_cons,"iphey":iphey,"browserscan":bscan,"browserscan-bot":bscan_bot,"fvpro":fvpro,"creepjs":creep,"fp-playground":fp,"sannysoft":sanny,"dabi-bot":dabi,"rebrowser":rebrowser,"incolumitas":incol,"ipfighter":ipf,"scrapfly":scrap,"fpscan":fpscan}
def norm(x): return re.sub(r"[\d.]+", "#", x)
BAD = re.compile(r"looks like a bot|detected|fail|inconsistent|spoofed|unreliable|suspicious|missing|flag|-\d+%|🔴|🟡|: true|bot\b|tamper|headless|vpn|virtual machine|developer tools", re.I)
GOOD = re.compile(r"looks like a person|not detected|no \w+ detected|0 detected|^no failed|no red|no fail|is consistent|: not detected|0% (headless|stealth)|test results: normal|you are human", re.I)
def bad(x): return bool(BAD.search(x)) and not GOOD.search(x)
runs=sys.argv[1:]
only_fury=0
for site,fn in P.items():
    print(f"## {site}")
    base=None
    for r in runs:
        p=os.path.join(HERE,"out",r,site+".txt")
        if not os.path.exists(p): print(f"  [{r}] (none)"); continue
        got=fn(lines(open(p).read()))
        if base is None: base={norm(x) for x in got}
        for x in got:
            new = r!=runs[0] and norm(x) not in base and bad(x)
            only_fury += new
            print(f"  {'!!' if new else '  '}[{r}] {x}")
# The page's own values, read by sweep.py on example.com: the ones checkers
# compare, with the window frame worked out (05.12.2026: a frameless window
# taller than the screen, see overrides.rs WINDOW_CHROME_KEYS).
def frame(sig):
    ow, oh, iw, ih = sig["outer"]; sw, sh, aw, ah = sig["screen"]
    v = [f"frame {ow-iw}x{oh-ih} (outer {ow}x{oh}, inner {iw}x{ih}, screen {sw}x{sh})"]
    if oh > sh or ow > sw + 16: v.append("window larger than the screen")
    if ow == iw and ow < aw: v.append("frameless window that is not maximized")
    return v
print("## page values")
base=None
for r in runs:
    p=os.path.join(HERE,"out",r,"_signals.json")
    if not os.path.exists(p): print(f"  [{r}] (none)"); continue
    sig=json.load(open(p))
    got=frame(sig)+[f"chrome keys {sig.get('chromeKeys')} runtime {sig.get('runtime')}", f"plugins {sig.get('plugins')} webdriver {sig.get('webdriver')}", f"docs offline {sig.get('docsOffline')}",
        # document.lastModified against Date, in minutes: 0 in any browser
        # whose clocks are one; -720 was Fury before patch 0083 (host zone).
        f"clock lastModified-Date {sig.get('lmDelta')} min",
        "permissions "+" ".join(f"{k[5:]}={v}" for k,v in sig.items() if k.startswith("perm_"))]
    if base is None: base={norm(x) for x in got}
    for x in got:
        new = r!=runs[0] and norm(x) not in base and ("larger" in x or "frameless" in x or x.startswith(("chrome keys","plugins","permissions","docs offline","clock")))
        only_fury += new
        print(f"  {'!!' if new else '  '}[{r}] {x}")

print(f"\n{only_fury} line(s) differ from real Chrome (!!). Scores and hashes differ by design; read the !! lines.")
