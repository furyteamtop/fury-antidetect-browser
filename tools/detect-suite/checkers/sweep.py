#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright 2026 Bogdan Shapovalov and the Fury authors

"""Open each checker in the browser behind CDP port 9444 and save what the page says.

Only Page.navigate and Runtime.evaluate: no Runtime.enable, which iphey and
rebrowser read as automation (what-checkers-catch, 27.09.2026).
usage: sweep.py <run name> [site ...]
"""
import json, sys, time, os, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "..", "core", "verify"))
sys.path.insert(0, HERE)
from cdp import WS
from sites import SITES
run = sys.argv[1]; only = sys.argv[2:]
out = os.path.join(HERE, "out", run); os.makedirs(out, exist_ok=True)
SIG = r"""(async()=>{const r={};try{r.ua=navigator.userAgent;r.chrome=typeof window.chrome;r.chromeKeys=window.chrome?Object.keys(window.chrome):null;r.runtime=window.chrome?typeof window.chrome.runtime:null;r.plugins=navigator.plugins.length;r.webdriver=navigator.webdriver;r.langs=navigator.languages;r.notif=Notification.permission;
for(const n of ['notifications','geolocation','camera','microphone']){try{r['perm_'+n]=(await navigator.permissions.query({name:n})).state}catch(e){r['perm_'+n]='ERR'}}
try{await fetch('chrome-extension://ghbmnnjooekpmoecnnnilnnbdlolhkhi/page_embed_script.js');r.docsOffline=true}catch(e){r.docsOffline=false}
r.outer=[outerWidth,outerHeight,innerWidth,innerHeight];r.screen=[screen.width,screen.height,screen.availWidth,screen.availHeight];r.tz=Intl.DateTimeFormat().resolvedOptions().timeZone;r.lmDelta=Math.round((Date.parse(document.implementation.createHTMLDocument('').lastModified)-Date.now())/60000);r.tzo=new Date().getTimezoneOffset();r.hc=navigator.hardwareConcurrency;r.mem=navigator.deviceMemory;
const c=document.createElement('canvas').getContext('webgl');const d=c&&c.getExtension('WEBGL_debug_renderer_info');r.gl=d?[c.getParameter(d.UNMASKED_VENDOR_WEBGL),c.getParameter(d.UNMASKED_RENDERER_WEBGL)]:null;
r.uad=navigator.userAgentData?await navigator.userAgentData.getHighEntropyValues(['platform','platformVersion','fullVersionList','architecture','bitness','model','wow64','formFactors']):null;}catch(e){r.err=String(e)}return JSON.stringify(r)})()"""
def page():
    for _ in range(60):
        try:
            ps = json.load(urllib.request.urlopen("http://127.0.0.1:9444/json/list", timeout=5))
            p = [p for p in ps if p.get("type") == "page"]
            if p: return WS(p[0]["webSocketDebuggerUrl"], timeout=40)
        except Exception as e: pass
        time.sleep(2)
    raise SystemExit("no page")
ws = page()
def ev(expr, aw=False):
    r = ws.call("Runtime.evaluate", {"expression": expr, "returnByValue": True, "awaitPromise": aw})
    return r.get("result", {}).get("value")
for name, url, wait in SITES:
    if only and name not in only: continue
    t0 = time.time()
    try:
        ws.call("Page.navigate", {"url": url})
        time.sleep(wait)
        txt = ev("document.body ? document.body.innerText : ''") or ""
        open(os.path.join(out, name + ".txt"), "w").write(url + "\n" + txt)
        print(f"{name}: {len(txt)} chars, {time.time()-t0:.0f}s", flush=True)
    except Exception as e:
        print(f"{name}: ERR {e!r}", flush=True)
        try: ws.close()
        except: pass
        ws = page()
try:
    ws.call("Page.navigate", {"url": "https://example.com/"}); time.sleep(5)
    open(os.path.join(out, "_signals.json"), "w").write(ev(SIG, True) or "null")
    print("signals saved")
except Exception as e: print("signals ERR", e)
