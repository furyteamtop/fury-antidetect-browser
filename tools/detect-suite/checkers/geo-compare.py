#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright 2026 Bogdan Shapovalov and the Fury authors

"""Where each geo database puts one exit IP, and which clock each implies.

usage: geo-compare.py <ip> [path/to/dbip-city-lite.mmdb]

For a "Timezone spoofed" / "Local vs System time" report: the profile's zone
comes from DB-IP (plus ipinfo's when they differ, 0.8.2); checkers read other
databases (pixelscan.net: MaxMind GeoIP2, fv.pro: ipinfo). If these rows
disagree, no zone satisfies every checker, and the report is about the exit.
The IP goes to the public services named below: ask before running it on
somebody else's address.
"""

import ipaddress
import json
import os
import struct
import sys
import urllib.request

DEFAULT_DB = os.path.expanduser("~/Library/Application Support/Fury/geo/dbip-city-lite.mmdb")


def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "geo-compare"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.load(r)


# --- a minimal MMDB reader (enough for DB-IP City Lite) ----------------------
class MMDB:
    def __init__(self, path):
        self.buf = open(path, "rb").read()
        meta_at = self.buf.rfind(b"\xab\xcd\xefMaxMind.com") + 14
        self.meta, _ = self._decode(meta_at, meta_at)
        self.nodes = self.meta["node_count"]
        self.rec = self.meta["record_size"]
        self.tree = self.nodes * self.rec * 2 // 8
        self.data = self.tree + 16

    def _ctrl(self, off):
        c = self.buf[off]; off += 1
        t = c >> 5
        if t == 0:
            t = 7 + self.buf[off]; off += 1
        size = c & 0x1F
        if t != 1:
            if size == 29:
                size = 29 + self.buf[off]; off += 1
            elif size == 30:
                size = 285 + int.from_bytes(self.buf[off:off + 2], "big"); off += 2
            elif size == 31:
                size = 65821 + int.from_bytes(self.buf[off:off + 3], "big"); off += 3
        return t, size, off, c

    def _decode(self, off, base):
        t, size, off, c = self._ctrl(off)
        if t == 1:  # pointer
            ss = (c >> 3) & 0x3; v = c & 0x7
            n = ss + 1
            raw = self.buf[off:off + n]; off += n
            if ss == 0: p = (v << 8) | raw[0]
            elif ss == 1: p = ((v << 16) | int.from_bytes(raw, "big")) + 2048
            elif ss == 2: p = ((v << 24) | int.from_bytes(raw, "big")) + 526336
            else: p = int.from_bytes(raw, "big")
            val, _ = self._decode(base + p, base)
            return val, off
        if t == 2:
            return self.buf[off:off + size].decode("utf-8", "replace"), off + size
        if t == 3:
            return struct.unpack(">d", self.buf[off:off + 8])[0], off + 8
        if t == 4:
            return self.buf[off:off + size], off + size
        if t in (5, 6, 9, 10):
            return int.from_bytes(self.buf[off:off + size], "big"), off + size
        if t == 7:
            d = {}
            for _ in range(size):
                k, off = self._decode(off, base)
                d[k], off = self._decode(off, base)
            return d, off
        if t == 8:
            return int.from_bytes(self.buf[off:off + size], "big", signed=True), off + size
        if t == 11:
            a = []
            for _ in range(size):
                v, off = self._decode(off, base)
                a.append(v)
            return a, off
        if t == 14:
            return bool(size), off
        if t == 15:
            return struct.unpack(">f", self.buf[off:off + 4])[0], off + 4
        raise ValueError(f"mmdb type {t}")

    def _record(self, node, bit):
        r = self.rec
        b = node * r * 2 // 8
        if r == 24:
            o = b + bit * 3
            return int.from_bytes(self.buf[o:o + 3], "big")
        if r == 28:
            mid = self.buf[b + 3]
            if bit == 0:
                return ((mid & 0xF0) << 20) | int.from_bytes(self.buf[b:b + 3], "big")
            return ((mid & 0x0F) << 24) | int.from_bytes(self.buf[b + 4:b + 7], "big")
        o = b + bit * 4
        return int.from_bytes(self.buf[o:o + 4], "big")

    def lookup(self, ip):
        a = ipaddress.ip_address(ip)
        bits = a.packed
        node = 0
        if a.version == 4 and self.meta["ip_version"] == 6:
            for _ in range(96):
                node = self._record(node, 0)
        for i in range(len(bits) * 8):
            if node >= self.nodes:
                break
            node = self._record(node, (bits[i // 8] >> (7 - i % 8)) & 1)
        if node <= self.nodes:
            return None
        off = node - self.nodes - 16 + self.data
        return self._decode(off, self.data)[0]


def main():
    ip = sys.argv[1]
    db = sys.argv[2] if len(sys.argv) > 2 else DEFAULT_DB
    rows = []
    try:
        r = MMDB(db).lookup(ip) or {}
        loc = r.get("location", {})
        rows.append(("DB-IP Lite (profile)", r.get("city", {}).get("names", {}).get("en"),
                     f"{loc.get('latitude')},{loc.get('longitude')}", "(zone from coords in the agent)"))
    except Exception as e:
        rows.append(("DB-IP Lite (profile)", f"error: {e}", "", ""))
    for name, url, f in [
        ("ipinfo.io (fv.pro)", f"https://ipinfo.io/{ip}/json", lambda j: (j.get("city"), j.get("loc"), j.get("timezone"))),
        ("ip-api.com", f"http://ip-api.com/json/{ip}?fields=city,lat,lon,timezone", lambda j: (j.get("city"), f"{j.get('lat')},{j.get('lon')}", j.get("timezone"))),
        ("ipwho.is", f"https://ipwho.is/{ip}", lambda j: (j.get("city"), f"{j.get('latitude')},{j.get('longitude')}", (j.get("timezone") or {}).get("id"))),
        ("geojs.io", f"https://get.geojs.io/v1/ip/geo/{ip}.json", lambda j: (j.get("city"), f"{j.get('latitude')},{j.get('longitude')}", j.get("timezone"))),
    ]:
        try:
            rows.append((name, *f(get(url))))
        except Exception as e:
            rows.append((name, f"error: {e}", "", ""))
    for row in rows:
        print("  ".join(str(x) if x is not None else "-" for x in row))
    print("MaxMind GeoIP2 (pixelscan.net): paid, not queried here; open pixelscan.net through the exit.")


if __name__ == "__main__":
    main()
