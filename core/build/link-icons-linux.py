#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright 2026 Bogdan Shapovalov and the Fury authors
"""Put Fury's icon over Chromium's product logos before a Linux build.

build.sh calls this. Each product_logo_<n>.png keeps the pixel size it has, so
the 200% variants stay right. The monochrome and wordmark files are left alone,
and so is product_logo_32.xpm, which only the .deb/.rpm packages use.
"""
import pathlib
import re

from PIL import Image

core = pathlib.Path(__file__).resolve().parent.parent
assets = core.parent / "assets"
icon = assets / "icon-browser.png"
if not icon.exists():
    icon = assets / "icon.png"
src = Image.open(icon).convert("RGBA")
theme = core / "src/chrome/app/theme"

n = 0
for base in ("chromium", "default_100_percent/chromium", "default_200_percent/chromium"):
    for p in sorted((theme / base).glob("**/product_logo_*.png")):
        if not re.fullmatch(r"product_logo_\d+\.png", p.name):
            continue
        with Image.open(p) as old:
            size = old.size
        src.resize(size, Image.LANCZOS).save(p)
        n += 1
if n == 0:
    raise SystemExit("no product logos found: has the theme moved upstream?")
print(f"    {n} images replaced")
