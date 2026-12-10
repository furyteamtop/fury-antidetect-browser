# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright 2026 Bogdan Shapovalov and the Fury authors

# name, url, seconds to wait.
# Dropped 05.12.2026: kaliiiiiiiiii.github.io/brotector (404), antcpt.com
# score_detector (PHP error), arh.antoinevastel.com areyouheadless (502),
# whoer.net (Runtime.evaluate never returns there; open it by hand).
SITES = [
 ("pixelscan-net", "https://pixelscan.net/fingerprint-check", 45),
 ("pixelscan-dev-bot", "https://pixelscan.dev/bot", 25),
 ("pixelscan-dev-cons", "https://pixelscan.dev/consistency", 30),
 ("iphey", "https://iphey.com/", 40),
 ("browserscan", "https://www.browserscan.net/", 45),
 ("browserscan-bot", "https://www.browserscan.net/bot-detection", 30),
 ("fvpro", "https://fv.pro/", 40),
 ("creepjs", "https://abrahamjuliot.github.io/creepjs/", 50),
 ("fp-playground", "https://demo.fingerprint.com/playground", 40),
 ("sannysoft", "https://bot.sannysoft.com/", 20),
 ("dabi-bot", "https://deviceandbrowserinfo.com/are_you_a_bot", 30),
 ("rebrowser", "https://bot-detector.rebrowser.net/", 30),
 ("incolumitas", "https://bot.incolumitas.com/", 45),
 ("ipfighter", "https://ipfighter.com/bot-detection", 30),
 ("scrapfly", "https://scrapfly.io/web-scraping-tools/automation-detector", 30),
 ("fpscan", "https://fingerprint-scan.com/", 40),
 # Sells itself as a checker for any antidetect browser (10.12.2026, he asked).
 ("antibot", "https://anti.bot/", 150),
]
