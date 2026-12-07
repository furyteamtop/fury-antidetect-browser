# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright 2026 Bogdan Shapovalov and the Fury authors
#
# Runs ON the Windows build box (Git Bash), started through WMI by run.sh.
# usage: box-launch.sh <name> <fury|chrome|bare>[-headless] <seed> <timezone> <persona> <exit ip> [agent dir]
# Real Google Chrome gets a throwaway profile and no flags beyond the proxy and
# the debug port; Fury is the packaged core in C:\fury\dist-core (never
# core\src\out: the unpackaged build scored differently, see what-checkers-catch)
# with the agent from <agent dir>\target\release (C:\fury, winrel.sh's tree,
# unless a test build is named). --exit-ip gives WebRTC the exit the app's
# launch would (patch 0071); without it the page gathers nothing.
name=$1; kind=$2; seed=$3; tz=$4; persona=$5; exit_ip=$6; agent=${7:-/c/fury}
exec >/c/fury/logs/ck-$name.log 2>&1
taskkill //F //IM chrome.exe >/dev/null 2>&1; taskkill //F //IM fury-agent.exe >/dev/null 2>&1; sleep 2
H=/c/fury/ck-$name; rm -rf $H; mkdir -p $H
# chrome-headless and fury-headless: the same with --headless=new, to tell what
# any headless Chrome shows from what only a headless Fury does.
hl=""; case $kind in *-headless) hl=--headless=new; kind=${kind%-headless} ;; esac
if [ "$kind" = chrome ]; then
  exec "/c/Program Files/Google/Chrome/Application/chrome.exe" --user-data-dir="C:\\fury\\ck-$name\\profile" \
    --remote-debugging-port=9444 --proxy-server=socks5://127.0.0.1:1080 --no-first-run --no-default-browser-check $hl about:blank
fi
# The Fury core with no config and no agent, launched like Chrome above: what
# the engine does by itself, apart from the persona.
if [ "$kind" = bare ]; then
  exec "/c/fury/dist-core/Fury/chrome.exe" --user-data-dir="C:\\fury\\ck-$name\\profile" \
    --remote-debugging-port=9444 --proxy-server=socks5://127.0.0.1:1080 --no-first-run --no-default-browser-check about:blank
fi
# FURY_CK_CORE (run.sh's FURY_BOX_CORE): a core under test instead of the
# packaged one, e.g. a freshly unpacked build before it is released.
core=${FURY_CK_CORE:-C:\\fury\\dist-core\\Fury\\chrome.exe}
export FURY_HOME="C:\\fury\\ck-$name"
# A persona file in the tree, or a catalogue id the agent resolves itself.
p="C:\\fury\\shared\\personas\\$persona.json"; [ -f "/c/fury/shared/personas/$persona.json" ] || p=$persona
# A bisect: ck-patch.json beside this script is merged over the config
# (fury-agent's FURY_TMP_CONFIG_PATCH); run.sh removes it, exp runs write it.
[ -f /c/fury/ck-patch.json ] && export FURY_TMP_CONFIG_PATCH="$(cat /c/fury/ck-patch.json)"
exec "$agent/target/release/fury-agent.exe" launch "$p" \
  --proxy socks5://127.0.0.1:1080 --debug-port 9444 --seed "$seed" --timezone "$tz" \
  --core "$core" --profile-dir "C:\\fury\\ck-$name\\profile" --url about:blank --exit-ip "$exit_ip" \
  ${hl:+--headless}
