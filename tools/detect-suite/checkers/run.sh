#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright 2026 Bogdan Shapovalov and the Fury authors
#
# Every public checker, real Google Chrome and Fury side by side, on the
# Windows build box, through one exit (this Mac's IP, reverse SOCKS).
#
#   tools/detect-suite/checkers/run.sh [run-name] [persona] [seed]
#
# FURY_BOX_AGENT=/c/fury-ck runs a test build of the agent instead.
# FURY_BOX_CORE='C:\fury\core-lm\Fury\chrome.exe' sweeps a core under test.
# FURY_KINDS="chrome bare fury" adds the Fury core with no config (the engine
# apart from the persona); chrome must stay first, it is the reference.
# Needs: FURY_BOX (user@host), the box agent and dist-core of the release under test (winrel.sh
# leaves both), ~/.ssh/fury_winbuild. Opens no window on this Mac.
# Takes ~25 minutes: ~12 per browser.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
RUN=${1:-$(date +%m%d-%H%M)}
PERSONA=${2:-windows-11-rtx4060-1920x1080}
SEED=${3:-31}
BOX=${FURY_BOX:?set FURY_BOX=user@host of the Windows build box}
KEY=${FURY_BOX_KEY:-$HOME/.ssh/fury_winbuild}
SSH=(ssh -i "$KEY" -o ConnectTimeout=15)

# The profile's clock must follow the exit, or pixelscan/browserscan/iphey
# report the test setup instead of the browser.
EXIT_JSON=$(curl -s https://ipinfo.io/json)
TZ_EXIT=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["timezone"])' "$EXIT_JSON")
EXIT_IP=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["ip"])' "$EXIT_JSON")
AGENT_DIR=${FURY_BOX_AGENT:-/c/fury}
echo "exit zone: $TZ_EXIT  persona: $PERSONA  seed: $SEED  run: $RUN  agent: $AGENT_DIR"

"${SSH[@]}" -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -N -R 1080 -L 9444:127.0.0.1:9444 "$BOX" &
TUNNEL=$!
trap 'kill $TUNNEL 2>/dev/null; "${SSH[@]}" "$BOX" "taskkill /F /IM chrome.exe & taskkill /F /IM fury-agent.exe" >/dev/null 2>&1 || true' EXIT
sleep 3

scp -i "$KEY" -q "$HERE/box-launch.sh" "$BOX:C:/fury/ck-launch.sh"
"${SSH[@]}" "$BOX" "del C:\\fury\\ck-patch.json" >/dev/null 2>&1 || true
for kind in ${FURY_KINDS:-chrome fury}; do
  name="$RUN-$kind"
  { [ -n "${FURY_BOX_CORE:-}" ] && printf 'set FURY_CK_CORE=%s\r\n' "$FURY_BOX_CORE"
  printf '"C:\\Program Files\\Git\\bin\\bash.exe" -lc "bash /c/fury/ck-launch.sh %s %s %s %s %s %s %s"\r\n' \
    "$name" "$kind" "$SEED" "$TZ_EXIT" "$PERSONA" "$EXIT_IP" "$AGENT_DIR"; } > "$HERE/out-launch.bat"
  scp -i "$KEY" -q "$HERE/out-launch.bat" "$BOX:C:/fury/ck-launch.bat"
  # Whatever answered on 9444 before is not the browser under test: stop it
  # and wait for the port to go quiet, or the sweep reads the old one.
  "${SSH[@]}" "$BOX" "taskkill /F /IM chrome.exe & taskkill /F /IM fury-agent.exe" >/dev/null 2>&1 || true
  for _ in $(seq 30); do curl -sf -m 3 127.0.0.1:9444/json/version >/dev/null || break; sleep 2; done
  # WMI, not Start-Process: an SSH session takes its children down with it.
  "${SSH[@]}" "$BOX" "powershell -NoProfile -Command \"Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine='cmd /c C:\\fury\\ck-launch.bat'} | Out-Null\""
  up=""
  for _ in $(seq 60); do up=$(curl -sf -m 3 127.0.0.1:9444/json/version || true); [ -n "$up" ] && break; sleep 2; done
  [ -n "$up" ] || { echo "no browser on 9444 for $name; see C:\\fury\\logs\\ck-$name.log on the box"; exit 1; }
  echo "$up" | grep '"Browser"' || true
  python3 "$HERE/sweep.py" "$name" ${FURY_SITES:-}
done
rm -f "$HERE/out-launch.bat"
runs=(); for kind in ${FURY_KINDS:-chrome fury}; do runs+=("$RUN-$kind"); done
python3 "$HERE/verdict.py" "${runs[@]}" | tee "$HERE/out/$RUN-verdict.txt"
