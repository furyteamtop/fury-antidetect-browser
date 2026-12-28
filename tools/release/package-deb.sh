#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright 2026 Bogdan Shapovalov and the Fury authors
#
# The Linux package: agent and browser core in one .deb.
#
#   tools/release/package-deb.sh <fury-agent> <fury-core-V-linux-x64.tar.xz> [out dir]
#
# One package, unlike macOS and Windows, because on Linux the core has to be in
# a directory only root writes: Ubuntu 23.10+ gives the browser its sandbox
# through an AppArmor rule that names a path, and a rule naming a path in a home
# directory would hand the same right to anything that can write there.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
agent=${1:?usage: package-deb.sh <fury-agent> <core.tar.xz> [out dir]}
core=${2:?usage: package-deb.sh <fury-agent> <core.tar.xz> [out dir]}
out=${3:-$here/dist}
version=$(awk '/^\[workspace\.package\]/{f=1;next} /^\[/{f=0} f&&/^version/{gsub(/[^0-9.]/,"");print;exit}' "$here/Cargo.toml")
case "$(basename "$core")" in
  "fury-core-$version-linux-x64.tar.xz") ;;
  *) echo "!! the core is not $version, the version of this tree: $core" >&2; exit 1 ;;
esac
said=$("$agent" --version 2>&1 | grep -m1 -oE 'fury-agent [0-9.]+' || true)
[ "$said" = "fury-agent $version" ] || { echo "!! the agent says \"$said\", not $version" >&2; exit 1; }

# The newest glibc symbol the agent asks for decides which systems it starts on.
glibc=$(grep -aoE 'GLIBC_2\.[0-9]+' "$agent" | sort -Vu | tail -1 | cut -d_ -f2)

tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
root="$tmp/root"; src="$here/tools/release/linux"
install -d "$root"/{DEBIAN,opt/fury,usr/bin,usr/lib/systemd/user,usr/share/doc/fury-browser}
tar -C "$root/opt/fury" --no-same-owner -xJf "$core"
[ -x "$root/opt/fury/Fury/chrome" ] || { echo "!! no Fury/chrome in $core" >&2; exit 1; }
install -m 755 "$agent" "$root/opt/fury/fury-agent"
strip "$root/opt/fury/fury-agent"
ln -s ../../opt/fury/fury-agent "$root/usr/bin/fury-agent"
install -m 644 "$src/apparmor-profile" "$root/opt/fury/apparmor-profile"
install -m 644 "$src/fury-agent.service" "$root/usr/lib/systemd/user/fury-agent.service"
install -m 644 "$here/LICENSE" "$root/usr/share/doc/fury-browser/copyright"
install -m 644 "$here/NOTICE" "$root/usr/share/doc/fury-browser/NOTICE"
install -m 755 "$src/postinst" "$src/postrm" "$root/DEBIAN/"

# The libraries are the list Google's own package names for the same engine;
# the old names resolve on Ubuntu 24.04 too, where the t64 packages provide them.
# The version on libasound2 is what makes it ALSA's: without one apt on a clean
# 24.04 took liboss4-salsa-asound2, which provides the same name, and the
# browser died on a missing symbol (28.12.2026).
cat > "$root/DEBIAN/control" <<C
Package: fury-browser
Version: $version
Architecture: amd64
Maintainer: Fury <https://github.com/furyteamtop/fury-antidetect-browser/issues>
Homepage: https://furybrowser.dev
Section: web
Priority: optional
Installed-Size: $(du -sk "$root/opt" | cut -f1)
Depends: ca-certificates, fonts-liberation, libc6 (>= $glibc), libasound2 (>= 1.0.17), libatk-bridge2.0-0, libatk1.0-0, libatspi2.0-0, libcairo2, libcups2, libdbus-1-3, libexpat1, libgbm1, libglib2.0-0, libgtk-3-0, libnspr4, libnss3 (>= 2:3.35), libpango-1.0-0, libudev1, libx11-6, libxcb1, libxcomposite1, libxdamage1, libxext6, libxfixes3, libxkbcommon0, libxrandr2, xdg-utils
Suggests: xvfb, google-chrome-stable
Description: Fury anti-detect browser, agent and browser core
 Browser profiles with their own fingerprint, cookies and proxy, run from the
 command line, a Local API and MCP. There is no window for managing profiles on
 Linux yet.
C
mkdir -p "$out"
deb="$out/fury-browser_${version}_amd64.deb"
dpkg-deb --root-owner-group -Zxz --build "$root" "$deb"
(cd "$out" && sha256sum "$(basename "$deb")" > "$(basename "$deb").sha256")
ls -l "$deb"
