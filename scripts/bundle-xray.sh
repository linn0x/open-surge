#!/bin/bash
# Install the unmodified Xray-core macOS release before signing the app.
set -euo pipefail
app=$1
stage=$2
version=26.3.27
# SHA-256 digests published by XTLS for these two release assets.
case "$(uname -m)" in
  arm64) asset=Xray-macos-arm64-v8a.zip
         sha=2e93a67e8aa1936ecefb307e120830fcbd4c643ab9b1c46a2d0838d5f8409eaf ;;
  x86_64) asset=Xray-macos-64.zip
          sha=f5b0471d3459eff1b82e48af0aeac186abcc3298210070afbbbd8437a4e8b203 ;;
  *) echo "No pinned Xray release for this architecture." >&2; exit 1 ;;
esac
upstream=https://github.com/XTLS/Xray-core
url="$upstream/releases/download/v$version/$asset"
archive=${OPEN_SURGE_XRAY_ARCHIVE:-"$stage/$asset"}
if [[ -z "${OPEN_SURGE_XRAY_ARCHIVE:-}" ]]; then
  /usr/bin/curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --connect-timeout 15 --max-time 240 --retry 2 --output "$archive" "$url"
fi
actual=$(/usr/bin/shasum -a 256 "$archive" | awk '{print $1}')
if [[ "$actual" != "$sha" ]]; then
  echo "The Xray release archive does not match the pinned SHA-256." >&2
  exit 1
fi
binary="$app/Contents/MacOS/xray"
notice="$app/Contents/Resources/Licenses/github.com/xtls/xray-core@v$version"
mkdir -p "$notice"
/usr/bin/unzip -p "$archive" xray > "$binary"
chmod 755 "$binary"
/usr/bin/unzip -p "$archive" LICENSE > "$notice/LICENSE"
/usr/bin/unzip -p "$archive" README.md > "$notice/README.md"
cat > "$notice/SOURCE.txt" <<EOF
Xray-core $version, published by the XTLS project.
Corresponding source: $upstream/tree/v$version
Source archive: $upstream/archive/refs/tags/v$version.tar.gz
Binary release: $url
Release archive SHA-256: $sha
The bundled xray is the upstream executable, re-signed for this application.
EOF
/usr/bin/codesign --force --sign - --identifier net.opensurge.mac.xray "$binary"
