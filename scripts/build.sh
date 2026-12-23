#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
output_dir=${OPEN_SURGE_OUTPUT_DIR:-"$PWD/build"}
mkdir -p "$output_dir"
output_dir=$(cd "$output_dir" && pwd)
swift build -c release --product ScriptRuntime
stage=$(mktemp -d "$output_dir/.stage.XXXXXX")
trap 'rm -rf "$stage"' EXIT
app="$stage/Open Surge.app"
mkdir -p "$app/Contents/"{Applications,MacOS,Resources}
ln -s ../MacOS/OpenSurge "$app/Contents/Applications/surge-cli"
ln -s ../MacOS/OpenSurge "$app/Contents/Applications/open-surge"
cp "$(swift build -c release --show-bin-path)/ScriptRuntime" "$app/Contents/MacOS/"
codesign --force --sign - "$app/Contents/MacOS/ScriptRuntime"

build_helper() {
  local module=$1 binary=$2 target=${3:-.}
  (cd "$module"
   CGO_ENABLED=1 go build -mod=readonly -trimpath -ldflags="-s -w" -o "$app/Contents/MacOS/$binary" "$target"
   go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}}@{{.Version}} {{.Dir}}{{end}}{{end}}' "$target" | sort -u |
     while read -r name dir; do
       [[ -n "$name" ]] || continue
       for license in "$dir"/LICENSE* "$dir"/COPYING* "$dir"/NOTICE*; do
         [[ -f "$license" ]] || continue
         mkdir -p "$app/Contents/Resources/Licenses/$name"
         target="$app/Contents/Resources/Licenses/$name/${license##*/}"
         [[ -e "$target" ]] || cp "$license" "$target"
       done
     done
  )
  codesign --force --sign - "$app/Contents/MacOS/$binary"
}
build_helper NativeCore open-surge-core
build_helper NativeCore route-helper ./cmd/route-helper
scripts/bundle-xray.sh "$app" "$stage"
geo="$app/Contents/Resources/GeoIP"
mkdir -p "$geo"
(cd Resources/GeoIP && shasum -a 256 -c SHA256SUMS)
gzip -dc Resources/GeoIP/dbip-country-lite-2026-12.mmdb.gz > "$geo/Country.mmdb"
gzip -dc Resources/GeoIP/dbip-asn-lite-2026-12.mmdb.gz > "$geo/ASN.mmdb"
cp Resources/GeoIP/NOTICE.txt "$geo/"
# The running host authenticates the exact packaged binaries from read-only
# Mach-O data. Both signatures must be final before capturing their hashes.
if [[ -n "${OPEN_SURGE_SIGN_IDENTITY:-}" ]]; then
  codesign --force --options runtime --timestamp --sign "$OPEN_SURGE_SIGN_IDENTITY" --identifier net.opensurge.mac.core "$app/Contents/MacOS/open-surge-core"
  codesign --force --options runtime --timestamp --sign "$OPEN_SURGE_SIGN_IDENTITY" --identifier net.opensurge.mac.route-helper "$app/Contents/MacOS/route-helper"
fi
route_hashes="$stage/route-hashes"
{
  /usr/bin/shasum -a 256 "$app/Contents/MacOS/route-helper" | awk '{print $1}'
  for executable in route-helper open-surge-core; do
    /usr/bin/codesign -dvvv "$app/Contents/MacOS/$executable" 2>&1 | awk -F= '$1=="CDHash"{print $2}'
  done
} > "$route_hashes"
python3 - "$route_hashes" <<'PYHASH'
import pathlib,re,sys
hashes=pathlib.Path(sys.argv[1]).read_text().splitlines()
if len(hashes)!=3 or not all(re.fullmatch("[0-9a-f]{%d}" % n,h) for h,n in zip(hashes,(64,40,40))):
    raise SystemExit("Could not pin route-helper and core identities")
PYHASH
if [[ ${OPEN_SURGE_UPDATES:-0} == 1 ]]; then
  : "${OPEN_SURGE_SIGN_IDENTITY:?Automatic updates require a signed distribution build}"
  bash scripts/embed-sparkle.sh "$app"
  set -- -Xswiftc -F -Xswiftc "$app/Contents/Frameworks" -Xlinker -F -Xlinker "$app/Contents/Frameworks" -Xlinker -rpath -Xlinker @executable_path/../Frameworks
else
  set --
fi
swift build -c release --product OpenSurge "$@" -Xlinker -sectcreate -Xlinker __TEXT -Xlinker __routehash -Xlinker "$route_hashes"
cp "$(swift build -c release --show-bin-path)/OpenSurge" "$app/Contents/MacOS/"
build_helper DebugProxy debug-proxy
if [[ ${OPEN_SURGE_SNELL_ADAPTER:-1} == 1 ]]; then
  build_helper SnellAdapter snell-adapter
  src="$stage/snell-adapter-source"
  mkdir "$src"
  cp SnellAdapter/*.go SnellAdapter/{go.mod,go.sum,COPYING,README.md} "$src/"
  (cd SnellAdapter && go mod vendor -o "$src/vendor")
  tar -czf "$app/Contents/Resources/snell-adapter-source.tar.gz" -C "$src" .
fi
swift scripts/Icon.swift "$stage/AppIcon.iconset"
iconutil -c icns "$stage/AppIcon.iconset" -o "$app/Contents/Resources/AppIcon.icns"
mkdir -p "$app/Contents/Resources/Licenses/OpenSurge"
cp LICENSE NOTICE "$app/Contents/Resources/Licenses/OpenSurge/"
cp AppInfo.plist "$app/Contents/Info.plist"
if [[ -n "${OPEN_SURGE_SIGN_IDENTITY:-}" ]]; then
  swift build -c release --product OpenSurgeProxyHelper
  mkdir -p "$app/Contents/Library/LaunchDaemons"
  cp Extension/net.opensurge.mac.system-proxy-helper.plist "$app/Contents/Library/LaunchDaemons/"
  cp "$(swift build -c release --show-bin-path)/OpenSurgeProxyHelper" "$app/Contents/MacOS/"
  swift build -c release --product OpenSurgeProxyExtension
  scripts/sign-enhanced.sh "$app" "$(swift build -c release --show-bin-path)"
else
  codesign --force --sign - "$app"
fi
codesign --verify --deep --strict "$app"
destination="$output_dir/Open Surge.app"
if [[ -d "$destination" ]]; then
  # Swap whole bundles; a merge would retain retired helper executables.
  swift - "$app" "$destination" <<'SWIFT'
import Darwin
if renameatx_np(AT_FDCWD, CommandLine.arguments[1], AT_FDCWD, CommandLine.arguments[2], UInt32(RENAME_SWAP)) != 0 {
    perror("replace application"); exit(1)
}
SWIFT
else
  mv "$app" "$destination"
fi
echo "$destination"
