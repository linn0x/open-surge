#!/bin/bash
set -euo pipefail
app=$1
cache="$PWD/.build/sparkle"
archive=Sparkle-2.11.1.tar.xz
mkdir -p "$cache"
cd "$cache"
if [[ ! -f "$archive" ]]; then
  curl --fail --location --proto '=https' --retry 3 -o "$archive.tmp" "https://github.com/sparkle-project/Sparkle/releases/download/2.11.1/$archive"
  mv "$archive.tmp" "$archive"
fi
echo "d1ab0b72bb04127d1bc3c530a65521a69399149c772d18937e4b5a18a73ade98  $archive" | shasum -a 256 -c -
tar xf "$archive" Sparkle.framework bin LICENSE
framework="$app/Contents/Frameworks/Sparkle.framework"
mkdir -p "$app/Contents/Frameworks" "$app/Contents/Resources/Licenses/Sparkle"
ditto Sparkle.framework "$framework"
cp LICENSE "$app/Contents/Resources/Licenses/Sparkle/"
cd "$framework/Versions/B"
for part in XPCServices/*.xpc Autoupdate Updater.app "$framework"; do
  codesign --force --options runtime --timestamp --sign "$OPEN_SURGE_SIGN_IDENTITY" --preserve-metadata=entitlements "$part"
done
codesign --verify --deep --strict "$framework"
