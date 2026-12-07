#!/bin/bash
# Called only by an explicitly provisioned Developer ID build.
set -euo pipefail
app=$1
bin=$2
: "${OPEN_SURGE_SIGN_IDENTITY:?Developer ID Application signing identity required}"
: "${OPEN_SURGE_TEAM_ID:?Apple team ID required}"
: "${OPEN_SURGE_APP_PROFILE:?Host provisioning profile required}"
: "${OPEN_SURGE_EXTENSION_PROFILE:?System extension provisioning profile required}"
[[ "$OPEN_SURGE_TEAM_ID" =~ ^[A-Z0-9]{10}$ ]] || { echo 'Invalid team ID' >&2; exit 2; }
extension_id='net.opensurge.mac.proxy-extension'
ext="$app/Contents/Library/SystemExtensions/$extension_id.systemextension"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$ext/Contents/MacOS"
cp "$OPEN_SURGE_EXTENSION_PROFILE" "$ext/Contents/embedded.provisionprofile"
cp "$OPEN_SURGE_APP_PROFILE" "$app/Contents/embedded.provisionprofile"
security cms -D -i "$OPEN_SURGE_APP_PROFILE" > "$tmp/host.plist"
security cms -D -i "$OPEN_SURGE_EXTENSION_PROFILE" > "$tmp/extension.plist"
cp "$bin/OpenSurgeProxyExtension" "$ext/Contents/MacOS/"
cp Extension/Info.plist "$ext/Contents/Info.plist"
python3 - "$tmp" "$ext" "$OPEN_SURGE_TEAM_ID" <<'PY'
import datetime, plistlib, sys
from pathlib import Path
work, ext = Path(sys.argv[1]), Path(sys.argv[2])
team=sys.argv[3]
group=f"{team}.net.opensurge.mac.shared"
kinds=["app-proxy-provider-systemextension","dns-proxy-systemextension"]
for role, bundle in [("host","net.opensurge.mac"),("extension","net.opensurge.mac.proxy-extension")]:
    profile=plistlib.loads((work/f"{role}.plist").read_bytes())
    allowed=profile["Entitlements"]
    appid=f"{team}.{bundle}"
    if allowed.get("com.apple.application-identifier")!=appid or team not in profile["TeamIdentifier"]:
        raise SystemExit(f"Provisioning profile does not match {bundle}")
    if profile["ExpirationDate"]<=datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None):
        raise SystemExit(f"Expired {role} profile")
    if not set(kinds).issubset(allowed.get("com.apple.developer.networking.networkextension",[])):
        raise SystemExit(f"Missing Developer ID app proxy or DNS proxy entitlement in {role} profile")
    e={"com.apple.application-identifier":appid,"com.apple.developer.team-identifier":team,"com.apple.developer.networking.networkextension":kinds}
    if role=="host":
        if not allowed.get("com.apple.developer.system-extension.install"):
            raise SystemExit("Host profile cannot install system extensions")
        e["com.apple.developer.system-extension.install"]=True
    else:
        groups=allowed.get("com.apple.security.application-groups",[])
        if group not in groups and team+".*" not in groups:
            raise SystemExit(f"Extension profile must allow the {group} app group")
        e["com.apple.security.application-groups"]=[group]
        e["com.apple.security.app-sandbox"]=True
        e["com.apple.security.network.client"]=True
    (work/f"{role}-entitlements.plist").write_bytes(plistlib.dumps(e))
info=ext/"Contents/Info.plist"
metadata=plistlib.loads(info.read_bytes())
metadata["NetworkExtension"]["NEMachServiceName"]=group+".proxy"
info.write_bytes(plistlib.dumps(metadata))
PY
codesign --force --options runtime --timestamp --sign "$OPEN_SURGE_SIGN_IDENTITY" --identifier net.opensurge.mac.debug "$app/Contents/MacOS/debug-proxy"
codesign --force --options runtime --timestamp --sign "$OPEN_SURGE_SIGN_IDENTITY" --identifier net.opensurge.mac.xray "$app/Contents/MacOS/xray"
codesign --force --options runtime --timestamp --sign "$OPEN_SURGE_SIGN_IDENTITY" --identifier net.opensurge.mac.script-runtime "$app/Contents/MacOS/ScriptRuntime"
if [[ -f "$app/Contents/MacOS/snell-adapter" ]]; then
  codesign --force --options runtime --timestamp --sign "$OPEN_SURGE_SIGN_IDENTITY" --identifier net.opensurge.mac.snell "$app/Contents/MacOS/snell-adapter"
fi
codesign --force --options runtime --timestamp --sign "$OPEN_SURGE_SIGN_IDENTITY" --identifier net.opensurge.mac.system-proxy-helper "$app/Contents/MacOS/OpenSurgeProxyHelper"
codesign --force --options runtime --timestamp --sign "$OPEN_SURGE_SIGN_IDENTITY" --entitlements "$tmp/extension-entitlements.plist" "$ext"
codesign --force --options runtime --timestamp --sign "$OPEN_SURGE_SIGN_IDENTITY" --entitlements "$tmp/host-entitlements.plist" "$app"
