"""Verify the app's pinned helpers and optionally its system extension's release eligibility."""
import argparse
import hashlib
from pathlib import Path
import plistlib
import re
import subprocess


def run(*args):
    return subprocess.run(args, check=True, text=True, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT).stdout


def verify_distribution(app):
    host_id = "net.opensurge.mac"
    extension_id = host_id + ".proxy-extension"
    extension = app / "Contents" / "Library" / "SystemExtensions" / (extension_id + ".systemextension")
    if not extension.is_dir():
        raise SystemExit(f"System extension missing from {app}.")
    host = run("/usr/bin/codesign", "-dvv", str(app))
    team = re.search(r"^TeamIdentifier=([A-Z0-9]{10})$", host, re.M)
    if not team:
        raise SystemExit(f"Developer ID signing team missing from {app}.")
    bundles = [(app, host_id), (extension, extension_id)]
    version = int(plistlib.loads((app / "Contents/Info.plist").read_bytes())["CFBundleVersion"])
    if version >= 10:
        helper_id = host_id + ".system-proxy-helper"
        helper_rel = "Contents/MacOS/OpenSurgeProxyHelper"
        daemon = app / "Contents/Library/LaunchDaemons" / (helper_id + ".plist")
        spec = plistlib.loads(daemon.read_bytes())
        if (spec.get("BundleProgram") != helper_rel or spec.get("Label") != helper_id
                or spec.get("MachServices") != {helper_id: True}):
            raise ValueError("System Proxy helper launch configuration does not match the packaged service")
        bundles.append((app / helper_rel, helper_id))
        providers = plistlib.loads((extension / "Contents/Info.plist").read_bytes())["NetworkExtension"]["NEProviderClasses"]
        if not all(providers.get(p) for p in ("com.apple.networkextension.dns-proxy",
                                               "com.apple.networkextension.app-proxy")):
            raise ValueError("Transparent proxy or DNS proxy provider missing from the extension")
        required = {"dns-proxy-systemextension", "app-proxy-provider-systemextension"}
        for bundle in (app, extension):
            signed = subprocess.check_output(["/usr/bin/codesign", "-d", "--xml", "--entitlements", "-", bundle],
                                             stderr=subprocess.DEVNULL)
            actual = plistlib.loads(signed).get("com.apple.developer.networking.networkextension", [])
            if not required.issubset(actual):
                raise ValueError(f"Missing Enhanced Mode entitlement on {bundle}")
    for bundle, identifier in bundles:
        requirement = (f'identifier "{identifier}" and anchor apple generic and '
                       f'certificate leaf[subject.OU] = "{team[1]}" and '
                       'certificate leaf[field.1.2.840.113635.100.6.1.13] exists')
        try:
            run("/usr/bin/codesign", "--verify", "--strict", "-R=" + requirement, str(bundle))
        except subprocess.CalledProcessError as error:
            raise SystemExit(f"Developer ID signature verification failed for {bundle}: {error.stdout.strip()}")
        try:
            run("/usr/bin/codesign", "--verify", "--strict", "-R=notarized", str(bundle))
        except subprocess.CalledProcessError as error:
            raise SystemExit(f"Apple notarization could not be verified for {bundle}: {error.stdout.strip()}")
    print("Developer ID signatures and Apple notarization verified for the app and system extension.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path, nargs="?",
                        default=Path(__file__).resolve().parents[1] / "build" / "Open Surge.app")
    parser.add_argument("--distribution", action="store_true",
                        help="also require Developer ID signatures and Apple notarization for Enhanced Mode")
    args = parser.parse_args()
    app = args.app
    bin_dir = app / "Contents" / "MacOS"
    host = bin_dir / "OpenSurge"
    run("/usr/bin/codesign", "--verify", "--deep", "--strict", str(app))
    pinned = None
    for record in run("/usr/bin/otool", "-l", str(host)).split("Section\n")[1:]:
        fields = dict(re.findall(r"^\s*(sectname|segname|offset|size)\s+(\S+)", record, re.M)[:4])
        if fields.get("sectname") == "__routehash" and fields.get("segname") == "__TEXT":
            start, size = int(fields["offset"], 0), int(fields["size"], 0)
            pinned = host.read_bytes()[start:start + size].rstrip(b"\n\0").decode("ascii").splitlines()
            break
    if pinned is None:
        raise ValueError("route identity section is missing from the host")
    helper = bin_dir / "route-helper"
    observed = [hashlib.sha256(helper.read_bytes()).hexdigest()]
    for binary in (helper, bin_dir / "open-surge-core"):
        result = run("/usr/bin/codesign", "-dvvv", str(binary))
        observed.append(re.search(r"^CDHash=([0-9a-f]{40})$", result, re.M)[1])
    if observed != pinned:
        raise ValueError("the packaged route helper or core differs from its pinned identity")
    run(str(helper), "-check", "-hosts", "203.0.113.10,198.51.100.8", "-egress", "en0")
    print("Bundle signatures, pinned route identities and offline route plan verified.")
    if args.distribution:
        verify_distribution(app)


if __name__ == "__main__":
    main()
