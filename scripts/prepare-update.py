"""Prepare signed GitHub Release assets from the final stapled DMG."""
import hashlib
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

dmg = Path(sys.argv[1]).resolve(strict=True)
tools = Path(".build/sparkle/bin").resolve()
plist = plistlib.loads(Path("AppInfo.plist").read_bytes())
account = ["--account", "net.opensurge.mac"]
version = plist["CFBundleShortVersionString"]
prefix = f"https://github.com/linn0x/open-surge/releases/download/v{version}/"
ns = "{http://www.andymatuschak.org/xml-namespaces/sparkle}"

key = subprocess.check_output([tools/"generate_keys", *account, "-p"], text=True).strip()
if key != plist["SUPublicEDKey"]:
    sys.exit("Wrong update signing key")
subprocess.check_call(["xcrun", "stapler", "validate", dmg])
subprocess.check_call(["spctl", "--assess", "--type", "open", "--context", "context:primary-signature", dmg])
with tempfile.TemporaryDirectory() as temp:
    shutil.copyfile(dmg, Path(temp)/dmg.name)
    subprocess.check_call([tools/"generate_appcast", *account, "--maximum-deltas", "0",
                           "--download-url-prefix", prefix, temp])
    feed = Path(temp)/"appcast.xml"
    verify = [tools/"sign_update", *account, "--verify"]
    subprocess.check_call([*verify, feed])
    item, = ET.parse(feed).findall("./channel/item")
    archive = item.find("enclosure")
    if (item.findtext(ns+"version") != plist["CFBundleVersion"]
            or item.findtext(ns+"shortVersionString") != version
            or archive.get("url") != prefix + dmg.name
            or int(archive.get("length")) != dmg.stat().st_size):
        sys.exit("Appcast does not match this release")
    subprocess.check_call([*verify, dmg, archive.attrib[ns+"edSignature"]])
    shutil.copyfile(feed, dmg.parent/feed.name)
with (dmg.parent/"SHA256SUMS").open("w") as output:
    for path in [dmg, dmg.parent/"appcast.xml"]:
        print(hashlib.sha256(path.read_bytes()).hexdigest(), path.name, sep="  ", file=output)
