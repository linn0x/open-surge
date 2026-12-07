"""Verify the locally built app's pinned route-helper and core identities offline."""
import hashlib
from pathlib import Path
import re
import subprocess
import sys


def run(*args):
    return subprocess.run(args, check=True, text=True, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT).stdout


def main():
    app = (Path(sys.argv[1]) if len(sys.argv) == 2 else
           Path(__file__).resolve().parents[1] / "build" / "Open Surge.app")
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


if __name__ == "__main__":
    main()
