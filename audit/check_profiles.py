"""Replay the offline Surge Mac 6.12.0 profile acceptance baseline."""

import argparse
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory


REFERENCE_CLI = "/Applications/Surge.app/Contents/Applications/surge-cli"
FINAL = "[Rule]\nFINAL,DIRECT\n"
INCLUDE = "[Rule]\n#!include rules.dconf\nFINAL,DIRECT\n"

SMART_HEAD = "[Proxy]\nA = http,127.0.0.1,9998\nB = socks5,127.0.0.1,9999\n[Proxy Group]\nTest = smart,"
SMART_END = "\n[Rule]\nFINAL,Test\n"

# Name, main profile, optional rules.dconf, exit status, diagnostic fragments.
CASES = [
    ("ss-fast-open", "[Proxy]\nTest = ss, example.test, 443, encrypt-method=aes-128-gcm, "
     "password=sample, tfo=true\n" + FINAL, None, 0, ("OK",)),
    ("vmess-handshakes", "[Proxy]\nModern = vmess, example.test, 443, "
     "username=00112233-4455-4677-8899-aabbccddeeff, vmess-aead=true\n"
     "Legacy = vmess, example.test, 80, username=00112233-4455-4677-8899-aabbccddeeff, "
     "vmess-aead=false\n" + FINAL, None, 0, ("OK",)),
    ("hysteria-hopping", "[Proxy]\nTest = hysteria2, example.test, 443, password=sample, "
     "port-hopping-interval=30, port-hopping=500;5000-6000\n" + FINAL, None, 0, ("OK",)),
    ("hysteria-interval-only", "[Proxy]\nTest = hysteria2, example.test, 443, password=sample, "
     "port-hopping-interval=30\n" + FINAL, None, 0, ("OK",)),
    ("proxy-test-and-address-family", "[Proxy]\nTest = http, example.test, 80, ip-version=v4-only, "
     "test-timeout=2.5, test-url=http://example.test/check\n" + FINAL, None, 0, ("OK",)),
    ("script-jsc", "[Script]\nName=type=generic,engine=jsc,script-path=rules.dconf\n" + FINAL, "$done({})", 0, ("OK",)),
    ("script-webview", "[Script]\nName=type=generic,engine=webview,script-path=rules.dconf\n" + FINAL, "$done({})", 0, ("OK",)),
    ("script-invalid-engine", "[Script]\nName=type=generic,engine=other,script-path=rules.dconf\n" + FINAL, "$done({})", 1, ("engine",)),
    ("smart", SMART_HEAD + "A,B" + SMART_END, None, 0, ("OK",)),
    ("smart-priority", SMART_HEAD + 'A,B,policy-priority="A:0.9;B:1.3"' + SMART_END, None, 0, ("OK",)),
    ("smart-evaluate", SMART_HEAD + "A,B,evaluate-before-use=true" + SMART_END, None, 0, ("OK",)),
    ("smart-builtin", SMART_HEAD + "DIRECT,A" + SMART_END, None, 1, ("DIRECT",)),
    ("smart-invalid-priority", SMART_HEAD + 'A,B,policy-priority="A:0"' + SMART_END, None, 1, ("policy-priority",)),
    ("minimal", FINAL, None, 0, ("OK",)),
    ("domain-reject", "[Rule]\nDOMAIN,example.test,REJECT\nFINAL,DIRECT", None, 0, ("OK",)),
    ("country-and-asn", "[Rule]\nGEOIP,us,REJECT,no-resolve\nIP-ASN,AS13335,REJECT\nFINAL,DIRECT,dns-failed",
     None, 0, ("OK",)),
    ("unknown-country-and-asn", "[Rule]\nGEOIP,unknown,REJECT\nIP-ASN,UNKNOWN,REJECT,no-resolve\nFINAL,DIRECT",
     None, 0, ("OK",)),
    ("country-update-options", "[General]\ngeoip-maxmind-url = https://example.invalid/Country.mmdb\n"
     "disable-geoip-db-auto-update = true\n" + FINAL, None, 0, ("OK",)),
    ("unknown-policy", "[Rule]\nDOMAIN,example.test,AbsentPolicy\nFINAL,DIRECT",
     None, 1, ("case.conf at #2", "unknown policy")),
    ("missing-final", "[Rule]\nDOMAIN,example.test,DIRECT", None, 1, ("end with FINAL",)),
    ("unknown-rule", "[Rule]\nUNRECOGNIZED-RULE,example.test,DIRECT\nFINAL,DIRECT",
     None, 1, ("case.conf at #2", "Unknown rule type")),
    ("invalid-port", "[Proxy]\nTest = http, localhost, invalid\n[Rule]\nFINAL,Test",
     None, 1, ("case.conf at #2", "port")),
    ("unknown-section", "[Future]\nopaque entry\n" + FINAL, None, 0, ("OK",)),
    ("unknown-flag", "[Rule]\nDOMAIN,example.test,DIRECT,unknown-flag\nFINAL,DIRECT",
     None, 0, ("OK",)),
    ("redefine-direct", "[Proxy]\nDIRECT = reject\n" + FINAL, None, 0, ("OK",)),
    ("redefine-reject", "[Proxy]\nREJECT = direct\n" + FINAL,
     None, 1, ("case.conf at #2", "internal policy name REJECT")),
    ("snell-server-v4", "[Snell Server]\ninterface = 127.0.0.1\nport = 6160\n"
     "psk = test\nversion = 4\n" + FINAL, None, 1, ("case.conf at #5", "1 or 6")),
    ("include-bare-rule", INCLUDE, "DOMAIN,example.test,REJECT",
     1, ("Not a valid Surge profile",)),
    ("include-section", INCLUDE, "[Rule]\nDOMAIN,example.test,REJECT", 0, ("OK",)),
    ("include-error-location", INCLUDE, "[Rule]\nDOMAIN,example.test,Absent",
     1, ("rules.dconf at #2", "unknown policy")),
]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", default=REFERENCE_CLI, help="CLI supporting --check <file>")
    cli = parser.parse_args().cli
    passed = 0
    for name, profile, include, code, fragments in CASES:
        with TemporaryDirectory() as directory:
            path = Path(directory) / "case.conf"
            path.write_text(profile.rstrip("\n") + "\n", encoding="utf-8")
            if include is not None:
                (path.parent / "rules.dconf").write_text(include + "\n", encoding="utf-8")
            result = subprocess.run([cli, "--check", str(path)], capture_output=True,
                                    text=True, timeout=15)
        output = result.stdout + result.stderr
        if result.returncode == code and all(fragment in output for fragment in fragments):
            passed += 1
            print(f"PASS {name}")
        else:
            print(f"FAIL {name}: expected exit {code} and {fragments}, "
                  f"received exit {result.returncode} and {output.strip()!r}")
    print(f"{passed}/{len(CASES)}")
    return int(passed != len(CASES))


if __name__ == "__main__":
    raise SystemExit(main())
