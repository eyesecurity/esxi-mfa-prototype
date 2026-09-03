#!/usr/bin/env bash
# Verify the vendored QR encoder produces codes a real decoder can read.
#
# Runs on any Linux box (needs python3-pil and zbar-tools; ESXi has neither).
# An unscannable QR is the failure mode that would waste the most support time,
# and a subtly wrong one is worse than an obvious break — so this exercises the
# two structurally tricky cases explicitly: version >= 4 introduces ECC block
# interleaving, and version >= 7 adds the 18-bit version information blocks.

set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
SRC=${1:-$HERE/../esxi/qrcode_mini.py}
WORK=$(mktemp -d /tmp/qrtest.XXXXXX)
trap 'rm -rf "$WORK"' EXIT

command -v zbarimg >/dev/null || { echo "zbarimg missing: apt-get install zbar-tools"; exit 1; }
python3 -c "import PIL" 2>/dev/null || { echo "PIL missing: apt-get install python3-pil"; exit 1; }

cp "$SRC" "$WORK/qrcode_mini.py"

python3 - "$WORK" <<'PY'
import sys, subprocess
work = sys.argv[1]
sys.path.insert(0, work)
import qrcode_mini
from PIL import Image

CASES = [
    ("v1  tiny", "SHORT"),
    ("v4  interleaving", "otpauth://totp/esxi:a?secret=AAAAAAAAAAAAAAAA&issuer=esxi"),
    ("v6  typical otpauth",
     "otpauth://totp/esxi-lab-01:root?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=esxi-lab-01"),
    ("v8  version info + full params",
     "otpauth://totp/ESXi%20esxi-lab-01:root?secret=MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U"
     "&issuer=ESXi%20esxi-lab-01&algorithm=SHA1&digits=6&period=30"),
]

fails = 0
for label, text in CASES:
    m = qrcode_mini.encode(text)
    n, scale, quiet = len(m), 8, 4
    side = (n + quiet * 2) * scale
    img = Image.new("1", (side, side), 1)
    px = img.load()
    for r in range(n):
        for c in range(n):
            if m[r][c]:
                for dy in range(scale):
                    for dx in range(scale):
                        px[(c + quiet) * scale + dx, (r + quiet) * scale + dy] = 0
    png = f"{work}/qr.png"
    img.save(png)
    got = subprocess.run(["zbarimg", "--raw", "-q", png],
                         capture_output=True, text=True).stdout.strip()
    ok = got == text
    fails += 0 if ok else 1
    print("  %-32s size=%-3d bytes=%-4d %s" % (label, n, len(text), "OK" if ok else "MISMATCH"))
    if not ok:
        print("     sent:", text)
        print("     got :", got or "(decode failed)")

print("failures:", fails)
sys.exit(1 if fails else 0)
PY
