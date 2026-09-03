#!/usr/bin/env bash
# build-vib.sh — compile pam_esximfa.so and package everything as a VIB.
#
# Runs on a Linux build machine (needs gcc + libpam0g-dev, plus a VIB packaging
# tool — see INSTALL.md). ESXi itself has no compiler.
#
# The VIB is not optional packaging: execInstalledOnly=1 blocks dlopen of any
# shared object not installed by a VIB, proven with a byte-identical copy of
# pam_warn.so which is refused while the original loads. Signing is a separate
# question — it is only required under secure boot, which raises the acceptance
# floor to `certified`. An unsigned CommunitySupported VIB works otherwise.
#
# Build-host glibc is newer than ESXi's 2.28, so the symbol versions the object
# actually requires are checked below rather than assumed.

set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
SRC=$HERE/esxi
# The VIB packaging tool. There is deliberately no default: the builder used during
# development is not part of this repository, so you have to point this at your own.
# INSTALL.md documents the payload tree and descriptor fields it must produce.
MKVIB=${MKVIB:-}
OUT=${OUT:-$HERE/dist}
VERSION=${VERSION:-0.1.0}
VENDOR=${VENDOR:-EyeSecurity}
VENDOR=${VENDOR:-EyeSecurity}
MAX_GLIBC=${MAX_GLIBC:-2.28}

command -v gcc >/dev/null || { echo "gcc missing: apt-get install gcc"; exit 1; }
[[ -f /usr/include/security/pam_modules.h ]] || { echo "PAM headers missing: apt-get install libpam0g-dev"; exit 1; }
if [[ -z $MKVIB || ! -f $MKVIB ]]; then
  echo "MKVIB is not set to a VIB packaging tool."
  echo "This repository does not ship one. Point MKVIB at yours:"
  echo "    MKVIB=/path/to/your/vib-builder.py $0"
  echo "The payload tree and descriptor fields it has to produce are documented in"
  echo "INSTALL.md, section \"Package the VIB\"."
  exit 1
fi

WORK=$(mktemp -d /tmp/eyemfa-build.XXXXXX)
trap 'rm -rf "$WORK"' EXIT

echo "==> compiling pam_esximfa.so"
gcc -fPIC -shared -O2 -D_GNU_SOURCE -Wall -Wextra \
    -o "$WORK/pam_esximfa.so" "$SRC/pam_esximfa.c"

# A module that needs a glibc symbol newer than the target's will load on the
# build host and fail on ESXi with a confusing "failed to map segment" style
# error, so refuse to ship it.
echo "==> checking glibc symbol versions (target <= $MAX_GLIBC)"
bad=0
while read -r v; do
  [[ -z $v ]] && continue
  if [[ $(printf '%s\n%s\n' "$MAX_GLIBC" "${v#GLIBC_}" | sort -V | tail -1) != "$MAX_GLIBC" ]]; then
    echo "    TOO NEW: $v"; bad=1
  else
    echo "    ok: $v"
  fi
done < <(objdump -T "$WORK/pam_esximfa.so" | grep -oE 'GLIBC_[0-9.]+' | sort -u)
[[ $bad -eq 0 ]] || { echo "refusing to package: rebuild against an older glibc"; exit 1; }

echo "==> laying out the payload"
ROOT=$WORK/payload
# The module ships to /opt, and hostd cannot dlopen a PAM module from there.
# Measured: with the module under /opt, `requisite` denied every vSphere API login
# even on branches that return PAM_SUCCESS immediately, while `optional` let them
# through — the signature of a module PAM failed to load. sshd loads it from /opt
# without complaint; hostd does not.
#
# /lib/security would be the natural home, but a CommunitySupported VIB is not
# allowed to install there: `esxcli software vib install` rejects it with
# "violates extensibility rule checks". Third-party VIBs are confined to /opt.
#
# So the module stays in /opt and the PAM line uses
# `[success=ok module_unknown=ignore default=bad]`, which treats "could not load"
# as ignore while still failing a real rejection. Net effect: MFA is enforced for
# sshd and the Web UI is unaffected — which is the intended policy anyway.
mkdir -p "$ROOT/opt/eyemfa/lib" "$ROOT/opt/eyemfa/bin"
install -m 0555 "$WORK/pam_esximfa.so"   "$ROOT/opt/eyemfa/lib/pam_esximfa.so"
install -m 0555 "$SRC/esximfa"           "$ROOT/opt/eyemfa/bin/esximfa"
install -m 0444 "$SRC/qrcode_mini.py"    "$ROOT/opt/eyemfa/bin/qrcode_mini.py"
install -m 0555 "$SRC/mfa-profile.sh"    "$ROOT/opt/eyemfa/bin/mfa-profile.sh"
install -m 0555 "$SRC/install.sh"        "$ROOT/opt/eyemfa/bin/install.sh"
install -m 0555 "$SRC/uninstall.sh"      "$ROOT/opt/eyemfa/bin/uninstall.sh"

cat > "$WORK/spec.json" <<J
{
  "name": "eyemfa",
  "version": "${VERSION}-0.0.1",
  "vendor": "${VENDOR}",
  "summary": "TOTP MFA for ESXi host logins",
  "description": "PAM module and helper providing a TOTP second factor for SSH and console logins. Unsigned: do not install on a Secure Boot host.",
  "acceptance": "community"
}
J

echo "==> packaging"
mkdir -p "$OUT"
python3 "$MKVIB" build --spec "$WORK/spec.json" --root "$ROOT" --out "$OUT"

echo
echo "built:"
ls -1 "$OUT"/*.vib 2>/dev/null | sed 's/^/  /'
echo
echo "install on the host with:"
echo "  esxcli software vib install -v /tmp/<file>.vib"
echo "  /opt/eyemfa/bin/install.sh"
echo
# Reinstalling a changed payload under an unchanged version string does not fail
# gracefully — esxcli aborts with a bare ValueError about unequal 'payloads'
# attributes, which reads like a corrupt package rather than "bump the version".
echo "NOTE: this is version ${VERSION}-0.0.1. If that version is already installed"
echo "      and the payload differs, esxcli refuses with:"
echo "        [ValueError] ... have unequal values of the 'payloads' attribute"
echo "      Rebuild with a bumped version instead:  VERSION=x.y.z ./build-vib.sh"
