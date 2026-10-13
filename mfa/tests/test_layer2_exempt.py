#!/usr/bin/env python3
"""Layer-2 tests for esximfa. Runs anywhere with python3 — no ESXi needed.

Layer 2 (`mfa-profile.sh`) is sourced into the logging-in user's login shell, so a
faithful test needs a pty: the script deliberately returns early for a
non-interactive shell or one with no terminal, which is the documented
`ssh host 'cmd'` gap.

The behaviour under test is who layer 2 lets past without a code. It used to keep
its own hardcoded list (`vpxuser dcui`), which meant an account exempted in the PAM
line was still refused an interactive shell unless an operator also hand-edited
/etc/profile.local — two places to keep in step, and the second easy to forget. It
now reads EXEMPT_USERS from the same runtime config install.sh builds the PAM line
from, applying the same validation and the same fallback, so the two layers agree
by construction.

Paths inside mfa-profile.sh are deliberately NOT overridable by environment
variables — it runs in the user's own shell, so an override would let them nominate
their own exempt list — so these tests rewrite a copy of the script instead.

Usage:  python3 test_layer2_exempt.py
"""

import os
import pty
import re
import select
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PROFILE = os.path.join(HERE, "..", "esxi", "mfa-profile.sh")

results = []


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print("  %-56s %s%s" % (name, "PASS" if ok else "FAIL",
                            "" if ok else "   <- " + str(detail)))


class Layer2:
    """A copy of the shipped script wired to a temp config and a fake helper."""

    def __init__(self, conf_text, probe_rc=0, verify_rc=0):
        self.dir = tempfile.mkdtemp(prefix="esximfa-layer2-")
        self.conf = os.path.join(self.dir, "esximfa.conf")
        with open(self.conf, "w") as fh:
            fh.write(conf_text)

        # A helper whose exit codes we control, standing in for esximfa.
        self.helper = os.path.join(self.dir, "helper")
        with open(self.helper, "w") as fh:
            fh.write("#!/bin/sh\n"
                     "echo \"$@\" >> %s/calls\n"
                     "case \"$1\" in\n"
                     "probe)  exit %d ;;\n"
                     "verify) exit %d ;;\n"
                     "esac\n" % (self.dir, probe_rc, verify_rc))
        os.chmod(self.helper, 0o755)

        script = open(PROFILE).read()
        script = script.replace("_esximfa_helper=/opt/esximfa/bin/esximfa",
                                "_esximfa_helper=%s" % self.helper)
        script = script.replace("_esximfa_conf=/etc/esxi-mfa/esximfa.conf",
                                "_esximfa_conf=%s" % self.conf)
        self.script = os.path.join(self.dir, "mfa-profile.sh")
        with open(self.script, "w") as fh:
            fh.write(script)

    def close(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def calls(self):
        try:
            return open(os.path.join(self.dir, "calls")).read()
        except OSError:
            return ""

    def login(self, user, typed=None, timeout=15):
        """Source the script in an interactive login-ish shell under a pty."""
        marker = "REACHED-SHELL"
        command = ". %s; echo %s" % (self.script, marker)
        env = dict(os.environ, USER=user, PS1="$ ")
        env.pop("ESXI_MFA_PASSED", None)
        env.pop("LOGNAME", None)

        pid, fd = pty.fork()
        if pid == 0:
            os.execvpe("sh", ["sh", "-i", "-c", command], env)

        out = b""
        pending = list(typed or [])
        deadline = time.time() + timeout
        while time.time() < deadline:
            r, _, _ = select.select([fd], [], [], 0.5)
            if r:
                try:
                    chunk = os.read(fd, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                out += chunk
            if pending and b"Verification code:" in out:
                os.write(fd, pending.pop(0).encode() + b"\n")
                out += b"<sent>"
        try:
            os.waitpid(pid, 0)
        except ChildProcessError:
            pass
        text = out.decode(errors="replace")
        return marker in text, text


def run(name, conf, user, probe_rc=0, verify_rc=0, typed=None):
    h = Layer2(conf, probe_rc, verify_rc)
    try:
        reached, text = h.login(user, typed)
        return reached, text, h.calls()
    finally:
        h.close()


# =====================================================================
print("=== an account exempted in the config is let straight through ===")

CONF = "EXEMPT_USERS=vpxuser,dcui,breakglass\n"

reached, text, calls = run("bg", CONF, "breakglass", probe_rc=2)
check("a configured exempt account gets a shell", reached, text.strip()[-200:])
check("...with no code prompt", "Verification code:" not in text, text.strip()[-200:])
check("...and the helper is never consulted", calls.strip() == "", repr(calls))

# The point of the change: this account is unenrolled (probe rc 2). Before, layer 2
# kept its own list, did not know it was exempt, and refused it a shell.
reached, text, _ = run("bg", CONF, "notlisted", probe_rc=2)
check("an unlisted unenrolled account is still refused", not reached,
      text.strip()[-200:])
check("...with the enrolment message", "not enrolled" in text, text.strip()[-200:])

print("\n=== the built-in service accounts still work ===")
for svc in ("vpxuser", "dcui"):
    reached, text, calls = run(svc, CONF, svc, probe_rc=2)
    check("%s is exempt" % svc, reached and calls.strip() == "",
          text.strip()[-160:])

reached, text, _ = run("nodefault", "EXEMPT_USERS=breakglass\n", "vpxuser",
                       probe_rc=2)
check("dropping vpxuser from the config does gate it (config wins)", not reached,
      text.strip()[-160:])

print("\n=== a config with no EXEMPT_USERS falls back to the defaults ===")
for svc in ("vpxuser", "dcui"):
    reached, _, _ = run("d", "TOTP_DIGITS=6\n", svc, probe_rc=2)
    check("%s is exempt by default" % svc, reached)
reached, _, _ = run("d", "TOTP_DIGITS=6\n", "breakglass", probe_rc=2)
check("an unlisted account is not exempt by default", not reached)

print("\n=== an invalid EXEMPT_USERS falls back, it does not pass everyone ===")
# The same charset gate install.sh applies. A value carrying whitespace is how a
# PAM-argument injection looks, and layer 2 must not treat it as a name list.
BAD = "EXEMPT_USERS=vpxuser allow_unenrolled\n"
reached, text, _ = run("bad", BAD, "allow_unenrolled", probe_rc=2)
check("a name smuggled in via whitespace is NOT exempt", not reached,
      text.strip()[-160:])
reached, _, _ = run("bad", BAD, "vpxuser", probe_rc=2)
check("...and the fallback still exempts vpxuser", reached)

for value in ("EXEMPT_USERS=*\n", "EXEMPT_USERS=;reboot\n", "EXEMPT_USERS=\n"):
    reached, _, _ = run("bad", value, "root", probe_rc=2)
    check("%-34r does not exempt root" % value.strip(), not reached)

print("\n=== a non-exempt enrolled account is still challenged ===")

reached, text, calls = run("enrolled", CONF, "root", probe_rc=0, verify_rc=0,
                           typed=["123456"])
check("an enrolled account is prompted", "Verification code:" in text,
      text.strip()[-200:])
check("...and a good code opens the shell", reached, text.strip()[-200:])
check("...and the code went to the helper", "verify root" in calls, repr(calls))

reached, text, _ = run("badcode", CONF, "root", probe_rc=0, verify_rc=1,
                       typed=["000000", "000000", "000000"])
check("a bad code closes the session", not reached, text.strip()[-200:])

print("\n=== the store-untrusted path still fails closed ===")
reached, text, _ = run("tamper", CONF, "root", probe_rc=4)
check("probe rc 4 refuses the login", not reached, text.strip()[-200:])
check("...and says why", "not authenticated" in text, text.strip()[-200:])

print("\n=== an exempt account is exempt even when the store is untrusted ===")
# Exemption is checked before the enrolment probe, in both layers, so a
# break-glass account still works when the store has been tampered with. That is
# the scenario it exists for.
reached, text, calls = run("bg-tamper", CONF, "breakglass", probe_rc=4)
check("break-glass still gets in with a bad store", reached, text.strip()[-200:])
check("...without consulting the store at all", calls.strip() == "", repr(calls))

# =====================================================================
passed = sum(1 for _, ok, _ in results if ok)
print("\npassed %d/%d" % (passed, len(results)))
sys.exit(0 if passed == len(results) else 1)
