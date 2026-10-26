#!/usr/bin/env python3
"""Tests for the missing-gate warning in mfa-profile.sh. Needs python3 and busybox.

The sshd gate lives in /etc/ssh/sshd_config, which ESXi's config store rebuilds
on any `esxcli system ssh server config set`, dropping the gate. ESXi's ash has
no per-command hook, so mfa-profile.sh checks at login and wraps esxcli. These
tests pin down:
  - no warning before a code is accepted (it would tell an attacker the
    Ctrl+C window is open);
  - a warning after login, and after any esxcli, while the gate is missing;
  - silence while it is present;
  - the wrapper passes esxcli's arguments and exit status through unchanged.

Usage:  python3 test_layer2_gate_warning.py
"""

import os
import pty
import select
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PROFILE = os.path.join(HERE, "..", "esxi", "mfa-profile.sh")
BUSYBOX = shutil.which("busybox")
WARNING = "MFA gate is missing"

results = []


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print("  %-56s %s%s" % (name, "PASS" if ok else "FAIL",
                            "" if ok else "   <- " + str(detail)))


def login(gate_present, typed, env_extra=None):
    d = tempfile.mkdtemp(prefix="esximfa-gatewarn-")
    try:
        helper = os.path.join(d, "helper")
        with open(helper, "w") as fh:
            fh.write("#!/bin/sh\ncase \"$1\" in\nprobe) exit 0 ;;\n"
                     "verify) [ \"$3\" = 123456 ] && exit 0; exit 1 ;;\nesac\n")
        esxcli = os.path.join(d, "esxcli")
        with open(esxcli, "w") as fh:
            fh.write("#!/bin/sh\necho \"ESXCLI-ARGS[$*]\"\nexit 7\n")
        gate = os.path.join(d, "mfa-gate.sh")
        with open(gate, "w") as fh:
            fh.write("#!/bin/sh\n")
        for f in (helper, esxcli, gate):
            os.chmod(f, 0o755)
        conf = os.path.join(d, "esximfa.conf")
        with open(conf, "w") as fh:
            fh.write("EXEMPT_USERS=vpxuser,dcui\n")
        sshd_config = os.path.join(d, "sshd_config")
        with open(sshd_config, "w") as fh:
            fh.write("usepam yes\n")
            if gate_present:
                fh.write("# --- esxi-mfa begin (managed, do not edit) ---\n"
                         "forcecommand ...\n# --- esxi-mfa end ---\n")

        script = open(PROFILE).read()
        for a, b in (("/opt/esximfa/bin/esximfa", helper),
                     ("/etc/esxi-mfa/esximfa.conf", conf),
                     ("/opt/esximfa/bin/mfa-gate.sh", gate),
                     ("/etc/ssh/sshd_config", sshd_config),
                     ("/bin/esxcli", esxcli)):
            assert a in script, a
            script = script.replace(a, b)
        profile_sh = os.path.join(d, "mfa-profile.sh")
        with open(profile_sh, "w") as fh:
            fh.write(script)
        os.mkdir(os.path.join(d, "bin"))
        shell = os.path.join(d, "bin", "sh")
        os.symlink(BUSYBOX, shell)

        env = {"PATH": "/usr/bin:/bin", "USER": "root", "HOME": d, "PS1": "$ ",
               "ENV": profile_sh}
        env.update(env_extra or {})
        pid, fd = pty.fork()
        if pid == 0:
            os.execve(shell, [shell, "-i"], env)

        out = b""

        def pump(seconds, until=None):
            nonlocal out
            deadline = time.time() + seconds
            while time.time() < deadline:
                r, _, _ = select.select([fd], [], [], 0.05)
                if r:
                    try:
                        chunk = os.read(fd, 4096)
                    except OSError:
                        return
                    if not chunk:
                        return
                    out += chunk
                    if until is not None and until in out:
                        return

        before = None
        for wait_for, data in typed:
            if wait_for is not None:
                pump(5, wait_for)
                if before is None:
                    before = out.decode(errors="replace")
            os.write(fd, data)
        pump(1.5)
        try:
            os.kill(pid, 9)
            os.waitpid(pid, 0)
        except OSError:
            pass
        text = out.decode(errors="replace").replace("\r", "")
        return (before or "").replace("\r", ""), text
    finally:
        shutil.rmtree(d, ignore_errors=True)


if not BUSYBOX:
    print("SKIP: busybox not found — these tests need ESXi's shell")
    sys.exit(0)

PROMPT = b"Verification code:"
GOOD = (PROMPT, b"123456\n")

# =====================================================================
print("=== gate missing ===")

before, text = login(False, [GOOD])
check("no warning before the code is accepted", WARNING not in before, before[-200:])
check("a warning once it is", WARNING in text, text[-200:])
check("...that says how to put it back", "install.sh --boot" in text, text[-200:])

before, text = login(False, [(PROMPT, b"000000\n"), (PROMPT, b"000000\n"),
                             (PROMPT, b"000000\n")])
check("no warning on a failed login", WARNING not in text, text[-200:])

before, text = login(False, [(PROMPT, b"\x03")])
check("no warning on an interrupted login", WARNING not in text, text[-200:])

_, text = login(False, [], env_extra={"ESXI_MFA_PASSED": "1"})
check("a warning on a gated or password login too", WARNING in text, text[-200:])

# =====================================================================
print("\n=== esxcli wrapper ===")

_, text = login(True, [GOOD, (None, b"esxcli system ssh 'a b'; echo RC=$?\n")])
check("esxcli gets its arguments unchanged",
      "ESXCLI-ARGS[system ssh a b]" in text, text[-200:])
check("...and its exit status comes back", "RC=7" in text, text[-200:])
check("no warning while the gate is present", WARNING not in text, text[-200:])

_, text = login(False, [GOOD, (None, b"clear; echo CUT; esxcli x\n")])
after = text.split("CUT", 1)[-1]
check("a warning after esxcli while the gate is missing",
      WARNING in after, after[-200:])

# =====================================================================
passed = sum(1 for _, ok, _ in results if ok)
print("\npassed %d/%d" % (passed, len(results)))
sys.exit(0 if passed == len(results) else 1)
