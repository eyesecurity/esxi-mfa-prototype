#!/usr/bin/env python3
"""Tests for the sshd gate repair in mfa-profile.sh. Needs python3 and busybox.

The sshd gate lives in /etc/ssh/sshd_config, which ESXi's config store rebuilds
on any `esxcli system ssh server config set`, dropping the gate. ESXi's ash has
no per-command hook, so mfa-profile.sh checks at login and wraps esxcli, and
re-adds the gate with `install.sh --sshd`. These tests pin down:
  - nothing happens before a code is accepted (a message there would tell an
    attacker the Ctrl+C window is open);
  - after login, and after any esxcli, a missing gate is re-added;
  - a warning only when that fails;
  - silence while the gate is present;
  - the wrapper passes esxcli's arguments and exit status through unchanged.

Usage:  python3 test_layer2_gate_repair.py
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
READDED = "the MFA gate was re-added"
GATE = ("# --- esxi-mfa begin (managed, do not edit) ---\nexposeauthinfo yes\n"
        "disableforwarding yes\nforcecommand ...\n# --- esxi-mfa end ---\n")
# A stanza from before forwarding was disabled (issue #11): present, but stale.
OLD_GATE = ("# --- esxi-mfa begin (managed, do not edit) ---\nexposeauthinfo yes\n"
            "forcecommand ...\n# --- esxi-mfa end ---\n")

results = []


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print("  %-56s %s%s" % (name, "PASS" if ok else "FAIL",
                            "" if ok else "   <- " + str(detail)))


def login(gate_present, typed, env_extra=None, readd_works=True):
    """gate_present: False, True (current stanza) or "old" (stanza without
    disableforwarding)."""
    """Returns (output before the first answer, whole output, install.sh calls)."""
    d = tempfile.mkdtemp(prefix="esximfa-gatewarn-")
    try:
        helper = os.path.join(d, "helper")
        with open(helper, "w") as fh:
            fh.write("#!/bin/sh\ncase \"$1\" in\nprobe) exit 0 ;;\n"
                     "verify) [ \"$3\" = 123456 ] && exit 0; exit 1 ;;\nesac\n")
        sshd_config = os.path.join(d, "sshd_config")
        calls = os.path.join(d, "install-calls")
        # Stands in for esxcli: `ssh` in the arguments rebuilds sshd_config the
        # way the config store does, without the gate.
        esxcli = os.path.join(d, "esxcli")
        with open(esxcli, "w") as fh:
            fh.write("#!/bin/sh\necho \"ESXCLI-ARGS[$*]\"\n"
                     "case \"$*\" in *ssh*) echo 'usepam yes' > %s ;; esac\n"
                     "exit 7\n" % sshd_config)
        installer = os.path.join(d, "install.sh")
        with open(installer, "w") as fh:
            fh.write("#!/bin/sh\necho \"$*\" >> %s\n" % calls)
            if readd_works:
                fh.write("printf '%%s' '%s' >> %s\n" % (GATE, sshd_config))
        gate = os.path.join(d, "mfa-gate.sh")
        with open(gate, "w") as fh:
            fh.write("#!/bin/sh\n")
        for f in (helper, esxcli, installer, gate):
            os.chmod(f, 0o755)
        conf = os.path.join(d, "esximfa.conf")
        with open(conf, "w") as fh:
            fh.write("EXEMPT_USERS=vpxuser,dcui\n")
        with open(sshd_config, "w") as fh:
            fh.write("usepam yes\n")
            if gate_present == "old":
                fh.write(OLD_GATE)
            elif gate_present:
                fh.write(GATE)

        script = open(PROFILE).read()
        for a, b in (("/opt/esximfa/bin/esximfa", helper),
                     ("/etc/esxi-mfa/esximfa.conf", conf),
                     ("/opt/esximfa/bin/mfa-gate.sh", gate),
                     ("/opt/esximfa/bin/install.sh", installer),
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
        try:
            made = open(calls).read().split("\n")[:-1]
        except OSError:
            made = []
        return (before or "").replace("\r", ""), text, made
    finally:
        shutil.rmtree(d, ignore_errors=True)


if not BUSYBOX:
    print("SKIP: busybox not found — these tests need ESXi's shell")
    sys.exit(0)

PROMPT = b"Verification code:"
GOOD = (PROMPT, b"123456\n")

# =====================================================================
print("=== gate missing at login ===")

before, text, calls = login(False, [GOOD])
check("nothing before the code is accepted",
      READDED not in before and WARNING not in before, before[-200:])
check("re-added once it is", READDED in text and calls == ["--sshd"],
      (calls, text[-200:]))

before, text, calls = login(False, [(PROMPT, b"000000\n"), (PROMPT, b"000000\n"),
                                    (PROMPT, b"000000\n")])
check("nothing on a failed login", READDED not in text and calls == [],
      (calls, text[-200:]))

before, text, calls = login(False, [(PROMPT, b"\x03")])
check("nothing on an interrupted login", READDED not in text and calls == [],
      (calls, text[-200:]))

_, text, calls = login(False, [], env_extra={"ESXI_MFA_PASSED": "1"})
check("re-added on a gated or password login too",
      READDED in text and calls == ["--sshd"], (calls, text[-200:]))

_, text, calls = login(False, [GOOD], readd_works=False)
check("a warning when the re-add fails", WARNING in text, text[-200:])
check("...that says where to look", "install.sh --sshd" in text, text[-200:])

# =====================================================================
print("\n=== gate present but without disableforwarding (issue #11) ===")

_, text, calls = login("old", [GOOD])
check("an outdated stanza is replaced after login",
      READDED in text and calls == ["--sshd"], (calls, text[-200:]))
_, text, calls = login("old", [GOOD], readd_works=False)
check("...or a warning if that fails", WARNING in text, text[-200:])

# =====================================================================
print("\n=== esxcli wrapper ===")

_, text, calls = login(True, [GOOD, (None, b"esxcli system 'a b'; echo RC=$?\n")])
check("esxcli gets its arguments unchanged",
      "ESXCLI-ARGS[system a b]" in text, text[-200:])
check("...and its exit status comes back", "RC=7" in text, text[-200:])
check("silent while the gate is present",
      READDED not in text and WARNING not in text and calls == [],
      (calls, text[-200:]))

_, text, calls = login(True, [GOOD, (None, b"esxcli system ssh server config set\n")])
check("an esxcli that drops the gate gets it re-added",
      READDED in text and calls == ["--sshd"], (calls, text[-200:]))

_, text, calls = login(True, [GOOD, (None, b"esxcli system ssh server config set\n")],
                       readd_works=False)
check("...or a warning if that fails", WARNING in text, text[-200:])

# =====================================================================
passed = sum(1 for _, ok, _ in results if ok)
print("\npassed %d/%d" % (passed, len(results)))
sys.exit(0 if passed == len(results) else 1)
