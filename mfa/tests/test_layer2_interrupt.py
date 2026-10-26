#!/usr/bin/env python3
"""Layer-2 interrupt tests for esximfa. Runs anywhere with python3 and busybox.

An interactive ash that takes Ctrl+C while sourcing a startup file abandons the
file and drops to its prompt. Layer 2 lives in a startup file, so Ctrl+C at
"Verification code:" used to open a shell with no code checked.

Two fixes, tested separately:
  - mfa-profile.sh traps the signal and closes the session. That covers the code
    prompt, but not a Ctrl+C that lands before the trap is set — on ESXi a single
    one within ~50 ms of the first output still got a shell.
  - mfa-gate.sh runs the check as sshd's ForceCommand, in a non-interactive
    shell before the user's shell exists, so SIGINT has no prompt to fall back
    to at any point.

busybox ash is the shell ESXi uses; dash and bash do not behave the same way on
SIGINT during startup, so these tests are skipped without it.

Usage:  python3 test_layer2_interrupt.py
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
GATE = os.path.join(HERE, "..", "esxi", "mfa-gate.sh")
BUSYBOX = shutil.which("busybox")
MARKER = "REACHED-SHELL"

results = []


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print("  %-56s %s%s" % (name, "PASS" if ok else "FAIL",
                            "" if ok else "   <- " + str(detail)))


class Host:
    """Copies of the shipped scripts, wired to a fake helper that accepts 123456."""

    def __init__(self, profile_delay=0):
        self.dir = tempfile.mkdtemp(prefix="esximfa-intr-")
        helper = os.path.join(self.dir, "helper")
        with open(helper, "w") as fh:
            fh.write("#!/bin/sh\n"
                     "case \"$1\" in\n"
                     "probe)  exit 0 ;;\n"
                     "verify) [ \"$3\" = 123456 ] && exit 0; exit 1 ;;\n"
                     "esac\n")
        os.chmod(helper, 0o755)
        conf = os.path.join(self.dir, "esximfa.conf")
        with open(conf, "w") as fh:
            fh.write("EXEMPT_USERS=vpxuser,dcui\n")

        script = open(PROFILE).read()
        script = script.replace("_esximfa_helper=/opt/esximfa/bin/esximfa",
                                "_esximfa_helper=%s" % helper)
        script = script.replace("_esximfa_conf=/etc/esxi-mfa/esximfa.conf",
                                "_esximfa_conf=%s" % conf)
        self.profile_sh = os.path.join(self.dir, "mfa-profile.sh")
        with open(self.profile_sh, "w") as fh:
            fh.write(script)

        self.gate = os.path.join(self.dir, "mfa-gate.sh")
        with open(self.gate, "w") as fh:
            fh.write(open(GATE).read().replace("/opt/esximfa/bin/mfa-profile.sh",
                                               self.profile_sh))
        os.chmod(self.gate, 0o755)

        # Stands in for /etc/profile -> /etc/profile.local. ESXi's /etc/profile
        # runs ps, esxcfg-advcfg and vsish before reaching profile.local; the
        # delay makes that window wide enough to hit reliably.
        self.startup = os.path.join(self.dir, "profile")
        with open(self.startup, "w") as fh:
            fh.write("sleep %s\n. %s\n" % (profile_delay, self.profile_sh))

        # busybox picks the applet from argv[0], so $SHELL must be named sh.
        os.mkdir(os.path.join(self.dir, "bin"))
        self.shell = os.path.join(self.dir, "bin", "sh")
        os.symlink(BUSYBOX, self.shell)

    def close(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def login(self, via_gate, keys, command=None):
        """keys: list of (wait_for, bytes). wait_for None means send at once."""
        env = {"PATH": "/usr/bin:/bin", "USER": "root", "HOME": self.dir,
               "PS1": "$ ", "SHELL": self.shell, "ENV": self.startup}
        if command:
            env["SSH_ORIGINAL_COMMAND"] = command
        if via_gate:
            # How sshd starts a ForceCommand: the user's shell with -c.
            argv = [self.shell, "-c", self.gate]
        else:
            # An interactive shell reading its startup file, as a login shell does.
            argv = [self.shell, "-i"]

        pid, fd = pty.fork()
        if pid == 0:
            os.execve(self.shell, argv, env)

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
                        return False
                    if not chunk:
                        return False
                    out += chunk
                    if until is not None and until in out:
                        return True
            return True

        alive = True
        for wait_for, data in keys:
            if wait_for is not None:
                alive = pump(5, wait_for)
            if alive:
                os.write(fd, data)
        if alive:
            pump(1)
            try:
                os.write(fd, b"echo %s-$((6*7))\n" % MARKER.encode())
            except OSError:
                pass
            pump(2)
        try:
            os.kill(pid, 9)
            os.waitpid(pid, 0)
        except OSError:
            pass
        text = out.decode(errors="replace").replace("\r", "")
        return MARKER + "-42" in text, text


def run(via_gate, keys, profile_delay=0, command=None):
    h = Host(profile_delay)
    try:
        return h.login(via_gate, keys, command)
    finally:
        h.close()


if not BUSYBOX:
    print("SKIP: busybox not found — these tests need ash's startup-file behaviour")
    sys.exit(0)

PROMPT = b"Verification code:"
CTRL_C, CTRL_BS, CTRL_Z = b"\x03", b"\x1c", b"\x1a"

# =====================================================================
print("=== profile layer: an interrupt at the code prompt closes the session ===")

for name, key in (("Ctrl+C", CTRL_C), ("Ctrl+\\", CTRL_BS), ("Ctrl+Z", CTRL_Z)):
    reached, text = run(False, [(PROMPT, key)])
    check("%s at the prompt gives no shell" % name, not reached, text[-200:])
reached, text = run(False, [(PROMPT, CTRL_C)])
check("...and says the session is closing", "MFA interrupted" in text, text[-200:])

reached, text = run(False, [(PROMPT, b"123456\n")])
check("a good code still opens the shell", reached, text[-200:])

# The limit of the profile layer: a Ctrl+C before the trap exists. Not a test of
# desired behaviour — it documents why the gate is needed.
# Sent once ash has printed its banner, so it lands while the startup file runs.
reached, text = run(False, [(b"built-in commands", CTRL_C)], profile_delay=1)
check("(known) Ctrl+C before the trap still gets a shell", reached, text[-200:])

# =====================================================================
print("\n=== sshd gate: no interrupt at any point gives a shell ===")

reached, text = run(True, [(None, CTRL_C)], profile_delay=1)
check("Ctrl+C at once gives no shell", not reached, text[-200:])

reached, text = run(True, [(None, CTRL_C)] * 10, profile_delay=1)
check("Ctrl+C repeated gives no shell", not reached, text[-200:])

reached, text = run(True, [(PROMPT, CTRL_C)], profile_delay=1)
check("Ctrl+C at the prompt gives no shell", not reached, text[-200:])

reached, text = run(True, [(PROMPT, b"123456\n")], profile_delay=1)
check("a good code opens the shell", reached, text[-200:])
check("...and the profile layer does not ask again",
      text.count("Verification code:") == 1, text[-200:])

reached, text = run(True, [(PROMPT, b"000000\n"), (PROMPT, b"000000\n"),
                           (PROMPT, b"000000\n")], profile_delay=1)
check("three bad codes give no shell", not reached, text[-200:])

reached, text = run(True, [(PROMPT, b"123456\n")], command="echo RAN-CMD")
check("ssh -t host cmd asks for a code first", PROMPT.decode() in text, text[-200:])
check("...then runs the command", "RAN-CMD" in text, text[-200:])

# =====================================================================
passed = sum(1 for _, ok, _ in results if ok)
print("\npassed %d/%d" % (passed, len(results)))
sys.exit(0 if passed == len(results) else 1)
