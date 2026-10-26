#!/usr/bin/env python3
"""No-terminal key logins through mfa-gate.sh. Runs anywhere with python3, busybox
and ssh-keygen.

`ssh host 'cmd'`, `ssh -T`, scp and sftp have no terminal, so no code can be
asked. With a password they are layer 1's to judge. With a key they used to pass
the gate untouched, which left a planted key a root command channel with no code.
The gate now refuses them unless the account is in EXEMPT_USERS or the key's
fingerprint is in EXEMPT_KEYS, and logs every such session either way.

The key a session used comes from sshd's ExposeAuthInfo file ($SSH_USER_AUTH),
which is reproduced here with real keys and the real ssh-keygen, so the
fingerprints compared are the ones the host computes.

busybox stands in for ESXi's shell and its sed, cut, awk and grep. Nothing
else is on PATH: ESXi's busybox lacks applets a desktop one has (tr, for one).

Usage:  python3 test_layer2_notty_keys.py
"""

import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
GATE = os.path.join(HERE, "..", "esxi", "mfa-gate.sh")
BUSYBOX = shutil.which("busybox")
KEYGEN = shutil.which("ssh-keygen")
MARKER = "RAN-THE-COMMAND"

results = []


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print("  %-60s %s%s" % (name, "PASS" if ok else "FAIL",
                            "" if ok else "   <- " + str(detail)))


class Host:
    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="esximfa-notty-")
        bindir = os.path.join(self.dir, "bin")
        os.mkdir(bindir)
        # Only applets ESXi 8.0U3's busybox has. It has no tr, and a gate that
        # used tr passed here while failing on the host.
        for applet in ("sh", "sed", "cut", "awk", "grep", "cat"):
            os.symlink(BUSYBOX, os.path.join(bindir, applet))
        self.syslog = os.path.join(self.dir, "syslog")
        with open(os.path.join(bindir, "logger"), "w") as fh:
            fh.write("#!%s\n" % os.path.join(bindir, "sh") +
                     "while [ $# -gt 1 ]; do shift; done\n"
                     "printf '%%s\\n' \"$1\" >> %s\n" % self.syslog)
        os.chmod(os.path.join(bindir, "logger"), 0o755)
        self.path = bindir
        self.shell = os.path.join(bindir, "sh")
        self.conf = os.path.join(self.dir, "esximfa.conf")

        self.keys = {}
        for name in ("planted", "automation", "other"):
            k = os.path.join(self.dir, name)
            subprocess.run([KEYGEN, "-q", "-t", "ed25519", "-N", "", "-C", name,
                            "-f", k], check=True)
            pub = open(k + ".pub").read().split()
            fp = subprocess.run([KEYGEN, "-lf", k + ".pub"], capture_output=True,
                                text=True, check=True).stdout.split()[1]
            self.keys[name] = (pub[0] + " " + pub[1], fp)

        script = open(GATE).read()
        for old, new in (("_esximfa_conf=/etc/esxi-mfa/esximfa.conf",
                          "_esximfa_conf=" + self.conf),
                         ("_esximfa_keygen=/usr/lib/vmware/openssh/bin/ssh-keygen",
                          "_esximfa_keygen=" + KEYGEN)):
            assert old in script, old
            script = script.replace(old, new)
        self.gate = os.path.join(self.dir, "mfa-gate.sh")
        with open(self.gate, "w") as fh:
            fh.write(script)
        os.chmod(self.gate, 0o755)

    def run(self, conf="", auth=None, user="root", cmd="echo " + MARKER,
            passed=False):
        """One session with no terminal. `auth` is the ExposeAuthInfo content."""
        with open(self.conf, "w") as fh:
            fh.write(conf)
        open(self.syslog, "w").close()
        env = {"PATH": self.path, "SHELL": self.shell, "USER": user,
               "SSH_CONNECTION": "192.0.2.7 50000 192.0.2.1 22"}
        if cmd is not None:
            env["SSH_ORIGINAL_COMMAND"] = cmd
        if passed:
            env["ESXI_MFA_PASSED"] = "1"
        if auth is not None:
            authfile = os.path.join(self.dir, "sshauth")
            with open(authfile, "w") as fh:
                fh.write(auth)
            env["SSH_USER_AUTH"] = authfile
        p = subprocess.run([self.shell, self.gate], env=env,
                           stdin=subprocess.DEVNULL, capture_output=True,
                           text=True, timeout=20)
        return p.returncode, p.stdout, p.stderr, open(self.syslog).read()

    def auth(self, *names):
        return "".join("publickey %s\n" % self.keys[n][0] for n in names)

    def fp(self, name):
        return self.keys[name][1]


def ran(res):
    return MARKER in res[1] and res[0] == 0


def main():
    if not BUSYBOX or not KEYGEN:
        print("SKIP: needs busybox and ssh-keygen")
        return 0
    h = Host()
    try:
        print("Key logins with no terminal")

        r = h.run(auth=h.auth("planted"))
        check("unlisted key: refused", not ran(r) and r[0] == 1, r)
        check("unlisted key: stderr names EXEMPT_KEYS and the key",
              "EXEMPT_KEYS" in r[2] and h.fp("planted") in r[2], r[2])
        check("unlisted key: DENY logged with user, source, key, command",
              "no-tty DENY user=root from=192.0.2.7 key=%s cmd=echo %s"
              % (h.fp("planted"), MARKER) in r[3], r[3])

        conf = "EXEMPT_KEYS=%s\n" % h.fp("automation")
        r = h.run(conf, auth=h.auth("automation"))
        check("listed key: command runs", ran(r), r)
        check("listed key: ALLOW logged", "no-tty ALLOW exempt key=%s"
              % h.fp("automation") in r[3], r[3])
        r = h.run(conf, auth=h.auth("planted"))
        check("listed key does not open the door for another key", not ran(r), r)

        conf = 'EXEMPT_KEYS="%s, %s"\r\n' % (h.fp("other"), h.fp("automation"))
        r = h.run(conf, auth=h.auth("automation"))
        check("list with quotes, a space and CRLF still matches", ran(r), r)

        conf = "EXEMPT_KEYS=%s\n" % h.fp("automation")[:-1]
        r = h.run(conf, auth=h.auth("automation"))
        check("a truncated fingerprint matches nothing", not ran(r), r)

        conf = "EXEMPT_KEYS=%s,*\n" % h.fp("automation")
        r = h.run(conf, auth=h.auth("automation"))
        check("invalid characters void the whole list", not ran(r), r)
        check("invalid list is logged", "EXEMPT_KEYS has invalid characters"
              in r[3], r[3])

        conf = "EXEMPT_KEYS=%s\nEXEMPT_KEYS=%s\n" % (h.fp("other"),
                                                     h.fp("automation"))
        r = h.run(conf, auth=h.auth("automation"))
        check("only the first EXEMPT_KEYS line counts (as for EXEMPT_USERS)",
              not ran(r), r)

        conf = "EXEMPT_KEYS=%s\n" % h.fp("automation")
        r = h.run(conf, auth=h.auth("planted", "automation"))
        check("two keys in the session, one listed: runs", ran(r), r)

        r = h.run(conf, auth=None)
        check("no auth info (exposeauthinfo off): refused", not ran(r), r)
        check("no auth info: logged as key=unknown", "key=unknown" in r[3], r[3])

        r = h.run(auth=h.auth("planted"), cmd=None)
        check("no command (ssh -T, a shell without a terminal): refused",
              not ran(r) and r[0] == 1, r)
        check("no command: logged as (shell)", "cmd=(shell)" in r[3], r[3])

        r = h.run(auth=h.auth("planted"),
                  cmd="echo a\necho b; " + "x" * 400)
        line = [l for l in r[3].splitlines() if "DENY" in l]
        check("command logged on one line, at most 200 characters",
              len(line) == 1 and "echo a echo b" in line[0]
              and len(line[0].split("cmd=", 1)[1]) == 200, r[3])

        print("Sessions the policy does not apply to")

        r = h.run(auth=h.auth("planted"), user="vpxuser")
        check("EXEMPT_USERS default (vpxuser): runs", ran(r), r)
        r = h.run("EXEMPT_USERS=vpxuser,dcui,breakglass\n", auth=h.auth("planted"),
                  user="breakglass")
        check("EXEMPT_USERS account: runs", ran(r), r)
        check("EXEMPT_USERS account: ALLOW logged", "ALLOW exempt user=breakglass"
              in r[3], r[3])

        r = h.run(auth="password\n")
        check("password login with layer 1 disarmed: runs", ran(r), r)
        check("password login: logged as no key", "ALLOW no key" in r[3], r[3])
        r = h.run(auth="keyboard-interactive\n")
        check("keyboard-interactive login: runs", ran(r), r)

        r = h.run(auth=h.auth("planted"), passed=True)
        check("ESXI_MFA_PASSED (layer 1 passed): runs", ran(r), r)
        check("ESXI_MFA_PASSED: nothing logged by the gate", r[3] == "", r[3])
    finally:
        shutil.rmtree(h.dir, ignore_errors=True)

    failed = [r for r in results if not r[1]]
    print()
    print("passed %d/%d" % (len(results) - len(failed), len(results)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
