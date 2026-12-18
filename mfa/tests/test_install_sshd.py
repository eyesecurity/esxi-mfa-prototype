#!/usr/bin/env python3
"""`install.sh --sshd`: how the gate stanza is written into sshd_config. Needs
python3 and busybox.

The stanza carries the ForceCommand and `exposeauthinfo yes`, which the gate needs
to tell an EXEMPT_KEYS key from any other. A stanza from before that line existed
must be replaced, not left alone as "already present" — otherwise an upgraded
host refuses every key login without a terminal, exempt keys included.

sshd itself is stubbed: `sshd -t` passes unless the file contains BROKEN.

Usage:  python3 test_install_sshd.py
"""

import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
INSTALL = os.path.join(HERE, "..", "esxi", "install.sh")
BUSYBOX = shutil.which("busybox")

BEGIN = "# --- esxi-mfa begin (managed, do not edit) ---"
END = "# --- esxi-mfa end ---"
OLD_STANZA = BEGIN + "\nforcecommand [ -x /x ] && exec /x\n" + END + "\n"
# The stanza before forwarding was disabled (issue #11): it has the gate, but
# `ssh -N -L/-D/-R` opens no session channel, so the ForceCommand never runs.
PRE_FWD_STANZA = (BEGIN + "\nexposeauthinfo yes\nforcecommand [ -x /x ] && exec /x\n"
                  + END + "\n")
BASE = "usepam yes\nsubsystem sftp /bin/sftp-server\n"
MATCH = "Match User nobody\n  PasswordAuthentication no\n"

results = []


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print("  %-60s %s%s" % (name, "PASS" if ok else "FAIL",
                            "" if ok else "   <- " + str(detail)))


def run(config):
    """install.sh --sshd against `config`. Returns (new config, output)."""
    d = tempfile.mkdtemp(prefix="esximfa-sshd-")
    try:
        bindir = os.path.join(d, "bin")
        os.mkdir(bindir)
        for applet in ("sh", "sed", "awk", "grep", "cat", "rm", "dirname", "chmod"):
            os.symlink(BUSYBOX, os.path.join(bindir, applet))
        with open(os.path.join(bindir, "logger"), "w") as fh:
            fh.write("#!%s/sh\nwhile [ $# -gt 1 ]; do shift; done\necho \"$1\"\n"
                     % bindir)
        sshd = os.path.join(d, "sshd")
        with open(sshd, "w") as fh:
            fh.write("#!%s/sh\n[ \"$1\" = -t ] || exit 2\n"
                     "grep -q BROKEN \"$3\" && exit 1\nexit 0\n" % bindir)
        module = os.path.join(d, "pam_esximfa.so")
        helper = os.path.join(d, "esximfa")
        pam = os.path.join(d, "system-auth-tally")
        for f in (module, helper, pam):
            open(f, "w").close()
        for f in (os.path.join(bindir, "logger"), sshd, helper):
            os.chmod(f, 0o755)
        sshd_config = os.path.join(d, "sshd_config")
        with open(sshd_config, "w") as fh:
            fh.write(config)

        script = open(INSTALL).read()
        for a, b in (("MODULE=/opt/esximfa/lib/pam_esximfa.so", "MODULE=" + module),
                     ("HELPER=/opt/esximfa/bin/esximfa", "HELPER=" + helper),
                     ("PAM_FILE=/etc/pam.d/system-auth-tally", "PAM_FILE=" + pam),
                     ("SSHD_CONFIG=/etc/ssh/sshd_config", "SSHD_CONFIG=" + sshd_config),
                     ("SSHD=/usr/lib/vmware/openssh/bin/sshd", "SSHD=" + sshd)):
            assert a in script, a
            script = script.replace(a, b)
        script = script.replace("/tmp/.mfa.", d + "/.mfa.")
        installer = os.path.join(d, "install.sh")
        with open(installer, "w") as fh:
            fh.write(script)
        p = subprocess.run([os.path.join(bindir, "sh"), installer, "--sshd"],
                           env={"PATH": bindir}, stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, timeout=20)
        return open(sshd_config).read(), p.stdout + p.stderr
    finally:
        shutil.rmtree(d, ignore_errors=True)


def stanza(text):
    if BEGIN not in text:
        return None
    return text[text.index(BEGIN):text.index(END) + len(END)]


def main():
    if not BUSYBOX:
        print("SKIP: busybox not found")
        return 0

    new, out = run(BASE + MATCH)
    st = stanza(new) or ""
    check("added: exposeauthinfo yes and the ForceCommand",
          "\nexposeauthinfo yes\n" in st and "\nforcecommand " in st, new)
    check("added: disableforwarding yes (issue #11)",
          "\ndisableforwarding yes\n" in st, new)
    check("added before the first Match block",
          new.index(BEGIN) < new.index("Match User"), new)
    check("everything else kept", new.replace(st + "\n", "") == BASE + MATCH, new)

    current = new
    again, out = run(current)
    check("current stanza: file left byte-for-byte as it was", again == current,
          again)

    new, out = run(BASE + OLD_STANZA + MATCH)
    st = stanza(new) or ""
    check("pre-exposeauthinfo stanza: replaced",
          "exposeauthinfo yes" in st and "/x" not in st, new)
    check("pre-exposeauthinfo stanza: exactly one stanza left",
          new.count(BEGIN) == 1 and new.count(END) == 1, new)
    check("pre-exposeauthinfo stanza: the rest kept",
          new.replace(st + "\n", "") == BASE + MATCH, new)

    new, out = run(BASE + PRE_FWD_STANZA + MATCH)
    st = stanza(new) or ""
    check("stanza without disableforwarding: replaced",
          "disableforwarding yes" in st and "/x" not in st, new)
    check("stanza without disableforwarding: exactly one stanza left",
          new.count(BEGIN) == 1 and new.count(END) == 1, new)
    check("stanza without disableforwarding: the rest kept",
          new.replace(st + "\n", "") == BASE + MATCH, new)

    # The config store writes `allowtcpforwarding yes` when an operator enables it
    # with esxcli, and it is first in the file. DisableForwarding overrides it
    # regardless of order, which is why it is used rather than AllowTcpForwarding.
    cfg = "allowtcpforwarding yes\n" + BASE
    new, out = run(cfg)
    check("allowtcpforwarding yes earlier: still added, with a warning",
          "disableforwarding yes" in (stanza(new) or "")
          and "AllowTcpForwarding" in out, out)

    new, out = run(BASE + "disableforwarding no\n")
    check("an earlier DisableForwarding: still added, with a warning",
          stanza(new) is not None and "already sets DisableForwarding" in out, out)

    cfg = BASE + "forcecommand /usr/local/other\n"
    new, out = run(cfg)
    check("someone else's ForceCommand: file untouched", new == cfg, new)
    check("...and says why", "already has a ForceCommand" in out, out)

    cfg = BASE + "BROKEN\n"
    new, out = run(cfg)
    check("result fails sshd -t: file untouched", new == cfg, new)

    cfg = BASE + OLD_STANZA + "BROKEN\n"
    new, out = run(cfg)
    check("upgrade that fails sshd -t: old stanza kept as it was", new == cfg, new)

    new, out = run(BASE + "exposeauthinfo no\n")
    check("an earlier ExposeAuthInfo: still added, with a warning",
          stanza(new) is not None and "already sets ExposeAuthInfo" in out, out)

    failed = [r for r in results if not r[1]]
    print()
    print("passed %d/%d" % (len(results) - len(failed), len(results)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
