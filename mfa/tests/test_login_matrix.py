#!/usr/bin/env python3
"""Login-path matrix for ESXi MFA. Runs on a machine with SSH access to the host.

Drives real logins through a pty, because the behaviour that matters is what a
PuTTY user actually sees, and because sshpass cannot be used here at all: layer 1
prompts for the code *before* sshd prompts for the password, and sshpass only ever
answers one prompt.

Two subtleties this harness has to respect, both learned by getting them wrong:

  * Codes must be generated against the ESXi host's clock, not this machine's.
    A few seconds of skew is enough to land on counter N+1, and once a future
    counter is accepted, replay protection correctly refuses everything up to it.

  * One code is good for exactly one login, by design. Each test therefore waits
    for a counter strictly greater than the store's last_counter before trying.
    Reusing a window looks like a product failure and is not one.

Seeds in the store are sealed, so generating a code needs the host's key as well as
the store. The key path is asked of the helper (`esximfa keypath`) rather than
hardcoded, since it resolves to OSDATA or the /bootbank fallback. Both are fetched
over the same `ssh host 'cmd'` channel this harness already relies on, and the real
helper is imported to do the unsealing rather than reimplementing it here.

That channel has no terminal, so ESXI_KEY must be listed in EXEMPT_KEYS on the
host. A listed key also opens a shell without a code, so the layer 2 code prompt
is tested with ESXI_OTHER_KEY: a second root key that is NOT listed. It is also
used to show that an unlisted key is refused without a terminal. Without it, the
code prompt is not tested.

Usage:  ESXI_HOST=<host> ESXI_KEY=<root-ssh-key> ESXI_ROOTPW=<password> \
            [ESXI_OTHER_KEY=<unlisted-root-key>] python3 test_login_matrix.py

It logs in for real, repeatedly, as root. Point it at a host you can afford to
lock out.
"""

import atexit
import base64
import hashlib
import hmac
import importlib.machinery
import importlib.util
import json
import os
import pty
import select
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

def _env(name, default=None):
    """No baked-in host, key or password: this harness authenticates for real."""
    val = os.environ.get(name, default)
    if not val:
        sys.exit("set %s — see the usage note at the top of this file" % name)
    return val


ESXI = _env("ESXI_HOST")
KEY = _env("ESXI_KEY")
PW = _env("ESXI_ROOTPW")
OTHER_KEY = os.environ.get("ESXI_OTHER_KEY")
HELPER = "/opt/esximfa/bin/esximfa"
# Asked of the helper, not hardcoded: OSDATA on most hosts, the datastore on a host
# with none. ESXI_STORE overrides.
STORE = os.environ.get("ESXI_STORE") or "$(%s storepath)" % HELPER
# No connection sharing: with ControlMaster in the user's ssh config, the harness's
# own `ssh -i KEY` calls would ride on whatever login is open, authenticated with
# that login's key. During an ESXI_OTHER_KEY session that is the unlisted key, the
# gate refuses it, and the code computed from the store it could not read is wrong.
NO_MUX = ["-o", "ControlMaster=no", "-o", "ControlPath=none"]
SSH_BASE = ["-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-o", "LogLevel=ERROR"] + NO_MUX

results = []


def esxi(cmd):
    return subprocess.run(
        ["ssh", "-i", KEY, "-o", "StrictHostKeyChecking=no", "-o", "BatchMode=yes",
         "-o", "LogLevel=ERROR"] + NO_MUX + ["root@" + ESXI, cmd],
        capture_output=True, text=True).stdout.strip()


def store_entry(user):
    raw = esxi("cat %s 2>/dev/null" % STORE)
    try:
        return json.loads(raw)["users"].get(user)
    except Exception:
        return None


def load_helper():
    """Import the shipped helper so unsealing here matches the host exactly."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "..", "esxi", "esximfa")
    loader = importlib.machinery.SourceFileLoader("esximfa_impl", path)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


MFA = load_helper()
_host_key = []


def host_key():
    """The host's seed key, fetched once. Cached in a 0600 temp file, gone at exit.

    This uses the same pubkey `ssh host 'cmd'` channel the harness already needs to
    read the store, so it grants the test nothing it did not already have — but it
    does put the key on this machine briefly, which is worth knowing.
    """
    if _host_key:
        return _host_key[0]
    # Ask the helper where the key is — it resolves to OSDATA, or /bootbank on a
    # host with none, so hardcoding the path here would break on either.
    text = esxi("cat $(%s keypath) 2>/dev/null" % HELPER)
    if "KEY_V1=" not in text:
        raise RuntimeError("could not read the seed key from %s — is MFA installed?"
                           % ESXI)
    fd, path = tempfile.mkstemp(prefix="esximfa-key-")          # mkstemp is 0600
    atexit.register(lambda: os.path.exists(path) and os.unlink(path))
    with os.fdopen(fd, "w") as fh:
        fh.write(text + "\n")
    os.environ["ESXI_MFA_KEY_FILE"] = path
    _host_key.append(MFA.load_key())
    return _host_key[0]


def seed_for(user, entry):
    """Plaintext TOTP seed for a store entry, sealed or legacy plaintext."""
    if "secret_enc" in entry:
        return MFA.decrypt_secret(host_key(), user, entry["secret_enc"])
    return entry["secret"]


def totp(secret_b32, counter):
    pad = "=" * (-len(secret_b32) % 8)
    key = base64.b32decode(secret_b32 + pad, casefold=True)
    d = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = d[-1] & 0x0F
    return str((struct.unpack(">I", d[off:off + 4])[0] & 0x7FFFFFFF) % 10 ** 6).zfill(6)


def fresh_code(user="root", timeout=70):
    """A code valid on the ESXi clock and strictly newer than last_counter."""
    e = store_entry(user)
    if not e:
        return "000000"
    last = e.get("last_counter") or 0
    deadline = time.time() + timeout
    while time.time() < deadline:
        counter = int(esxi("date -u +%s")) // 30
        if counter > last:
            return totp(seed_for(user, e), counter)
        time.sleep(2)
    raise RuntimeError("no fresh TOTP window within %ds" % timeout)


def drive(label, argv, code_supplier, expect_session, post_login=None, timeout=75,
          expect_prompts=None):
    """Run a login through a pty, answering code and password prompts in any order."""
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp(argv[0], argv)
        os._exit(1)

    buf = b""
    pend = b""
    nprompt = 0
    sent_pw = False
    sent_post = False
    t0 = time.time()
    while time.time() - t0 < timeout:
        r, _, _ = select.select([fd], [], [], 1.0)
        if not r:
            continue
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            break
        if not chunk:
            break
        buf += chunk
        pend += chunk
        low = pend.lower()

        if b"verification code" in low:
            nprompt += 1
            time.sleep(0.5)
            os.write(fd, (code_supplier() + "\n").encode())
            pend = b""
        elif b"password" in low and not sent_pw:
            time.sleep(0.4)
            os.write(fd, (PW + "\n").encode())
            sent_pw = True
            pend = b""
        elif post_login and not sent_post and b"]" in pend and b"MARKER_IN" not in buf:
            # reached a shell prompt: issue the marker command
            time.sleep(0.5)
            os.write(fd, (post_login + "\n").encode())
            sent_post = True
            pend = b""

        if b"MARKER_IN" in buf:
            time.sleep(0.4)
            break

    os.close(fd)
    try:
        os.waitpid(pid, 0)
    except Exception:
        pass

    txt = buf.decode(errors="replace")
    got = "MARKER_IN" in txt
    ok = got == expect_session and (expect_prompts is None or nprompt == expect_prompts)
    results.append(ok)
    print("  %-44s prompts=%d session=%-5s %s"
          % (label, nprompt, got, "PASS" if ok else "FAIL"))
    if not ok:
        for line in txt.splitlines():
            if line.strip():
                print("        |", line.rstrip()[:110])
    return ok


CMD = "echo MARKER_IN; exit"
PWAUTH = ["-o", "PreferredAuthentications=keyboard-interactive", "-o", "PubkeyAuthentication=no"]

print("=== layer 1: password SSH (module prompts BEFORE sshd asks for the password) ===")
drive("password login, correct code",
      ["ssh", "-tt"] + SSH_BASE + PWAUTH + ["root@" + ESXI, CMD],
      fresh_code, True)

drive("password login, wrong code -> denied",
      ["ssh", "-tt"] + SSH_BASE + PWAUTH + ["-o", "NumberOfPasswordPrompts=1",
                                            "root@" + ESXI, CMD],
      lambda: "000000", False, timeout=45)

print()
print("=== layer 2: pubkey interactive login shell (auth stack skipped entirely) ===")
# The code prompt needs a key that is NOT in EXEMPT_KEYS: a listed key opens a
# shell without one, which is checked below.
if OTHER_KEY:
    drive("pubkey interactive, unlisted key, correct code",
          ["ssh", "-tt", "-i", OTHER_KEY] + SSH_BASE + ["root@" + ESXI],
          fresh_code, True, post_login="echo MARKER_IN; exit", expect_prompts=1)

    drive("pubkey interactive, unlisted key, wrong code -> closed",
          ["ssh", "-tt", "-i", OTHER_KEY] + SSH_BASE + ["root@" + ESXI],
          lambda: "000000", False, post_login="echo MARKER_IN; exit", timeout=45)
else:
    print("  (ESXI_OTHER_KEY not set: the layer 2 code prompt is not tested)")

drive("pubkey interactive, key in EXEMPT_KEYS -> no code",
      ["ssh", "-tt", "-i", KEY] + SSH_BASE + ["root@" + ESXI],
      lambda: "000000", True, post_login="echo MARKER_IN; exit", timeout=45,
      expect_prompts=0)
drive("pubkey ssh -t host 'cmd', key in EXEMPT_KEYS -> no code",
      ["ssh", "-tt", "-i", KEY] + SSH_BASE + ["root@" + ESXI, CMD],
      lambda: "000000", True, timeout=45, expect_prompts=0)

print()
print("=== pubkey without a terminal: EXEMPT_KEYS only ===")
drive("pubkey ssh host 'cmd', key in EXEMPT_KEYS",
      ["ssh", "-i", KEY] + SSH_BASE + ["root@" + ESXI, CMD],
      lambda: "000000", True, timeout=30)
if OTHER_KEY:
    drive("pubkey ssh host 'cmd', key not listed -> refused",
          ["ssh", "-i", OTHER_KEY] + SSH_BASE + ["root@" + ESXI, CMD],
          lambda: "000000", False, timeout=30)
else:
    print("  (ESXI_OTHER_KEY not set: the refusal of an unlisted key is not tested)")

print()
print("=== ssh -N: no session channel, so no ForceCommand (issue #11) ===")


def tunnel(label, key, expect_open):
    """`ssh -N -L` to hostd on the host's 127.0.0.1:443, then HTTPS through it.

    ForceCommand runs only for session channels, and -N opens none, so the gate
    never sees this login. Only DisableForwarding stands in the way.
    """
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    proc = subprocess.Popen(
        ["ssh", "-N", "-i", key, "-o", "BatchMode=yes", "-o", "ExitOnForwardFailure=yes",
         "-L", "127.0.0.1:%d:127.0.0.1:443" % port] + SSH_BASE + ["root@" + ESXI],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    opened, detail = False, ""
    try:
        deadline = time.time() + 15
        while time.time() < deadline and proc.poll() is None:
            try:
                ctx = ssl._create_unverified_context()
                with urllib.request.urlopen("https://127.0.0.1:%d/" % port,
                                            context=ctx, timeout=5) as r:
                    opened, detail = True, "HTTP %d" % r.status
                break
            except urllib.error.HTTPError as exc:
                opened, detail = True, "HTTP %d" % exc.code
                break
            except (OSError, ssl.SSLError) as exc:
                detail = str(exc)[:60]
                time.sleep(1)
    finally:
        proc.terminate()
        try:
            err = proc.communicate(timeout=5)[1].decode(errors="replace")
        except subprocess.TimeoutExpired:
            proc.kill()
            err = ""
    if "prohibited" in err:
        detail = "channel refused: administratively prohibited"
    ok = opened == expect_open
    results.append(ok)
    print("  %-44s tunnel=%-5s %s   (%s)"
          % (label, opened, "PASS" if ok else "FAIL", detail))


tunnel("ssh -N -L, key in EXEMPT_KEYS -> refused", KEY, False)
if OTHER_KEY:
    tunnel("ssh -N -L, key not listed -> refused", OTHER_KEY, False)
else:
    print("  (ESXI_OTHER_KEY not set: the tunnel with an unlisted key is not tested)")

print()
print("passed %d/%d" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
