#!/usr/bin/env python3
"""Store-authentication tests for esximfa. Runs anywhere with python3 — no ESXi.

The property under test: someone who can WRITE the enrolment store but does not
hold the seed key must not be able to authenticate. That matters because the store
lives on a VMFS datastore, and hostd serves datastore files to the Host Client
browser and to /folder?dsName=... as root — so store write access does not require
a host shell, and the Web UI that grants it is deliberately password-only.

Sealing the seeds closed the read path and left the write path open. Each of the
three attacks below defeated the second factor completely, with no key:

  * add a user entry with a legacy plaintext `secret` of your choosing
  * replace a sealed seed with a plaintext one
  * append a bypass-code hash of your choosing

Also covered: the config hardening, since the config used to sit on the datastore
too, and the fail-open behaviour that must survive all of this — a lost key must
still not lock every account out of the host.

Usage:  python3 test_store_integrity.py
"""

import base64
import contextlib
import hashlib
import hmac
import importlib.machinery
import importlib.util
import io
import json
import os
import shutil
import struct
import sys
import tempfile
import time


def load_helper():
    """Import the real helper, so these tests exercise shipped code, not a copy."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "..", "esxi", "esximfa")
    loader = importlib.machinery.SourceFileLoader("esximfa_impl", path)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


MFA = load_helper()
results = []


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print("  %-58s %s%s" % (name, "PASS" if ok else "FAIL",
                            "" if ok else "   <- " + str(detail)))


class Host:
    """A throwaway store + key, wired up the way the helper expects."""

    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="esximfa-integrity-")
        os.environ["ESXI_MFA_STORE_DIR"] = os.path.join(self.dir, "store")
        os.environ["ESXI_MFA_KEY_FILE"] = os.path.join(self.dir, "seed.key")
        os.environ["ESXI_MFA_CONF_FILE"] = os.path.join(self.dir, "esximfa.conf")
        MFA.CONF_PATH = os.path.join(self.dir, "runtime.conf")

    def close(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    # --- what a legitimate operator does ---------------------------------
    def enroll(self, user):
        MFA.create_key()
        key = MFA.load_key()
        secret = MFA.gen_secret()
        salt = os.urandom(16).hex()
        codes = MFA.gen_bypass_codes(3)
        store = MFA.read_store(verify=False)
        store["users"][user] = {
            "secret_enc": MFA.encrypt_secret(key, user, secret),
            "created": int(time.time()),
            "last_counter": None,
            "bypass_salt": salt,
            "bypass": [{"hash": MFA.hash_bypass(c, salt), "used": False}
                       for c in codes],
        }
        MFA.write_store(store)
        return secret, codes

    # --- what an attacker with datastore write access does ----------------
    def raw_read(self):
        with open(MFA.store_path()) as fh:
            return json.load(fh)

    def raw_write(self, data):
        """Write the store WITHOUT the key — i.e. without a valid tag."""
        with open(MFA.store_path(), "w") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)

    def drop_key(self):
        os.remove(MFA.key_path())

    def write_conf(self, text):
        with open(MFA.CONF_PATH, "w") as fh:
            fh.write(text)


def code_for(secret, at=None, digits=6, period=30):
    counter = int((at if at is not None else time.time()) // period)
    return MFA.totp_at(secret, counter, digits)


# =====================================================================
print("=== the three attacks that previously worked ===")

h = Host()
try:
    secret, codes = h.enroll("root")
    good = MFA.cmd_verify(["root", code_for(secret)])
    check("baseline: a legitimate sealed enrolment still verifies", good == 0, good)

    # --- attack A: forge an enrolment with a plaintext seed --------------
    store = h.raw_read()
    forged = base64.b32encode(b"attackerchosenseed!!").decode().rstrip("=")
    store["users"]["svc-backup"] = {
        "secret": forged,                      # no key needed to produce this
        "created": int(time.time()),
        "bypass": [], "bypass_salt": "00" * 16, "last_counter": None,
    }
    h.raw_write(store)
    rc = MFA.cmd_verify(["svc-backup", code_for(forged)])
    check("A: forged plaintext enrolment is refused", rc == 4, "rc=%d" % rc)
    rc = MFA.cmd_probe(["svc-backup"])
    check("A: probe refuses to answer for a forged store", rc == 4, "rc=%d" % rc)

    # --- attack B: swap root's sealed seed for a plaintext one ------------
    store = h.raw_read()
    del store["users"]["root"]["secret_enc"]
    store["users"]["root"]["secret"] = forged
    h.raw_write(store)
    rc = MFA.cmd_verify(["root", code_for(forged)])
    check("B: sealed seed replaced with plaintext is refused", rc == 4, "rc=%d" % rc)

    # --- attack C: inject a bypass-code hash ------------------------------
    store = h.raw_read()
    salt = "ab" * 16
    chosen = "ABCDE-FGHJK"
    store["users"]["root"]["bypass_salt"] = salt
    store["users"]["root"]["bypass"] = [{
        "hash": MFA.hash_bypass(chosen, salt), "used": False}]
    h.raw_write(store)
    rc = MFA.cmd_verify(["root", chosen])
    check("C: injected bypass code is refused", rc == 4, "rc=%d" % rc)
finally:
    h.close()

# =====================================================================
print("\n=== tampering that is subtler than a forged seed ===")

h = Host()
try:
    secret, codes = h.enroll("root")

    # Reverting a spent bypass code by rolling back `used`.
    rc = MFA.cmd_verify(["root", codes[0]])
    left = sum(1 for b in h.raw_read()["users"]["root"]["bypass"]
               if not b.get("used"))
    check("a bypass code is spent normally", rc == 0 and left == 2,
          "rc=%d left=%d" % (rc, left))
    store = h.raw_read()
    for b in store["users"]["root"]["bypass"]:
        b["used"] = False
    h.raw_write(store)
    rc = MFA.cmd_verify(["root", codes[0]])
    check("un-spending a used bypass code is refused", rc == 4, "rc=%d" % rc)
finally:
    h.close()

h = Host()
try:
    secret, _ = h.enroll("root")
    # Rolling back the replay counter to reuse an observed code.
    rc = MFA.cmd_verify(["root", code_for(secret)])
    check("a code verifies once", rc == 0, "rc=%d" % rc)
    store = h.raw_read()
    store["users"]["root"]["last_counter"] = None
    h.raw_write(store)
    rc = MFA.cmd_verify(["root", code_for(secret)])
    check("rewinding the replay counter is refused", rc == 4, "rc=%d" % rc)
finally:
    h.close()

h = Host()
try:
    secret, _ = h.enroll("root")
    # Stripping the tag must not be a downgrade to "unauthenticated, allowed".
    store = h.raw_read()
    del store["mac"]
    h.raw_write(store)
    rc = MFA.cmd_verify(["root", code_for(secret)])
    check("stripping the tag entirely is refused", rc == 4, "rc=%d" % rc)

    # Substituting another account's sealed seed (bound to the name by the AAD).
    store = h.raw_read()
    h2 = Host()
    try:
        other_secret, _ = h2.enroll("attacker")
        stolen = h2.raw_read()["users"]["attacker"]["secret_enc"]
    finally:
        h2.close()
finally:
    h.close()

# =====================================================================
print("\n=== a lost key must still not lock the host out ===")

h = Host()
try:
    secret, codes = h.enroll("root")
    h.drop_key()
    rc = MFA.cmd_verify(["root", code_for(secret)])
    check("no key: verify fails OPEN (rc 3), not closed", rc == 3, "rc=%d" % rc)
    rc = MFA.cmd_probe(["root"])
    check("no key: probe still reports enrolment", rc == 0, "rc=%d" % rc)
    rc = MFA.cmd_verify(["root", codes[0]])
    check("no key: a bypass code is still accepted", rc == 0, "rc=%d" % rc)
    still_unused = sum(1 for b in h.raw_read()["users"]["root"]["bypass"]
                       if not b.get("used"))
    check("no key: the store was not rewritten untagged", still_unused == 3,
          "unused=%d" % still_unused)
    tag = MFA.store_tag_state(h.raw_read())
    check("no key: tag state reports 'unverifiable'", tag == "unverifiable", tag)
finally:
    h.close()

# =====================================================================
print("\n=== a malformed store is refused, not failed open (issue #10) ===")
#
# Uploading `{}` through the Host Client datastore browser used to be a full
# bypass: read_store() raised RuntimeError, probe and verify turned that into rc 3,
# and the PAM module returns PAM_SUCCESS on rc 3 without prompting. Content that is
# present but is not a store is exactly what a store-writer can produce, so it has
# to take the same path as a forged one.

MALFORMED = [
    ("{}", "{}"),
    ("[]", "[]"),
    ("not json", "not json"),
    ("an empty file", ""),
    ("a truncated store", '{"users": {"root": {"secret_enc": "'),
    ("users that is not a dict", '{"users": []}'),
    ("JSON null", "null"),
    ("invalid UTF-8", b"\xff\xfe\x00{"),
]


def malformed_host(content):
    h = Host()
    secret, codes = h.enroll("root")
    path = MFA.store_path()
    with open(path, "wb") as fh:
        fh.write(content if isinstance(content, bytes) else content.encode())
    return h, secret, codes


for label, content in MALFORMED:
    h, secret, codes = malformed_host(content)
    try:
        rc_p = MFA.cmd_probe(["root"])
        rc_v = MFA.cmd_verify(["root", code_for(secret)])
        check("%s: probe and verify deny (rc 4)" % label,
              rc_p == 4 and rc_v == 4, "probe=%d verify=%d" % (rc_p, rc_v))
    finally:
        h.close()

h, secret, codes = malformed_host("{}")
try:
    # An unenrolled account must not get through either: with a malformed store
    # probe used to return rc 3, never rc 2, so "refuse unenrolled" never fired.
    rc = MFA.cmd_probe(["newadmin"])
    check("{}: an unenrolled account is denied too", rc == 4, "rc=%d" % rc)
    rc = MFA.cmd_verify(["root", codes[0]])
    check("{}: a bypass code is denied, not consumed", rc == 4, "rc=%d" % rc)
    rc = MFA.cmd_enroll(["root", "--force"])
    check("{}: enrol refuses to overwrite it", rc == 4, "rc=%d" % rc)
    rc = MFA.cmd_reseal([])
    check("{}: reseal refuses it", rc == 4, "rc=%d" % rc)
    rc = MFA.cmd_reseal(["--force"])
    check("{}: reseal --force refuses it too", rc == 4, "rc=%d" % rc)
    rc = MFA.cmd_migrate([])
    check("{}: migrate refuses it", rc == 4, "rc=%d" % rc)
    rc = MFA.cmd_unenroll(["root"])
    check("{}: unenroll refuses it", rc == 4, "rc=%d" % rc)
    out = io.StringIO()
    with contextlib.redirect_stdout(out), \
            contextlib.redirect_stderr(io.StringIO()):
        rc = MFA.cmd_status([])
    first = out.getvalue().splitlines()[0] if out.getvalue() else ""
    check("{}: status still prints the store line first",
          first == "store: %s" % MFA.store_path(), repr(first))
    check("{}: status says MALFORMED and exits 4",
          rc == 4 and "MALFORMED" in out.getvalue(), "rc=%d" % rc)
    h.write_conf("ON_TAMPER=allow\n")
    rc = MFA.cmd_probe(["root"])
    check("{}: ON_TAMPER=allow still opts out (rc 3)", rc == 3, "rc=%d" % rc)
finally:
    h.close()

h, secret, codes = malformed_host("{}")
try:
    h.drop_key()
    rc = MFA.cmd_probe(["root"])
    check("{} with no key: still denied (malformed needs no key to see)",
          rc == 4, "rc=%d" % rc)
finally:
    h.close()

h = Host()
try:
    # The Host Client datastore browser can create a folder. A directory where
    # the store should be is not "missing" and not an I/O fault.
    secret, _ = h.enroll("root")
    os.remove(MFA.store_path())
    os.mkdir(MFA.store_path())
    rc_p = MFA.cmd_probe(["root"])
    rc_v = MFA.cmd_verify(["root", code_for(secret)])
    check("a directory named store.json is denied",
          rc_p == 4 and rc_v == 4, "probe=%d verify=%d" % (rc_p, rc_v))
finally:
    h.close()

h = Host()
try:
    # Absent is a different state from malformed: nobody is enrolled, so probe
    # answers rc 2 and the layers refuse the account as unenrolled.
    MFA.create_key()
    rc = MFA.cmd_probe(["root"])
    check("an absent store still reads as 'not enrolled' (rc 2)", rc == 2,
          "rc=%d" % rc)
finally:
    h.close()

# =====================================================================
print("\n=== upgrade paths: reseal and migrate ===")

h = Host()
try:
    secret, _ = h.enroll("root")
    store = h.raw_read()
    del store["mac"]                        # a store from before authentication
    h.raw_write(store)
    rc = MFA.cmd_verify(["root", code_for(secret)])
    check("untagged legacy store is refused before reseal", rc == 4, "rc=%d" % rc)
    rc = MFA.cmd_reseal([])
    check("reseal accepts an untagged store", rc == 0, "rc=%d" % rc)
    rc = MFA.cmd_verify(["root", code_for(secret)])
    check("after reseal the legitimate seed verifies again", rc == 0, "rc=%d" % rc)

    # But reseal must not launder a store that was actually edited.
    store = h.raw_read()
    store["users"]["evil"] = {"secret": "AAAAAAAAAAAAAAAA", "bypass": [],
                              "bypass_salt": "00" * 16, "last_counter": None}
    h.raw_write(store)                      # keeps the now-stale tag
    rc = MFA.cmd_reseal([])
    check("reseal REFUSES a store with an invalid tag", rc == 4, "rc=%d" % rc)
    rc = MFA.cmd_migrate([])
    check("migrate also refuses an invalid tag", rc == 4, "rc=%d" % rc)
    rc = MFA.cmd_reseal(["--force"])
    check("reseal --force is the deliberate override", rc == 0, "rc=%d" % rc)
finally:
    h.close()

h = Host()
try:
    # A pre-sealing store: plaintext seed, no tag. migrate must fix both.
    MFA.create_key()
    legacy = base64.b32encode(b"legacyseedlegacyseed").decode().rstrip("=")
    os.makedirs(os.path.dirname(MFA.store_path()), exist_ok=True)
    h.raw_write({"users": {"root": {"secret": legacy, "created": 0,
                                    "last_counter": None,
                                    "bypass_salt": "11" * 16, "bypass": []}}})
    rc = MFA.cmd_verify(["root", code_for(legacy)])
    check("plaintext seed is refused by default", rc == 4, "rc=%d" % rc)
    rc = MFA.cmd_migrate([])
    check("migrate seals the legacy plaintext seed", rc == 0, "rc=%d" % rc)
    entry = h.raw_read()["users"]["root"]
    check("migrate removed the plaintext field",
          "secret" not in entry and "secret_enc" in entry, sorted(entry))
    rc = MFA.cmd_verify(["root", code_for(legacy)])
    check("the same seed verifies after migration", rc == 0, "rc=%d" % rc)

    # The documented escape valve for a stalled upgrade.
    store = h.raw_read()
    store["users"]["root"] = {"secret": legacy, "created": 0, "last_counter": None,
                              "bypass_salt": "11" * 16, "bypass": []}
    h.raw_write(store)
    MFA.cmd_reseal(["--force"])
    h.write_conf("ALLOW_PLAINTEXT_SEEDS=1\n")
    rc = MFA.cmd_verify(["root", code_for(legacy)])
    check("ALLOW_PLAINTEXT_SEEDS=1 accepts it again", rc == 0, "rc=%d" % rc)
finally:
    h.close()

# =====================================================================
print("\n=== ON_TAMPER ===")

h = Host()
try:
    secret, _ = h.enroll("root")
    store = h.raw_read()
    store["users"]["evil"] = {"secret": "AAAAAAAAAAAAAAAA", "bypass": [],
                              "bypass_salt": "00" * 16, "last_counter": None}
    h.raw_write(store)
    h.write_conf("ON_TAMPER=deny\n")
    rc = MFA.cmd_verify(["root", code_for(secret)])
    check("ON_TAMPER=deny  -> rc 4 (refused)", rc == 4, "rc=%d" % rc)
    h.write_conf("ON_TAMPER=allow\n")
    rc = MFA.cmd_verify(["root", code_for(secret)])
    check("ON_TAMPER=allow -> rc 3 (fail open, operator's choice)", rc == 3,
          "rc=%d" % rc)
    h.write_conf("ON_TAMPER=banana\n")
    conf = MFA.load_conf()
    check("an invalid ON_TAMPER falls back to deny", conf["ON_TAMPER"] == "deny",
          conf["ON_TAMPER"])
finally:
    h.close()

# =====================================================================
print("\n=== config values are bounded ===")

h = Host()
try:
    secret, _ = h.enroll("root")

    h.write_conf("TOTP_SKEW_STEPS=100000\n")
    conf = MFA.load_conf()
    check("TOTP_SKEW_STEPS is clamped to 10", conf["TOTP_SKEW_STEPS"] == 10,
          conf["TOTP_SKEW_STEPS"])
    old = code_for(secret, at=time.time() - 3 * 86400)
    got = MFA.verify_totp(secret, old, conf, None)
    check("a code from 3 days ago is rejected under the clamp", got is None, got)

    h.write_conf("THROTTLE_MAX_FAILS=999999\nTHROTTLE_WINDOW=0\n")
    conf = MFA.load_conf()
    check("THROTTLE_MAX_FAILS is clamped to 1000",
          conf["THROTTLE_MAX_FAILS"] == 1000, conf["THROTTLE_MAX_FAILS"])
    check("THROTTLE_WINDOW is clamped up to 1", conf["THROTTLE_WINDOW"] == 1,
          conf["THROTTLE_WINDOW"])

    h.write_conf("TOTP_DIGITS=abc\n")
    conf = MFA.load_conf()
    check("a non-numeric value keeps the default instead of raising",
          conf["TOTP_DIGITS"] == 6, conf["TOTP_DIGITS"])

    # This one used to be a lockout: ValueError escaped load_conf, the traceback
    # exited 1, and rc 1 is a rejection — so a typo denied every account.
    h.write_conf("TOTP_PERIOD=notanumber\n")
    rc = MFA.cmd_verify(["root", code_for(secret)])
    check("a malformed config does not deny a valid code", rc == 0, "rc=%d" % rc)
finally:
    h.close()

# =====================================================================
print("\n=== the seed key still holds the sealing properties ===")

h = Host()
try:
    secret, _ = h.enroll("root")
    store = h.raw_read()
    check("the seed is not on the datastore in plaintext",
          secret not in json.dumps(store), "seed found in store.json")
    check("the store carries a tag", "mac" in store, sorted(store))
    tag = MFA.store_tag_state(store)
    check("the tag verifies", tag == "valid", tag)

    # The tag is keyed by a subkey, so it must not equal a seed-sealing tag or be
    # derivable without the key.
    key = MFA.load_key()
    other = os.urandom(32)
    check("a different key produces a different tag",
          MFA._store_tag(key, store) != MFA._store_tag(other, store))
finally:
    h.close()

# =====================================================================
print("\n=== config-check catches what nothing else reports ===")


def config_check(text=None, path=None, quiet=False):
    """Run config-check over `text`, returning (rc, output)."""
    h = Host()
    try:
        target = path or os.path.join(h.dir, "under-test.conf")
        if text is not None:
            with open(target, "w") as fh:
                fh.write(text)
        args = [target] + (["--quiet"] if quiet else [])
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = MFA.cmd_config_check(args)
        return rc, buf.getvalue()
    finally:
        h.close()


rc, out = config_check("TOTP_SKEW_STEPS=1\nON_TAMPER=deny\n"
                       "EXEMPT_USERS=vpxuser,dcui\n")
check("a clean config passes quietly", rc == 0 and "no problems" in out, out.strip())

# The motivating case: one letter short, silent everywhere else, and the account
# it silently un-exempts is the break-glass one.
rc, out = config_check("EXEMPT_USER=vpxuser,dcui,breakglass\n")
check("a typo'd key is an ERROR, not silence", rc == 1 and "ERROR" in out, out)
check("...and it names the key you meant", "Did you mean EXEMPT_USERS?" in out, out)

rc, out = config_check("EXEMPT_USERS=vpxuser allow_unenrolled\n")
check("the PAM-argument injection value is refused", rc == 1 and "ERROR" in out, out)
check("...and a discarded value produces no downstream noise",
      out.count("WARN") == 0, out)

rc, out = config_check("EXEMPT_USERS=vpxuser,dcui,breakglas\n"
                       "EXEMPT_USERS=vpxuser,dcui,breakglass\n")
check("a duplicated installer key is an ERROR", "appears 2 times" in out, out)
check("...and the FIRST value is the one analysed, as install.sh does",
      "'breakglas'" in out and "'breakglass'" not in out, out)

rc, out = config_check("TOTP_DIGITS=6\nTOTP_DIGITS=8\n")
check("a duplicated helper key warns that the LAST wins",
      "the LAST one wins" in out, out)

rc, out = config_check("TOTP_SKEW_STEPS=100000\n")
check("an out-of-range value reports the clamp",
      rc == 1 and "clamped to 10" in out, out)

rc, out = config_check("THROTTLE_MAX_FAILS=abc\n")
check("a non-numeric value reports the fallback",
      rc == 1 and "is not a number" in out, out)

rc, out = config_check("ON_TAMPER=maybe\n")
check("an invalid choice reports the fallback",
      rc == 1 and "not one of deny|allow" in out, out)

rc, out = config_check("EXEMPT_USERS=dcui\n")
check("dropping vpxuser from the exempt list warns about vCenter",
      "does not list vpxuser" in out, out)

rc, out = config_check(None, path="/nonexistent/esximfa.conf")
check("a missing config is not an error (defaults apply)", rc == 0, out)

rc, out = config_check("EXEMPT_USER=x\n", quiet=True)
check("--quiet still reports errors", rc == 1 and "ERROR" in out, out)
rc, out = config_check("EXEMPT_USERS=vpxuser,dcui\n", quiet=True)
check("--quiet says nothing when there is nothing to say",
      rc == 0 and out.strip() == "", repr(out))

# =====================================================================
passed = sum(1 for _, ok, _ in results if ok)
print("\npassed %d/%d" % (passed, len(results)))
sys.exit(0 if passed == len(results) else 1)
