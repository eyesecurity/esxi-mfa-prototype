#!/usr/bin/env python3
"""Store-location tests for esximfa. Runs anywhere with python3 — no ESXi.

The store moved from the VMFS datastore to OSDATA, beside the key. hostd serves
datastore files to the Host Client browser and /folder?dsName=... as root in both
directions, so a datastore store could be replaced with a stolen password (issue
#10). hostd does not publish OSDATA.

Under test:
  * a host with OSDATA puts the store there; a host without keeps it on the
    datastore, and says so
  * an upgraded host keeps working before `relocate` has run (no lockout)
  * `relocate` moves a good store, deletes the old copy, and refuses to move a
    malformed or forged one
  * once the store is on OSDATA, a file written to the old datastore path is
    ignored

The volumes are simulated: _osdata_dir and legacy_store_dir are replaced with
temporary directories.

Usage:  python3 test_store_location.py
"""

import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
import shutil
import stat
import sys
import tempfile
import time


def load_helper():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "..", "esxi", "esximfa")
    loader = importlib.machinery.SourceFileLoader("esximfa_loc", path)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


MFA = load_helper()
results = []


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print("  %-62s %s%s" % (name, "PASS" if ok else "FAIL",
                            "" if ok else "   <- " + str(detail)))


def quiet(fn, *args):
    with contextlib.redirect_stdout(io.StringIO()) as out, \
            contextlib.redirect_stderr(io.StringIO()):
        rc = fn(*args)
    return rc, out.getvalue()


class Host:
    """A simulated host. osdata=False models a small USB/SD boot device."""

    def __init__(self, osdata=True):
        self.dir = tempfile.mkdtemp(prefix="esximfa-location-")
        os.environ.pop("ESXI_MFA_STORE_DIR", None)
        os.environ["ESXI_MFA_KEY_FILE"] = os.path.join(self.dir, "seed.key")
        os.environ["ESXI_MFA_CONF_FILE"] = os.path.join(self.dir, "esximfa.conf")
        MFA.CONF_PATH = os.path.join(self.dir, "runtime.conf")
        self.osdata = os.path.join(self.dir, "OSDATA-1234")
        self.ds = os.path.join(self.dir, "datastore1", "esxi-mfa")
        os.makedirs(os.path.dirname(self.ds))
        if osdata:
            os.makedirs(self.osdata)
        MFA._osdata_dir = lambda: self.osdata if osdata else None
        MFA.legacy_store_dir = lambda: self.ds
        MFA.create_key()

    @property
    def new(self):
        return os.path.join(self.osdata, "esxi-mfa", "store.json")

    @property
    def old(self):
        return os.path.join(self.ds, "store.json")

    def enroll(self, user="root"):
        rc, _ = quiet(MFA.cmd_enroll, [user, "--ascii"])
        assert rc == 0, rc
        store = MFA.read_store()
        return MFA.decrypt_secret(MFA.load_key(), user,
                                  store["users"][user]["secret_enc"])

    def move_store_to_datastore(self):
        """Put the host into the pre-upgrade state: the store on the datastore."""
        os.makedirs(self.ds, exist_ok=True)
        shutil.move(self.new, self.old)

    def close(self):
        shutil.rmtree(self.dir, ignore_errors=True)


def code_for(secret, at=None):
    return MFA.totp_at(secret, int((at or time.time()) // 30), 6)


# =====================================================================
print("=== where the store goes ===")

h = Host(osdata=True)
try:
    check("OSDATA host: the store is on OSDATA",
          MFA.canonical_store_path() == h.new, MFA.canonical_store_path())
    check("OSDATA host: store_on_datastore() is False",
          MFA.store_on_datastore() is False)
    secret = h.enroll()
    check("OSDATA host: enrolment writes to OSDATA, not the datastore",
          os.path.exists(h.new) and not os.path.exists(h.old))
    rc, out = quiet(MFA.cmd_storepath, ["--legacy"])
    check("storepath --legacy names the old datastore file",
          rc == 0 and out.strip() == h.old, out)
finally:
    h.close()

h = Host(osdata=False)
try:
    check("no OSDATA: the store stays on the datastore",
          MFA.canonical_store_path() == h.old, MFA.canonical_store_path())
    check("no OSDATA: store_on_datastore() is True",
          MFA.store_on_datastore() is True)
    secret = h.enroll()
    rc, out = quiet(MFA.cmd_status, [])
    check("no OSDATA: status says the store is on a datastore",
          "on a datastore" in out, out)
    rc, _ = quiet(MFA.cmd_storepath, ["--legacy"])
    check("no OSDATA: storepath --legacy is rc 2 (no separate old location)",
          rc == 2, "rc=%d" % rc)
    rc, _ = quiet(MFA.cmd_relocate, [])
    check("no OSDATA: relocate does nothing and succeeds",
          rc == 0 and os.path.exists(h.old), "rc=%d" % rc)
    rc = MFA.cmd_verify(["root", code_for(secret)])
    check("no OSDATA: verify still works", rc == 0, "rc=%d" % rc)
finally:
    h.close()

# =====================================================================
print("\n=== upgrade: before relocate has run ===")

h = Host()
try:
    secret = h.enroll()
    h.move_store_to_datastore()
    rc = MFA.cmd_probe(["root"])
    check("an old datastore store is still read (no lockout)", rc == 0,
          "rc=%d" % rc)
    rc = MFA.cmd_verify(["root", code_for(secret)])
    check("verify against the old store succeeds", rc == 0, "rc=%d" % rc)
    check("...and its write lands on OSDATA", os.path.exists(h.new))
    check("from then on, OSDATA is the store",
          MFA.store_path() == h.new, MFA.store_path())
    rc, out = quiet(MFA.cmd_relocate, [])
    check("relocate then deletes the stale datastore copy",
          rc == 0 and not os.path.exists(h.old), out)
finally:
    h.close()

h = Host()
try:
    # Before any enrolment, a file uploaded to the old path is read — and refused.
    os.makedirs(h.ds)
    with open(h.old, "w") as fh:
        fh.write("{}")
    rc = MFA.cmd_probe(["root"])
    check("a malformed file at the old path, before relocation: denied",
          rc == 4, "rc=%d" % rc)
finally:
    h.close()

# =====================================================================
print("\n=== relocate ===")

h = Host()
try:
    secret = h.enroll()
    h.move_store_to_datastore()
    with open(h.old, "rb") as fh:
        before = fh.read()
    rc, out = quiet(MFA.cmd_relocate, [])
    check("relocate moves a good store", rc == 0 and os.path.exists(h.new), out)
    with open(h.new, "rb") as fh:
        check("the bytes are unchanged (the tag still verifies)",
              fh.read() == before)
    check("the moved store is 0600",
          stat.S_IMODE(os.stat(h.new).st_mode) == 0o600,
          oct(os.stat(h.new).st_mode))
    check("the datastore copy and its directory are gone",
          not os.path.exists(h.ds))
    rc = MFA.cmd_verify(["root", code_for(secret, time.time() + 30)])
    check("verify works after the move", rc == 0, "rc=%d" % rc)
    rc, _ = quiet(MFA.cmd_relocate, [])
    check("relocate is idempotent", rc == 0, "rc=%d" % rc)

    # The point of the move: the datastore path no longer matters.
    os.makedirs(h.ds)
    with open(h.old, "w") as fh:
        fh.write("{}")
    rc = MFA.cmd_probe(["root"])
    check("after the move, {} on the datastore is ignored", rc == 0, "rc=%d" % rc)
    rc, out = quiet(MFA.cmd_relocate, [])
    check("...and relocate deletes it",
          rc == 0 and not os.path.exists(h.old), out)
finally:
    h.close()

h = Host()
try:
    h.enroll()
    h.move_store_to_datastore()
    with open(h.old, "w") as fh:
        fh.write("{}")
    rc, _ = quiet(MFA.cmd_relocate, [])
    check("relocate refuses a malformed datastore store (rc 4)",
          rc == 4 and os.path.exists(h.old) and not os.path.exists(h.new),
          "rc=%d" % rc)
finally:
    h.close()

h = Host()
try:
    h.enroll()
    h.move_store_to_datastore()
    with open(h.old) as fh:
        store = json.load(fh)
    store["users"]["evil"] = {"secret": "AAAAAAAAAAAAAAAA", "bypass": [],
                              "bypass_salt": "00" * 16, "last_counter": None}
    with open(h.old, "w") as fh:
        json.dump(store, fh)
    rc, _ = quiet(MFA.cmd_relocate, [])
    check("relocate refuses a store with an invalid tag (rc 4)",
          rc == 4 and os.path.exists(h.old) and not os.path.exists(h.new),
          "rc=%d" % rc)
finally:
    h.close()

h = Host()
try:
    # A store from before authentication has no tag. It is moved; migrate then
    # gives it one, as install.sh does.
    h.enroll()
    h.move_store_to_datastore()
    with open(h.old) as fh:
        store = json.load(fh)
    del store["mac"]
    with open(h.old, "w") as fh:
        json.dump(store, fh)
    rc, _ = quiet(MFA.cmd_relocate, [])
    check("relocate moves an untagged (pre-authentication) store",
          rc == 0 and os.path.exists(h.new), "rc=%d" % rc)
    rc, _ = quiet(MFA.cmd_migrate, [])
    check("migrate then tags it", rc == 0 and
          MFA.store_tag_state(MFA.read_store(verify=False)) == "valid",
          "rc=%d" % rc)
finally:
    h.close()

# =====================================================================
passed = sum(1 for _, ok, _ in results if ok)
print("\npassed %d/%d" % (passed, len(results)))
sys.exit(0 if passed == len(results) else 1)
