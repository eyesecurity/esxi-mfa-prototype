#!/usr/bin/env python3
"""Seed-encryption tests for esximfa. Runs anywhere with python3 — no ESXi needed.

Covers the sealing construction itself, the key file, and the two paths that must
keep working after sealing was introduced: a legacy plaintext store, and `migrate`
converting one. The store and key locations are redirected with ESXI_MFA_STORE_DIR
and ESXI_MFA_KEY_FILE so nothing touches a real host.

Store *authentication* — that content the key did not produce is refused — is
covered separately in test_store_integrity.py. It shows up here only where it
changes what sealing alone used to allow.

Usage:  python3 test_seed_crypto.py
"""

import base64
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
import contextlib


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


def check(label, ok, detail=""):
    results.append(bool(ok))
    print("  %-56s %s" % (label, "PASS" if ok else "FAIL"))
    if not ok and detail:
        print("        | %s" % detail)


def raises(fn, needle=""):
    """True when fn() raises RuntimeError whose message contains needle."""
    try:
        fn()
    except RuntimeError as exc:
        return needle.lower() in str(exc).lower()
    except Exception:                                             # noqa: BLE001
        return False
    return False


def b64_flip(blob):
    """Flip one bit inside a base64 field, keeping it valid base64."""
    raw = bytearray(base64.b64decode(blob))
    raw[0] ^= 0x01
    return base64.b64encode(bytes(raw)).decode()


# --- the construction --------------------------------------------------------

print("=== sealing construction ===")

KEY = bytes(range(32))
OTHER = bytes(range(1, 33))
SEED = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"

env = MFA.encrypt_secret(KEY, "root", SEED)
check("round-trip recovers the seed", MFA.decrypt_secret(KEY, "root", env) == SEED)
check("envelope carries no plaintext seed", SEED not in json.dumps(env))
check("ciphertext length matches the seed", len(base64.b64decode(env["ct"])) == len(SEED))

# A long seed spans more than one HMAC block, which is where an off-by-one in the
# keystream loop would show up.
long_seed = "A" * 200
check("multi-block seed round-trips",
      MFA.decrypt_secret(KEY, "root", MFA.encrypt_secret(KEY, "root", long_seed))
      == long_seed)

check("two seals of the same seed differ (fresh nonce)",
      MFA.encrypt_secret(KEY, "root", SEED)["ct"]
      != MFA.encrypt_secret(KEY, "root", SEED)["ct"])

check("wrong key is refused",
      raises(lambda: MFA.decrypt_secret(OTHER, "root", env), "failed authentication"))

check("seed sealed for root is refused under another name",
      raises(lambda: MFA.decrypt_secret(KEY, "attacker", env), "failed authentication"))

tampered = dict(env, ct=b64_flip(env["ct"]))
check("flipped ciphertext bit is refused",
      raises(lambda: MFA.decrypt_secret(KEY, "root", tampered), "failed authentication"))

tampered = dict(env, tag=b64_flip(env["tag"]))
check("flipped tag bit is refused",
      raises(lambda: MFA.decrypt_secret(KEY, "root", tampered), "failed authentication"))

tampered = dict(env, nonce=b64_flip(env["nonce"]))
check("flipped nonce is refused",
      raises(lambda: MFA.decrypt_secret(KEY, "root", tampered), "failed authentication"))

check("unknown envelope version is refused",
      raises(lambda: MFA.decrypt_secret(KEY, "root", dict(env, v=99)), "version"))

check("truncated envelope is refused",
      raises(lambda: MFA.decrypt_secret(KEY, "root", {"v": 1, "ct": env["ct"]}),
             "malformed"))


# --- the key file ------------------------------------------------------------

print()
print("=== key file ===")

tmp = tempfile.mkdtemp(prefix="esximfa-test-")
try:
    # Key location resolution. The key must never land on the datastore, and must
    # never land in /etc either — ESXi's auto-backup.sh does not persist new files
    # there, so a reboot silently loses it and MFA fails open.
    os.environ["ESXI_MFA_KEY_DIR"] = os.path.join(tmp, "osdata", "esxi-mfa")
    check("ESXI_MFA_KEY_DIR is honoured",
          MFA.key_path() == os.path.join(tmp, "osdata", "esxi-mfa", "seed.key"))
    check("resolved key path is not under /etc",
          not MFA.key_path().startswith("/etc/"))
    check("resolved key path is not on a datastore",
          "/vmfs/volumes/datastore" not in MFA.key_path())
    del os.environ["ESXI_MFA_KEY_DIR"]

    key_file = os.path.join(tmp, "osdata", "esxi-mfa", "seed.key")
    os.environ["ESXI_MFA_KEY_FILE"] = key_file
    os.environ["ESXI_MFA_STORE_DIR"] = os.path.join(tmp, "store")
    check("ESXI_MFA_KEY_FILE overrides the directory search",
          MFA.key_path() == key_file)
    check("fallback flag is false for an OSDATA-style path",
          MFA.key_is_on_fallback() is False)

    check("missing key raises, and says so",
          raises(MFA.load_key, "missing"))

    path, created = MFA.create_key()
    check("create_key() creates it", created and os.path.exists(key_file))
    check("key file is 0600",
          stat.S_IMODE(os.stat(key_file).st_mode) == 0o600,
          oct(stat.S_IMODE(os.stat(key_file).st_mode)))
    check("key directory is 0700",
          stat.S_IMODE(os.stat(os.path.dirname(key_file)).st_mode) == 0o700)
    check("key is 32 bytes", len(MFA.load_key()) == 32)

    first = MFA.load_key()
    _, created_again = MFA.create_key()
    check("create_key() is idempotent and never rotates",
          not created_again and MFA.load_key() == first)

    with open(key_file, "w") as fh:
        fh.write("KEY_V1=not-base64!!\n")
    check("malformed key raises", raises(MFA.load_key, "malformed"))

    with open(key_file, "w") as fh:
        fh.write("KEY_V1=%s\n" % base64.b64encode(b"short").decode())
    check("wrong-length key raises", raises(MFA.load_key, "expected 32"))

    with open(key_file, "w") as fh:
        fh.write("# no key here\n")
    check("key file without KEY_V1 raises", raises(MFA.load_key, "no KEY_V1"))

    # --- enrol / verify end to end -------------------------------------------
    print()
    print("=== enrol, verify, migrate ===")

    os.unlink(key_file)
    with contextlib.redirect_stdout(io.StringIO()):
        rc = MFA.cmd_enroll(["alice"])
    check("enroll succeeds", rc == 0)

    store = json.load(open(os.path.join(tmp, "store", "store.json")))
    entry = store["users"]["alice"]
    check("enrolled seed is sealed on disk",
          "secret_enc" in entry and "secret" not in entry)
    raw = open(os.path.join(tmp, "store", "store.json")).read()
    check("store file contains no base32 seed",
          MFA.decrypt_secret(MFA.load_key(), "alice", entry["secret_enc"]) not in raw)

    seed = MFA.decrypt_secret(MFA.load_key(), "alice", entry["secret_enc"])
    counter = int(time.time()) // 30
    check("verify accepts a live code from the sealed seed",
          MFA.cmd_verify(["alice", MFA.totp_at(seed, counter)]) == 0)
    check("verify rejects a wrong code",
          MFA.cmd_verify(["alice", "000000"]) == 1)
    check("probe works without touching the key",
          MFA.cmd_probe(["alice"]) == 0 and MFA.cmd_probe(["nobody"]) == 2)

    # A lost key must fail OPEN (rc 3), never rc 1 — rc 1 would lock the host.
    shutil.move(key_file, key_file + ".away")
    check("verify with the key gone returns rc 3 (fails open)",
          MFA.cmd_verify(["alice", "000000"]) == 3)
    check("probe still works with the key gone", MFA.cmd_probe(["alice"]) == 0)
    shutil.move(key_file + ".away", key_file)

    # A bypass code must still work when the key is gone: they are hashed
    # independently, and that is exactly when an operator needs one.
    codes = MFA.gen_bypass_codes(2)
    salt = entry["bypass_salt"]
    store["users"]["alice"]["bypass"] = [
        {"hash": MFA.hash_bypass(c, salt), "used": False} for c in codes]
    with open(os.path.join(tmp, "store", "store.json"), "w") as fh:
        json.dump(store, fh)
    shutil.move(key_file, key_file + ".away")
    check("bypass code still accepted with the key gone",
          MFA.cmd_verify(["alice", codes[0]]) == 0)
    # It stays usable, because without the key the store cannot be rewritten
    # authenticated, and writing it *unauthenticated* would be a downgrade an
    # attacker could ask for. That costs nothing here: with the key gone no second
    # factor is being enforced at all, so single-use is already moot. The helper
    # says so on syslog rather than silently.
    check("with no key, single-use cannot be recorded (and is moot)",
          MFA.cmd_verify(["alice", codes[0]]) == 0)
    shutil.move(key_file + ".away", key_file)

    # With the key back, spending is durable again. The store was hand-written
    # above, so it needs a tag before it will be trusted.
    with contextlib.redirect_stdout(io.StringIO()):
        MFA.cmd_reseal(["--force"])
    check("with the key restored, a bypass code is spent",
          MFA.cmd_verify(["alice", codes[1]]) == 0)
    check("a spent bypass code is not reusable",
          MFA.cmd_verify(["alice", codes[1]]) == 1)

    # --- legacy plaintext store ----------------------------------------------
    # A store from before any of this existed: a plaintext seed, and no
    # authentication tag.
    legacy_seed = "JBSWY3DPEHPK3PXP"
    store = json.load(open(os.path.join(tmp, "store", "store.json")))
    legacy_store = {k: v for k, v in store.items() if k != "mac"}
    legacy_store["users"]["bob"] = {
        "secret": legacy_seed,
        "created": int(time.time()),
        "last_counter": None,
        "bypass_salt": salt,
        "bypass": [],
    }
    with open(os.path.join(tmp, "store", "store.json"), "w") as fh:
        json.dump(legacy_store, fh)

    # A plaintext seed needs no key to write, so honouring one lets anyone who can
    # write the store choose a seed. Refused by default; `migrate` is the upgrade
    # path, and ALLOW_PLAINTEXT_SEEDS=1 the temporary escape valve.
    check("a legacy plaintext seed is refused by default",
          MFA.cmd_verify(["bob", MFA.totp_at(legacy_seed, int(time.time()) // 30)]) == 4)

    with contextlib.redirect_stdout(io.StringIO()):
        rc = MFA.cmd_migrate([])
    check("migrate succeeds", rc == 0)
    store = json.load(open(os.path.join(tmp, "store", "store.json")))
    check("migrate sealed bob's seed",
          "secret_enc" in store["users"]["bob"] and "secret" not in store["users"]["bob"])
    check("migrate preserved the seed value",
          MFA.decrypt_secret(MFA.load_key(), "bob", store["users"]["bob"]["secret_enc"])
          == legacy_seed)
    check("migrate left alice alone", "secret_enc" in store["users"]["alice"])

    check("the same seed verifies once migrate has sealed it",
          MFA.cmd_verify(["bob", MFA.totp_at(legacy_seed, int(time.time()) // 30)]) == 0)

    with contextlib.redirect_stdout(io.StringIO()) as out:
        rc = MFA.cmd_migrate([])
    check("migrate is idempotent",
          rc == 0 and "no plaintext seeds" in out.getvalue())

    # Sealed under bob, moved onto a different account. Two independent things
    # stop this now, and both are worth asserting: the envelope's AAD binds it to
    # the account name, and the store tag notices that the file changed at all.
    store = json.load(open(os.path.join(tmp, "store", "store.json")))
    bob_env = store["users"]["bob"]["secret_enc"]
    check("a sealed seed will not decrypt under another account name",
          raises(lambda: MFA.decrypt_secret(MFA.load_key(), "carol", bob_env),
                 "failed authentication"))

    store["users"]["carol"] = dict(store["users"]["bob"])
    with open(os.path.join(tmp, "store", "store.json"), "w") as fh:
        json.dump(store, fh)
    check("moving a seed between accounts is caught by the store tag",
          MFA.cmd_verify(["carol", MFA.totp_at(legacy_seed,
                                               int(time.time()) // 30)]) == 4)
finally:
    shutil.rmtree(tmp, ignore_errors=True)
    os.environ.pop("ESXI_MFA_KEY_FILE", None)
    os.environ.pop("ESXI_MFA_KEY_DIR", None)
    os.environ.pop("ESXI_MFA_STORE_DIR", None)

print()
print("passed %d/%d" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
