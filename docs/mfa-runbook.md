# ESXi MFA — install, remove, and get back in

Operational runbook. Everything here was exercised during development on
**ESXi 8.0U3 build-24677879**; the few inferred points are marked.

> **Research proof-of-concept.** Unsupported, no warranty, lab-proven only. Start
> at [the README](../README.md); [INSTALL.md](../INSTALL.md) is the guided install.

Read [`esxi-mfa-design.md`](esxi-mfa-design.md) first if you have not.
**Do not install on an AD-joined host** — unenrolled domain users get locked out of
SSH and the console. See the design doc.

---

## 0. Take a restore point first

This is the single most valuable thing you can do, and on a virtualised host it
takes about a minute.

**If ESXi is nested or virtualised, snapshot the VM.** A hypervisor-level snapshot
is the one escape hatch that **cannot be locked out**, because reverting it needs no
guest login at all. Take your own, named for this change — do not plan to revert to
a shared baseline that predates other people's work. See
[§4.3](#43-full-restore--no-guest-login-required).

**On physical hardware you have no equivalent**, and that changes the risk
materially: there is no undo for a PAM lockout. Compensate with the break-glass
account in [§1.5](#15-break-glass-account--set-this-up-at-install-time), a saved
host configuration, and out-of-band console access you have actually tested.

```sh
vim-cmd hostsvc/firmware/backup_config     # useful, but it will not undo a lockout
```

Also confirm you have a working SSH key for root:

```sh
ssh -i <key> root@<esxi> 'echo ok'      # must print ok
```

That command form is your emergency channel — see [§4.1](#41-disarm-over-ssh-30-seconds).
Once MFA is installed it works only for a key listed in `EXEMPT_KEYS`, so note the
key's fingerprint now (`ssh-keygen -lf <key>.pub`) and list it at install time —
[§1.6](#16-emergency-and-automation-keys--exempt_keys). Without it you are relying
on bypass codes or a snapshot revert.

**Arrange a second, independent route to that channel** before you need it — a jump
host on the management network, reached without whatever VPN or tunnel your
workstation uses:

```sh
# direct
ssh -i <key> root@<esxi> 'echo ok'

# relayed via a jump host that does not share your workstation's path to the host
ssh -i <jumpkey> <user>@<jump-host> "ssh -i <key-on-jump-host> root@<esxi> 'echo ok'"
```

This matters more than it looks. If your own network path drops, ESXi looks dead
from your workstation while being perfectly healthy, and the temptation is to reach
for a restore you do not need. A second route distinguishes "my path is down" from
"the host is down" in one command.

---

## 1. Install

Prerequisites: **NTP enabled**, host acceptance level `CommunitySupported`,
**secure boot off** (unsigned VIB), remote syslog configured.

```sh
# --- on your build machine ---
cd /path/to/repo/mfa
./build-vib.sh                       # refuses to package if glibc symbols are
                                     # too new; packager is the bundled mkvib.py
scp dist/*_esximfa_*.vib root@<esxi>:/tmp/
```

Detail, and how to verify the package before it goes near a host:
[INSTALL.md §1](../INSTALL.md#step-1-build-the-vib).

```sh
# --- on the ESXi host: install ---
esxcli software vib install -v /tmp/<file>.vib
/opt/esximfa/bin/install.sh
```

The installer will:

1. refuse if NTP is off (`--allow-unsynced` to override — only if you accept drift);
2. warn if secure boot is on (layer 2 and the boot hook will not work);
3. enrol `root` and print a **QR code** plus **10 single-use bypass codes**;
4. **require you to type a working code before enforcing anything.**

Step 4 is the safety gate: if the code does not verify, it installs the PAM line as
`optional` instead of enforcing, so logins keep working. You cannot lock yourself out
by running the installer. Save the bypass codes somewhere off-host before continuing.

`/tmp` is a ramdisk — if you reboot before installing, re-copy the `.vib`.

### Verify — from a second session, before closing the first

Keep your current session open. In a new one:

```sh
ssh root@<esxi>                 # expect: Verification code:  then Password:
```

```sh
# on the host
/opt/esximfa/bin/esximfa status  # enrolment, remaining bypass codes, seed key state
```

Expect `key: /vmfs/volumes/OSDATA-<uuid>/esxi-mfa/seed.key (ok)` and `sealed` in the
SEED column. Then back the key up — see [§2.5](#25-the-seed-key--back-it-up-now).

```sh
ssh -i <key> root@<esxi> 'echo ok'   # refused until the key is in EXEMPT_KEYS (§1.6)
```

---

## 1.5 Break-glass account — set this up at install time

A named local account that bypasses MFA on every path. It is what turns "locked
out forever" into "locked out for two minutes", and it is the right answer to
"can we exempt the console?" — because it does not weaken the console for everyone,
and PAM cannot tell a physically-attended console from an iLO/iDRAC virtual one
anyway.

### Create it

```sh
esxcli system account add -i breakglass -p '<long-random>' -c '<long-random>' \
    -d 'break-glass, MFA-exempt, see password manager'
esxcli system permission set -i breakglass -r Admin
```

Do **not** enrol it — the layer 1 exemption is checked *before* the enrolment
probe, so an exempt account is allowed while unenrolled. Store the password
off-host (password manager or sealed envelope). Keep it a **local** account, never
AD.

### Exempt it — one edit, both layers

Add it to `EXEMPT_USERS` in the canonical config and apply. Both layers read that
same list, so there is nothing else to do:

```sh
# $(esximfa confpath) — normally /vmfs/volumes/OSDATA-<uuid>/esxi-mfa/esximfa.conf
EXEMPT_USERS=vpxuser,dcui,breakglass
```

```sh
/opt/esximfa/bin/esximfa config-check  # confirms what will be in force
/opt/esximfa/bin/install.sh --boot     # applies it to /etc and the PAM line
```

Account names only (`[A-Za-z0-9_.,-]`): both layers reject anything else and fall
back to `vpxuser,dcui`, because PAM splits this value into module arguments and an
unvalidated one could append options of its own. Keep `vpxuser` and `dcui` in the
list — gating them breaks vCenter management and the DCUI respectively.

This used to need a second, manual step: layer 2 kept its own hardcoded list, so an
account exempted in the PAM line was still refused an interactive shell unless you
also hand-edited a `case` guard into `/etc/profile.local`. Two places to keep in
step, and the second easy to forget. Layer 2 now reads `EXEMPT_USERS` from the same
applied config, with the same validation and the same fallback, so the two cannot
disagree — and `config-check` reports whether your edit is actually in force.

**Measured end to end** on ESXi 8.0U3 build-24677879, with the stock
`/etc/profile.local` stanza and no hand-editing: a `breakglass` account listed in
`EXEMPT_USERS` logs in over SSH with **no** `Verification code:` prompt and reaches
a shell, while `root` on the same host is still challenged and needs a valid code.
Removing the account from `EXEMPT_USERS` and re-applying denies it at layer 1
outright (`Permission denied`), because it is unenrolled — so the config is
genuinely what drives the decision.

### Check it landed

```sh
/opt/esximfa/bin/esximfa config-check
```

Expect `in force: both layers use exempt=…`. That line is the point of running it:
`config-check` compares what the config says against what layer 1 is actually
enforcing, so it catches the likeliest mistake — an edit that was never applied,
which leaves *both* layers on the old list rather than half-applying anything.

```sh
/opt/esximfa/bin/install.sh --boot     # apply, and print the effective exempt list
grep pam_esximfa /etc/pam.d/system-auth-tally
```

### Then prove it, before you need it

```sh
ssh breakglass@<esxi>          # expect NO code prompt, straight to a shell
```

### What it costs, plainly

- **It is a permanent MFA bypass on every path.** Whoever has that password has the
  host, second factor or not.
- **The account name is discoverable.** `exempt=` sits in
  `/etc/pam.d/system-auth-tally`, which is world-readable. Only the password
  protects it — so make it long and random, never reuse it, and rotate after every
  use.
- **`pam_tally2` still applies** (`deny=5 unlock_time=900 even_deny_root`). Five
  wrong guesses locks your break-glass for 15 minutes. That is useful against
  brute force and inconvenient in an emergency — know it before the emergency.
- **Alert on every use.** Layer 1 logs
  `pam_esximfa: exempt user=breakglass svc=… rhost=…`. A break-glass login outside
  an incident is itself an incident.

### Why one list and not two

Layer 2 runs in the logging-in user's shell, which makes it look as though it should
not be able to read a root-owned `0600` config at all — that was the objection to
this fix for a long time. It is wrong, and measurably so: on ESXi an account that
can obtain a shell holds the Admin role and **its shell runs euid 0** whatever
`/etc/passwd` says. Measured on 8.0U3 with a fresh local account — `uid 1000`,
`euid 0`, `/etc/shadow` readable — while an account with no role assigned is refused
login outright. There are no unprivileged shell users on an ESXi host, so there is
no permission barrier for layer 2 to trip over.

Layer 2 reads the copy under `/etc`, not the canonical file, on purpose:
`write_conf()` refreshes `/etc` immediately before `patch_pam()` rebuilds the PAM
line, so layer 2 sees exactly the snapshot layer 1 was built from. An edit you have
not applied yet changes neither of them — which is the property that makes the two
lists impossible to desynchronise, and what `config-check` reports on.

---

## 1.6 Emergency and automation keys — `EXEMPT_KEYS`

A key login with no terminal — `ssh host 'cmd'`, `scp`, `sftp`, Ansible and most
other automation — cannot be asked for a code. The sshd gate refuses it unless the
key's fingerprint is in `EXEMPT_KEYS`. Password logins of that kind are not
affected: layer 1 has already asked for their code.

```sh
vi $(esximfa confpath)
```

```
EXEMPT_KEYS=SHA256:<emergency key>,SHA256:<automation key>
```

```sh
/opt/esximfa/bin/esximfa config-check
/opt/esximfa/bin/install.sh --boot
ssh -i <key> root@<esxi> 'echo ok'    # must print ok
```

`install.sh` lists every authorized key with its fingerprint and whether it is
exempt. Fingerprints are the `SHA256:` form `ssh-keygen -lf` prints; any character
outside that form voids the whole list (`config-check` says so), and only the first
`EXEMPT_KEYS=` line is read.

A listed key does **not** get SSH tunnels. `ssh -N -L/-D/-R` never reaches the gate,
so the gate's stanza carries `disableforwarding yes` for every key. Agent forwarding
(`ssh -A`) is off with it.

What it costs: a listed key is root with no second factor, on every SSH channel.
Treat it like the break-glass password — one emergency key, kept off-host, plus the
automation keys you cannot do without. A listed key with a terminal (`ssh -t`, or a
shell) is not asked for a code either; it can already run any command without one.
An unlisted key with a terminal is asked. While ESXi has removed the gate from
`sshd_config` (until the next login or boot puts it back), a listed key with a
terminal is asked too.

Every key session without a terminal goes to syslog, allowed or refused, and so does
every shell a listed key opens:

```
esximfa: sshd gate: no-tty ALLOW exempt key=SHA256:... user=root from=<ip> cmd=...
esximfa: sshd gate: tty ALLOW exempt key=SHA256:... user=root from=<ip> cmd=(shell)
esximfa: sshd gate: no-tty DENY user=root from=<ip> key=SHA256:... cmd=...
```

A `DENY` from a key you do not recognise is a planted key. `key=unknown` means sshd
did not report the key: something earlier in `sshd_config` sets
`ExposeAuthInfo no`.

## 2. Day-to-day

```sh
/opt/esximfa/bin/esximfa status                 # enrolment, bypass codes, key and store-tag state
/opt/esximfa/bin/esximfa enroll <user>          # new user (QR + 10 codes)
/opt/esximfa/bin/esximfa enroll <user> --force  # re-enrol; invalidates old authenticator + codes
/opt/esximfa/bin/esximfa test <user>            # prove a code verifies, changes nothing
/opt/esximfa/bin/esximfa keypath                # where the seed key lives
/opt/esximfa/bin/esximfa confpath               # where the canonical config lives
/opt/esximfa/bin/esximfa storepath              # where the enrolment store lives
/opt/esximfa/bin/esximfa relocate               # move an old datastore store to OSDATA (install.sh does this)
/opt/esximfa/bin/esximfa config-check           # validate the config BEFORE applying it
/opt/esximfa/bin/esximfa migrate                # seal plaintext seeds + authenticate the store
/opt/esximfa/bin/esximfa reseal                 # (re)authenticate the store; upgrade path
/opt/esximfa/bin/esximfa unenroll <user>        # NOTE: unenrolled accounts are DENIED on SSH/console
```

Config lives beside the seed key — `esximfa confpath` prints it, normally
`/vmfs/volumes/OSDATA-<uuid>/esxi-mfa/esximfa.conf`. **Edit that copy**, not
`/etc/esxi-mfa/`, which is a ramdisk rebuilt from it at every boot.

It is deliberately **not** on the datastore. `EXEMPT_USERS` is security policy, and
hostd serves datastore files to the Host Client browser and `/folder?dsName=…` as
root, so a config kept there is writable by anyone who reaches that channel without
a host shell — enough to exempt an account of their own at the next boot. Same
reasoning as the key, so **back the config up with the key**. Details:
[design doc](esxi-mfa-design.md#the-config-is-not-on-the-datastore-either).

### Changing the config

```sh
vi $(esximfa confpath)
/opt/esximfa/bin/esximfa config-check  # catch what is otherwise silent
/opt/esximfa/bin/install.sh --boot     # apply: rewrites /etc and the PAM line
```

**Run `config-check` before you apply, every time.** It exists for one failure in
particular: unknown keys are ignored without complaint, and `EXEMPT_USERS` is not a
key the helper reads at all — the installer picks it up separately — so
`EXEMPT_USER=` one letter short parses as *nothing*, the installer falls back to
`vpxuser,dcui`, and **a break-glass account silently loses its exemption**. Nothing
else in the system would have mentioned it, and the account you created to survive a
lockout simply stops working. It also flags:

- an `EXEMPT_USERS` value the installer will reject outright (it has to be an
  account list, because PAM splits it into module arguments) — and the fallback
  drops *every* exemption you meant to set;
- a name that is not a local account, which is how a misspelled break-glass account
  looks;
- a config that has been edited but not applied, naming both the list layer 1 is
  enforcing and the one this file would give — the likeliest mistake, and the one
  that leaves *both* layers on the old exempt list;
- duplicate keys, saying which copy actually wins — the installer takes the *first*
  `EXEMPT_USERS` and the helper takes the *last* of everything else;
- values that will be clamped, and `vpxuser` or `dcui` missing from the exempt list.

`install.sh --boot` runs it too, and **now prints to the terminal as well as syslog
when you run it by hand**. It used to be silent in that mode — including when it
rejected your `EXEMPT_USERS` — which is a poor property for the command that applies
a security change. It finishes by reporting the exempt list it actually wrote into
the PAM file, read back from the file rather than from what it meant to write.

---

## 2.5 The seed key — back it up now

Seeds in the store are sealed. The key is **not** on the datastore, on purpose:

```sh
/opt/esximfa/bin/esximfa keypath
# /vmfs/volumes/OSDATA-<uuid>/esxi-mfa/seed.key      0600, 32 bytes
```

That is what stops a Host Client datastore download, another cluster host, a SAN/NFS
reader or a datastore backup from walking off with seeds that would mint valid codes
forever. Design rationale: [design doc, *Seeds are sealed*](esxi-mfa-design.md#seeds-are-sealed-because-a-datastore-is-not-a-private-place).

The consequence you have to plan for: **a datastore backup will not bring it back.**
On a host with OSDATA the store and the config sit in the same directory, so a
datastore backup does not hold them either.

```sh
# copy it off-host, into the password manager beside the bypass codes
ssh -i <key> root@<esxi> 'cat $(/opt/esximfa/bin/esximfa keypath)'

# the config lives in the same place and is policy, so take it too
ssh -i <key> root@<esxi> 'cat $(/opt/esximfa/bin/esximfa confpath)'

# and the store: sealed seeds, bypass-code hashes, replay state
ssh -i <key> root@<esxi> 'cat $(/opt/esximfa/bin/esximfa storepath)'
```

The key also authenticates the **store**, not just the seeds inside it: a subkey of
it signs the whole file, so content written by anything that does not hold the key
is refused rather than believed. A store file that is present but is not a store
(empty, not JSON, `{}`, a directory) is refused the same way. Together that is what
closes datastore *write* access as a bypass — see the
[design doc](esxi-mfa-design.md#sealing-protected-the-read-path-and-left-the-write-path-open).

The store itself now lives on OSDATA beside the key, out of hostd's reach; a host with
no OSDATA keeps it on the datastore and `esximfa status` says so. There, datastore
write access can still refuse logins, so the break-glass routes matter more. Details:
[design doc](esxi-mfa-design.md#the-store-moved-off-the-datastore-too).

### It is on OSDATA because `/etc` cannot hold it

Do **not** move it to `/etc`. That was tried and it silently breaks: `auto-backup.sh`
only saves `/etc` files carrying a `.#<name>` visorfs marker, and a brand-new
directory never gets one, so the key is absent after the next reboot — sealed seeds
stop decrypting and MFA fails **open**. OSDATA needs no backup hook; it is
persistent storage. Hosts with no OSDATA (USB/SD boot) fall back to `/bootbank`,
which `esximfa status` flags, because an ESXi upgrade can lose it.

### Restoring it

```sh
KEY=$(esximfa keypath)
mkdir -p "$(dirname "$KEY")" && chmod 0700 "$(dirname "$KEY")"
vi "$KEY"                        # paste the KEY_V1= line from your backup
chmod 0600 "$KEY"
/opt/esximfa/bin/esximfa status  # expect key: ... (ok)
```

No `auto-backup.sh` needed — OSDATA persists on its own.

### If the key is genuinely gone

Sealed seeds are unrecoverable, and **MFA is failing open for those accounts** until
you fix it — `esximfa status` and every boot's `syslog.log` say so. You are not
locked out; you are unprotected, which is worse if unnoticed. Recover by re-enrolling:

```sh
/opt/esximfa/bin/esximfa status                 # confirm which accounts are affected
/opt/esximfa/bin/esximfa enroll <user> --force  # new QR + new bypass codes
```

Use `enroll --force`, not `unenroll` then `enroll`: writing the store requires the
key (the file has to come out authenticated), so `unenroll` returns rc 3 while the
key is missing, whereas `enroll --force` mints a key if there is none and rewrites
the entry sealed under it.

Bypass codes still work while the key is missing — they are hashed independently.

---

## 3. Uninstall

### 3a. Remove enforcement (no reboot, keeps enrolments)

```sh
/opt/esximfa/bin/uninstall.sh
```

Removes the sshd `ForceCommand`, the PAM line, the `profile.local` stanza, the boot
hook and `/etc/esxi-mfa/`,
then runs `auto-backup.sh`. It removes only its own lines, so any other tool's hooks
in the same PAM file survive.
Enrolment secrets are kept (on OSDATA, or on the datastore on a host with no
OSDATA) — and so is the seed key on OSDATA, deliberately and together: the kept store is sealed with that key, so dropping one
would turn "secrets kept" into "everyone re-enrols" on the next install.

### 3b. Also delete the enrolment secrets

```sh
/opt/esximfa/bin/uninstall.sh --purge
```

Removes the store, the seed key **and** the canonical config. Nothing is recoverable
afterwards, which is the point.

### 3c. Remove the VIB — needs a reboot, and the order matters

The tardisk stays busy while **any** long-lived PAM consumer has the module mapped,
and restarting hostd is not enough. So the module must be absent across a boot:

```sh
/opt/esximfa/bin/uninstall.sh --purge      # clears the PAM line AND the boot hook
/sbin/auto-backup.sh                       # persist it, or the hook returns at boot
reboot

# after it comes back
esxcli software vib remove -n esximfa
rm -rf /opt/esximfa                         # VIB removal leaves empty dirs behind
/sbin/auto-backup.sh
```

Skipping `auto-backup.sh` before the reboot is the usual mistake: the boot hook
re-adds the PAM line, something authenticates, the tardisk is pinned again, and the
removal fails with `Device or resource busy`.

The same dance applies to **upgrading** the module, for the same reason.

---

## 4. If you are locked out

Escalating. Try in order — 4.1 resolves almost everything.

### 4.0 Break-glass account, or a bypass code

If you set up a [break-glass account](#15-break-glass-account--set-this-up-at-install-time),
use it — that is what it is for.

Otherwise: at any `Verification code:` prompt, type one of the 10 bypass codes

from enrolment instead of a TOTP code. Single-use. Bypass codes work **even while
TOTP is throttled**, which is deliberate: a flood of wrong codes must not be able to
lock you out.

### 4.1 Disarm over SSH (~30 seconds)

**A key in `EXEMPT_KEYS` logs in with no code** — see
[§1.6](#16-emergency-and-automation-keys--exempt_keys). That is your emergency
channel, and it only works if you listed the key *before* the emergency:

```sh
ssh -i <key> root@<esxi> "sed -i '/pam_esximfa/d' /etc/pam.d/system-auth-tally"
```

That disarms layer 1 only. Public-key logins with a terminal are still prompted by
layer 2 — the sshd gate and the `/etc/profile.local` stanza. To disarm both layers:

```sh
ssh -i <key> root@<esxi> "sed -i '/pam_esximfa/d' /etc/pam.d/system-auth-tally; \
                          sed -i '/esxi-mfa begin/,/esxi-mfa end/d' /etc/ssh/sshd_config; \
                          sed -i '/esxi-mfa begin/,/esxi-mfa end/d' /etc/profile.local"
```

Effective on the next login, no reboot, no service restart: sshd runs per
connection from inetd, so it reads the edited `sshd_config` straight away.

Two things that will trip you up:

- **Use the `ssh host 'cmd'` form, without `-t`.** A listed key also opens an
  interactive shell without a code, but only while the sshd gate is in
  `sshd_config`. If ESXi has rebuilt that file, the profile hook asks a listed key
  for a code too. The one-shot form works either way. An unlisted key is refused with
  `MFA: a key login without a terminal needs a key listed in EXEMPT_KEYS.`
- **That disarms it only until the next boot.** The boot hook re-applies the PAM
  line and both layer 2 stanzas. For a durable disarm, also remove the hook and
  persist:

```sh
ssh -i <key> root@<esxi> "sed -i '/esxi-mfa begin/,/esxi-mfa end/d' /etc/rc.local.d/local.sh; \
                          sed -i '/esxi-mfa begin/,/esxi-mfa end/d' /etc/profile.local; \
                          sed -i '/esxi-mfa begin/,/esxi-mfa end/d' /etc/ssh/sshd_config; \
                          /sbin/auto-backup.sh"
```

Or just run the uninstaller the same way:

```sh
ssh -i <key> root@<esxi> '/opt/esximfa/bin/uninstall.sh'
```

### 4.2 The Web UI is still available

The Host Client is **not** second-factored (hostd cannot load the module), so
`https://<esxi>/` with the root password still works. It gives no shell, but it is
enough to confirm the host is alive and to look at logs.

### 4.3 Full restore — no guest login required

**Only available if ESXi is nested or virtualised.** Reverting the VM snapshot you
took in [§0](#0-take-a-restore-point-first) never touches the guest's login path, so
it is the one recovery that cannot itself be locked out. Revert it from the
hypervisor (`vmrun revertToSnapshot`, `virsh snapshot-revert`, vCenter — whatever is
hosting it).

On physical hardware there is no equivalent step, and the honest answer is that you
are down to [§4.0](#40-break-glass-account-or-a-bypass-code) and
[§4.1](#41-disarm-over-ssh-30-seconds) — which is why both of those must be set up
and *tested* before you enforce anything.

**Know what a revert costs:**

- It restores the whole VM disk, so **anything on the datastore is lost**, and
  anything else living there. Where OSDATA is a partition of the same virtual disk —
  the usual nested case — the seed key, the config and the enrolment store
  (`<osdata>/esxi-mfa/`) roll back with it, so you land on a matching key/store pair,
  or on no MFA at all if the snapshot predates the install.
- **Anyone else's in-flight work on that host goes with it.** Prefer your own
  pre-change snapshot over a shared baseline.

### 4.4 What will *not* save you

- **The DCUI / physical console is gated too.** It traverses the same PAM stack, so
  if root is enrolled and you have no code, the console will refuse you as well.
  A break-glass account or a bypass code works there; nothing else does. Exempting
  the console instead was considered and rejected: PAM cannot distinguish a
  physically-attended console from an iLO/iDRAC virtual console, so it would hand
  anyone with BMC credentials an MFA-free root shell.
- Removing the VIB does not help while the PAM line still references it — and you
  cannot remove the VIB without a reboot anyway. **Always fix the PAM config, not
  the package.** The config is hot-editable; the package is not.

---

## 5. Failure modes worth recognising

| Symptom | Cause |
| --- | --- |
| "Invalid code" but the code looks right | Clock drift, or replay protection. If the authenticator runs ahead, a future counter may have been accepted, which correctly blocks the current window for up to ~60 s. Wait for the next code; fix NTP. |
| `ssh -L`/`-D`/`-R` fails (`administratively prohibited`, or the tunnel connects and drops); syslog shows `refused local port forward` | Expected. The sshd gate writes `disableforwarding yes`, for every key, because `ssh -N` never runs the gate. It holds even if `allowtcpforwarding` is set to `yes` with `esxcli`. See the [design doc](esxi-mfa-design.md#tunnels-open-no-session-so-the-gate-never-sees-them). |
| AD users cannot SSH but can use the Web UI | The known AD issue — unenrolled domain users are denied. See the design doc. |
| Prompted twice on one login | The `ESXI_MFA_PASSED` flag did not propagate. Check `pam_putenv` succeeded in `syslog.log`. |
| MFA silently stopped enforcing after a reboot | Either the boot hook did not run — expected under secure boot, where `profile.local` and `rc.local.d` are both skipped — or the seed key was lost, so sealed seeds no longer decrypt and verification fails open. `esximfa status` distinguishes them. |
| `esximfa status` shows `tag: *** INVALID ***`, logins refused | The store was modified by something that does not hold the seed key — a forged enrolment, an injected bypass code, a rewound counter. **Treat it as an incident**, not a fault: on a host with no OSDATA the store is reachable from the Host Client datastore browser and `/folder?dsName=…`; on OSDATA, the writer had a root shell. Do not `reseal` it until you know what changed; get in with the break-glass account or `ssh -i <key> host 'cmd'`. |
| `esximfa status` shows `tag: *** MALFORMED ***`, logins refused with no code prompt | `store.json` is present but is not a store: empty, not JSON, `{}`, or a directory. Same incident handling as `INVALID`. `reseal` refuses it, even with `--force`, because there is nothing in it to bless. Move the file aside and restore the store from your off-host copy, or re-enrol (`esximfa enroll <user>`). |
| `install.sh` stops with *could not move the enrolment store* | `esximfa relocate` refused the old datastore store: it is malformed or carries an invalid tag. Treat it like the two rows above; nothing was moved. |
| `esximfa status` shows `tag: *** MISSING ***`, logins refused | The store carries no authentication tag. Expected exactly once, on a host upgraded from a version that predates store authentication — run `esximfa reseal` (the installer does this for you). Otherwise the tag was stripped, which is the same problem as the row above. |
| `esximfa status` shows `seed: *** N unsealed plaintext seed(s) ***` | Enrolments that predate sealing. They are refused, because a plaintext seed needs no key to write. `esximfa migrate` seals them. |
| An exemption you added had no effect | Almost always a key that was silently ignored — `EXEMPT_USER` for `EXEMPT_USERS`, or a value the installer rejected as not-an-account-list. `esximfa config-check` names it; nothing else does. |
| A break-glass account is refused despite being in `EXEMPT_USERS` | The edit was probably never applied, so both layers are still on the old list. `esximfa config-check` says `not applied yet` and names both lists; `install.sh --boot` fixes it. If it *was* applied, check the name against `/etc/passwd` — a misspelling exempts nobody, and `config-check` flags that too. |
| Everyone denied right after editing the config | A malformed value no longer does this (bad values are reported and the default kept), but an `EXEMPT_USERS` the installer rejected will have fallen back to `vpxuser,dcui`, dropping a break-glass exemption. Check `grep pam_esximfa /etc/pam.d/system-auth-tally`. |
| `esximfa status` shows `key: ... is missing` | The seed key is gone. Sealed seeds cannot be decrypted and MFA is **failing open**. If it went missing across a reboot, check it is on OSDATA and not `/etc` — `/etc` does not persist new files. See [§2.5](#25-the-seed-key--back-it-up-now). |
| `Verification code:` then `WARNING: MFA verification error — second factor NOT enforced` | Layer 2 saw rc 3 from the helper: an internal error, so it failed open. Almost always the seed key — run `esximfa status`. Other causes: an I/O error reading the store, or no OSDATA and no datastore matched by `find_store_dir()`. A store that is present but malformed is *not* this row — that is refused (`MALFORMED`, above). |
| Sealed seeds fail to decrypt after a restore | The store and the key came back from different points in time — a datastore-only restore while the boot device was untouched, or someone deleted the key and a later `enroll` generated a fresh one. Restore the matching key from your off-host copy, or re-enrol. A full-VM snapshot revert is *not* a cause: it restores the whole disk, so key and store roll back together. |
| `SEED` column says `plaintext` | Enrolled before sealing existed. Still works; run `esximfa migrate` to seal it. |
| `vib install` fails `Device or resource busy` | The module is still mapped. See [§3c](#3c-remove-the-vib--needs-a-reboot-and-the-order-matters). |
| `vib install` fails `[ValueError] ... unequal values of the 'payloads' attribute` | Same VIB version, different payload — the package is fine, the version just was not bumped. Rebuild with `VERSION=x.y.z ./build-vib.sh`. |
| Installer exits `REFUSING: NTP is not enabled` | Working as intended. Enable NTP, or `--allow-unsynced`. |
| ESXi suddenly unreachable, `Connection refused`/timeout | Check **your own path to the host** before anything else — VPN, tunnel, route, management VLAN. Confirm from the second route in [§0](#0-take-a-restore-point-first); the host is usually fine, and MFA cannot cause this (it refuses logins, it does not refuse connections). |

---

## 6. One-liner cheat sheet

```sh
# restore point, before anything (nested/virtualised host: snapshot the VM)

# install
esxcli software vib install -v /tmp/<file>.vib && /opt/esximfa/bin/install.sh

# PANIC: disarm now (both layers), from anywhere with the root key listed in EXEMPT_KEYS
ssh -i <key> root@<esxi> "sed -i '/pam_esximfa/d' /etc/pam.d/system-auth-tally; \
                          sed -i '/esxi-mfa begin/,/esxi-mfa end/d' /etc/ssh/sshd_config; \
                          sed -i '/esxi-mfa begin/,/esxi-mfa end/d' /etc/profile.local"

# PANIC: durable disarm
ssh -i <key> root@<esxi> '/opt/esximfa/bin/uninstall.sh'

# PANIC: full rollback, no guest login needed (destroys datastore state)
#   revert the VM snapshot from the hypervisor — nested/virtualised hosts only
```
