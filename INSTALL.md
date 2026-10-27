# Installing ESXi TOTP MFA

> **Read [the warning at the top of the README](README.md) first.** This puts a
> second factor in the authentication path of your hypervisor. Done carelessly it
> locks you out of SSH *and* the console at the same time.

The whole install is ten to fifteen minutes. Most of it is preparation, and the
preparation is the part that keeps you out of trouble.

**Contents**

- [Step 0 — Before you touch anything](#step-0--before-you-touch-anything)
- [Step 1 — Build the VIB](#step-1--build-the-vib)
- [Step 2 — Copy it to the host](#step-2--copy-it-to-the-host)
- [Step 3 — Install the VIB](#step-3--install-the-vib)
- [Step 4 — Run the installer](#step-4--run-the-installer)
- [Step 5 — Save the bypass codes and back up the seed key](#step-5--save-the-bypass-codes-and-back-up-the-seed-key)
- [Step 6 — Verify from a second session](#step-6--verify-from-a-second-session)
- [Step 7 — Create a break-glass account](#step-7--create-a-break-glass-account)
- [Step 8 — Enrol everyone else](#step-8--enrol-everyone-else)
- [Disarming it in a hurry](#disarming-it-in-a-hurry)
- [Uninstalling](#uninstalling)
- [When it does not work](#when-it-does-not-work)

---

## Step 0 — Before you touch anything

### Do not install this if…

| | |
| --- | --- |
| **The host is AD-joined** | Stop. Unenrolled domain users get denied on SSH and the console. This is a known, unfixed blocker — see [the design doc](docs/esxi-mfa-design.md#domain-ad-users-are-blocked-if-unenrolled). |
| **Secure boot is on** | Layer 2 will not run, the boot-time re-apply will not happen, and an unsigned VIB will not load at all. |
| **You cannot reach the host any other way** | You want a second route in — a hypervisor snapshot (nested), out-of-band console access, or physical access with an install medium — before you start. |

### Requirements

On the **host**:

- ESXi 8.0 Update 3 is what this was measured on (build-24677879). Other builds are
  unknown territory.
- **NTP enabled and synced.** TOTP is time-based; drift locks out every enrolled
  account at once. The installer refuses to proceed without it.

  ```sh
  esxcli system ntp set --server=<ntp-server> --enabled=true
  esxcli network firewall ruleset list -r ntpClient   # expect: Enabled: true
  esxcli system ntp get                 # expect: Enabled: true
  ```

  On 8.0 the `ntpClient` ruleset belongs to the NTP service, which opens it
  when NTP is enabled. `ruleset set` on it fails with *Can not enable/disable
  this ruleset, it is owned by system service* — that is expected.
  `Time Synchronized: true` takes a few minutes to appear; wait for it before
  you enrol, because the installer makes you type a working code.
- **Acceptance level `CommunitySupported`**, for the unsigned VIB.

  ```sh
  esxcli software acceptance set --level=CommunitySupported
  ```
- (Optional) **Remote syslog configured.** Both MFA layers report to syslog and
  nothing else. With no remote target, the evidence lives only on the host
  you are trying to protect.

  ```sh
  esxcli system syslog config set --loghost='tcp://<your-syslog-host>:514'
  esxcli system syslog reload
  ```
- **Working public-key SSH for `root`.** This becomes your emergency channel. Once
  MFA is installed, a key login without a terminal cannot be asked for a code and is
  refused, unless the key is listed in `EXEMPT_KEYS` — which you do for this key in
  [Step 6](#step-6--verify-from-a-second-session):

  ```sh
  ssh -i <key> root@<esxi-host> 'echo ok'      # must print ok
  ssh-keygen -lf <key>.pub                     # note its SHA256:... fingerprint
  ```

  Confirm this *before* you enforce anything. Without it, your only ways back in are
  a bypass code, a break-glass account, or a restore.

On the **build machine** (a Linux box — ESXi has no compiler):

- `gcc` and PAM headers: `apt-get install gcc libpam0g-dev`
- `python3`
- nothing else: the VIB packager (`mfa/mkvib.py`) is bundled and stdlib-only.

### Create a break-glass account

On physical hardware it is wise to create the break-glass account in [Step 7](#step-7--create-a-break-glass-account)
and consider the public-key channel above. Back up the host configuration as
well — it will not undo a PAM lockout on its own, but you want it anyway:

```sh
vim-cmd hostsvc/firmware/backup_config
```

---

## Step 1 — Build the VIB

**The module must be delivered as a VIB.** This is not packaging fussiness:
`execInstalledOnly=1` is on by default and blocks `dlopen` of any shared object not
installed by a VIB. We proved it by control — a *byte-identical copy* of
`pam_warn.so` is refused while the original loads. An unsigned `CommunitySupported`
VIB is enough; signing is only needed under secure boot.

The packaging tool is bundled: `mfa/mkvib.py`, pure-stdlib Python, no `vibauthor`
and no VMware tooling required. So the whole build is one command:

```sh
cd mfa
./build-vib.sh
```

That compiles `pam_esximfa.so`, checks its glibc symbol versions against the target,
lays out the payload tree, and packages both a `.vib` and an offline bundle into
`mfa/dist/`:

```
dist/ESXiMFA_bootbank_esximfa_0.1.0-0.0.1.vib     the VIB
dist/esximfa-offline-bundle-0.1.0-0.0.1.zip           the same thing as a bundle
```

Set `VENDOR=` to put your own name in the filename and descriptor, and `VERSION=` to
bump the version:

```sh
VENDOR=Example VERSION=0.2.0 ./build-vib.sh
```

### What you get, and how to check it

The payload is exactly seven files. `mkvib.py` normalises modes for reproducible
builds — anything with an execute bit becomes `0755`, everything else `0644`:

```
opt/esximfa/lib/pam_esximfa.so    0755    (compiled from mfa/esxi/pam_esximfa.c)
opt/esximfa/bin/esximfa           0755
opt/esximfa/bin/install.sh        0755
opt/esximfa/bin/mfa-profile.sh    0755
opt/esximfa/bin/mfa-gate.sh       0755
opt/esximfa/bin/uninstall.sh      0755
opt/esximfa/bin/qrcode_mini.py    0644
```

Verify the package before you take it near a host — this re-reads the archive,
recomputes all three payload checksums and lists what is actually inside:

```sh
python3 mkvib.py dissect dist/ESXiMFA_bootbank_esximfa_0.1.0-0.0.1.vib
```

`python3 mkvib.py selftest` round-trips a synthetic VIB and confirms the build is
byte-reproducible. Both are worth running once, if only to confirm your Python is
happy, since this is the step furthest from anything you can test on the host.

### Two things about the package

- **It is unsigned**, so the host needs acceptance level `CommunitySupported` (set in
  [Step 0](#step-0--before-you-touch-anything)), or `--no-sig-check` on the install
  command. Signing at `PartnerSupported` or above is done by Broadcom and cannot be
  self-served, which is also why **this must not go on a secure-boot host**.
- **Bump the version for every rebuild.** Reinstalling changed content under a
  version that is already installed fails with a bare
  `[ValueError] ... have unequal values of the 'payloads' attribute`, which reads
  like a corrupt package but only means "same version, different content".

### Why the module lands in `/opt`, and what it costs

Worth understanding before you install, because it explains the odd-looking PAM line
and the Web UI gap:

`/lib/security` is the natural home for a PAM module, and a `CommunitySupported` VIB
**may not install there** — `esxcli software vib install` rejects it outright with
*"violates extensibility rule checks"*. Third-party VIBs are confined to `/opt`. But
**hostd cannot `dlopen` a PAM module from `/opt`** (measured: a `requisite` line
denied every vSphere API login even on branches returning `PAM_SUCCESS` immediately,
while `optional` let them through — the signature of a module PAM could not load).
`sshd` loads the same file from `/opt` without complaint.

The only directory you are allowed to use is the one hostd will not load from, and
signing is the only way out. Hence the control flag
`[success=ok module_unknown=ignore default=bad]`: ignore the load failure hostd
produces, keep a real rejection fatal everywhere the module does load. The
consequence is that **the Web UI is not second-factored**.

### Building somewhere else

`build-vib.sh` needs `gcc` and PAM headers, and refuses to package a module needing
glibc symbols newer than ESXi's 2.28 — a real failure we hit, where `atoi()` on a
modern build host resolves to `__isoc23_strtol@GLIBC_2.38` and the module then fails
to load on the host with a misleading error. If your build host is much newer than
the target, that check is the thing that saves you; do not switch it off with
`MAX_GLIBC=` unless you know why.

`MKVIB=/path/to/other-builder.py ./build-vib.sh` swaps in a different packager (it is
called as `<tool> build --spec <spec.json> --root <tree> --out <dir>`) if you would
rather use `vibauthor` or the ESXi Packaging Kit.

---

## Step 2 — Copy it to the host

```sh
scp mfa/dist/*_esximfa_*.vib root@<esxi-host>:/tmp/
```

`/tmp` on ESXi is a ramdisk. If the host reboots before you install, copy it again.

---

## Step 3 — Install the VIB

```sh
ssh root@<esxi-host>
esxcli software vib install -v /tmp/<file>.vib
```

Expected output (version numbers will match your build):

```text
Installation Result
   Message: Operation finished successfully.
   VIBs Installed: ESXiMFA_bootbank_esximfa_0.1.0-0.0.1
   VIBs Removed:
   VIBs Skipped:
   Reboot Required: false
   DPU Results:
```

Note `-v` takes an **absolute** path. If you skipped setting the acceptance level in
[Step 0](#step-0--before-you-touch-anything), this is where it fails — add
`--no-sig-check` or go back and set it.

The offline bundle works too, if you prefer to serve it or push it through a
baseline:

```sh
esxcli software vib install -d /tmp/esximfa-offline-bundle-0.1.0-0.0.1.zip
```

Expect `Message: Operation finished successfully` and
`VIBs Installed: <vendor>_bootbank_esximfa_...`. Nothing is enforced yet — you have
installed files, not wired anything into the login path.

---

## Step 4 — Run the installer

```sh
/opt/esximfa/bin/install.sh
```

It will, in order:

1. **Refuse if NTP is off** (`--allow-unsynced` overrides, only if you accept drift).
2. **Warn if secure boot is on** — layer 2 and the boot hook will not work.
3. **Enrol `root`**, printing a scannable QR code, the base32 secret for manual
   entry, and **10 single-use bypass codes**.
4. **Ask you to type a working code** — and this is the important part: it will
   **not** write an enforcing PAM line until one verifies. If the check fails it
   installs the line as `optional` instead, so logins keep working. *You cannot lock
   yourself out by running the installer.*
5. Wire layer 1 into `/etc/pam.d/system-auth-tally`, layer 2 into
   `/etc/ssh/sshd_config` (a `ForceCommand`) and `/etc/profile.local`, and a
   re-apply hook into `/etc/rc.local.d/local.sh`.
6. Run `/sbin/auto-backup.sh`, because `/etc` is a ramdisk and none of those edits
   survive a reboot otherwise.

Scan the QR with Google Authenticator or Microsoft Authenticator before you answer
the prompt. If a code does not verify, the installer tells you what to do; fix the
authenticator and re-run with `--mode=requisite`.

Useful flags:

| Flag | Effect |
| --- | --- |
| `--mode=optional` | Wire it up in monitor-only mode — prompts appear, nothing is enforced. **The recommended first step on a host you care about.** |
| `--mode=requisite` | Enforce (the default). |
| `--allow-unsynced` | Proceed with NTP off. Accepts the drift risk. |
| `--enforce` | Skip the interactive proof. Unattended, and risky — this is the one way to lock yourself out. |
| `--boot` | Re-apply config only. This is what the boot hook calls at every boot. Run it by hand after every config edit — adding an account to `EXEMPT_USERS` or a key to `EXEMPT_KEYS`, for instance — and after an upgrade. |

A staged rollout is worth the extra step: install `--mode=optional`, confirm prompts
appear and codes verify on every path you care about, then promote using `--mode=requisite`.

---

## Step 5 — Save the bypass codes and back up the seed key

**Do this before you close the session.** Two separate things, both easy to lose.

### The bypass codes

Ten single-use codes, shown once at enrolment. They work at any
`Verification code:` prompt — including on the console, and including while TOTP is
throttled. Put them in a password manager or a sealed envelope, off-host.

### The seed key

Seeds are sealed at rest, and the key deliberately does **not** live on the
datastore:

```sh
/opt/esximfa/bin/esximfa keypath
# /vmfs/volumes/OSDATA-<uuid>/esxi-mfa/seed.key      0600, 32 bytes
```

That placement is what stops a Host Client datastore download, another host on the
same LUN, a SAN/NFS reader or a datastore backup from walking off with seeds that
would mint valid codes forever. The flip side is the thing you have to plan for:
**it is the one piece of state a datastore backup will not bring back.**

```sh
# copy it off-host, beside the bypass codes
ssh -i <key> root@<esxi-host> 'cat $(/opt/esximfa/bin/esximfa keypath)'

# the config sits in the same directory and is security policy — take it too
ssh -i <key> root@<esxi-host> 'cat $(/opt/esximfa/bin/esximfa confpath)'
```

The key does double duty: it seals the seeds *and* authenticates the store as a
whole, so an edit made by anything that does not hold it is refused. That is what
stops the datastore being a write channel into the MFA's own state — the Host Client
datastore browser and `/folder?dsName=…` are served by hostd as root.

Do **not** relocate it to `/etc`. That was tried and it silently breaks:
`auto-backup.sh` only persists `/etc` files carrying a `.#<name>` visorfs marker, a
brand-new directory never gets one, so the key is gone after the next reboot — at
which point sealed seeds stop decrypting and MFA **fails open**. Hosts with no OSDATA
(USB/SD boot) fall back to `/bootbank`, which `esximfa status` flags, because an ESXi
upgrade can lose it.

---

## Step 6 — Verify from a second session

**Keep your current session open.** In a new terminal:

```sh
ssh root@<esxi-host>
# expect:  Verification code:      then  Password:
```

Then check the state of things:

```sh
/opt/esximfa/bin/esximfa status
```

Example output from a lab host:

```text
[root@esxi-lab-01:~] /opt/esximfa/bin/esximfa status
store: /vmfs/volumes/datastore1/esxi-mfa/store.json
conf:  /vmfs/volumes/OSDATA-6a6c4de9-2af89c42-e589-000c2953363a/esxi-mfa/esximfa.conf
key:   /vmfs/volumes/OSDATA-6a6c4de9-2af89c42-e589-000c2953363a/esxi-mfa/seed.key (ok)
tag:   authenticated by the seed key
USER             ENROLLED     BYPASS     SEED       LAST COUNTER
root             2026-10-27   6/10       sealed     59770168
```

Expect a `store:` line, a `conf:` line, `key: … (ok)`, `tag: authenticated by the
seed key`, and `sealed` in the SEED column for every enrolled user. If SEED says
`plaintext`, or the tag is `MISSING`, run `/opt/esximfa/bin/esximfa migrate`.

A tag reported as **INVALID** means the store was modified by something that does
not hold the key. That is an incident rather than a fault — logins are refused,
which is deliberate — and it should not happen on a fresh install.

Verify the paths you actually depend on, not just the one you are sitting in:

```sh
# public-key interactive — expect layer 2 to prompt
ssh -i <key> root@<esxi-host>

# Ctrl+C at that prompt — expect "MFA interrupted — closing session."

# public-key one-shot, key not yet in EXEMPT_KEYS — expect it refused:
#   MFA: a key login without a terminal needs a key listed in EXEMPT_KEYS.
ssh -i <key> root@<esxi-host> 'echo ok'

# the Web UI — expect unchanged, password-only
# https://<esxi-host>/
```

And check the console/DCUI if you can reach it. It traverses the same PAM stack, so
it will prompt too — that is the behaviour that makes lockout serious.

### Allow your emergency key

A key login with no terminal — `ssh host 'cmd'`, `scp`, `sftp` — has nowhere to ask
for a code, so it is refused unless the key's fingerprint is in `EXEMPT_KEYS`. List
the key you checked in [Step 0](#step-0--before-you-touch-anything): the disarm in
the runbook runs over exactly this channel. The installer's summary printed every
authorized key with its fingerprint.

```sh
vi $(/opt/esximfa/bin/esximfa confpath)
```

```
EXEMPT_KEYS=SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8
```

```sh
/opt/esximfa/bin/esximfa config-check
/opt/esximfa/bin/install.sh --boot
```

Then, from your workstation:

```sh
ssh -i <key> root@<esxi-host> 'echo ok'      # now prints ok
```

Comma-separate several keys. Anyone holding a listed key has root with no code, so
list automation keys and your break-glass key, and nothing else. Every key login
without a terminal is logged, allowed or not:

```
esximfa: sshd gate: no-tty ALLOW exempt key=SHA256:nThbg6kX... user=root from=10.0.0.5 cmd=echo ok
esximfa: sshd gate: no-tty DENY user=root from=10.0.0.9 key=SHA256:q2Lr0bWm... cmd=cat /etc/shadow
```

The fingerprint comes from sshd (`exposeauthinfo yes`, which the installer writes
next to the gate), not from `authorized_keys`: a marker there would be planted
along with the key.

---

## Step 7 — Create a break-glass account

This is what turns "locked out forever" into "locked out for two minutes". Do it now,
not after your first incident.

It is also the right answer to *"can we just exempt the console?"* — you should not.
PAM cannot distinguish a physically-attended console from an iLO/iDRAC/IPMI virtual
one; both present as the same local tty with the same service name. Exempting "the
console" in practice exempts remote KVM too, and that is a documented ransomware
entry point.

### Create it

```sh
esxcli system account add -i breakglass -p '<long-random>' -c '<long-random>' \
    -d 'break-glass, MFA-exempt, see password manager'
esxcli system permission set -i breakglass -r Admin
```

Keep it **local**, never AD. Do **not** enrol it — layer 1 checks the exemption
before the enrolment probe, so an exempt account is allowed while unenrolled. Store
the password off-host.

### Exempt it

Add it to `EXEMPT_USERS` in the canonical config — which lives beside the seed key,
**not** on the datastore — and apply. Both layers read that same list, so this is
the only edit:

```sh
vi $(/opt/esximfa/bin/esximfa confpath)     # normally /vmfs/volumes/OSDATA-<uuid>/esxi-mfa/esximfa.conf
```

```
EXEMPT_USERS=vpxuser,dcui,breakglass
```

```sh
/opt/esximfa/bin/esximfa config-check  # says what will be in force
/opt/esximfa/bin/install.sh --boot     # apply to /etc and the PAM line
```

Account names only (`[A-Za-z0-9_.,-]`) — anything else is rejected and the list
falls back to `vpxuser,dcui`, because PAM splits this value into module arguments.
Keep `vpxuser` and `dcui` in it: gating them breaks vCenter management and the DCUI.

No `auto-backup.sh` needed for a config change. The canonical file is on persistent
storage and the boot hook regenerates `/etc` from it at every boot.

### Prove it, before you need it

```sh
/opt/esximfa/bin/esximfa config-check  # expect: "in force: both layers use exempt=..."
ssh breakglass@<esxi-host>             # expect NO code prompt, straight to a shell
```

`config-check` compares what you configured against what layer 1 is *actually*
enforcing, so it catches the likeliest mistake — an edit that was never applied,
which leaves **both** layers on the old list.

Measured on ESXi 8.0U3 build-24677879: with the stock `/etc/profile.local` stanza
and no hand-editing, an account listed in `EXEMPT_USERS` reaches a shell with no
prompt, `root` on the same host is still challenged, and removing the account from
the list and re-applying denies it at layer 1 as unenrolled.

### What it costs

- **It is a permanent MFA bypass on every path.** Whoever has that password has the
  host.
- **The name is discoverable** — `exempt=` sits in a world-readable PAM file. Only
  the password protects it: long, random, never reused, rotated after every use.
- **`pam_tally2` still applies** (`deny=5 unlock_time=900 even_deny_root`). Five
  wrong guesses locks your break-glass for 15 minutes. Know that before the
  emergency, not during it.
- **Alert on every use.** Layer 1 logs
  `pam_esximfa: exempt user=breakglass svc=… rhost=…`. A break-glass login outside an
  incident is itself an incident.

---

## Step 8 — Enrol everyone else

```sh
/opt/esximfa/bin/esximfa enroll <user>  # QR + 10 bypass codes, shown once
/opt/esximfa/bin/esximfa test <user>    # prove a code verifies; changes nothing
/opt/esximfa/bin/esximfa status         # who is enrolled, codes left, seed key state
```

**Enrol every account that logs in before you rely on enforcement.** Unenrolled
accounts are *denied* on SSH and the console — that is deliberate (it is what makes
an attacker-created backdoor account useless), but it applies just as much to a
colleague you forgot.

Configuration lives beside the seed key — `esximfa confpath` prints the path,
normally `/vmfs/volumes/OSDATA-<uuid>/esxi-mfa/esximfa.conf`. **Edit that copy**, not
`/etc/esxi-mfa/`, which is a ramdisk rebuilt from it at every boot. It is not on the
datastore on purpose: `EXEMPT_USERS` is policy, and a datastore is writable through
hostd without a host shell.

```sh
vi $(/opt/esximfa/bin/esximfa confpath)
/opt/esximfa/bin/esximfa config-check  # do not skip this
/opt/esximfa/bin/install.sh --boot     # apply
```

**`config-check` before every apply.** Unknown keys are ignored in silence and
`EXEMPT_USERS` is read by the installer rather than the helper, so `EXEMPT_USER=`
— one letter short — parses as nothing, the installer falls back to its default, and
a break-glass account loses its exemption without a word. `config-check` also
compares your config against what layer 1 is actually enforcing (so it catches an
edit that was never applied), catches names that are not local accounts, reports
duplicate keys and says which copy wins, and lists values that will be clamped.

| Setting | Default | Notes |
| --- | --- | --- |
| `TOTP_SKEW_STEPS` | `1` | Steps of tolerance either side of now (30 s each). Every extra step widens the replay window. Consider `0` once NTP is solid. |
| `TOTP_DIGITS` | `6` | |
| `TOTP_PERIOD` | `30` | |
| `BYPASS_CODE_COUNT` | `10` | |
| `THROTTLE_MAX_FAILS` | `10` | Wrong-code attempts before TOTP is throttled. Bypass codes stay usable while throttled, on purpose. |
| `THROTTLE_WINDOW` | `900` | Seconds. |
| `EXEMPT_KEYS` | *(none)* | SSH keys allowed to run commands with no terminal (`ssh host 'cmd'`, `scp`, `sftp`) — see [Step 6](#allow-your-emergency-key). Comma-separated `SHA256:` fingerprints as `ssh-keygen -lf` prints them. Any other character voids the whole list. A listed key is a complete bypass for whoever holds it. |
| `EXEMPT_USERS` | `vpxuser,dcui` | Accounts exempt from **both** layers — see [Step 7](#step-7--create-a-break-glass-account). Account names only; anything else is rejected and the list falls back to the default. An exemption is a complete, permanent bypass for that account, on every path either layer covers. |
| `ON_TAMPER` | `deny` | What to do when the store is not authenticated by the seed key. `deny` refuses logins; `allow` downgrades to a fail-open, for hosts where lockout is the greater risk. |
| `ALLOW_PLAINTEXT_SEEDS` | `0` | Honour pre-sealing plaintext seeds. Off, because a plaintext entry needs no key to write. `esximfa migrate` is the upgrade path. |

---

## Disarming it in a hurry

**The config files are the lever, not the package.** They are hot-editable and take
effect on the next login, with no reboot and no service restart — sshd runs per
connection from inetd, so it reads the edited `sshd_config` straight away. The VIB,
by contrast, cannot be hot-removed at all while sshd holds the module mapped.

```sh
# from anywhere with a root key listed in EXEMPT_KEYS — the one-shot form does NOT prompt
ssh -i <key> root@<esxi-host> "sed -i '/pam_esximfa/d' /etc/pam.d/system-auth-tally; \
                               sed -i '/esxi-mfa begin/,/esxi-mfa end/d' /etc/ssh/sshd_config; \
                               sed -i '/esxi-mfa begin/,/esxi-mfa end/d' /etc/profile.local"
```

The first `sed` disarms layer 1, the PAM line. The other two disarm layer 2: the
sshd gate and the `/etc/profile.local` stanza. Removing only the PAM line leaves
public-key logins with a terminal still asking for a code.

Two things that will trip you up:

- **Use the `ssh host 'cmd'` form, without `-t`.** An interactive
  `ssh root@<esxi-host>`, or any session with a terminal, triggers layer 2 and will
  ask you for a code.
- **That lasts only until the next boot** — the boot hook re-applies the PAM line
  and both layer 2 stanzas. For a durable disarm, run the uninstaller instead:

```sh
ssh -i <key> root@<esxi-host> '/opt/esximfa/bin/uninstall.sh'
```

If you are properly locked out, the escalation order is in
[the runbook](docs/mfa-runbook.md#4-if-you-are-locked-out). In short: break-glass
account or a bypass code → disarm over public-key SSH → the Web UI is still available
to confirm the host is alive → restore.

---

## Uninstalling

```sh
/opt/esximfa/bin/uninstall.sh            # remove enforcement, keep enrolments
/opt/esximfa/bin/uninstall.sh --purge    # also delete the seed store and the key
```

Removing the **VIB** needs a reboot with the module absent, and the order matters —
long-lived PAM consumers pin the tardisk once loaded, and restarting hostd is not
enough. Full sequence in
[the runbook](docs/mfa-runbook.md#3c-remove-the-vib--needs-a-reboot-and-the-order-matters).

---

## When it does not work

The [runbook's failure-mode table](docs/mfa-runbook.md#5-failure-modes-worth-recognising)
is the full list. The three you are most likely to hit:

| Symptom | What it actually is |
| --- | --- |
| *"Invalid code"* and you typed it right | Clock drift, or replay protection. If the authenticator runs ahead, a future counter may already have been accepted, which correctly blocks the current window for up to ~60 s. Wait for the next code; fix NTP; consider `TOTP_SKEW_STEPS=0`. |
| MFA silently stopped enforcing after a reboot | Either the boot hook did not run (expected under secure boot), or the seed key is gone so sealed seeds no longer decrypt and verification fails open. `esximfa status` tells you which. |
| `vib install` fails `Device or resource busy` | The module is still mapped. Drop the PAM line first; a reboot may be needed. |

Everything ESXi does that surprised us — PAM, VIBs, persistence, the missing busybox
utilities — is collected in [GOTCHAS.md](GOTCHAS.md).
