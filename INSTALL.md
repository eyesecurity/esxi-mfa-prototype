# Installing ESXi TOTP MFA

> **Read [the warning at the top of the README](README.md) first.** This puts a
> second factor in the authentication path of your hypervisor. Done carelessly it
> locks you out of SSH *and* the console at the same time.

The whole install is ten to fifteen minutes. Most of it is preparation, and the
preparation is the part that keeps you out of trouble.

**Contents**

- [Step 0 — Before you touch anything](#step-0--before-you-touch-anything)
- [Step 1 — Package the VIB](#step-1--package-the-vib)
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
  esxcli network firewall ruleset set -e true -r ntpClient
  esxcli system ntp get                 # expect: Enabled: true
  ```
- **Acceptance level `CommunitySupported`**, for the unsigned VIB.

  ```sh
  esxcli software acceptance set --level=CommunitySupported
  ```
- **Remote syslog configured.** Both MFA layers report to syslog and nothing else.
  With no remote target, the evidence lives only on the host you are trying to
  protect.

  ```sh
  esxcli system syslog config set --loghost='tcp://<your-syslog-host>:514'
  esxcli system syslog reload
  ```
- **Working public-key SSH for `root`.** This is your emergency channel, because
  public-key non-interactive SSH is the one path MFA does not cover:

  ```sh
  ssh -i <key> root@<esxi-host> 'echo ok'      # must print ok
  ```

  Confirm this *before* you enforce anything. Without it, your only ways back in are
  a bypass code, a break-glass account, or a restore.

On the **build machine** (a Linux box — ESXi has no compiler):

- `gcc` and PAM headers: `apt-get install gcc libpam0g-dev`
- `python3`
- A VIB packaging tool — see the next step.

### Take a restore point

If ESXi is nested or virtualised, snapshot the VM. A hypervisor-level snapshot is the
one escape hatch that **cannot be locked out**, because reverting it needs no guest
login at all.

On physical hardware you have no equivalent, so lean harder on the break-glass
account in [Step 7](#step-7--create-a-break-glass-account) and on the public-key
channel above. Back up the host configuration as well — it will not undo a PAM
lockout on its own, but you want it anyway:

```sh
vim-cmd hostsvc/firmware/backup_config
```

---

## Step 1 — Package the VIB

**The module must be delivered as a VIB.** This is not packaging fussiness:
`execInstalledOnly=1` is on by default and blocks `dlopen` of any shared object not
installed by a VIB. We proved it by control — a *byte-identical copy* of
`pam_warn.so` is refused while the original loads. An unsigned `CommunitySupported`
VIB is enough; signing is only needed under secure boot.

### You need to supply the packaging tool

`mfa/build-vib.sh` compiles the module, checks it against the target's glibc, lays
out the payload tree, and then calls an external VIB builder:

```sh
MKVIB=/path/to/your/vib-builder.py ./build-vib.sh
```

The builder we used is an in-house script and is **not part of this repository**, so
this is the one step you have to solve yourself. Known routes:

- **VMware's `vibauthor`** — the long-standing community tool for exactly this. It is
  old (it wants a CentOS 6-era environment) but it produces `CommunitySupported`
  VIBs.
- **The ESXi Packaging Kit**, if you have access to it through a VMware/Broadcom
  developer entitlement.
- **Your own builder.** A VIB is an `ar` archive of a `descriptor.xml`, a
  `sig.pkcs7` (empty for community acceptance) and a gzip-compressed tar of the file
  tree, with the payload's size and checksums declared in the descriptor. *We have
  not verified any third-party builder against this payload* — only our own.

Whatever you use, it must produce a VIB that delivers **exactly this tree, with
these modes**:

```
/opt/eyemfa/lib/pam_esximfa.so    0555    (compiled by build-vib.sh)
/opt/eyemfa/bin/esximfa           0555
/opt/eyemfa/bin/qrcode_mini.py    0444
/opt/eyemfa/bin/mfa-profile.sh    0555
/opt/eyemfa/bin/install.sh        0555
/opt/eyemfa/bin/uninstall.sh      0555
```

and these descriptor properties:

| Property | Value | Why |
| --- | --- | --- |
| name | `eyemfa` | `uninstall.sh` and the docs refer to it by this name |
| version | `<x.y.z>-0.0.1` | must be **bumped for every payload change** — see below |
| vendor | your organisation | any value; it becomes part of the VIB filename |
| acceptance | `community` | it is unsigned |

### Two traps here

- **`/opt` is the only place a `CommunitySupported` VIB may install.**
  `/lib/security` is the natural home for a PAM module and `esxcli software vib
  install` rejects it outright — *"violates extensibility rule checks"*. Third-party
  VIBs are confined to `/opt`. This has a consequence you inherit: **hostd cannot
  `dlopen` a PAM module from `/opt`**, which is why the PAM line uses
  `[success=ok module_unknown=ignore default=bad]` and why the Web UI is not
  second-factored.
- **Bump the version for every rebuild.** Reinstalling changed content under a
  version that is already installed fails with a bare
  `[ValueError] ... have unequal values of the 'payloads' attribute`, which reads
  like a corrupt package but only means "same version, different content".

### Build

```sh
cd mfa
MKVIB=/path/to/your/vib-builder.py VERSION=0.1.0 ./build-vib.sh
```

`build-vib.sh` refuses to package a module that needs glibc symbols newer than
ESXi's 2.28 — a real failure we hit, where `atoi()` on a modern build host resolves
to `__isoc23_strtol@GLIBC_2.38` and the module fails to load on the host with a
misleading error.

Output lands in `mfa/dist/`.

### Evaluating without a VIB (lab hosts only, untested)

If you only want to try the idea and cannot package a VIB, `execInstalledOnly` can be
turned off, after which the `.so` can be copied to `/opt/eyemfa/lib/` by hand:

```sh
esxcli system settings kernel set -s execInstalledOnly -v FALSE    # then reboot
```

**We have not tested this route**, and it is a genuine security downgrade — that
setting is what stops an attacker running a dropped binary, which is a step in the
ransomware chain this project exists to interrupt. It also cannot be disabled under
secure boot. Lab hosts only, and never leave a host in that state.

---

## Step 2 — Copy it to the host

```sh
scp mfa/dist/*_eyemfa_*.vib root@<esxi-host>:/tmp/
```

`/tmp` on ESXi is a ramdisk. If the host reboots before you install, copy it again.

---

## Step 3 — Install the VIB

```sh
ssh root@<esxi-host>
esxcli software vib install -v /tmp/<file>.vib
```

Expect `Message: Operation finished successfully` and
`VIBs Installed: <vendor>_bootbank_eyemfa_...`. Nothing is enforced yet — you have
installed files, not wired anything into the login path.

---

## Step 4 — Run the installer

```sh
/opt/eyemfa/bin/install.sh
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
   `/etc/profile.local`, and a re-apply hook into `/etc/rc.local.d/local.sh`.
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
| `--boot` | Re-apply config only. This is what the boot hook calls; you do not run it by hand except after an upgrade. |

A staged rollout is worth the extra step: install `--mode=optional`, confirm prompts
appear and codes verify on every path you care about, then promote.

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
esximfa keypath
# /vmfs/volumes/OSDATA-<uuid>/eye-mfa/seed.key      0600, 32 bytes
```

That placement is what stops a Host Client datastore download, another host on the
same LUN, a SAN/NFS reader or a datastore backup from walking off with seeds that
would mint valid codes forever. The flip side is the thing you have to plan for:
**it is the one piece of state a datastore backup will not bring back.**

```sh
# copy it off-host, beside the bypass codes
ssh -i <key> root@<esxi-host> 'cat $(/opt/eyemfa/bin/esximfa keypath)'
```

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
esximfa status
```

Expect a `store:` line, `key: /vmfs/volumes/OSDATA-<uuid>/eye-mfa/seed.key (ok)`,
and `sealed` in the SEED column for every enrolled user. If SEED says `plaintext`,
run `esximfa migrate`.

Verify the paths you actually depend on, not just the one you are sitting in:

```sh
# public-key interactive — expect layer 2 to prompt
ssh -i <key> root@<esxi-host>

# public-key one-shot — expect NO prompt (the documented gap, and your escape hatch)
ssh -i <key> root@<esxi-host> 'echo ok'

# the Web UI — expect unchanged, password-only
# https://<esxi-host>/
```

And check the console/DCUI if you can reach it. It traverses the same PAM stack, so
it will prompt too — that is the behaviour that makes lockout serious.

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

### Exempt it in **both** layers

This is the part that bites: `exempt=` covers layer 1 only. Layer 2 has its own
hardcoded list, so an account exempted only in the PAM line gets refused an
interactive shell.

**Layer 1** — set it in the config *on the datastore*, so the boot hook regenerates
the PAM line correctly:

```sh
# /vmfs/volumes/<datastore>/eye-mfa/esximfa.conf
EXEMPT_USERS=vpxuser,dcui,breakglass
```

```sh
/opt/eyemfa/bin/install.sh --boot
grep pam_esximfa /etc/pam.d/system-auth-tally      # confirm exempt= lists breakglass
```

**Layer 2** — guard the source line in `/etc/profile.local`. The installer only adds
its stanza when the marker is absent, so a customised stanza survives the boot
re-apply:

```sh
# --- eye-mfa begin (managed, do not edit) ---
case "${USER:-}" in
  breakglass) ;;                                   # break-glass: no second factor
  *) [ -r /opt/eyemfa/bin/mfa-profile.sh ] && . /opt/eyemfa/bin/mfa-profile.sh ;;
esac
# --- eye-mfa end ---
```

```sh
/sbin/auto-backup.sh
```

### Prove it, before you need it

```sh
ssh breakglass@<esxi-host>      # expect NO code prompt, straight to a shell
```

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
esximfa enroll <user>            # QR + 10 bypass codes, shown once
esximfa test <user>              # prove a code verifies; changes nothing
esximfa status                   # who is enrolled, codes left, seed key state
```

**Enrol every account that logs in before you rely on enforcement.** Unenrolled
accounts are *denied* on SSH and the console — that is deliberate (it is what makes
an attacker-created backdoor account useless), but it applies just as much to a
colleague you forgot.

Configuration lives at `/vmfs/volumes/<datastore>/eye-mfa/esximfa.conf`. **Edit that
copy**, not `/etc/eye-mfa/`, which is a ramdisk rebuilt from it at every boot.

| Setting | Default | Notes |
| --- | --- | --- |
| `TOTP_SKEW_STEPS` | `1` | Steps of tolerance either side of now (30 s each). Every extra step widens the replay window. Consider `0` once NTP is solid. |
| `TOTP_DIGITS` | `6` | |
| `TOTP_PERIOD` | `30` | |
| `BYPASS_CODE_COUNT` | `10` | |
| `THROTTLE_MAX_FAILS` | `10` | Wrong-code attempts before TOTP is throttled. Bypass codes stay usable while throttled, on purpose. |
| `THROTTLE_WINDOW` | `900` | Seconds. |
| `EXEMPT_USERS` | `vpxuser,dcui` | Layer 1 only — see [Step 7](#step-7--create-a-break-glass-account). |

---

## Disarming it in a hurry

**The PAM config is the lever, not the package.** It is hot-editable and takes effect
on the next login, with no reboot and no service restart. The VIB, by contrast,
cannot be hot-removed at all while sshd holds the module mapped.

```sh
# from anywhere you have the root key — the one-shot form does NOT prompt
ssh -i <key> root@<esxi-host> "sed -i '/pam_esximfa/d' /etc/pam.d/system-auth-tally"
```

Two things that will trip you up:

- **Use the `ssh host 'cmd'` form.** An interactive `ssh root@<esxi-host>` triggers
  layer 2 and will ask you for a code.
- **That lasts only until the next boot** — the boot hook re-applies the line. For a
  durable disarm, run the uninstaller instead:

```sh
ssh -i <key> root@<esxi-host> '/opt/eyemfa/bin/uninstall.sh'
```

If you are properly locked out, the escalation order is in
[the runbook](docs/mfa-runbook.md#4-if-you-are-locked-out). In short: break-glass
account or a bypass code → disarm over public-key SSH → the Web UI is still available
to confirm the host is alive → restore.

---

## Uninstalling

```sh
/opt/eyemfa/bin/uninstall.sh            # remove enforcement, keep enrolments
/opt/eyemfa/bin/uninstall.sh --purge    # also delete the seed store and the key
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
