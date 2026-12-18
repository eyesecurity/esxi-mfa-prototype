# ESXi MFA (TOTP)

TOTP second factor for ESXi host logins, for Google Authenticator and Microsoft
Authenticator. Prompts **inside the same SSH session** — no out-of-band step.

> **Research proof-of-concept — unsupported, no warranty.** Read
> [the README](../README.md) before deploying this anywhere.

Guided install: [`../INSTALL.md`](../INSTALL.md).
Design, threat-model coverage and measured results:
[`../docs/esxi-mfa-design.md`](../docs/esxi-mfa-design.md).
Install / remove / get-back-in runbook:
[`../docs/mfa-runbook.md`](../docs/mfa-runbook.md).
Everything ESXi does that will surprise you: [`../GOTCHAS.md`](../GOTCHAS.md).

> ### Do not install this on an AD-joined host
>
> Unenrolled **domain users are denied** on SSH and the console, while still being
> admitted to the Web UI. Where AD accounts are the real admin path that is a
> lockout of every administrator — and the installer's safety gate will not warn
> you, because it only proves that `root` can verify a code.
>
> ESXi's own domain-user carve-out, `sufficient pam_succeed_if.so uid > 10000`, sits
> *below* the line this installer inserts, so it offers no protection.
>
> **Untested** — inferred from the PAM stack ordering; the test host was not
> domain-joined. Not fixed. Intended fix is an `exempt_uid_above=10000` option
> mirroring ESXi's own boundary — see
> [the design doc](../docs/esxi-mfa-design.md#domain-ad-users-are-blocked-if-unenrolled).

## Two layers, and why

| | Covers | Mechanism |
| --- | --- | --- |
| **Layer 1** `pam_esximfa.so` | password / keyboard-interactive SSH, console | first rule of the `auth` stack in `system-auth-tally` |
| **Layer 2** `mfa-gate.sh` | SSH sessions with a terminal, **including public-key logins** | sshd `ForceCommand`, runs before the shell |
| **Layer 2** `mfa-profile.sh` | interactive login shells (console; SSH fallback) | sourced from `/etc/profile.local` |

Layer 2 exists because OpenSSH never calls `pam_authenticate` for `publickey`, so
layer 1 is not invoked at all for key-based logins — and planting a key is a
standard ESXi persistence step. Layer 2 fires only when `ESXI_MFA_PASSED` is absent,
so a password login is never asked twice.

On SSH it runs as sshd's `ForceCommand`, in a non-interactive shell, before the
user's shell exists. The profile hook alone is not enough there: an interactive
shell that gets Ctrl+C while it reads a startup file drops to its prompt, and on
ESXi a Ctrl+C within about 50 ms of the first output lands before the profile's
trap is set. The config store owns `sshd_config` and has no key for
`ForceCommand`, so `install.sh --boot` writes the line back after each boot.

## Seeds are sealed at rest

The store used to sit on a VMFS datastore, which is readable without a host shell — the
Host Client datastore browser and `/folder?dsName=…` are served by hostd **as root**,
a clustered LUN is visible to every member host, and the storage underneath is not
encrypted. A plaintext seed taken that way is a permanent MFA bypass, so seeds are
sealed with a key held off the datastore, on OSDATA:

```sh
esximfa keypath        # /vmfs/volumes/OSDATA-<uuid>/esxi-mfa/seed.key, 0600
```

OSDATA because it is persistent, local, and **not** published by hostd as a
datastore — so the Host Client browser and `/folder?dsName=…` cannot reach it. Not
`/etc`: `auto-backup.sh` only persists `/etc` files carrying a `.#` visorfs marker,
which a new directory never gets, so a key there is silently lost at the next reboot.

The same key also **authenticates the whole store**, so an entry written by anything
that does not hold it — a forged enrolment, a plaintext seed swapped in for a sealed
one, an injected bypass hash — is refused rather than believed. Sealing alone only
closed the *read* path; hostd serves datastore files as root in both directions. The
config lives beside the key for the same reason, since `EXEMPT_USERS` is policy.

**A malformed store is refused, and the store is now on OSDATA.** A `store.json` that
is present but is not a store (empty, not JSON, `{}`, a directory) is `rc 4`, so
logins are denied without a prompt. It used to be `rc 3` and fail open: a `{}`
uploaded through the Host Client was a full bypass with a stolen password
([issue #10](https://github.com/eyesecurity/esxi-mfa-prototype/issues/10)). The store
itself now sits beside the key on OSDATA, which hostd does not publish; `install.sh`
runs `esximfa relocate` at install and at each boot to move an old datastore copy
and delete it. A host with no OSDATA keeps the store on the datastore (`/bootbank` is
often USB/SD, and an ESXi upgrade can lose a file there), and `install.sh` and `esximfa status` warn
about it: there, datastore write access is a denial of service, not a bypass.

**Back that key up off-host, and the config with it.** It is the one piece of state a
datastore backup will not return, and losing it means re-enrolling everyone —
verification fails *open* until you do. [runbook §2.5](../docs/mfa-runbook.md#25-the-seed-key--back-it-up-now),
and the [design rationale](../docs/esxi-mfa-design.md#seeds-are-sealed-because-a-datastore-is-not-a-private-place)
for what sealing does and does not buy.

**Accepted gaps**

- pubkey `ssh host 'cmd'` without a terminal, `scp` and `sftp` cannot be asked for a
  code. They are refused unless the key is in `EXEMPT_KEYS`; a listed key is a
  complete bypass, including a file-read channel to the store and the key, and it
  opens a shell with no code too. Every such session is logged.
- `ssh -N` opens no session, so the ForceCommand never runs for it. Tunnels
  (`-L`, `-D`, `-R`) are closed by `disableforwarding yes` in the gate's stanza,
  for every key, listed or not — and with it agent and X11 forwarding. ESXi ships
  `allowtcpforwarding no` anyway; the stanza is what holds if an operator turns it on.
  While `esxcli` has just rewritten `sshd_config` and the gate is not yet back, that
  protection is gone with it (issue #11).
- **The Web UI / vSphere API is password-only.** No prompt channel exists there, and
  hostd cannot load the module, so the PAM line uses
  `[success=ok module_unknown=ignore default=bad]` to keep those logins working.
  Consequence: unenrolled accounts are refused on SSH and console but **not** on the
  Web UI. See the design doc's *Web UI* section.

## Layout

```
esxi/pam_esximfa.c      layer 1 (C, VIB-delivered — execInstalledOnly requires it)
esxi/mfa-gate.sh        layer 2 on SSH (sshd ForceCommand)
esxi/mfa-profile.sh     layer 2 in login shells (console; SSH fallback)
esxi/esximfa            TOTP enrol/verify/status/config-check/reseal/migrate/relocate, seed
                        sealing, store authentication, QR encoder
esxi/qrcode_mini.py     pure-Python QR (ESXi has no qrcode module)
esxi/install.sh         wiring, with a safety gate; --boot re-applies at boot
esxi/uninstall.sh       removes enforcement; --purge also deletes the store, the key
                        and the config
build-vib.sh            compile + package (runs on a Linux build machine)
mkvib.py                VIB/offline-bundle packager — stdlib-only, no vibauthor
tests/                  seed sealing, store authentication and location, layer-2 exemption
                        and interrupts, QR decode, host login matrix
```

## Install

```sh
# on your build machine
./build-vib.sh
scp dist/*_esximfa_*.vib root@<esxi>:/tmp/

# on the ESXi host
esxcli software vib install -v /tmp/<file>.vib
/opt/esximfa/bin/install.sh
```

The installer enrols `root`, shows a scannable QR plus 10 single-use bypass codes,
and **will not enforce until you have typed a working code**. If the check fails it
installs as `optional` instead of `requisite`, so you cannot lock yourself out by
running it.

## If it goes wrong

```sh
sed -i '/pam_esximfa/d' /etc/pam.d/system-auth-tally
```

Takes effect on the next login, no reboot. The VIB cannot be hot-removed while sshd
holds the module mapped, so **the PAM config is the lever, not the package**.

## Set up a break-glass account

Before you enforce anything, create a named local account that bypasses MFA — it is
what makes a botched install recoverable, and it is the answer to "can we exempt the
console?" (you should not: PAM cannot tell a physical console from an iLO/iDRAC one).

Both layers read `EXEMPT_USERS` from the same applied config, so exempting an
account is one edit plus `install.sh --boot`.
Procedure and costs:
[runbook §1.5](../docs/mfa-runbook.md#15-break-glass-account--set-this-up-at-install-time).

## Prerequisites

- **NTP enabled.** TOTP is time-based; the installer refuses without it
  (`--allow-unsynced` to override). Drift locks out every enrolled account at once.
- **Acceptance level `CommunitySupported`** for the unsigned VIB.
- **Secure boot off**, unless the VIB is signed. Under secure boot `profile.local`
  never runs, so layer 2 is inert and the boot hook does not re-apply.

## Upgrading

The version **must** be bumped. Reinstalling a changed payload under the version
already installed fails with a bare `[ValueError] ... have unequal values of the
'payloads' attribute`, which looks like a broken package but only means "same
version, different content":

```sh
# build machine
VERSION=0.2.0 ./build-vib.sh
scp dist/*_esximfa_0.2.0-0.0.1.vib root@<esxi>:/tmp/
```

Then, on the host — `vib install` also only succeeds when nothing has the module
mapped, so drop the PAM line first:

```sh
sed -i '/pam_esximfa/d' /etc/pam.d/system-auth-tally   # release the mapping
esxcli software vib install -v /tmp/<file>.vib
/opt/esximfa/bin/install.sh --boot                      # re-wire
```

If it still reports `Device or resource busy`, a process has the module mapped and
the reboot route in [runbook §3c](../docs/mfa-runbook.md#3c-remove-the-vib--needs-a-reboot-and-the-order-matters)
applies.

## Sharing `system-auth-tally`

It is the only writable node every login traverses, so anything else that hooks ESXi
authentication lands in the same file. The installer here only ever adds and removes
its own marked lines, and refuses to write a version that has lost `pam_tally2`.
Same discipline for `/etc/rc.local.d/local.sh`, `/etc/profile.local` and
`/etc/ssh/sshd_config`. If you
extend this, keep that property.
