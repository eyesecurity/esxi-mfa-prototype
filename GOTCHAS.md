# ESXi gotchas

Everything ESXi does that surprised us while building this. Most of these cost real
debugging time, and they are useful whether or not you ever install the MFA — so
this file is deliberately readable on its own.

All of it was measured on **ESXi 8.0 Update 3, build-24677879**, unless a line says
otherwise. Where something is inferred rather than tested, it says so.

**Contents**

- [PAM](#pam)
- [Code execution and packaging](#code-execution-and-packaging)
- [Persistence](#persistence)
- [The shell environment](#the-shell-environment)
- [Cryptography and the Python you get](#cryptography-and-the-python-you-get)
- [Traps specific to this project](#traps-specific-to-this-project)

---

## PAM

**ESXi has full Linux-PAM, but almost none of it is writable.** `libpam.so.0.84.2`
is there, and so is the usual `/etc/pam.d` layout — but `/etc/pam.d/sshd`,
`/etc/pam.d/system-auth` and `/etc/profile` are tardisk-backed and **immutable even
as root**. `/etc/pam.d/system-auth-tally` is writable, because configstore
regenerates it. That single file is the only node in ESXi's PAM graph that is both
writable and traversed by every login, which is why everything hooks there.

**Public-key SSH never runs the PAM `auth` stack.** OpenSSH calls
`pam_authenticate()` only for `password` and `keyboard-interactive`. For `publickey`
it authenticates against `authorized_keys` itself and then invokes only
`pam_acct_mgmt()` and `pam_open_session()`. Measured: a key-based login produced
exactly one PAM invocation, with `PAM_TYPE=account`.

This is the finding that shapes any ESXi authentication control, because **planting a
key in `/etc/ssh/keys-root/authorized_keys` is a standard ESXi persistence step**. A
control that lives in the `auth` stack is invisible to exactly the login path an
attacker is most likely to create for themselves.

**`pam_env.so` leaks its variables to public-key logins.** This is the most dangerous
thing on this page. With `pam_env.so conffile=...` in the *auth* stack, a public-key
login — which never runs the auth stack — still arrived in the session with the
variable set. Removing the line made it disappear.

The mechanism is `pam_sm_setcred`: OpenSSH calls `pam_setcred()` for public-key
logins even though it never calls `pam_authenticate()`, and `pam_env` implements
setcred. So **never use `pam_env` to signal "already authenticated"** — any consumer
downstream will trust a flag that public-key logins get for free. Publish such a flag
with `pam_putenv()` from `pam_sm_authenticate` only, and make `pam_sm_setcred` a
strict no-op.

**`pam_vmk_exec` — VMware's `pam_exec` — cannot prompt.** It has no access to the
PAM conversation: no tty, `/dev/tty` write fails, stdin read fails, its stdout and
stderr never reach the client, and it rejects `expose_authtok`. It can *report* and
it can *deny*. It cannot *challenge*. If you need to ask the user something, you need
a real compiled PAM module.

**hostd answers any `PAM_PROMPT_ECHO_OFF` with the supplied password.** A prompt on
the vSphere API path does not fail — hostd installs a conversation function that
hands back the password for any hidden-input request. Our `Verification code:` prompt
came back with the user's password, failed validation three times, and denied: the
right outcome for entirely the wrong reason. You therefore **cannot** detect "this
service cannot carry a second factor" by watching the conversation fail. Decide by
service name instead, before prompting.

**Our `syslog()` output is invisible inside hostd.** The module's `syslog()` calls
appear for `sshd` but not for `vmware-authd` — hostd captures PAM logging itself (its
own lines are tagged `[module:pam_lsass]`). Using `pam_syslog()` would likely fix
this; we have not confirmed it.

**Ordering in `system-auth-tally` is not cosmetic.** The file short-circuits on
`sufficient pam_succeed_if service = login|dcui`, so **a rule appended at the bottom
never fires for console or DCUI logins**. Insert at the top of the `auth` stack if
you want to cover every path.

**But the top of the stack is above ESXi's domain-user carve-out.** Line ~22 is
`auth sufficient pam_succeed_if.so uid > 10000 quiet`, which exists because domain
principals land in a high uid range — ESXi's own comment explains that a domain user
otherwise grows the tally file to tens of GB. A rule inserted above it applies to
domain users too, whether you meant that or not. *This is the cause of this project's
open AD blocker.* **Inferred from the file's ordering and comments; not measured — the
test host was not domain-joined.**

---

## Code execution and packaging

**`execInstalledOnly=1` is on by default and it works.** It blocks `dlopen`/exec of
anything not installed by a VIB. Proven by control: a **byte-identical copy** of
`pam_warn.so` is refused while the original loads.

It stops foreign **binaries** — not scripts run by installed interpreters. ESXi ships
Python 3.11 and busybox, so a Python or shell payload still runs. Measured:

```
/vmfs/volumes/datastore1/payload      -> Operation not permitted     (ELF)
/vmfs/volumes/datastore1/payload.sh   -> runs                        (shell script)
```

A violation raises `esx.audit.uw.security.execInstalledOnly.violation`, which is worth
alerting on.

**A custom PAM module therefore needs a VIB — but not a signed one.** An unsigned
`CommunitySupported` VIB is enough. Measured here: the module's `.so`, delivered by
an unsigned VIB, is `dlopen`ed by sshd, while the byte-identical copy without a VIB
is refused — so what `execInstalledOnly` actually checks is VIB provenance, not the
signature. (Only tested for `dlopen`, not for a standalone executable.) Signing is
required under secure boot, which raises the acceptance floor to `certified`, and it
cannot be self-served: `PartnerSupported` and above are signed by Broadcom.

**Packaging a VIB does not require VMware's tooling.** `vibauthor` is an x86-64 RPM
from the ESXi 5.x era and is awkward to run on anything modern. The format is
reproducible from first principles: an `ar` archive of `descriptor.xml`, a
zero-length `sig.pkcs7` (legitimate at `CommunitySupported`) and a gzipped tar of
the file tree, with three checksums in the descriptor — sha-256 of the compressed
payload, plus sha-256 and sha-1 of the *uncompressed* tar, both marked
`verify-process="gunzip"`. `mfa/mkvib.py` in this repo does it in stdlib Python. Two
details that are easy to get wrong: tar paths carry no leading `/` or `./`, and the
descriptor's `<file-list>` holds regular files only, not the directory entries that
are nonetheless present in the tar.

**A `CommunitySupported` VIB may not install into `/lib/security`.**
`esxcli software vib install` rejects it with *"violates extensibility rule checks"*.
Third-party VIBs are confined to `/opt`.

**And hostd cannot `dlopen` a PAM module from `/opt`.** Measured: with the module
under `/opt`, a `requisite` line denied every vSphere API login *even on branches that
return `PAM_SUCCESS` immediately* — an `exempt=root` branch that returns before doing
any work still failed. The same line wired `optional` let logins through. That
combination is the signature of a module PAM could not load: faulty modules fail
`requisite` and are ignored by `optional`. `sshd` loads the very same file from
`/opt` without complaint.

Those two findings together are a box you cannot get out of without signing: the only
directory you are allowed to install into is the one hostd will not load from. The
workaround is the PAM control flag
`[success=ok module_unknown=ignore default=bad]`, which treats "could not load" as
*ignore* while keeping a genuine rejection fatal everywhere the module *does* load.

**Bump the VIB version for every payload change.** Reinstalling changed content under
an unchanged version fails with a bare
`[ValueError] ... have unequal values of the 'payloads' attribute` — which looks like
a corrupt package and only means "same version, different content".

**Updating a module needs a reboot with its PAM line absent.** Long-lived PAM
consumers pin the tardisk once they have loaded a module, and hostd is not the only
one — **restarting hostd is not enough**. The reliable sequence is: remove the PAM
line *and* the boot hook, run `auto-backup.sh`, reboot, then install the new VIB.
With the line still live, `vib install` fails `Device or resource busy`.

**`/tmp` is a ramdisk**, so a staged `.vib` does not survive that reboot.

---

## Persistence

**`/etc` is a ramdisk and is rebuilt at every boot.** Nothing durable lives there.

**`state.tgz` only saves files that already have a VisorFS `.#` marker.**
`/sbin/auto-backup.sh` backs up only those `/etc` files carrying a `.#<name>` marker:

```sh
files_to_save=$(find /etc -follow -type f -name '.#*' | sed -e 's,.#\(.*\),\1,g' ...)
```

`/etc/profile.local` has a `.#profile.local`. `/etc/rc.local.d/` has a `.#local.sh`.
A **freshly created** directory such as `/etc/esxi-mfa/` has no markers at all, and
that namespace is not writable, so **you cannot opt a new file in**. Anything you
create under `/etc` is silently gone after a reboot.

Measured the hard way: key created under `/etc`, `auto-backup.sh` run, reboot, key
gone. The failure mode was the bad one — sealed secrets stopped decrypting and
verification failed *open*, silently.

**So the persisted customization points are `/etc/rc.local.d/local.sh` and
`/etc/profile.local`** — and durable state belongs on a datastore or on OSDATA, not
in `/etc`.

**Neither of those hooks runs under UEFI secure boot.** Both say so in their own
comments. Under secure boot, only a signed VIB persists — and secure boot also blocks
direct execution of datastore scripts.

**Note the tension:** secure boot is what closes the payload-execution step, and it is
also what stops an unsigned VIB from loading and stops the boot hooks from running.
You cannot have both without signing.

**OSDATA is persistent, local, and not a datastore.** It backs `/scratch`, `/locker`
and `/store`, and hostd does **not** publish it as a datastore —
`vim-cmd hostsvc/datastore/listsummary` does not list it — so the Host Client
datastore browser and `/folder?dsName=…` cannot reach it. That makes it the right
home for a secret that must survive reboots but must not be downloadable.

Hosts with a small boot device (USB/SD, under ~32 GB) have **no OSDATA volume**.
`/bootbank` is the fallback: still persistent, still not a datastore, but ESXi
alternates bootbanks on upgrade, so **an ESXi update can lose a file stored there**.

**Every ESXi shell user is root.** An account that can obtain a shell holds the
Admin role, and its shell runs **euid 0** whatever `/etc/passwd` says. Measured on
8.0U3 with a fresh local account: `uid 1000`, `euid 0`, `/etc/shadow` readable,
root-owned `0600` files readable and writable. An account created without a role is
refused login entirely, so there is no unprivileged-shell-user case at all. Two
consequences: file modes protect nothing from anyone who can log in to the shell,
and any script that runs in a user's login shell — a `/etc/profile.d`-style hook, a
PAM-adjacent profile snippet — is running as root, which is worth knowing before you
reason about what it can read.

**There is no `id`(1).** Not at `/bin/id`, and not a busybox applet — nor `whoami`
nor `logname`. `$USER` and `$LOGNAME` are both set in a login shell, including for a
non-root account (measured: both set to the account name, `$0=-sh`), so use
those. A fallback
that shells out to `id -un` is dead code that silently resolves to whatever your
`||` branch says.

**A datastore is not a private place — and the exposure runs both ways.** `chmod
0600` on a datastore file stops nobody at all, per the finding above. The trap is that
the list below reads naturally as a list of *readers*, so a design can end up
protecting the read path and leaving the write path open: hostd serves datastore
files as root in both directions, the Host Client browser uploads, and
`/folder?dsName=…` accepts a PUT. If a file on a datastore is security state,
encrypting it is half the job — it also needs to be authenticated, or anyone who can
write it can choose its contents.

| Path | Why 0600 does not help |
| --- | --- |
| Host Client datastore browser, `https://<host>/folder/...?dsName=<ds>` | hostd serves datastore files **as root** |
| Another host in the cluster | The file is per-host; the VMFS LUN usually is not |
| The storage underneath | VMFS is not encrypted. A mis-zoned FC LUN, iSCSI without mutual CHAP, an NFS export on a flat storage network, or an array admin all read it offline |
| Public-key `scp`/`sftp` | A file-read channel that bypasses login-time controls |
| Datastore backups, VM snapshots and reverts | Carry the file, and roll its state back with them |

**Authenticating the file is not enough if a parse error fails open.** The store was
authenticated, and the host still let a stolen password through: an upload of `{}`
raised a parse error, the helper reported that as an internal fault (`rc 3`), and the
PAM module fails open on internal faults. No key was needed. A folder named
`store.json`, which the Host Client browser can create, did the same. Measured on
8.0U3 ([issue #10](https://github.com/eyesecurity/esxi-mfa-prototype/issues/10)). If
an attacker can write a file, *every* way it can fail to parse is attacker input, and
has to take the same path as a forgery. Keep fail-open for faults the attacker cannot
cause, such as a missing key or an I/O error.

**The better fix is to leave the datastore.** The store now lives on OSDATA, beside
the key; hostd returns HTTP 404 for a `PUT` to `/folder/...?dsName=OSDATA-<uuid>`. A
host with no OSDATA keeps it on the datastore: `/bootbank` is the only other
persistent place, and a file written at many logins does not belong on a USB/SD
device that an ESXi upgrade can swap out.

---

## The shell environment

**No `tr`, and no `paste`.** ESXi's busybox is built without them. Use `sed` and
`awk`. Scripts written on a Linux box and run on ESXi hit this repeatedly — we still
shipped `tr` in an installer once and it failed at runtime with `tr: not found`.

**`timeout` uses the old syntax:** `timeout -t SECS PROG`. The GNU form silently
fails with rc 127.

**busybox `ash` has no `read -s`.** To read a secret without echo, bracket the read
with `stty -echo` / `stty echo`.

**`/etc/profile` is only sourced for a *login* shell.** A pty is not enough:
`ssh -tt host 'cmd'` skips it. Anything hooked into `profile.local` therefore does not
see one-shot commands — which is a coverage gap if you are relying on it, and a useful
escape hatch if you are locked out.

**`$USER` *is* populated in an ESXi login shell** (`USER=[root]`, `$0=-sh`), and the
`case` construct works in busybox `ash`. Both verified, because a profile-layer guard
depends on them.

**SSH connection multiplexing authenticates once.** Later channels over the same
master connection are silent — no PAM, no prompts. Easy to mistake for a broken
control while testing.

**ForceCommand does not run for `ssh -N`.** It applies to session channels only. A
tunnel (`-L`, `-D`, `-R`) authenticates and opens forwarding channels with no session,
so a ForceCommand gate never sees it, and a key login never enters PAM either. ESXi
ships `allowtcpforwarding no`, but that is a config store key that `esxcli` can turn
on. If you need forwarding off regardless, write `DisableForwarding yes`: sshd keeps
the *first* value it reads for each keyword, the config store writes its lines first,
and `DisableForwarding` overrides every forwarding option wherever it appears, while a
later `AllowTcpForwarding no` would be ignored. Measured on 8.0U3, issue #11.

**ESXi's sshd runs in FIPS mode**, which **silently rejects Ed25519 keys**. Use ECDSA
or RSA for host keys and client keys. ESXi also offers `keyboard-interactive`, not
`password`, so tools that assume `PasswordAuthentication` behave oddly.

**`/var/log/auth.log` has no SSH lines.** They are all in `syslog.log` — the
`sshd-session` ident is not in `auth.conf`'s allowlist. Look in the wrong file and you
will conclude, wrongly, that nothing is being logged.

---

## Cryptography and the Python you get

**ESXi has Python 3.11 and no pip.** The standard library is what you get. There is
**no `cryptography` module**, and no `qrcode` module either — this project vendors a
small pure-Python QR encoder for that reason.

**Shelling out to `openssl` is not a free workaround** if your code runs inside the
authentication path: a PAM module execs its helper with a scrubbed `PATH`, so an
external binary becomes a new way for logins to fail. Staying stdlib-only is the
safer trade. `hmac` + `hashlib` are enough to compose an authenticated cipher
(HMAC-SHA256 in counter mode for a keystream, then encrypt-then-MAC with an
independent MAC key).

**`atoi()` can silently raise your glibc floor.** On a modern build host (gcc 13) it
resolves to `__isoc23_strtol@GLIBC_2.38`, which is absent from ESXi's glibc 2.28. The
module loads fine on the build machine and fails on the host with a confusing
"failed to map segment"-class error. Check the symbol versions your object actually
requires before shipping it — `mfa/build-vib.sh` refuses to package a module that
needs anything newer than the target.

---

## Traps specific to this project

**The console and DCUI are gated too.** They traverse the same PAM stack as SSH, so a
misfiring gate locks out *every* path including physical access. "Walk to the machine"
is not a recovery plan here. Design for it: fail open on internal malfunction, fail
closed only on a wrong code, and keep the escape hatch in config rather than in the
package.

**Exempting the console is not possible in any useful sense.** PAM cannot distinguish
a physically-attended console from an iLO/iDRAC/IPMI virtual console — both present
as the same local tty with the same service name. "Exclude the physical console" in
practice means "exclude remote KVM too", which is a documented ransomware entry point.
A break-glass *account* gives you the same recovery path without weakening the console
for everybody.

**Exempt by account name, not by source IP.** IP-based exemption hands any attacker
who reaches the host from an exempt address a complete bypass.

**A future counter blocks the current window.** With `TOTP_SKEW_STEPS=1`, if the
authenticator runs slightly ahead the host may accept a code for counter N+1; strict
monotonic replay protection then correctly refuses N and N+1, so the next login has
to wait for N+2 — up to about a minute. Inherent to anti-replay, not a bug, but it is
the single most likely source of *"it says invalid code and I typed it right"*.

**Throttle TOTP, but never throttle the bypass codes.** A `requisite` module ahead of
`pam_unix` means `pam_tally2` never sees a wrong *code*, so without your own throttle
a 6-digit secret is brute-forceable given enough connections. Throttle TOTP only:
if bypass codes were throttled too, an attacker could lock the real operator out of
the host by burning attempts.

**A config key you spell wrong is ignored, not reported — and that can be the
lockout.** This one is general: if a config parser skips keys it does not recognise,
every typo is silent, and the cost depends entirely on what the missing setting was
protecting. Here `EXEMPT_USER=` instead of `EXEMPT_USERS=` meant the exempt list
fell back to its default, which un-exempted the break-glass account — the account
whose entire purpose is surviving a lockout. Two consumers reading the same file
with different rules made it worse: the installer takes the *first* matching line
and the helper takes the *last*, so a duplicated key behaves differently depending
on who reads it. If you build something like this, validate the file against the
union of keys every consumer uses, and warn on the ones nobody does.

**Any secret you keep on the host is readable by root.** This class of control defends
against stolen credentials, not against an already-rooted host — and a root shell can
also simply delete the PAM line. Say so out loud rather than implying more.
