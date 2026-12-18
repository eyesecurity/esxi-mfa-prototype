# ESXi MFA — design and plan

TOTP second factor for ESXi host logins, compatible with Google Authenticator and
Microsoft Authenticator. Target: **ESXi 8.0 Update 3, build-24677879**, secure boot
**off** (see [Prerequisites](#prerequisites)).

> **Research proof-of-concept.** Unsupported, no warranty, lab-proven only — and
> **not for AD-joined hosts** (see [the open issue](#domain-ad-users-are-blocked-if-unenrolled)).
> Start at [the README](../README.md) and [INSTALL.md](../INSTALL.md).

## Why this shape, and not something simpler

Three findings from the feasibility work constrain the design. All were measured on
the test host, not assumed.

**`pam_vmk_exec` cannot prompt.** VMware's own PAM exec module has no access to the
PAM conversation: no tty, `/dev/tty` write fails, stdin read fails, its stdout and
stderr never reach the client, and it rejects `expose_authtok`. It can only report
and deny. So a `pam_vmk_exec`-based hook cannot carry a second factor, and a custom
PAM module is unavoidable.

**A custom module needs a VIB, but not a signed one.** `execInstalledOnly=1` (on by
default) blocks `dlopen` of any shared object not installed by a VIB — proven by
control: a *byte-identical copy* of `pam_warn.so` is refused while the original
loads. Delivering the same `.so` in an unsigned `CommunitySupported` VIB works.
Signing is only required for secure boot, which raises the acceptance floor to
`certified`.

**Public-key SSH never runs the PAM auth stack.** OpenSSH calls `pam_authenticate`
only for password and keyboard-interactive. For `publickey` it authenticates against
`authorized_keys` itself and invokes only `pam_acct_mgmt` and `pam_open_session`.
Measured: a key-based login produced exactly one PAM invocation, `PAM_TYPE=account`.
This matters because **planting a key in `/etc/ssh/keys-root/authorized_keys` is a
standard ESXi persistence step** — MFA that only covers passwords is defeated by one
append.

Hence two layers.

## The two layers

```
                     ┌─ password / keyboard-interactive ─→ LAYER 1  pam_esximfa.so
  login attempt ─────┤                                      prompts, sets ESXI_MFA_PASSED
                     └─ publickey ──────────────────────→ (auth stack skipped)
                                                              │
                                    session with a terminal   ↓
                                                          LAYER 2  sshd ForceCommand
                                                          fires only if flag absent
```

**Layer 1 — `pam_esximfa.so`**, first rule of the `auth` stack in
`/etc/pam.d/system-auth-tally` (the only writable node every login traverses).
Prompts `Verification code:` through the PAM conversation, verifies TOTP or a bypass
code, and on success calls `pam_putenv("ESXI_MFA_PASSED=1")`.

**Layer 2 — `mfa-gate.sh`**, sshd's `ForceCommand`, with `mfa-profile.sh` from
`/etc/profile.local` behind it. Fires only when `ESXI_MFA_PASSED` is absent, so a
password login that already satisfied Layer 1 is not asked twice. This is what
closes the public-key hole for sessions with a terminal.

### Layer 2 must run before the shell, not inside it

Layer 2 was first only a profile hook, and a Ctrl+C at its prompt opened a root
shell. An interactive ash that takes SIGINT while it sources a startup file
abandons the file and goes to its prompt. A trap in the hook closes that at the
prompt, but not before the trap is set. ESXi's `/etc/profile` runs `ps`,
`esxcfg-advcfg` and `vsish` before it reaches `profile.local`. Measured on 8.0U3
with the trap in place: one Ctrl+C sent 0–50 ms after the first output gave a
shell, every time. Later ones reached the prompt and closed the session.

So on SSH the check runs as the `ForceCommand`, in a non-interactive `sh -c`,
before the user's shell exists. A SIGINT there ends the process and the session;
there is no prompt to fall back to. Measured: no Ctrl+C timing from 0 to 500 ms
gave a shell. After a code verifies, the gate sets `ESXI_MFA_PASSED` and starts the
login shell, or runs the requested command. It also prompts on `ssh -t host
'cmd'`, which reads no profile and so was never asked for a code before.

The config store owns `sshd_config` and refuses a `forcecommand` key, so the line
is written into the file and `install.sh --boot` writes it back after every boot.
Any `esxcli system ssh server config set` removes it until then. The line falls
back to sshd's own behaviour if `mfa-gate.sh` is missing, so a removed VIB cannot
make every SSH login fail. The profile hook stays: it is the only Layer 2 on the
console, and the fallback on SSH while the gate is missing.

### Key logins without a terminal

`ssh host 'cmd'`, `ssh -T`, `scp` and `sftp` have no terminal, so there is nothing
to ask a code on. With a password they have passed layer 1. With a key they used to
pass the gate untouched, which left a planted key a root command channel — and a
file channel to the store and the key — with no code at all. That was documented
as an accepted gap, on the grounds that closing it meant denying public-key auth at
the `account` phase and breaking all key-based automation.

The gate makes a narrower cut. A key session without a terminal is refused unless
the account is in `EXEMPT_USERS` or the key's fingerprint is in `EXEMPT_KEYS`, and
every such session, allowed or not, is logged with the user, source address, key and
command. Automation keeps working for the keys listed; a planted key does not.

The gate has to know which key was used, and the client must not be able to say.
`exposeauthinfo yes` — written in the same `sshd_config` stanza as the ForceCommand —
has sshd hand the gate a file naming the authentication methods and the public
key(s) used (`$SSH_USER_AUTH`), and the gate fingerprints those with ESXi's own
`ssh-keygen`. The obvious alternative, a marker on the key's line in
`authorized_keys` (`environment=`, a comment, `command=`), was rejected: whoever can
plant a key writes the marker on the same line. `EXEMPT_KEYS` sits in the config on
OSDATA with `EXEMPT_USERS`, for the reasons in
[The config is not on the datastore either](#the-config-is-not-on-the-datastore-either).

Sessions with no `publickey` entry are let through and logged. A password login
normally arrives with `ESXI_MFA_PASSED` and never reaches this check. It reaches it
when layer 1 is disarmed or in `optional` mode, and refusing it there would turn the
documented disarm into a lockout of password `scp`.

A listed key is let through **with a terminal too**: a shell or `ssh -t` opens with
no code, logged as `sshd gate: tty ALLOW exempt`. It first was not, which made an
operator's break-glass key behave differently depending on `-t` and gave nothing in
return: a key that runs `ssh host 'cmd'` without a code can run `ssh host sh`, or
any other command, the same way. The check is the same function for both cases. An
unlisted key, a password login with layer 1 disarmed, and a session with no auth
info still go to the code prompt. While the gate is missing from `sshd_config`, a
listed key with a terminal is asked for a code by the profile hook: there is no
`exposeauthinfo` then, so nothing can tell which key was used.

Measured on 8.0U3 build-24677879, fresh install: the listed key opened a shell and
ran `ssh -t host 'cmd'` with no prompt, each logged `tty ALLOW exempt`; an unlisted
key was asked for a code, opened a shell with the right one and was closed after
three wrong ones; after `esxcli system ssh server config set` removed the gate, the
listed key was asked for a code by the profile hook.

Measured on 8.0U3: unlisted key refused on `ssh host 'cmd'`, `ssh -T`, `scp` and
`sftp` (modern `scp` runs over the sftp subsystem, and is logged as `sftp-server`);
listed key allowed on all four; either key still asked for a code with a terminal
(before the change above); a
0.1.x stanza upgraded in place by `install.sh --sshd`. The first build used `tr`,
which ESXi's busybox does not have, and so matched no listed key at all — the
off-host test now offers only the applets ESXi ships.

What it does not cover: while the gate is missing from `sshd_config`, the old gap is
back, as the ForceCommand line is what runs the check. Measured: after
`esxcli system ssh server config set`, an unlisted key ran `ssh host 'cmd'` again,
until the next interactive login re-added the gate. A listed key is a complete
bypass, by design. And a key restricted with `command=` in `authorized_keys` is
overridden by the ForceCommand already: the gate runs the client's command instead.

### Tunnels open no session, so the gate never sees them

ForceCommand applies to session channels: shells, commands and subsystems. `ssh -N`
asks for none. It authenticates, then opens only `direct-tcpip` (`-L`, `-D`) or
`tcpip-forward` (`-R`) channels, so neither the gate nor `profile.local` runs, and a
key login never touches PAM. A key the gate refuses for `ssh host 'cmd'` could still
reach hostd on `127.0.0.1:443`, or pivot into the management and storage networks
from the host's own address
([issue #11](https://github.com/eyesecurity/esxi-mfa-prototype/issues/11)). The
report measured it against stock OpenSSH 9.6p1, where forwarding is on by default.

On ESXi it is off by default. Measured on 8.0U3 (OpenSSH 9.8p1): `sshd -T` shows
`allowtcpforwarding no`, `allowstreamlocalforwarding no`, `permittunnel no`, all of
them config store keys, and `ssh -N -L` to `127.0.0.1:443` was refused
(`refused local port forward`) for a listed and an unlisted key. But
`esxcli system ssh server config set -k allowtcpforwarding -v yes` turns it on.
Measured with that set and the gate re-added: the unlisted key was still refused on
`ssh host 'cmd'`, and its `ssh -N -L` tunnel returned HTTP 200 from hostd, no code
asked.

The fix is `disableforwarding yes` in the gate's stanza, not
`allowtcpforwarding no`. sshd keeps the first value it reads for a keyword, and the
config store writes `allowtcpforwarding yes` near the top of the file (line 8 on the
lab host, the stanza at line 40), so a later `allowtcpforwarding no` would be
ignored. `DisableForwarding` is a separate keyword that overrides every forwarding
option wherever it appears. Measured with the config store still at
`allowtcpforwarding yes`: `sshd -T` reports `disableforwarding yes`, `-L`, `-D` and
`-R` are refused for both keys, and the login matrix (which now includes the tunnel)
passes.

Choices made, and their cost:

- **No per-key exception.** `EXEMPT_KEYS` does not re-enable tunnels. sshd cannot
  match on a key fingerprint, and `DisableForwarding` overrides any `Match` block or
  `authorized_keys` option. A tunnel into the host's networks is a different grant
  from a command channel, and no automation in scope needs it.
- **Agent and X11 forwarding go too.** `ssh -A` into ESXi stops working. X11 was
  already off.
- **Old stanzas are replaced.** `install.sh` (and `--boot`, `--sshd`) rewrite a stanza
  that lacks the line, and `mfa-profile.sh` treats such a stanza as missing, so a login
  shell repairs it.
- **The window after `esxcli` remains.** The command that enables forwarding also
  rewrites `sshd_config` without the stanza. Until the gate is back (next interactive
  login, next boot, or `install.sh --sshd`), tunnels are open again along with the
  `ssh host 'cmd'` gap above.

### The gating flag must come from `pam_putenv`, not `pam_env`

This is the single most dangerous detail in the design, and it is easy to get wrong.

`pam_env.so` was tested as the flag mechanism and **leaks the flag to public-key
logins**. With `pam_env.so conffile=...` in the *auth* stack, a pubkey login — which
never runs the auth stack — still arrived in the session with the variable set.
Removing the line made it disappear. The mechanism is `pam_sm_setcred`: OpenSSH
calls `pam_setcred()` for pubkey logins even though it never calls
`pam_authenticate()`, and `pam_env` implements setcred.

Had this shipped, Layer 2 would have trusted a flag that pubkey logins get for free
— silently disabling MFA on exactly the path Layer 2 exists to cover.

Therefore `pam_esximfa.so`:

- calls `pam_putenv()` **only** from `pam_sm_authenticate`, after a code verifies;
- implements `pam_sm_setcred` as a strict no-op returning `PAM_SUCCESS`.

A regression test asserts that a pubkey login never carries the flag.

## Coverage against the observed attack chain

The threat model is the real one: attackers add backdoor accounts, log in over the
Web UI or as root by password, drop a payload by scp/sftp, and execute it to encrypt
`/vmfs/volumes`.

| Attacker step | Covered? | By what |
| --- | --- | --- |
| Log in as root, stolen password, SSH | **yes** | Layer 1 prompt |
| Log in as root, stolen password, Web UI | **no — allowed by policy** | The Web UI grants no shell and cannot render a prompt; denying it was judged too disruptive. See [Web UI](#the-web-ui-is-deliberately-not-second-factored) |
| Log in with a planted SSH key, interactive | **yes** | Layer 2 sshd gate |
| Log in with a planted SSH key, `ssh -t host 'cmd'` | **yes** | Layer 2 sshd gate — it prompts whenever there is a terminal |
| Log in with a planted SSH key, `ssh host 'cmd'` | **yes** | Layer 2 sshd gate refuses it: no terminal to prompt on, and the key is not in `EXEMPT_KEYS` |
| Add a backdoor account | **partly** | unenrolled accounts are denied on SSH and console; **not** on the Web UI |
| Log in with a backdoor account | **SSH/console yes, Web UI no** | the module never runs in hostd, so it cannot refuse there |
| scp/sftp the payload (password auth) | **yes** | Layer 1 |
| scp/sftp the payload (planted key) | **yes** | same refusal as `ssh host 'cmd'` |
| Execute the payload | **already blocked by ESXi** | see below |

### The execution step is not MFA's job

`execInstalledOnly=1` is on by default and refuses non-VIB **binaries**. Measured on
this host:

```
/vmfs/volumes/datastore1/ransim      -> Operation not permitted     (ELF)
/vmfs/volumes/datastore1/ransim.sh   -> SCRIPT_ON_DATASTORE_RAN     (shell script)
```

So "scp an encryptor and run it" already fails, raising
`esx.audit.uw.security.execInstalledOnly.violation`. But it does **not** stop scripts
run by installed interpreters — ESXi ships Python 3.11 and busybox, so a Python or
shell encryptor runs. Secure boot closes that too (it blocks direct execution of
datastore scripts). And neither control stops an attacker using *installed* tools —
`vmkfstools`, `dd`, `esxcli vm process kill` — to unlock and corrupt VMDKs.

**Note the tension:** secure boot is what closes the payload-execution step, and is
also what stops an unsigned VIB from loading. You cannot have both without signing.

## Enrollment

`esximfa enroll <user>` prints, once:

- an `otpauth://totp/...` QR rendered as ASCII, scannable by Google Authenticator
  and Microsoft Authenticator (both accept the standard URI: SHA1, 6 digits, 30s);
- the secret in base32, for manual entry;
- **10 single-use bypass codes**.

ESXi has no `qrcode` module, so a small pure-Python QR encoder is vendored. TOTP
itself needs only stdlib (`hmac`, `hashlib`, `base64`, `struct`).

## Storage and persistence

`/etc` is a ramdisk and is rebuilt on every boot, so nothing durable lives there.

```
/vmfs/volumes/OSDATA-<uuid>/esxi-mfa/   seed encryption key, canonical config, and the store
                                       (sealed seeds, bypass hashes, replay state, authenticated
                                       by a subkey of the seed key) — persistent, local, not a
                                       datastore
/vmfs/volumes/<datastore>/esxi-mfa/     the store, ONLY on a host with no OSDATA; elsewhere an
                                       old copy that `esximfa relocate` moves and deletes
/opt/esximfa/lib/pam_esximfa.so         VIB-installed (survives reboot natively)
<osdata>/esxi-mfa/esximfa.conf          canonical config — NOT on the datastore
/etc/esxi-mfa/esximfa.conf              runtime config copy, rebuilt at boot
/etc/pam.d/system-auth-tally           PAM line, re-applied at boot
/etc/profile.local                     Layer 2 stanza, re-applied at boot
/etc/ssh/sshd_config                   Layer 2 ForceCommand, re-applied at boot
```

Bypass codes are stored as PBKDF2 hashes and consumed atomically; **used-code state
lives in the persistent store**, not in `/etc`, or a reboot would make spent codes
valid again.

Re-application at boot uses `/etc/rc.local.d/local.sh`. Under
secure boot that hook does not run — see Prerequisites.

### Seeds are sealed, because a datastore is not a private place

The store files were mode `0600` on the datastore — where they still are on a host
with no OSDATA, see [The store moved off the datastore too](#the-store-moved-off-the-datastore-too)
— and **that protects almost nothing**. It does not even stop other local users, which was the original claim
here: measured on 8.0U3, an ESXi account that can obtain a shell holds the Admin
role and its shell runs **euid 0** regardless of its `/etc/passwd` uid — a fresh
account came out `uid 1000, euid 0` and could read `/etc/shadow` — while an account
with no role assigned cannot log in at all. So there is no such thing as an
unprivileged local shell user to protect against, and file modes buy nothing on this
host. What they do not stop is the more important part: a datastore is readable
through several paths that never involve a host shell at all:

| Path | Why `0600` does not help |
| --- | --- |
| Host Client datastore browser, and `https://<host>/folder/esxi-mfa/store.json?dsName=<ds>` | hostd serves datastore files **as root**. And by design the Web UI is password-only — the module never loads in hostd, so nothing is second-factored there. |
| Another host in the cluster | The store is per-host; a VMFS LUN usually is not. Root on any member host reads it. |
| The storage underneath | VMFS is not encrypted. A mis-zoned FC LUN, iSCSI without mutual CHAP, an NFS export on a flat storage network, or an array admin all read it offline. |
| Pubkey `scp`/`sftp` with a key in `EXEMPT_KEYS` | No code by design — it is also a file-read channel. Unlisted keys are refused. |
| Datastore backups, and VM snapshots/reverts | Carry the seeds, and roll back spent-bypass state with them. |
| The backing VMDK, where ESXi is nested or virtualised | Root on the *hypervisor* reads the datastore offline, without authenticating to ESXi at all. |

A plaintext seed obtained any of those ways is a **permanent MFA bypass** — it mints
valid codes forever, and rotating the host password does not revoke it. So the seed
is sealed at rest with a key held **off the datastore**:

```
/vmfs/volumes/OSDATA-<uuid>/esxi-mfa/seed.key      0600, 32 random bytes
```

#### Why OSDATA, and not `/etc`

`/etc` was the obvious choice and it does not work. **Measured on 8.0U3
build-24677879: key created, `auto-backup.sh` run, reboot, key gone.** ESXi's
`/sbin/auto-backup.sh` backs up only those `/etc` files that carry a `.#<name>`
visorfs marker:

```sh
files_to_save=$(find /etc -follow -type f -name '.#*' | sed -e 's,.#\(.*\),\1,g' ...)
```

`/etc/profile.local` has a `.#profile.local`; `/etc/rc.local.d/` has `.#local.sh`. A
freshly created `/etc/esxi-mfa/` has **no markers at all**, because visorfs does not
create one for a brand-new path — so nothing under it ever reaches `state.tgz`. This
is the same reason `install.sh` regenerates `esximfa.conf` at every boot instead of
relying on `/etc` to keep it — from the key directory, not from the datastore, for
the reason in [The config is not on the datastore either](#the-config-is-not-on-the-datastore-either).

The failure mode is the bad one: the key vanishes on reboot, sealed seeds stop
decrypting, and verification fails **open** — silently, unless something checks.

OSDATA is the right home instead:

- **Persistent.** It backs `/scratch`, `/locker` and `/store`; its contents outlive
  reboots by design.
- **Not a datastore.** `vim-cmd hostsvc/datastore/listsummary` does not list it.
  hostd does not publish OSDATA, so the Host Client browser and `/folder?dsName=…`
  cannot reach it — which is the headline exposure path closed.
- **Local.** It sits on the boot device, not the shared VMFS LUN, so other cluster
  members do not see it.

Hosts with a small boot device (USB/SD, under ~32 GB) have no OSDATA volume. The
fallback is `/bootbank` — still persistent, still not a datastore — but ESXi
alternates bootbanks on upgrade, so an ESXi update can lose a key stored there.
Enrolment and `esximfa status` both say so when the fallback is in use, and
`ESXI_MFA_KEY_DIR` overrides the choice.

**What this buys, precisely:**

- Defeats every datastore-only reader in the table above — browser/`/folder`
  download, another cluster member, raw SAN/NFS, datastore backups, and offline
  VMDK inspection wherever the boot device differs from the datastore.
- **Moving a sealed seed between accounts.** The envelope is authenticated and
  bound to the account name, so one user's sealed seed cannot be copied onto another
  account to harvest their codes.
- It does **not**, on its own, stop a store-writer from forging an enrolment. That
  needed a second mechanism; see the next section.
- Does **not** defend against anyone with root file access to the live host — they
  take both files. That remains the accepted gap; a root shell can also just delete
  the PAM line.
- Does **not** help where OSDATA and the datastore are partitions of the *same*
  disk — the usual case on a nested or virtualised ESXi, where hypervisor-level
  access to the backing VMDK reaches both. On hardware with a separate boot device,
  the separation is real.

### Sealing protected the read path and left the write path open

Sealing the seeds was solved as a *confidentiality* problem: a datastore is
readable by things that are not a host shell, so a plaintext seed taken that way is
a permanent bypass. Every entry in the exposure table above is a **read**.

The same table is a list of **write** channels, and that was missed. hostd serves
datastore files as root in both directions — the Host Client datastore browser
uploads, `/folder?dsName=…` accepts a PUT — so the store was editable by anyone who
reached that channel, without a host shell, and the Web UI that grants it is
deliberately password-only. Three edits each defeated the second factor completely,
none of them needing the key:

| Edit | Why it worked |
| --- | --- |
| Add a user entry with a plaintext `secret` | Legacy plaintext seeds were honoured on read, for upgrade compatibility. The attacker picks the seed, so they can generate its codes. |
| Replace a sealed seed with a plaintext one | Same path, applied to an existing account — `root` included. |
| Append a bypass-code hash | Bypass hashes are PBKDF2, deliberately independent of the seed key so they keep working when it is lost. That also meant anyone could compute one. |

Subtler edits were available too: rolling `used` back on a spent bypass code, or
resetting `last_counter` to make an observed code replayable.

So the store is now **authenticated as a whole**, with an HMAC keyed by a subkey of
the seed key (`esxi-mfa/store/v1`, a separate domain from seed sealing), over the
canonical serialisation of everything except the tag itself. Content the key did not
produce is refused rather than believed, and the legacy plaintext read path is off
by default (`ALLOW_PLAINTEXT_SEEDS=0`) since a plaintext entry needs no key to
write.

**This one fails closed, which is a deliberate exception.** Everywhere else a
malfunction fails open, because lockout is the dominant risk. A store that fails
authentication is not a malfunction — it is content somebody produced without the
key — and failing open there would hand over exactly what the forgery was for. The
helper returns a distinct rc 4 for it, both layers deny, and it is logged at
`LOG_CRIT`. Three things make that safe to do:

- **No key means "cannot verify", not "invalid".** A lost key still fails open, as
  it always did. This matters because the key is on OSDATA: datastore write access
  cannot produce the unverifiable state, only the invalid one.
- **A missing tag is treated exactly like a wrong one.** Otherwise stripping the tag
  would be a one-step downgrade back to an unauthenticated store. Hosts upgrading
  from a version that predates this get their tag from `esximfa reseal`, which the
  installer runs.
- **The recovery routes do not go through the store.** Exempt accounts
  short-circuit above the enrolment probe, public-key `ssh host 'cmd'` never enters
  the auth stack, and the PAM line stays hot-editable. `ON_TAMPER=allow` reverses
  the trade for an operator who rates lockout the greater risk.

The residual cost is honest and worth stating: **someone who can write the store can
cause a denial of service** — corrupt it and SSH and console logins are refused until
an operator intervenes. That is the intended trade. They could previously have done
worse, quietly. Since the store moved to OSDATA (below), the Host Client no longer
reaches it, so this cost remains only on hosts with no OSDATA.

`esximfa reseal` refuses a store whose tag is present but wrong, unless `--force`.
Blessing such a store is the laundering step for the whole attack, so it should not
be a reflex; an absent tag is the upgrade case and reseals without argument.

### A malformed store must not fail open

Authentication only helps if every route through `read_store` reaches it. One did
not: content that did not parse at all. `{}`, `[]`, an empty or truncated file, or
`{"users": []}` raised `RuntimeError`, which is this helper's "malfunction" signal,
so `probe` and `verify` returned rc 3 and the PAM module returned `PAM_SUCCESS`
before it prompted. The tag check was never reached. A folder named `store.json` —
which the Host Client datastore browser can create — did the same through
`IsADirectoryError`. So a stolen password, an upload of two bytes, and an SSH login
with the same password was a complete bypass, for every account including
unenrolled ones, since `probe` never got as far as answering rc 2
([issue #10](https://github.com/eyesecurity/esxi-mfa-prototype/issues/10)).

Measured on 8.0U3 build-24677879 with 0.1.0: `PUT /folder/esxi-mfa/store.json?dsName=datastore1`
with `{}` returned HTTP 200, and a password SSH login with code `000000` reached a
shell; syslog showed `pam_esximfa: helper unusable, FAILING OPEN`.

A store file that is present but is not a store now raises `MalformedStoreError`, a
`TamperError`, and takes the rc 4 path. The rule behind it: **if an attacker can
write a file, every way it can fail to parse is attacker input.** Fail-open stays for
faults the attacker cannot cause — a missing key (on OSDATA), a genuine I/O error.
The check needs no key, so it applies with the key missing too. An *absent* store is
unchanged: nobody is enrolled, `probe` says rc 2, and the layers refuse the account
as unenrolled. `reseal` refuses a malformed store even with `--force`, since there is
nothing in it to bless, and `status` reports `MALFORMED` after printing the store
path, so the installer and uninstaller can still find the directory.

### The store moved off the datastore too

Authentication and the malformed check turn datastore write access from a bypass into
a denial of service. Moving the store removes the write channel instead: it now lives
on OSDATA beside the key and the config, which hostd does not publish. Measured on the
same host: a `PUT` to `/folder/esxi-mfa/store.json?dsName=OSDATA-<uuid>` returns HTTP
404 and the store is unchanged, and a `{}` uploaded to the old datastore path is
ignored — login still asks for a code.

`esximfa relocate` moves an old datastore store and deletes the copy, because a
writable file that looks like the store is its own hazard. `install.sh` runs it at
install and at every boot. It refuses a store that is malformed or carries an invalid
tag: moving it would carry content written without the key to the place that is safe
from that writer. An absent tag (a store from before authentication) is moved, and
`migrate` tags it. Until the move has run, `store_path()` still reads the old
datastore file, so a VIB upgrade does not turn every enrolled account into an
unenrolled one; the first write goes to OSDATA, after which the old file is ignored.
This fallback cannot become a bypass: the old file is checked like any other.
Measured: after the 0.1.1 VIB was installed and before `install.sh` ran, `probe root`
was rc 0; `install.sh` moved the store, and the host login matrix passed 5/5.

**Hosts with no OSDATA keep the store on the datastore.** The only other persistent
place is `/bootbank`, and it is the wrong one for this file: the store is written at
many logins (replay counter, throttle state, spent bypass codes), `/bootbank` is often
a USB or SD device, and an ESXi upgrade swaps bootbanks and can lose the file — which
would refuse every enrolled account. `install.sh` and `esximfa status` warn on these
hosts, and there datastore write access remains a denial of service.

Two things that were argued from the old placement, re-checked:

- *The key must be off the datastore so that datastore write access cannot reach the
  "unverifiable" state.* Still true, and now the store is off it too.
- *A datastore backup restores the store but not the key.* On an OSDATA host it now
  restores neither, so the off-host backup must take the key, the config and the
  store together (`esximfa storepath`).

### The config is not on the datastore either

`EXEMPT_USERS` is security policy, and the config file used to live beside the store
on the datastore — writable through the same channel. Adding an account to the
exempt list there was enough to exempt it from layer 1 at the next boot, and the
boot hook copies the file into `/etc` unconditionally, so a reboot (available from
the Host Client with the same stolen password) applied it.

Layer 2 happened to catch the interactive case, because layer 1's exempt branch
returns `PAM_SUCCESS` *without* publishing `ESXI_MFA_PASSED`, and layer 2 at the time
kept its own hardcoded list plus its own enrolment probe. That was luck, not design,
and it was only ever partial: layer 2 guards login shells, so `ssh host 'cmd'`, `scp`
and `sftp` under password auth traverse layer 1 and never reach it — an exempted
account still got arbitrary command execution and file transfer with no second
factor.

Which is why the fix had to be the config's location rather than layer 2's
independence. With the config off the datastore, an attacker cannot set
`EXEMPT_USERS` without already being root on the host, and layer 2 now reads the
same list as layer 1 — see [Exemptions](#exemptions). Relying on the two layers
disagreeing would have been relying on a barrier that never covered the paths that
mattered.

Two consequences, both now implemented:

- **The canonical config moved to the key directory** — persistent, local, and not
  published by hostd as a datastore. `install.sh` migrates an existing datastore
  copy once and then deletes it, because a leftover writable file that looks
  authoritative is its own hazard. Back the config up wherever the key is backed up;
  on a host with no OSDATA the `/bootbank` fallback can be lost by an ESXi upgrade,
  which reverts policy to the defaults — including dropping a break-glass account's
  exemption.
- **`EXEMPT_USERS` is validated before it reaches the PAM line.** It was
  interpolated unquoted, and PAM splits module arguments on whitespace, so the value
  was never confined to a list of names: `EXEMPT_USERS=vpxuser allow_unenrolled`
  appended a module option that switched off the refusal of unenrolled accounts —
  the property that makes an attacker-created account useless. Only
  `[A-Za-z0-9_.,-]` is accepted now, and only the first matching line, since two
  `EXEMPT_USERS=` lines produced a multi-line value that injected a second line into
  a file in the authentication path of every service on the host.

**And every numeric setting is clamped.** `TOTP_SKEW_STEPS` is the width of the
accepted counter window; unbounded, it was a config-only bypass. At 100000 a code
captured three days earlier still verified, and at 500000 a single random 6-digit
guess matches something about 63% of the time. `THROTTLE_MAX_FAILS` set high
disabled rate limiting outright. A malformed value was worse than either: the
`int()` raised out of `load_conf`, which exited 1, and rc 1 is a *rejection* — so a
typo in the config denied every enrolled account. Bad values are now reported and
the default kept.

**Construction.** ESXi's Python has no `cryptography` module, there is no pip on the
host, and the PAM module execs the helper with a scrubbed `PATH` — so shelling out
to `openssl` would add a failure mode inside the auth path. Staying stdlib-only
means composing from HMAC-SHA256: per-message subkeys derived from a 16-byte random
nonce, HMAC in counter mode for the keystream, then encrypt-then-MAC with the
independent MAC key, with the username as authenticated data. Deriving both subkeys
from the nonce means even a nonce repeat cannot yield keystream reuse.

**Failure policy.** A missing or wrong key is an internal error (rc 3), never a
rejection (rc 1), so it fails **open** like any other malfunction — the alternative
is locking every account out of a host that can no longer authenticate anyone.
`probe` reads only the user index, so it needs no key: enrolment checks, and
therefore the refusal of unenrolled accounts, keep working regardless. Bypass codes
are hashed independently of the key, so they also keep working when it is lost,
which is exactly when an operator needs one. `esximfa status` reports a missing key
loudly, and `install.sh --boot` logs it at every boot, because a silent fail-open is
the worst outcome available — and it is the failure that the original `/etc`
placement actually produced.

Legacy plaintext `secret` entries are still honoured on read, so upgrading a host
that already had enrolments locks nobody out; `esximfa migrate` seals them, and the
installer runs it.

## Exemptions

Configurable, defaulting to:

- `vpxuser` — vCenter's account, authenticates continuously; MFA is meaningless for it
- `dcui` — used internally by the console process; gating it breaks the DCUI
- a **break-glass account**, exempt by name, with a long random password held in a
  password manager. Set-up procedure and its costs:
  [runbook §1.5](mfa-runbook.md#15-break-glass-account--set-this-up-at-install-time).
  Both layers read `EXEMPT_USERS` from the same applied config — the copy under
  `/etc`, which `write_conf()` refreshes immediately before `patch_pam()` rebuilds
  the PAM line — with the same validation and the same fallback, so they cannot
  disagree about who is exempt.

Exemption is by *account name*, not source IP. IP-based exemption was considered and
rejected: it hands any attacker who reaches the host from an exempt address a
complete bypass.

The exempt list is read from the canonical config in the key directory, never from
the datastore, and is validated as an account list before it is written into the PAM
line — see [The config is not on the datastore either](#the-config-is-not-on-the-datastore-either).
Note also that an exempt account is exempt from layer 1 on *every* path layer 1
covers, including `ssh host 'cmd'` and `scp`, where no code can be asked — and the
sshd gate lets that account's key logins without a terminal through as well. Exempting an
account is granting a permanent, complete bypass; that is what a break-glass account
is for, and why it should be the only one.

Keys are exempted separately, by fingerprint in `EXEMPT_KEYS`, with or without a
terminal. Layer 1 never sees a key login, so the list is only read by the sshd gate.
See [Key logins without a terminal](#key-logins-without-a-terminal).

Exempting the **console** was also considered and rejected. PAM cannot distinguish a
physically-attended console from an iLO/iDRAC/IPMI virtual console — both present as
the same local tty with the same service name — so "exclude the physical console"
in practice means "exclude remote KVM too", which is a documented ransomware entry
point. Across an estate where BMC exposure cannot be ruled out, that is the
wrong trade. A break-glass account gives the same recovery path without weakening
the console for every user.

## Failure modes and break-glass

Lockout is the dominant risk: the console and DCUI traverse the same PAM stack, so a
misfiring gate locks out every path including physical access.

- The module is wired `requisite`, never `required` at the top, and returns
  `PAM_SUCCESS` on **internal** error (an I/O error reading the store, helper
  missing) — failing open on malfunction while failing closed on a wrong code. A
  store that is present but malformed is not a malfunction: it is refused (rc 4).
- **The escape hatch is the PAM config, which is hot-editable.** Deleting the
  `pam_esximfa` line from `system-auth-tally` disarms MFA instantly, with no reboot
  and no VIB change. Worth knowing: the VIB itself *cannot* be hot-removed
  (`Device or resource busy` while sshd holds the mapping), so config is the lever.
- Staged rollout: install `optional` first, confirm prompts appear and verify, then
  promote to `requisite`.
- A reboot without the boot hook fails **open** — MFA silently stops enforcing.
  Safer than lockout, but it means a reboot is a security event worth alerting on.

## Prerequisites

1. **NTP must be enabled.** TOTP is time-based; drift breaks it, and it breaks for
   every enrolled account at once. The installer checks and refuses to proceed on
   an unsynced clock.
2. **Host acceptance level `CommunitySupported`** to install the unsigned VIB.
3. **Secure boot off**, unless the VIB is signed.

## Sharing `system-auth-tally` with other tools

`system-auth-tally` is the *only* writable node every login traverses, so it is the
file anything else that hooks ESXi authentication will also reach for. Assume you
are not the only writer.

The installer here inserts and removes only its own marked lines and never rewrites
the file wholesale; it also refuses to write a version that has lost `pam_tally2`,
on the grounds that a mangled `system-auth-tally` is in the authentication path of
every service on the host. `/etc/rc.local.d/local.sh` and `/etc/profile.local` need
the same discipline, and get the same marker-delimited treatment. If you extend
this, keep that property — it is what makes an install reversible.

## Verified behaviour

Measured on the test host with the module wired `requisite`
(`mfa/tests/test_login_matrix.py`, 5/5):

| Path | Result |
| --- | --- |
| password SSH, correct code | one `Verification code:` prompt, session opens |
| password SSH, wrong code | 3 retries, then denied |
| pubkey interactive, correct code | layer 2 prompts, session opens |
| pubkey interactive, wrong code | session closed |
| pubkey `ssh host 'cmd'`, `ssh -T`, `scp`, `sftp` | refused, and logged, unless the key is in `EXEMPT_KEYS`; with it listed all four work |
| pubkey interactive and `ssh -t`, key in `EXEMPT_KEYS` | no prompt, session opens, logged as `tty ALLOW exempt`; an unlisted key is still prompted |

Additionally verified by hand:

- **Web UI / vSphere API logins work normally** with the correct password, and are
  refused with a wrong one — i.e. unchanged from a host without MFA.
- **A simulated backdoor account is refused on SSH** (`esxcli system account add` +
  `permission set -r Admin`, then `Permission denied`, logging
  `pam_esximfa: DENY unenrolled user=backdoor2 svc=sshd`) **but succeeds on the Web
  UI** (`<fullName>sim`). This is the direct cost of not denying the Web UI.
- **Bypass codes work at a real prompt** and are consumed (10/10 → 9/10).
- **A single-edit exemption works end to end.** With the stock `/etc/profile.local`
  stanza and no hand-editing, an account listed in `EXEMPT_USERS` logs in over SSH
  with no code prompt while `root` is still challenged on the same host; removing it
  from the list and re-applying denies it at layer 1 as unenrolled. Layer 2 logs
  `profile layer: exempt user=…`, which is what alerting on break-glass use relies
  on.
- **The VIB upgraded in place without a reboot** when only the helper scripts
  changed and the PAM line was deleted first: `0.1.0` removed, `0.1.1` installed,
  `Reboot Required: false`. A *changed* `.so` is the case that still needs the
  reboot dance below.
- **Store authentication holds against a writer without the key**
  (`mfa/tests/test_store_integrity.py`, 75/75, runs anywhere): a forged plaintext
  enrolment, a sealed seed swapped for a plaintext one, an injected bypass hash, an
  un-spent bypass code, a rewound replay counter and a malformed store (`{}`, `[]`,
  empty, truncated, not JSON, not UTF-8, a directory) are all refused with rc 4,
  while a lost key still fails open and `reseal`/`migrate` still carry an upgraded
  host across.
- **The malformed-store bypass (issue #10) is closed on a real host**: on 8.0U3 with
  the fix, `{}` or a directory in place of the store gives `probe` rc 4 and a
  password SSH login is denied with no code prompt
  (`pam_esximfa: DENY store not authenticated`). The store location is covered by
  `mfa/tests/test_store_location.py` (28/28) and measured as described in
  [The store moved off the datastore too](#the-store-moved-off-the-datastore-too).
  That `0.1.0` → `0.1.1` upgrade did **not** go in place: `vib update` failed with
  `Device or resource busy` on the tardisk even with the PAM line deleted, and
  needed the reboot sequence.
- **The pubkey flag regression test passes**: `ESXI_MFA_PASSED=[]` in a pubkey
  session, so layer 2 is never skipped on that path.
- **A pre-existing third-party hook in the same PAM file survived** install,
  reconfiguration and uninstall — the installer only ever touches its own lines.

## The Web UI is deliberately not second-factored

MFA on the Host Client is not achievable, and it is not merely a policy choice:

1. A vSphere API login is a single SOAP call with a username and password. There is
   no challenge/response step, so there is nowhere to render a prompt. (Putting the
   code in the password field was considered and rejected.)
2. **hostd cannot load the module at all.** Measured: with the module in
   `/opt/esximfa/lib`, a `requisite` line denied every API login *even on branches
   that return `PAM_SUCCESS` immediately* — `exempt=root`, which returns before any
   other work, still failed. Wiring the same line `optional` let logins through.
   That is the signature of a module PAM could not `dlopen`: faulty modules fail
   `requisite` and are ignored by `optional`. sshd loads it from `/opt` fine.
3. `/lib/security` would be the natural home, but a `CommunitySupported` VIB may
   not install there — `esxcli software vib install` rejects it with *"violates
   extensibility rule checks"*. Third-party VIBs are confined to `/opt`.

So the PAM line uses:

```
auth  [success=ok module_unknown=ignore default=bad]  /opt/esximfa/lib/pam_esximfa.so ...
```

`module_unknown=ignore` is load-bearing. It lets hostd's load failure be ignored
(Web UI unaffected) while `default=bad` keeps a genuine rejection fatal everywhere
the module *does* load — sshd and the console.

**What this costs:** the Web UI is password-only, and unenrolled accounts are not
refused there. An attacker who adds an account and grants it Admin can use the Host
Client with it. The Web UI grants no shell and cannot execute a payload, but it can
delete datastore files, power off VMs and change host settings — so this is a real
residual risk, not a cosmetic one.

**What would close it:** a signed VIB installing into `/lib/security` (so hostd can
load the module) would let unenrolled accounts be refused on the API too — still
without a second factor, since no prompt channel exists. Failing that, ESXi's own
forwarded syslog already reports every `vmware-authd` login with user and source
IP, so Web UI use is at least visible off-host — which is a good reason to have
remote syslog working before you rely on any of this.

## Things testing changed, or that surprised us

**hostd answers our prompt with the password.** The first cut decided "this service
cannot carry a second factor" by seeing the PAM conversation *fail*. On the API path
it does not fail: hostd installs a conversation function that returns the supplied
password for any `PAM_PROMPT_ECHO_OFF` request. Our "Verification code:" prompt came
back with the user's password, failed validation three times, and denied — which
looked correct but for entirely the wrong reason, and made `allow_no_conv` a no-op.
The module now decides by **service name** (`prompt_services=sshd,login,dcui`)
before prompting at all.

**Our syslog is invisible inside hostd.** The module's `syslog()` calls appear for
`sshd` but not for `vmware-authd` — hostd captures PAM logging itself (its own lines
are tagged `[module:pam_lsass]`). So API denials are not logged by us; hostd's own
`Rejected password for user … from …` is the trail. Using `pam_syslog()` would
likely fix this and is worth doing.

**A future counter blocks the current window.** With `TOTP_SKEW_STEPS=1`, if the
authenticator is slightly ahead the host may accept a code for counter N+1; replay
protection then correctly refuses N and N+1, so the next login must wait for N+2 —
up to about a minute. This is inherent to strict monotonic anti-replay, not a bug,
but it is the most likely source of "it says invalid code and I typed it right"
reports. Fix NTP and consider `TOTP_SKEW_STEPS=0`.

**The VIB can be updated in place, but only when nothing has the module mapped.**
`esxcli software vib install` of a bumped version succeeded (old removed, new
installed) *after* the PAM line was deleted. With the line live, sshd holds the
mapping and the tardisk is busy. Upgrade procedure is therefore: remove the PAM
line, update the VIB, re-run `install.sh --boot`.

**`atoi()` cost a build.** On a build host with gcc 13 it resolves to
`__isoc23_strtol@GLIBC_2.38`, absent from ESXi's glibc 2.28. `build-vib.sh` now
refuses to package a module requiring symbols newer than the target, which caught
it before it reached the host.

**No `tr` on ESXi.** Known going in, and still written into `install.sh` on the
first pass — it failed at runtime with `tr: not found`. Use `sed`.

**Updating the module needs a reboot with the PAM line absent.** Long-lived PAM
consumers pin the tardisk once they have loaded it, and `hostd` is not the only one
— restarting hostd was not enough. The reliable sequence is: remove the PAM line
*and* the boot hook, `auto-backup.sh`, reboot, install the new VIB, re-run
`install.sh`. Note also that `/tmp` is a ramdisk, so a staged `.vib` does not
survive the reboot.

**An isolated host still needs NTP, and getting it there is on you.** A management
network with no route to the internet cannot reach ESXi's default NTP servers, so
point the host at something reachable on-network and confirm the result *after a
reboot*, not just at install:

```sh
esxcli system ntp set --server=<reachable-ntp> --enabled=true
esxcli system ntp get    # Time Synchronized: true, after a few minutes
```

There is no firewall step on 8.0: the `ntpClient` ruleset is owned by the NTP
service and opens when NTP is enabled; `ruleset set` on it is refused.

Serving time from a nearby jump host is a legitimate answer for an air-gapped
segment. Ours went from about −3 s of skew to well under a second, which is the
difference between TOTP working and TOTP appearing to reject correct codes.

## Domain (AD) users are blocked if unenrolled

**Open issue. Not fixed. Do not deploy on an AD-joined host until it is.**

The installer inserts its rule as the **first** `auth` line of
`system-auth-tally`, which puts it above ESXi's own domain-user carve-out:

```
21: auth [user_unknown=done default=ignore] pam_succeed_if.so uid >= 0  quiet
22: auth sufficient  pam_succeed_if.so uid > 10000 quiet     <- the AD escape hatch
```

That line exists because domain principals land in a high uid range; ESXi's own
comment in the file explains why — *"When a domain user wants to login this will
lead to the tally file growing to tens of GB. Besides, Active Directory should have
its own account locking policy."* Because our rule sits above it, the carve-out
never applies, and an unenrolled domain user reaches
`run_helper("probe", …)` → `rc=2` → `require_enrollment=1` → `PAM_USER_UNKNOWN`.

The resulting behaviour is inconsistent, which makes it hard to diagnose:

| Path | Unenrolled domain user |
| --- | --- |
| SSH, password / keyboard-interactive | **denied** |
| Console / DCUI | **denied** |
| Web UI / vSphere API | **admitted** — the module never loads in hostd |

So AD admins lose SSH and the console but keep the Host Client. Where SSH is the
real administrative path, that is a lockout of every administrator.

Two aggravating factors:

- **The safety gate does not catch it.** `install.sh` proves that *`root`* can
  verify a code and then enforces for every account. It says nothing about AD.
- Enrolling domain users is not a workaround: the store is per-host, and `exempt=`
  is a literal name list.

**Status: untested.** This is read off the stack ordering and ESXi's own comments —
the test host was not domain-joined (`lwsm` absent, no `system domain` namespace),
so it has not been measured end to end. It could be partially exercised without AD by
giving a local test account a uid above 10000 in `/etc/passwd`.

### Intended fix

Mirror ESXi's own boundary rather than inventing one: add `exempt_uid_above=10000`
(default on), resolving `PAM_USER` through `getpwnam()` — which works for domain
principals via lsass/nss. MFA then covers local accounts, including
attacker-created ones (`esxcli system account add` assigns uids from 1000), while
domain principals are governed by AD, where a second factor belongs anyway (ADFS or
Entra upstream).

Residual risk to document rather than solve: anyone who can hand-edit `/etc/passwd`
could give an account a uid above the threshold and escape MFA — but that already
requires root.

Alongside it, `install.sh` should refuse or warn loudly when the host is
domain-joined, and the safety gate should cover more than `root`.

## Known gaps, stated plainly

- A key in `EXEMPT_KEYS` runs `ssh host 'cmd'`, `scp` and `sftp`, and opens a
  shell, with no code, by design. Unlisted keys are refused only while the sshd gate is in `sshd_config`:
  under secure boot, or after ESXi rebuilds the file and before the gate is
  re-added, a **planted key** has the old bypass back.
- Secrets live on the host: root can read seeds and forge codes. MFA defends against
  stolen credentials, not an already-rooted host.
- **On a host with no OSDATA, datastore write access is a denial of service.** The
  store stays on the datastore there. It is authenticated and malformed content is
  refused, so it can no longer be forged — but it can be corrupted, and that refuses
  SSH and console logins until an operator intervenes (`ON_TAMPER=allow` trades this back
  for a fail-open). Recovery does not go through the store: break-glass account,
  `ssh host 'cmd'` with a key in `EXEMPT_KEYS`, or deleting the PAM line.
- An attacker who can delete the **key** as well as write the store gets a
  fail-open, because "no key" has to remain "cannot verify" rather than "invalid".
  That needs access beyond the datastore — which is why the key is on OSDATA.
- `root` is a shared account, so its seed is shared by everyone who uses it.
- Under secure boot, Layer 2 does not run at all (`profile.local` is skipped) and the
  boot re-apply does not happen.
- `esxcli system ssh server config set` rewrites `sshd_config` and drops the gate
  until the next boot or `install.sh --boot`. Until then only the profile hook
  guards public-key shells, and a timed Ctrl+C skips it. `mfa-profile.sh`
  re-adds the gate (`install.sh --sshd`) in login shells after a code is
  accepted and after every `esxcli`, and warns, with a syslog entry, if it
  cannot. `--sshd` touches only the gate: `--boot` would also put an unapplied
  `EXEMPT_USERS` edit into force. It cannot check after every command: ESXi's
  ash has no `PROMPT_COMMAND`, no `DEBUG` trap, and does not expand `PS1`
  (measured on 8.0U3). Nothing is shown before the code, so it cannot tell an
  attacker that the window is open. A change made outside a shell (Host Client,
  vCenter) stays until the next login, `esxcli`, or boot.
- The Web UI / vSphere API is password-only, including for unenrolled accounts.
- **Unenrolled domain (AD) users are denied on SSH and the console** while still
  being admitted to the Web UI — see the section above. Open, untested, unfixed.
