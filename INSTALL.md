# Install ESXi TOTP MFA

This file uses controlled language: short sentences, one instruction per sentence, one
term per thing.

> **First, read [the warning at the top of the README](README.md).** This procedure
> puts a second factor in the login path of your hypervisor. A mistake can lock you
> out of SSH *and* the console at the same time.

The full installation takes 10 to 15 minutes. Most of this time is preparation. The
preparation is the part that keeps you safe.

The terms in this file have the meanings in the
[Terms table of README.md](README.md#terms).

**Contents**

- [Step 0: Before you start](#step-0-before-you-start)
- [Step 1: Build the VIB](#step-1-build-the-vib)
- [Step 2: Copy the VIB to the host](#step-2-copy-the-vib-to-the-host)
- [Step 3: Install the VIB](#step-3-install-the-vib)
- [Step 4: Run the installer](#step-4-run-the-installer)
- [Step 5: Save the bypass codes and the key](#step-5-save-the-bypass-codes-and-the-key)
- [Step 6: Do a check from a second session](#step-6-do-a-check-from-a-second-session)
- [Step 7: Create a break-glass account](#step-7-create-a-break-glass-account)
- [Step 8: Enrol all other accounts](#step-8-enrol-all-other-accounts)
- [Disarm MFA quickly](#disarm-mfa-quickly)
- [Uninstall](#uninstall)
- [If it does not work](#if-it-does-not-work)

---

## Step 0: Before you start

### Do not install this if one of these conditions is true

| Condition | Why |
| --- | --- |
| **The host is joined to Active Directory** | Stop. SSH and the console deny domain users who are not enrolled. We know about this blocker. We did not repair it. See [the design doc](docs/esxi-mfa-design.md#domain-ad-users-are-blocked-if-unenrolled). |
| **Secure boot is on** | Layer 2 does not run. The boot-time re-apply does not occur. An unsigned VIB does not load at all. |
| **You have no other way into the host** | Before you start, get a second way in. For example: a hypervisor snapshot (nested host), out-of-band console access, or physical access with an installation medium. |

### Requirements

On the **host**:

- **ESXi version.** We measured this on ESXi 8.0 Update 3, build-24677879. We do not
  know how other builds behave.
- **NTP must be enabled and synchronized.** TOTP uses the time. If the clock drifts,
  all enrolled accounts are locked out at the same time. The installer stops if NTP
  is off.

  ```sh
  esxcli system ntp set --server=<ntp-server> --enabled=true
  esxcli network firewall ruleset list -r ntpClient   # expect: Enabled: true
  esxcli system ntp get                 # expect: Enabled: true
  ```

  On ESXi 8.0, the NTP service owns the `ntpClient` ruleset. The service opens the
  ruleset when you enable NTP. If you run `ruleset set` on it, the command fails
  with *Can not enable/disable this ruleset, it is owned by system service*. This
  failure is expected.

  `Time Synchronized: true` appears after some minutes. Wait for it before you
  enrol. The installer makes you type a working code.
- **Set the acceptance level to `CommunitySupported`.** The VIB is unsigned, so the
  host needs this level.

  ```sh
  esxcli software acceptance set --level=CommunitySupported
  ```
- **Remote syslog (optional).** Both MFA layers send their reports to syslog only.
  If there is no remote target, the evidence stays only on the host that you want
  to protect.

  ```sh
  esxcli system syslog config set --loghost='tcp://<your-syslog-host>:514'
  esxcli system syslog reload
  ```
- **Public-key SSH for `root` must work.** This becomes your emergency channel.
  After you install MFA, the host cannot ask for a code during a key login that has
  no terminal. So the host refuses that login, unless the key is in `EXEMPT_KEYS`.
  You add this key to `EXEMPT_KEYS` in
  [Step 6](#step-6-do-a-check-from-a-second-session).

  ```sh
  ssh -i <key> root@<esxi-host> 'echo ok'      # must print ok
  ssh-keygen -lf <key>.pub                     # note its SHA256:... fingerprint
  ```

  Do this check *before* you enforce anything. Without this channel, only three
  ways back in remain: a bypass code, a break-glass account, or a restore.

On the **build machine** (a Linux computer, because ESXi has no compiler):

- `gcc` and the PAM headers: `apt-get install gcc libpam0g-dev`
- `python3`
- Nothing more. The VIB packager (`mfa/mkvib.py`) is included in the repo. It uses
  only the Python stdlib.

### Prepare a way back in

On physical hardware, we recommend these actions:

1. Create the break-glass account. [Step 7](#step-7-create-a-break-glass-account)
   gives the procedure.
2. Think about the public-key channel above.
3. Make a backup of the host configuration. This backup does not undo a PAM lockout
   by itself, but it is still useful:

   ```sh
   vim-cmd hostsvc/firmware/backup_config
   ```

---

## Step 1: Build the VIB

**The module must come in a VIB.** This is not a packaging preference. The setting
`execInstalledOnly=1` is on by default. It blocks `dlopen` of each shared object that
a VIB did not install. We proved this with a control test. The host refused a
*byte-identical copy* of `pam_warn.so`, and it loaded the original file. An unsigned
`CommunitySupported` VIB is sufficient. You need a signature only under secure boot.

The packaging tool is included: `mfa/mkvib.py`. It is pure-stdlib Python. It needs
no `vibauthor` and no VMware tools. So the build is one command:

```sh
cd mfa
./build-vib.sh
```

This command does these steps:

1. It compiles `pam_esximfa.so`.
2. It compares the glibc symbol versions of the module with the target.
3. It creates the payload tree.
4. It packages a `.vib` and an offline bundle into `mfa/dist/`.

```
dist/ESXiMFA_bootbank_esximfa_0.1.0-0.0.1.vib     the VIB
dist/esximfa-offline-bundle-0.1.0-0.0.1.zip           the same thing as a bundle
```

To put your name in the filename and in the descriptor, set `VENDOR=`. To change the
version, set `VERSION=`:

```sh
VENDOR=Example VERSION=0.2.0 ./build-vib.sh
```

### Check the package

The payload has exactly seven files. `mkvib.py` sets the file modes the same way
every time, so builds are reproducible. A file with an execute bit gets `0755`. All
other files get `0644`.

```
opt/esximfa/lib/pam_esximfa.so    0755    (compiled from mfa/esxi/pam_esximfa.c)
opt/esximfa/bin/esximfa           0755
opt/esximfa/bin/install.sh        0755
opt/esximfa/bin/mfa-profile.sh    0755
opt/esximfa/bin/mfa-gate.sh       0755
opt/esximfa/bin/uninstall.sh      0755
opt/esximfa/bin/qrcode_mini.py    0644
```

Check the package before you take it to a host. This command reads the archive
again, calculates all three payload checksums again, and lists the real contents:

```sh
python3 mkvib.py dissect dist/ESXiMFA_bootbank_esximfa_0.1.0-0.0.1.vib
```

`python3 mkvib.py selftest` builds a test VIB, reads it back, and makes sure that
the build is byte-reproducible. Run both commands one time. At a minimum, they show
that your Python works. This step is the one that is furthest from the host, where
you can test the other steps.

### Two facts about the package

- **The package is unsigned.** So the host needs the acceptance level
  `CommunitySupported` (see [Step 0](#step-0-before-you-start)). Alternatively, add
  `--no-sig-check` to the install command. Only Broadcom can sign at
  `PartnerSupported` or higher. You cannot do this yourself. For this reason too,
  **do not install this on a host with secure boot**.
- **Change the version for each new build.** If you install changed content under a
  version that is already installed, the install fails. The only message is
  `[ValueError] ... have unequal values of the 'payloads' attribute`. It looks like a
  damaged package. It only means "same version, different content".

### Why the module is in `/opt`, and what this costs

Read this before you install. It explains the unusual PAM line and the Web UI gap.

1. The normal directory for a PAM module is `/lib/security`.
2. A `CommunitySupported` VIB **cannot install there**. `esxcli software vib install`
   refuses it with *"violates extensibility rule checks"*. Third-party VIBs can use
   only `/opt`.
3. **hostd cannot `dlopen` a PAM module from `/opt`.** We measured this. With a
   `requisite` line, hostd denied every vSphere API login. This occurred even on
   code branches that return `PAM_SUCCESS` immediately. With `optional`, the logins
   passed. This pattern shows a module that PAM cannot load.
4. `sshd` loads the same file from `/opt` with no problem.

So the only directory that you can use is the one that hostd does not load from. Only
a signature can change this. That is the reason for the control flag
`[success=ok module_unknown=ignore default=bad]`. It ignores the load failure in
hostd. Where the module loads, a real rejection stays fatal. The result is that
**the Web UI has no second factor**.

### Build on a different machine

`build-vib.sh` needs `gcc` and the PAM headers. It refuses to package a module that
needs glibc symbols newer than 2.28, the version on ESXi. We had this failure: on a
modern build machine, `atoi()` resolves to `__isoc23_strtol@GLIBC_2.38`. Then the
module does not load on the host, and the error message is misleading. If your build
machine is much newer than the target, this check protects you. Do not disable it
with `MAX_GLIBC=` unless you know the reason.

To use a different packager, such as `vibauthor` or the ESXi Packaging Kit, set
`MKVIB=/path/to/other-builder.py ./build-vib.sh`. The build calls the tool as
`<tool> build --spec <spec.json> --root <tree> --out <dir>`.

---

## Step 2: Copy the VIB to the host

```sh
scp mfa/dist/*_esximfa_*.vib root@<esxi-host>:/tmp/
```

On ESXi, `/tmp` is a ramdisk. If the host reboots before you install, copy the file
again.

---

## Step 3: Install the VIB

```sh
ssh root@<esxi-host>
esxcli software vib install -v /tmp/<file>.vib
```

The expected output is as follows. The version numbers are the ones from your build.

```text
Installation Result
   Message: Operation finished successfully.
   VIBs Installed: ESXiMFA_bootbank_esximfa_0.1.0-0.0.1
   VIBs Removed:
   VIBs Skipped:
   Reboot Required: false
   DPU Results:
```

`-v` needs an **absolute** path. If you did not set the acceptance level in
[Step 0](#step-0-before-you-start), the install fails here. To continue, add
`--no-sig-check`, or go back and set the level.

You can also use the offline bundle. For example, you can serve it or send it through
a baseline:

```sh
esxcli software vib install -d /tmp/esximfa-offline-bundle-0.1.0-0.0.1.zip
```

Expect `Message: Operation finished successfully` and
`VIBs Installed: <vendor>_bootbank_esximfa_...`. MFA is not enforced yet. You
installed files. You did not connect anything to the login path.

---

## Step 4: Run the installer

```sh
/opt/esximfa/bin/install.sh
```

The installer does these steps, in this sequence:

1. **It stops if NTP is off.** `--allow-unsynced` overrides this. Use it only if you
   accept clock drift.
2. **It shows a warning if secure boot is on.** Layer 2 and the boot hook do not work
   under secure boot.
3. **It moves the enrolment store to OSDATA**, next to the key, and deletes the copy on
   the datastore. This applies only to a store from an earlier version. If the host has
   no OSDATA, the store stays on the datastore, and the installer shows a warning. See
   [The store](#the-store).
4. **It enrols `root`.** It shows a QR code that you can scan, the base32 secret for
   manual entry, and **10 single-use bypass codes**.
5. **It asks you to type a working code.** This is the important step. The installer
   does **not** write an enforcing PAM line until a code verifies. If the check
   fails, it installs the line as `optional`. Then logins continue to work. *The
   installer cannot lock you out.*
6. It connects the layers:
   - layer 1 into `/etc/pam.d/system-auth-tally`,
   - layer 2 into `/etc/ssh/sshd_config` (as a `ForceCommand`, with
     `DisableForwarding yes`, see below) and into
     `/etc/profile.local`,
   - a re-apply hook into `/etc/rc.local.d/local.sh`.
7. It runs `/sbin/auto-backup.sh`. `/etc` is a ramdisk, so without this backup none of
   these edits stay after a reboot.

Before you answer the prompt, scan the QR code with Google Authenticator or Microsoft
Authenticator. If a code does not verify, the installer tells you what to do. Repair
the authenticator. Then run the installer again with `--mode=requisite`.

Useful flags:

| Flag | Effect |
| --- | --- |
| `--mode=optional` | Monitor-only mode. The prompts appear. Nothing is enforced. **We recommend this as the first step on a host that is important to you.** |
| `--mode=requisite` | Enforce MFA. This is the default. |
| `--allow-unsynced` | Continue with NTP off. You accept the risk of clock drift. |
| `--enforce` | Skip the interactive check. This is for unattended installs, and it is dangerous. It is the one way that you can lock yourself out. |
| `--boot` | Re-apply the configuration only. The boot hook calls this at each boot. Run it manually after each edit of the config, for example to add an account to `EXEMPT_USERS` or a key to `EXEMPT_KEYS`. Also run it after an upgrade. |

We recommend a staged rollout. It is worth the extra step:

1. Install with `--mode=optional`.
2. On each login path that you use, make sure that the prompt appears and that the
   codes verify.
3. Change to enforcement with `--mode=requisite`.

---

## Step 5: Save the bypass codes and the key

**Do this before you close the session.** There are two different items. It is easy
to lose each of them.

### The bypass codes

You get ten single-use codes. The host shows them only one time, at enrolment. They
work at each `Verification code:` prompt. This includes the console. This also
includes the time when the host throttles TOTP. Keep the codes off the host: in a
password manager or in a sealed envelope.

### The key

The key seals the seeds at rest. On purpose, the key is **not** on the datastore:

```sh
/opt/esximfa/bin/esximfa keypath
# /vmfs/volumes/OSDATA-<uuid>/esxi-mfa/seed.key      0600, 32 bytes
```

This location prevents a theft of the seeds through these channels:

- a datastore download in the Host Client,
- a different host on the same LUN,
- a SAN or NFS reader,
- a datastore backup.

A stolen seed makes valid codes forever. But this location has a cost that you must
plan for: **a datastore backup does not restore the key.** On a host with OSDATA, it
does not restore the store or the config either. They are all in the same directory.

```sh
# copy it off-host, beside the bypass codes
ssh -i <key> root@<esxi-host> 'cat $(/opt/esximfa/bin/esximfa keypath)'

# the config sits in the same directory and is security policy — take it too
ssh -i <key> root@<esxi-host> 'cat $(/opt/esximfa/bin/esximfa confpath)'

# the store holds the sealed seeds and bypass-code state — take it too
ssh -i <key> root@<esxi-host> 'cat $(/opt/esximfa/bin/esximfa storepath)'
```

The key has two functions. It seals the seeds. It also authenticates the full store.
So the host refuses an edit from a writer that does not hold the key. This is
necessary where the store is on a datastore, because hostd serves the Host Client
datastore browser and `/folder?dsName=…` as root, for reads and for writes.

Do **not** move the key to `/etc`. We tried this, and it fails with no message:

1. `auto-backup.sh` keeps only those files in `/etc` that have a `.#<name>` visorfs
   marker.
2. A new directory never gets this marker.
3. So the key is gone after the next reboot.
4. Then the sealed seeds do not decrypt, and MFA **fails open**.

A host with no OSDATA (USB or SD boot) uses `/bootbank` instead. `esximfa status`
shows a warning for this, because an ESXi upgrade can lose the key there.

### The store

The store holds the sealed seeds, the bypass-code hashes and the replay state:

```sh
/opt/esximfa/bin/esximfa storepath
# /vmfs/volumes/OSDATA-<uuid>/esxi-mfa/store.json    0600
```

The store is on OSDATA, next to the key. hostd does not publish OSDATA, so the Host
Client datastore browser and `/folder?dsName=…` cannot read it or write it. We
measured this: a `PUT` to `/folder/esxi-mfa/store.json?dsName=OSDATA-…` returns HTTP
404.

On a host with no OSDATA, the store stays on the first datastore. It does not go to
`/bootbank`: the host writes the store at many logins, `/bootbank` is often a USB or
SD device, and an ESXi upgrade can lose a file there. The installer and `esximfa
status` show a warning on these hosts. A person with the root password can then
replace the store through the Host Client. This cannot bypass MFA: the host refuses a
forged or malformed store. But it refuses logins until you restore the store. Keep a
break-glass route that does not go through the store (Step 7).

The host refuses a store file that is present but is not a store: an empty file, a
file that is not JSON, `{}`, or a directory. The PAM module denies the login and does
not ask for a code (`rc 4`). Earlier versions failed open here
([issue #10](https://github.com/eyesecurity/esxi-mfa-prototype/issues/10)).

**Upgrade from a version with the store on the datastore.** `install.sh` runs
`esximfa relocate` at installation and at each boot. It moves the store to OSDATA and
deletes the datastore copy. It does not move a store that is malformed or that has an
incorrect tag; then the installer stops, and `esximfa status` tells you why. Until the
move, the host reads the old store, so enrolled accounts can still log in after the VIB
upgrade.

---

## Step 6: Do a check from a second session

**Keep your current session open.** In a new terminal:

```sh
ssh root@<esxi-host>
# expect:  Verification code:      then  Password:
```

Then look at the state:

```sh
/opt/esximfa/bin/esximfa status
```

Example output from a lab host:

```text
[root@esxi-lab-01:~] /opt/esximfa/bin/esximfa status
store: /vmfs/volumes/OSDATA-6a6c4de9-2af89c42-e589-000c2953363a/esxi-mfa/store.json
conf:  /vmfs/volumes/OSDATA-6a6c4de9-2af89c42-e589-000c2953363a/esxi-mfa/esximfa.conf
key:   /vmfs/volumes/OSDATA-6a6c4de9-2af89c42-e589-000c2953363a/esxi-mfa/seed.key (ok)
tag:   authenticated by the seed key
USER             ENROLLED     BYPASS     SEED       LAST COUNTER
root             2026-10-27   6/10       sealed     59770168
```

Expect these lines:

- a `store:` line, with a path on OSDATA. On a host with no OSDATA, a datastore path
  and a warning,
- a `conf:` line,
- `key: … (ok)`,
- `tag: authenticated by the seed key`,
- `sealed` in the SEED column for each enrolled user.

If SEED shows `plaintext`, or the tag shows `MISSING`, run
`/opt/esximfa/bin/esximfa migrate`.

If the tag shows **INVALID** or **MALFORMED**, a writer that does not hold the key
changed the store. This is an incident, not a fault. The host refuses logins on
purpose. This must not occur on a new installation.

Do a check of each path that you use, not only of your current path:

```sh
# public-key interactive, key not yet in EXEMPT_KEYS — expect layer 2 to prompt
ssh -i <key> root@<esxi-host>

# Ctrl+C at that prompt — expect "MFA interrupted — closing session."

# public-key one-shot, key not yet in EXEMPT_KEYS — expect it refused:
#   MFA: a key login without a terminal needs a key listed in EXEMPT_KEYS.
ssh -i <key> root@<esxi-host> 'echo ok'

# the Web UI — expect unchanged, password-only
# https://<esxi-host>/
```

If you can get to the console or the DCUI, do a check there too. It uses the same PAM
stack, so it also asks for a code. This behaviour is the reason that a lockout is
serious.

### Allow your emergency key

A key login without a terminal (`ssh host 'cmd'`, `scp`, `sftp`) has no place to ask
for a code. So the host refuses it, unless the key's fingerprint is in
`EXEMPT_KEYS`. Add the key that you checked in [Step 0](#step-0-before-you-start).
The disarm procedure in the runbook uses exactly this channel. The installer summary
showed each authorized key with its fingerprint.

`EXEMPT_KEYS` does not allow SSH tunnels. `ssh -N -L`, `-D` and `-R` open no
session, so the gate never runs for them. Thus the gate's lines in `sshd_config`
include `DisableForwarding yes`, which refuses all forwarding for every key. This
also refuses agent forwarding (`ssh -A`) and X11 forwarding. ESXi refuses TCP
forwarding by default (`allowtcpforwarding no`). If you set it to `yes` with
`esxcli`, `DisableForwarding` still refuses it. If automation needs a tunnel to the
host, use a different route.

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
ssh -i <key> root@<esxi-host>                # a shell, with no code prompt
```

A listed key is not asked for a code with a terminal either: a shell and `ssh -t`
open without a prompt. It could already run any command, so this gives it nothing
more. Other keys are still asked.

To list more than one key, put a comma between them. A person who holds a listed key
gets root with no code. So list only automation keys and your break-glass key.

The host logs each key login without a terminal, allowed or refused, and each
login with a terminal that a listed key let through:

```
esximfa: sshd gate: no-tty ALLOW exempt key=SHA256:nThbg6kX... user=root from=10.0.0.5 cmd=echo ok
esximfa: sshd gate: tty ALLOW exempt key=SHA256:nThbg6kX... user=root from=10.0.0.5 cmd=(shell)
esximfa: sshd gate: no-tty DENY user=root from=10.0.0.9 key=SHA256:q2Lr0bWm... cmd=cat /etc/shadow
```

The fingerprint comes from sshd, not from `authorized_keys`. The installer writes
`exposeauthinfo yes` next to the gate for this purpose. A marker in `authorized_keys`
is not safe, because an attacker can plant the marker together with the key.

---

## Step 7: Create a break-glass account

With this account, a lockout lasts two minutes, not forever. Create it now. Do not
wait for your first incident.

This account is also the correct answer to the question *"Can we exempt the
console?"* The answer is no. PAM cannot tell a console with a person in front of it
from a virtual console through iLO, iDRAC or IPMI. Both use the same local tty and
the same service name. So if you exempt "the console", you also exempt remote KVM.
Remote KVM is a documented entry point for ransomware.

### Create the account

```sh
esxcli system account add -i breakglass -p '<long-random>' -c '<long-random>' \
    -d 'break-glass, MFA-exempt, see password manager'
esxcli system permission set -i breakglass -r Admin
```

- Make it a **local** account. Never use an AD account.
- Do **not** enrol it. Layer 1 checks the exemption before it checks the enrolment.
  So the host allows an exempt account that is not enrolled.
- Keep the password off the host.

### Exempt the account

Add the account to `EXEMPT_USERS` in the canonical config. This file is beside the
key, **not** on the datastore. Then apply the change. Both layers read this one list,
so this is the only edit:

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

Use account names only (`[A-Za-z0-9_.,-]`). If the value has a different character,
the host refuses the full value, and the list goes back to `vpxuser,dcui`. The reason
is that PAM splits this value into module arguments.

Keep `vpxuser` and `dcui` in the list. If MFA gates them, vCenter management and the
DCUI stop working.

A config change does not need `auto-backup.sh`. The canonical file is on persistent
storage. At each boot, the boot hook makes `/etc` again from this file.

### Test the account before you need it

```sh
/opt/esximfa/bin/esximfa config-check  # expect: "in force: both layers use exempt=..."
ssh breakglass@<esxi-host>             # expect NO code prompt, straight to a shell
```

`config-check` compares your configuration with the configuration that layer 1
*really* enforces. So it finds the most probable mistake: an edit that you did not
apply. That mistake leaves **both** layers on the old list.

We measured this on ESXi 8.0U3 build-24677879, with the standard `/etc/profile.local`
stanza and no manual edits:

- An account in `EXEMPT_USERS` gets a shell with no prompt.
- `root` on the same host still gets a prompt.
- When you remove the account from the list and apply again, layer 1 denies it as not
  enrolled.

### What the account costs

- **It is a permanent MFA bypass on all paths.** The person who has the password has
  the host.
- **An attacker can find the name.** `exempt=` is in a PAM file that all users can
  read. Only the password protects the account. Make it long and random. Never use
  it again elsewhere. Change it after each use.
- **`pam_tally2` still applies** (`deny=5 unlock_time=900 even_deny_root`). After five
  wrong passwords, the break-glass account is locked for 15 minutes. Know this before
  the emergency, not during it.
- **Send an alert on each use.** Layer 1 logs
  `pam_esximfa: exempt user=breakglass svc=… rhost=…`. A break-glass login outside an
  incident is an incident itself.

---

## Step 8: Enrol all other accounts

```sh
/opt/esximfa/bin/esximfa enroll <user>  # QR + 10 bypass codes, shown once
/opt/esximfa/bin/esximfa test <user>    # prove a code verifies; changes nothing
/opt/esximfa/bin/esximfa status         # who is enrolled, codes left, seed key state
```

**Enrol each account that logs in before you depend on enforcement.** SSH and the
console *deny* an account that is not enrolled. This is on purpose: it makes a
backdoor account from an attacker useless. But it also applies to a colleague that
you forgot.

The configuration is beside the key. `esximfa confpath` shows the path. The path is
normally `/vmfs/volumes/OSDATA-<uuid>/esxi-mfa/esximfa.conf`. **Edit that file.** Do
not edit `/etc/esxi-mfa/`. That directory is a ramdisk, and the host makes it again
from the canonical file at each boot. The file is not on the datastore, on purpose.
`EXEMPT_USERS` is policy, and hostd can write to a datastore without a host shell.

```sh
vi $(/opt/esximfa/bin/esximfa confpath)
/opt/esximfa/bin/esximfa config-check  # do not skip this
/opt/esximfa/bin/install.sh --boot     # apply
```

**Run `config-check` before each apply.** Here is why:

- The host ignores unknown keys and gives no message.
- The installer reads `EXEMPT_USERS`, not the helper.
- So `EXEMPT_USER=` (one letter missing) gives no value. The installer uses its
  default. The break-glass account loses its exemption, and nothing tells you.

`config-check` also does these checks:

- It compares your config with the config that layer 1 really enforces. So it finds
  an edit that you did not apply.
- It finds names that are not local accounts.
- It reports duplicate keys, and tells you which copy is used.
- It lists values that the host will clamp.

| Setting | Default | Notes |
| --- | --- | --- |
| `TOTP_SKEW_STEPS` | `1` | The number of steps of tolerance before and after the current time (30 s each). Each extra step makes the replay window larger. When NTP is stable, think about `0`. |
| `TOTP_DIGITS` | `6` | |
| `TOTP_PERIOD` | `30` | |
| `BYPASS_CODE_COUNT` | `10` | |
| `THROTTLE_MAX_FAILS` | `10` | The number of wrong codes before the host throttles TOTP. Bypass codes continue to work during throttling, on purpose. |
| `THROTTLE_WINDOW` | `900` | Seconds. |
| `EXEMPT_KEYS` | *(none)* | SSH keys that log in with no code: commands with no terminal (`ssh host 'cmd'`, `scp`, `sftp`), and shells and `ssh -t`. See [Step 6](#allow-your-emergency-key). Use `SHA256:` fingerprints, as `ssh-keygen -lf` shows them, with commas between them. Any other character makes the full list void. A listed key is a full bypass for the person who holds it. |
| `EXEMPT_USERS` | `vpxuser,dcui` | Accounts that **both** layers exempt. See [Step 7](#step-7-create-a-break-glass-account). Use account names only. If the value has other characters, the host refuses it and uses the default. An exemption is a full, permanent bypass for that account, on all paths that the two layers cover. |
| `ON_TAMPER` | `deny` | What the host does when the key does not authenticate the store. `deny` refuses logins. `allow` changes this to fail open. Use `allow` on hosts where a lockout is the larger risk. |
| `ALLOW_PLAINTEXT_SEEDS` | `0` | Accept plaintext seeds from before sealing. This is off, because a writer does not need the key to write a plaintext entry. To upgrade, use `esximfa migrate`. |

---

## Disarm MFA quickly

**To disarm, change the config files, not the package.** You can edit these files
while the host runs. The change applies at the next login. It needs no reboot and no
service restart. sshd starts once for each connection, through inetd, so it reads the
changed `sshd_config` immediately. You cannot remove the VIB while the host runs,
because sshd keeps the module mapped.

```sh
# from anywhere with a root key listed in EXEMPT_KEYS — the one-shot form does NOT prompt
ssh -i <key> root@<esxi-host> "sed -i '/pam_esximfa/d' /etc/pam.d/system-auth-tally; \
                               sed -i '/esxi-mfa begin/,/esxi-mfa end/d' /etc/ssh/sshd_config; \
                               sed -i '/esxi-mfa begin/,/esxi-mfa end/d' /etc/profile.local"
```

This command disarms both layers:

- The first `sed` removes the PAM line. This disarms layer 1.
- The second and third `sed` remove the MFA stanza from `sshd_config` and from
  `/etc/profile.local`. This disarms layer 2.

If you remove only the PAM line, public-key logins with a terminal still ask for a
code.

Two warnings:

- **Use the `ssh host 'cmd'` form, without `-t`.** An interactive
  `ssh root@<esxi-host>`, or any session with a terminal, starts layer 2. Layer 2
  asks you for a code.
- **This disarm stays only until the next boot.** The boot hook adds the PAM line
  and the two layer 2 stanzas again.
  For a permanent disarm, run the uninstaller:

```sh
ssh -i <key> root@<esxi-host> '/opt/esximfa/bin/uninstall.sh'
```

If you are fully locked out, use the sequence in
[the runbook](docs/mfa-runbook.md#4-if-you-are-locked-out). In summary:

1. Use the break-glass account or a bypass code.
2. Disarm over public-key SSH.
3. Use the Web UI, which is still available, to make sure that the host is alive.
4. Restore.

---

## Uninstall

```sh
/opt/esximfa/bin/uninstall.sh            # remove enforcement, keep enrolments
/opt/esximfa/bin/uninstall.sh --purge    # also delete the seed store, the key and the config
```

To remove the **VIB**, you must reboot without the module, and the sequence is
important. After a PAM process with a long life loads the module, that process locks
the tardisk. A restart of hostd is not sufficient. The full sequence is in
[the runbook](docs/mfa-runbook.md#3c-remove-the-vib--needs-a-reboot-and-the-order-matters).

---

## If it does not work

The [failure-mode table in the runbook](docs/mfa-runbook.md#5-failure-modes-worth-recognising)
has the full list. These are the three most probable problems:

| Symptom | Cause |
| --- | --- |
| *"Invalid code"*, and you typed the code correctly | Clock drift, or replay protection. If the authenticator clock is ahead, the host may already have accepted a future counter. In that case, the host correctly blocks the current window for up to ~60 s. Wait for the next code. Repair NTP. Think about `TOTP_SKEW_STEPS=0`. |
| MFA stopped enforcing after a reboot, with no message | One of two causes. The boot hook did not run (expected under secure boot). Or the key is gone, so the sealed seeds do not decrypt, and the check fails open. `esximfa status` tells you which cause applies. |
| `vib install` fails with `Device or resource busy` | The module is still mapped. First, remove the PAM line. A reboot may be necessary. |

[GOTCHAS.md](GOTCHAS.md) collects each ESXi behaviour that surprised us: PAM, VIBs,
persistence, and the busybox utilities that are missing.
