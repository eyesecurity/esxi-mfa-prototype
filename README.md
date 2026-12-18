# ESXi TOTP MFA

This project adds a second factor to ESXi host logins. It covers SSH, the physical
console and the DCUI. The host asks for the code inside the same session. Google
Authenticator and Microsoft Authenticator can make the code. ESXi has no MFA of its own
for host logins.

This file uses controlled language: short sentences, one idea per sentence, one term
per thing.

> ## ⚠️ WARNING: This is research. Use it at your own risk.
>
> This code is published as is. It is not a product. Eye Security does not support it.
> There is no warranty of any kind. See [LICENSE](LICENSE).
>
> Know these four things before you install it:
>
> - **It is proven in a lab only.** All results come from one host: ESXi 8.0 Update 3,
>   build-24677879, secure boot off. We did not run it at scale, on other versions, or
>   through an ESXi upgrade.
> - **It sits in the login path of your hypervisor.** A mistake here does not break a
>   feature. It locks you out of the host. The console and the DCUI use the same PAM
>   stack as SSH. So a walk to the machine does not get you back in. Read
>   [INSTALL.md](INSTALL.md) from start to end. Create the break-glass account *before*
>   you enforce anything.
> - **One known blocker is not fixed.** Do not install this on a host that is joined to
>   Active Directory. Domain users who are not enrolled lose SSH and the console, but
>   keep the Web UI. See [Known gaps](#known-gaps).
> - **It needs an unsigned VIB.** So the host acceptance level must be
>   `CommunitySupported`, and secure boot must be off. That is a security trade in itself.
>
> **Why we publish it anyway:** Ransomware crews target ESXi. Host logins are the step
> they depend on. There is no second factor for those logins. We think the approach
> has merit. The findings under it cost real debug time. They are worth more in the
> open than in a private repo. Take the ideas, take the code, break it, improve it.

## Terms

| Term | Meaning in this document |
| --- | --- |
| MFA | Multi-factor authentication. The login needs a password or a key, plus a code. |
| TOTP | Time-based one-time password. The 6-digit code from an authenticator app. |
| Code | A TOTP code or a bypass code. |
| Bypass code | One of 10 single-use codes that you get at enrolment. It works when the app or the key is not available. |
| Seed | The secret that makes TOTP codes for one account. |
| Store | The file that holds all enrolments: sealed seeds and bypass codes. It is on OSDATA, next to the key. If the host has no OSDATA, it is on a datastore. |
| Key | The secret that seals the seeds and authenticates the store. It is not on a datastore. |
| Layer 1 | The PAM module `pam_esximfa.so`. It asks for a code during password logins. |
| Layer 2 | The shell scripts `mfa-gate.sh` and `mfa-profile.sh`. They ask for a code when a session has no layer 1 mark. |
| sshd gate | The script `mfa-gate.sh`. sshd runs it as `ForceCommand`, before the shell starts. |
| PAM | Pluggable Authentication Modules. The login framework that ESXi uses for SSH and the console. |
| DCUI | Direct Console User Interface. The menu on the physical console. |
| VIB | vSphere Installation Bundle. The package format for ESXi software. |
| Break-glass account | A spare local account that MFA exempts. Use it to get back in when MFA fails. |
| Fail open | If MFA cannot check a code, the login is allowed. |
| Fail closed | If MFA cannot check a code, the login is denied. |

## Why it exists

The ransomware pattern on ESXi is always the same:

1. Reset the root password.
2. Log in as root.
3. Drop a payload.
4. Encrypt `/vmfs/volumes`.

Step 2 needs a stolen or planted credential. That is the step a second factor removes.

## How it works

ESXi has exactly one writable hook point that every login passes through. This is
layer 1. Public-key logins do not pass through it. So a second layer runs before
their shell starts. This is layer 2. Both layers are needed.

### Which layer asks for the code

```mermaid
flowchart TD
    A[Login attempt: SSH, console or DCUI] --> B{How does the user authenticate?}
    B -->|password or keyboard-interactive| L1[Layer 1: pam_esximfa.so asks for a code]
    B -->|public key| NOPAM[PAM auth stack does not run]
    L1 -->|correct code| MARK[Session is marked as verified]
    L1 -->|wrong code 3 times| DENY[Login denied]
    MARK --> SHELL1[Shell opens with no second prompt]
    NOPAM --> KEYX{Key in EXEMPT_KEYS?}
    KEYX -->|yes| RUNX[Shell or command runs with no code, logged]
    KEYX -->|no| C{Session has a terminal?}
    C -->|yes: a shell, or ssh -t host cmd| L2[Layer 2: sshd gate asks for a code]
    C -->|no: ssh host cmd, scp, sftp| KEYS{Account in EXEMPT_USERS?}
    KEYS -->|yes| RUN[Command runs, logged]
    KEYS -->|no| REFUSE[Refused, logged]
    L2 -->|correct code| SHELL2[Shell opens]
    L2 -->|wrong code| CLOSE[Session closed]
```

Key takeaway: layer 1 catches every password login. Layer 2 catches a public-key login
that has a terminal. A public-key login without a terminal gets no prompt. It is
refused, unless its key is in `EXEMPT_KEYS` or its account is in `EXEMPT_USERS`. A key
in `EXEMPT_KEYS` gets no prompt with a terminal either.

**Layer 1 is `pam_esximfa.so`.** It is the first rule of the `auth` stack in
`/etc/pam.d/system-auth-tally`. It asks `Verification code:` through the PAM
conversation. It checks a TOTP code or a bypass code. If the code is correct, it sets
`ESXI_MFA_PASSED=1` for the session.

**Layer 2 is `mfa-gate.sh` and `mfa-profile.sh`.** Layer 2 runs only when
`ESXI_MFA_PASSED` is absent. It exists because OpenSSH never calls `pam_authenticate`
for a public-key login. So layer 1 never runs for a key login. An attacker who plants a
key in `/etc/ssh/keys-root/authorized_keys` walks past layer 1, and a planted key is a
standard ESXi persistence step. MFA that covers only passwords would fail after one
file append.

On SSH, `mfa-gate.sh` runs as sshd's `ForceCommand`. It asks for the code before the
user's shell starts. A Ctrl+C at this prompt ends the session.

`mfa-profile.sh` is the fallback. `/etc/profile.local` sources it. It is weaker: a
login shell can skip it with a Ctrl+C. The Ctrl+C must arrive before the script sets
its trap. We measured this window: about 50 ms after the first output.

**Seeds are sealed at rest.** A key encrypts the TOTP seeds. The key is not on a
datastore. It is on OSDATA, or on `/bootbank` if the host has no OSDATA. The reason: a
datastore is readable without a host shell, by

- the Host Client browser,
- other hosts on the same LUN,
- the storage layer.

A plaintext seed taken that way is a permanent MFA bypass.

**The store is authenticated.** The same channels can also write to the datastore. So
a subkey of the sealing key authenticates the whole enrolment store. The host refuses a
forged enrolment, a seed swapped for a plaintext one, and an injected bypass code. This
refusal is the one exception to the rule that MFA fails open on its own faults. The
[design doc](docs/esxi-mfa-design.md#sealing-protected-the-read-path-and-left-the-write-path-open)
gives the reasons, and the denial of service it trades for.

**A malformed store is refused.** If `store.json` is present but is not a store, the
host refuses the login. For example: the file is empty, it is not JSON, it is `{}`, or
it is a directory. The PAM module does not ask for a code. Before this change, such a
file made MFA fail open. An attacker with a stolen password could upload `{}` through
the Host Client and then log in over SSH with no code
([issue #10](https://github.com/eyesecurity/esxi-mfa-prototype/issues/10)). A store
that is absent is different: no account is enrolled, and the host refuses each account
as not enrolled.

**The store is on OSDATA.** hostd does not publish OSDATA. So the Host Client browser
and `/folder?dsName=…` cannot read or write the store. `install.sh` moves a store from
an earlier version off the datastore, and deletes the datastore copy. It does this at
installation and at each boot (`esximfa relocate`). It does not move a store that is
malformed or has an incorrect tag. Until the move, the host reads the old store, so a
VIB upgrade does not lock out enrolled accounts.

If the host has no OSDATA (a small USB or SD boot device), the store stays on the
datastore. `/bootbank` is not a safe location for it: the host writes the store at
many logins, and an ESXi upgrade can lose a file on `/bootbank`. `install.sh` and
`esximfa status` show a warning on these hosts. There, write access to the datastore
can stop logins, but it cannot bypass MFA.

**The config lives beside the key.** `EXEMPT_USERS` is policy. Policy on a datastore is
policy an attacker can edit. Both layers read that one list. So one edit exempts an
account from both layers.

## What it covers, and what it does not

| Login path | Second factor? |
| --- | --- |
| Password SSH, and keyboard-interactive | **Yes.** Layer 1. |
| Physical console and DCUI | **Yes.** Layer 1. |
| Public-key SSH with a terminal: a shell, or `ssh -t host 'cmd'` | **Yes.** Layer 2. A key in `EXEMPT_KEYS` is not asked. |
| Public-key `ssh host 'cmd'` without a terminal, `scp`, `sftp` | **Refused.** The host cannot ask for a code. Only a key in `EXEMPT_KEYS` or an account in `EXEMPT_USERS` can do this. The host logs each of these sessions. |
| SSH tunnels without a session: `ssh -N -L`, `-D`, `-R` | **Refused, for every key.** ESXi turns off TCP forwarding by default. The sshd gate also writes `DisableForwarding yes`, which stays in force if an operator turns forwarding on. This also turns off agent and X11 forwarding. |
| Web UI and vSphere API | **No.** There is no prompt channel, and hostd cannot load the module. |

If an account is not enrolled, SSH and the console refuse it. The Web UI admits it. This
also applies to an account that an attacker adds.

## Start here

| Document | What it gives you |
| --- | --- |
| [**INSTALL.md**](INSTALL.md) | Install steps, checks and rollback. Start here. |
| [**GOTCHAS.md**](GOTCHAS.md) | Each ESXi behaviour that will surprise you. Useful even if you never install this. |
| [docs/esxi-mfa-design.md](docs/esxi-mfa-design.md) | Why this design: threat coverage, the seed-sealing reason, measured results. |
| [docs/mfa-runbook.md](docs/mfa-runbook.md) | Daily operation, uninstall, and lockout recovery. |
| [mfa/README.md](mfa/README.md) | Component map. |

## Status

All measurements come from one host: ESXi 8.0 Update 3, build-24677879, secure boot off,
not joined to a domain. The login matrix test is `mfa/tests/test_login_matrix.py`. It
passes 5 of 5.

| Path | Result |
| --- | --- |
| Password SSH, correct code | One `Verification code:` prompt. The session opens. |
| Password SSH, wrong code | 3 retries, then denied. |
| Public-key interactive, correct code | Layer 2 prompts. The session opens. |
| Public-key interactive, wrong code | The session closes. |
| Public-key `ssh host 'cmd'`, `ssh -T`, `scp`, `sftp` | Refused and logged, unless the key is in `EXEMPT_KEYS`. With the key listed, all four work. |
| Public-key interactive and `ssh -t`, key in `EXEMPT_KEYS` | No prompt. The session opens and is logged as `tty ALLOW exempt`. An unlisted key is still asked for a code. |

We also checked these by hand:

- Web UI logins did not change.
- SSH refused a simulated backdoor account. The Web UI admitted it.
- The host consumes bypass codes correctly: 10 of 10 became 9 of 10.
- A regression test shows that a public-key session never carries `ESXI_MFA_PASSED`.

Later checks on the same host:

| Claim | Result |
| --- | --- |
| A VIB built by the bundled `mkvib.py` installs on ESXi | `Operation finished successfully`. When only the scripts change, it upgrades in place with no reboot. |
| The store resists a writer who does not hold the key | All refused with `rc 4`: a forged enrolment, a swapped-in plaintext seed, an injected bypass code, an un-spent bypass code, a rewound replay counter. |
| A malformed store is refused (issue #10) | Measured on 8.0U3 build-24677879. Before the fix: a `{}` uploaded with `PUT /folder/…?dsName=datastore1` (HTTP 200) let a password SSH login with code `000000` reach a shell (`pam_esximfa: helper unusable, FAILING OPEN`). After the fix: `{}` or a directory in place of the store gives `rc 4`, and SSH is denied with no code prompt (`pam_esximfa: DENY store not authenticated`). |
| hostd cannot reach a store on OSDATA | `PUT /folder/esxi-mfa/store.json?dsName=OSDATA-…` returns HTTP 404, and the store does not change. A `{}` uploaded to the old datastore path (HTTP 201) has no effect: login still asks for a code. `install.sh --boot`, which runs at each boot, deletes that file. |
| An upgrade moves the store with no lockout | After the 0.1.1 VIB is installed, and before `install.sh` runs, `probe root` is still `rc 0`. `install.sh` moves the store to OSDATA. The host login matrix then passes 5 of 5. |
| A lost key fails **open**, not closed | `rc 3`. Bypass codes still work. A lost key must not lock out a host. |
| One config edit exempts an account from both layers | The exempt account reaches a shell with no prompt. `root` on the same host is still challenged. When you remove the exemption, layer 1 denies the account. |
| `ssh -N` cannot tunnel past the sshd gate (issue #11) | With ESXi defaults (`allowtcpforwarding no`), `ssh -N -L` to `127.0.0.1:443` is refused for each key. With `allowtcpforwarding yes` set through `esxcli` and the earlier gate, a key that the gate refuses for `ssh host 'cmd'` reached hostd through the tunnel (HTTP 200) with no code. With the new gate (`DisableForwarding yes`), `-L`, `-D` and `-R` are refused for each key (`refused local port forward`), and the login matrix passes 8 of 8. |

Off-host test suites run anywhere:

| Suite | Tests |
| --- | --- |
| `test_seed_crypto.py` | 47 |
| `test_store_integrity.py` | 75 |
| `test_store_location.py` | 28 |
| `test_layer2_exempt.py` | 24 |
| `test_layer2_notty_keys.py` | 25 |
| `test_layer2_interrupt.py` | 14 |
| `test_layer2_gate_repair.py` | 14 |
| `test_install_sshd.py` | 12 |
| `mkvib.py selftest` | round trip and reproducibility |

## Known gaps

We state these plainly. The failure modes matter more than the feature.

- **Do not install on a host that is joined to Active Directory.** This gap is open,
  not fixed and not tested. The installer puts its rule above ESXi's own rule for
  domain users (`sufficient pam_succeed_if.so uid > 10000`). So SSH and the console
  deny domain users who are not enrolled. The Web UI still admits them. Every AD admin
  gets an inconsistent lockout. The installer safety gate does not warn you, because it
  only proves that `root` can verify a code. The intended fix is
  `exempt_uid_above=10000`. See
  [the design doc](docs/esxi-mfa-design.md#domain-ad-users-are-blocked-if-unenrolled).
- **A key in `EXEMPT_KEYS` logs in with no code.** `ssh host 'cmd'`, `scp` and
  `sftp` have no terminal, so the host cannot ask for a code. A key login of this type
  is refused, unless the key's fingerprint is in `EXEMPT_KEYS`. A listed key is a
  full bypass: it also opens a shell, or runs `ssh -t`, with no code. That gives it
  nothing more, because it can already run any command. List only automation keys
  and your break-glass key. An account in
  `EXEMPT_USERS` also gets through, as on all other paths. The host logs each of these
  sessions, allowed or refused, with the tag `esximfa: sshd gate: no-tty` or
  `esximfa: sshd gate: tty`. When the
  sshd gate is missing, unlisted keys get through again. This occurs under secure
  boot, and after ESXi rebuilds `sshd_config`, until the gate is added again.
- **The Web UI and the vSphere API use only a password.** This is also true for
  accounts that are not enrolled. To close it, you need a *signed* VIB that installs
  into `/lib/security`.
- **Secrets live on the host.** Root can read the seed store and the key. Root can
  forge codes. This defends against stolen credentials. It does not defend against a
  host that is already rooted.
- **On a host with no OSDATA, write access to the datastore is a denial of service.**
  The store stays on the datastore there. It cannot be forged, but it can be
  corrupted. A corrupted or malformed store refuses SSH and console logins until an
  operator intervenes. This is on purpose. The alternative is to believe a forged
  store. Recovery never goes through the store. Use the break-glass account, use
  public-key `ssh host 'cmd'`, or delete the PAM line. On a host with OSDATA, the
  Host Client cannot reach the store, so this attack does not apply.
- **An attacker who deletes the key and writes the store gets a fail-open.** "No key"
  must mean "cannot verify", not "invalid". If it meant "invalid", a lost key would
  lock out the host. The attacker needs reach beyond the datastore. That is why the key
  is not on one.
- **`root` is a shared account.** Everyone who uses `root` shares its seed.
- **`esxcli system ssh server config set` removes the sshd gate.** This command
  rewrites `/etc/ssh/sshd_config`. The config store has no key for `ForceCommand`. The
  gate comes back at the next boot, or when you run `install.sh --boot`. Until then,
  only `mfa-profile.sh` guards public-key shells, and a timed Ctrl+C can skip it.
  A login shell adds the gate again after login and after each `esxcli` command. If
  it cannot, it shows a warning. A change from outside a shell (Host Client,
  vCenter) stays until one of these events, the next boot, or `install.sh --sshd`.
  If that same `esxcli` command turned on `allowtcpforwarding`, then in this period a
  key that the gate refuses can open an SSH tunnel (`ssh -N -L`) with no code.
- **Under secure boot, layer 2 does not run.** ESXi skips `/etc/profile.local`. The
  boot-time re-apply also does not happen. So MFA silently stops after a reboot.
- **The installer safety gate only proves that `root` can verify a code.** Then it
  enforces MFA for every account.
- **A reboot without the boot hook fails open.** That is safer than a lockout. But it
  makes a reboot a security event. Alert on it.

## Layout

```
mfa/esxi/pam_esximfa.c     layer 1: the PAM module (C; delivered by VIB)
mfa/esxi/mfa-gate.sh       layer 2: sshd ForceCommand, asks before the shell starts
mfa/esxi/mfa-profile.sh    layer 2: the login-shell prompt (console; SSH fallback)
mfa/esxi/esximfa           enrol / verify / status / config-check / reseal / migrate /
                           relocate, seed sealing, store authentication, QR
mfa/esxi/qrcode_mini.py    pure-Python QR encoder (ESXi has no qrcode module)
mfa/esxi/install.sh        wiring, with the safety gate; --boot re-applies at boot
mfa/esxi/uninstall.sh      removes enforcement; --purge also deletes the store, the
                           key and the config
mfa/build-vib.sh           compiles the module and packages the VIB
mfa/mkvib.py               VIB and offline-bundle packager (see below)
mfa/tests/                 seed sealing, store authentication, store location,
                           layer-2 exemption,
                           interrupts and gate repair, sshd wiring, QR decode,
                           host login-path matrix
docs/                      design reasons and the operational runbook
```

Nothing here needs anything outside ESXi's own stdlib. Python 3.11 and busybox are
already on the host. The helper uses only the stdlib, on purpose. There is no pip on
ESXi. The PAM module runs the helper with a scrubbed `PATH`.

### `mkvib.py` may be the most reusable part

To build a VIB, you normally need `vibauthor`. That is an x86-64 RPM from the ESXi 5.x
era. `mfa/mkvib.py` builds VIBs and offline bundles in pure stdlib Python. It runs on
any platform. It needs no VMware tools. It is standalone, so you can lift it out if the
MFA is not what you came for:

```sh
python3 mkvib.py build --spec spec.json --root payload/ --out dist/
python3 mkvib.py dissect <file.vib|bundle.zip>    # verify a package, ours or not
python3 mkvib.py selftest                         # round trip + reproducibility
```

We reverse-engineered the format from a published `CommunitySupported` VIB, not from
documentation. We confirmed all three payload checksum schemes: we recomputed each one
against that artefact and got a match. The header comment records which one. Builds are
byte-reproducible, and the build honours `SOURCE_DATE_EPOCH`. We installed its output
on a real ESXi 8.0U3 host. It is not only self-verified. It does not sign, because Broadcom signs
`PartnerSupported` and above, and you cannot do that yourself.

## Support and contributions

**There is no support.** Issues and pull requests may get no answer. Treat this as a
published artefact, not a maintained project. If you fork it and take it somewhere
better, we would like to hear about it.

If you find a security problem *in this code*, open an issue that describes it. There
is no private disclosure channel for a proof of concept. Anyone who deploys it should
be able to see the finding.

## License

[Apache License 2.0](LICENSE). Note the disclaimer of warranty in section 7. It is not
boilerplate here. It is the point.
