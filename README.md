# ESXi TOTP MFA

A TOTP second factor for **ESXi host logins** — SSH, the physical console and the
DCUI — prompted *inside the same session*, working with Google Authenticator and
Microsoft Authenticator. ESXi ships no MFA of its own for host logins.

> ## ⚠️ Research proof-of-concept — use at your own risk
>
> This is published **as-is, unsupported research**. It is not a product, it is not
> officially supported by Eye Security, and there is **no warranty of any kind** —
> see [LICENSE](LICENSE).
>
> Understand specifically what you are taking on:
>
> - **It is lab-proven, not production-proven.** Everything here was measured on one
>   host — ESXi 8.0 Update 3, build-24677879, secure boot off. It has not been run at
>   scale, across versions, or through an ESXi upgrade cycle.
> - **It sits in the authentication path of your hypervisor.** A mistake here does
>   not degrade a feature, it locks you out of the host — and the console and DCUI
>   traverse the same PAM stack as SSH, so "walk to the machine" is *not* a way back
>   in. Read [INSTALL.md](INSTALL.md) end to end, and set up the break-glass account
>   *before* you enforce anything.
> - **There is a known, unfixed blocker.** Do not install this on an AD-joined host:
>   unenrolled domain users get locked out of SSH and the console while keeping the
>   Web UI. See [Known gaps](#known-gaps).
> - **It requires an unsigned VIB**, so it needs host acceptance level
>   `CommunitySupported` and secure boot off. That is a security trade in itself.
>
> **Why we are publishing it anyway:** ESXi is where ransomware crews end up, host
> logins are the step they rely on, and there is no second factor available for
> them. We think the approach has merit and that the findings underneath it — most
> of which cost real debugging time — are worth more in the open than in a private
> repo. Take the ideas, take the code, break it, improve it.

## Why it exists

The ransomware pattern on ESXi is consistent: reset a root password, log in as root,
drop a payload, encrypt `/vmfs/volumes`. A stolen or planted credential is the crucial
step, and it is the one a second factor removes.

## How it works

ESXi's login machinery has exactly one writable hook point that every login passes
through. Public-key logins skip it, so a second layer runs before their shell
starts. Both are needed.

```
                     ┌─ password / keyboard-interactive ─→ LAYER 1  pam_esximfa.so
  login attempt ─────┤                                      prompts, then marks the
                     │                                       session as verified
                     └─ publickey ──────────────────────→ (auth stack never runs)
                                                              │
                                    session with a terminal   ↓
                                                          LAYER 2  sshd ForceCommand
                                                          fires only if unmarked
```

**Layer 1 — `pam_esximfa.so`**, the first rule of the `auth` stack in
`/etc/pam.d/system-auth-tally`. Prompts `Verification code:` through the PAM
conversation, verifies a TOTP or bypass code, and publishes `ESXI_MFA_PASSED=1`.

**Layer 2 — `mfa-gate.sh` and `mfa-profile.sh`.** Fires only when that flag is
absent. It exists because **OpenSSH never calls `pam_authenticate` for
`publickey`**, so layer 1 is not invoked at all for key-based logins — and planting
a key in `/etc/ssh/keys-root/authorized_keys` is a standard ESXi persistence step.
MFA that only covered passwords would be defeated by a single file append.

On SSH, `mfa-gate.sh` runs as sshd's `ForceCommand`, before the user's shell
starts. A Ctrl+C there ends the session. `mfa-profile.sh`, sourced from
`/etc/profile.local`, is the fallback: a login shell can skip it with a Ctrl+C
sent before its trap is set (measured: within about 50 ms of the first output).

TOTP seeds are **sealed at rest** with a key held off the datastore (on OSDATA, or
`/bootbank` on a host that has none), because a datastore is readable by the Host
Client browser, by other hosts on the same LUN, and at the storage layer — none of
which involve a host shell. A plaintext seed taken that way is a permanent MFA
bypass.

The same channels are *writable*, so the whole enrolment store is **authenticated**
with a subkey of that key: a forged enrolment, a seed swapped for a plaintext one or
an injected bypass code is refused rather than believed. That refusal is the one
exception to failing open on our own trouble; the reasoning, and the DoS it trades
for, are in the
[design doc](docs/esxi-mfa-design.md#sealing-protected-the-read-path-and-left-the-write-path-open).
The config lives beside the key for the same reason — `EXEMPT_USERS` is policy, and
policy on a datastore is policy an attacker can edit. Both layers read that one
list, so exempting an account is a single edit.

## What it covers, and what it does not

| Login path | Second factor? |
| --- | --- |
| Password SSH (and keyboard-interactive) | **yes** — layer 1 |
| Physical console / DCUI | **yes** — layer 1 |
| Public-key SSH with a terminal: a shell, or `ssh -t host 'cmd'` | **yes** — layer 2 |
| Public-key `ssh host 'cmd'` without a terminal, `scp`, `sftp` | **refused** — no code can be asked, so only keys listed in `EXEMPT_KEYS` and accounts in `EXEMPT_USERS` may; every such session is logged |
| Web UI / vSphere API | **no** — no prompt channel exists, and hostd cannot load the module |

Unenrolled accounts — including one an attacker adds — are **refused** on SSH and
the console, but **not** on the Web UI.

## Start here

| | |
| --- | --- |
| [**INSTALL.md**](INSTALL.md) | Step-by-step install, verification, and rollback. Start here. |
| [**GOTCHAS.md**](GOTCHAS.md) | Everything ESXi does that will surprise you. Useful even if you never install this. |
| [docs/esxi-mfa-design.md](docs/esxi-mfa-design.md) | Why this design: threat coverage, the seed-sealing rationale, measured results. |
| [docs/mfa-runbook.md](docs/mfa-runbook.md) | Day-to-day operation, uninstall, and lockout recovery. |
| [mfa/README.md](mfa/README.md) | Component map. |

## Status

Measured on **ESXi 8.0 Update 3, build-24677879**, secure boot off, not domain-joined
(`mfa/tests/test_login_matrix.py`, 5/5):

| Path | Result |
| --- | --- |
| Password SSH, correct code | one `Verification code:` prompt, session opens |
| Password SSH, wrong code | 3 retries, then denied |
| Public-key interactive, correct code | layer 2 prompts, session opens |
| Public-key interactive, wrong code | session closed |
| Public-key `ssh host 'cmd'`, `ssh -T`, `scp`, `sftp` | refused, and logged, unless the key is in `EXEMPT_KEYS`; with it listed all four work, and `ssh -t` still asks for a code |

Also verified by hand: Web UI logins unchanged; a simulated backdoor account refused
on SSH but admitted to the Web UI; bypass codes consumed correctly (10/10 → 9/10);
and the regression test that a public-key session never carries `ESXI_MFA_PASSED`.

Since then, on the same host:

| Claim | Result |
| --- | --- |
| A VIB built by the bundled `mkvib.py` installs on ESXi | `Operation finished successfully`, and it upgrades in place with no reboot when only the scripts change |
| The store resists a writer who does not hold the key | forged enrolment, swapped-in plaintext seed, injected bypass code, un-spent bypass code and rewound replay counter all refused (`rc 4`) |
| A lost key still fails **open**, not closed | `rc 3`, and bypass codes keep working — losing the key must not lock out a host |
| One config edit exempts an account from both layers | exempt account reaches a shell with no prompt, `root` on the same host is still challenged, un-exempting it denies at layer 1 |

Off-host suites, runnable anywhere: `test_seed_crypto.py` (47), `test_store_integrity.py`
(54), `test_layer2_exempt.py` (24), `test_layer2_notty_keys.py` (25),
`test_layer2_interrupt.py` (14), `test_layer2_gate_repair.py` (12),
`test_install_sshd.py` (12), `mkvib.py selftest`.

## Known gaps

Stated plainly, because the failure modes matter more than the feature.

- **Do not install on an AD-joined host.** *Open, unfixed, and untested.* The
  installer inserts its rule above ESXi's own domain-user carve-out
  (`sufficient pam_succeed_if.so uid > 10000`), so unenrolled domain users are
  denied on SSH and the console while still being admitted to the Web UI — an
  inconsistent lockout of every AD admin, which the installer's safety gate will not
  warn you about because it only proves that `root` can verify a code. The intended
  fix (`exempt_uid_above=10000`) is described in
  [the design doc](docs/esxi-mfa-design.md#domain-ad-users-are-blocked-if-unenrolled).
- **A key in `EXEMPT_KEYS` runs commands with no code.** `ssh host 'cmd'`, `scp`
  and `sftp` have no terminal to ask on, so key logins of that kind are refused
  unless the key's fingerprint is listed. A listed key is a complete bypass for
  whoever holds it: list automation keys and your break-glass key, nothing else.
  Accounts in `EXEMPT_USERS` pass as well, as they do on every other path.
  Allowed or refused, each such session is logged (`esximfa: sshd gate: no-tty`).
  While the sshd gate is missing — secure boot, or ESXi has rebuilt
  `sshd_config` and it has not been re-added yet — unlisted keys pass again.
- **The Web UI / vSphere API is password-only**, including for unenrolled accounts.
  Closing it needs a *signed* VIB installing into `/lib/security`.
- **Secrets live on the host.** Root can read the seed store and the key, and forge
  codes. This defends against stolen credentials, not against an already-rooted host.
- **Datastore write access is a denial of service.** The store cannot be forged, but
  it can be corrupted, and that refuses SSH and console logins until an operator
  intervenes. Deliberate: the alternative is believing a forged store. Recovery
  never goes through the store — break-glass account, public-key `ssh host 'cmd'`,
  or deleting the PAM line.
- **Deleting the key as well as writing the store gives a fail-open.** "No key" has
  to mean "cannot verify" rather than "invalid", or losing the key would lock out
  the host. That needs reach beyond the datastore, which is why the key is not on
  one.
- **`root` is a shared account**, so its seed is shared by everyone who uses it.
- **An `esxcli system ssh server config set` removes the sshd gate.** The config
  store rewrites `/etc/ssh/sshd_config` and has no key for `ForceCommand`. The gate
  comes back at the next boot or with `install.sh --boot`. Until then, only the
  profile layer guards public-key shells, and a timed Ctrl+C can skip it. Login
  shells put the gate back after login and after every `esxcli` command, and warn
  if they cannot. A change made outside a shell (Host Client, vCenter) stays
  until one of those, the next boot, or `install.sh --sshd`.
- **Under secure boot, layer 2 does not run at all** (`/etc/profile.local` is
  skipped) and the boot-time re-apply does not happen — so MFA silently stops
  enforcing after a reboot.
- **The installer's safety gate only proves `root` can verify a code**, then enforces
  for every account.
- **A reboot without the boot hook fails open.** Safer than lockout, but it means a
  reboot is a security event worth alerting on.

## Layout

```
mfa/esxi/pam_esximfa.c     layer 1 — the PAM module (C; VIB-delivered)
mfa/esxi/mfa-gate.sh       layer 2 — sshd ForceCommand, prompts before the shell
mfa/esxi/mfa-profile.sh    layer 2 — the login-shell prompt (console; SSH fallback)
mfa/esxi/esximfa           enrol / verify / status / config-check / reseal / migrate,
                           seed sealing, store authentication, QR
mfa/esxi/qrcode_mini.py    pure-Python QR encoder (ESXi has no qrcode module)
mfa/esxi/install.sh        wiring, with the safety gate; --boot re-applies at boot
mfa/esxi/uninstall.sh      removes enforcement; --purge also deletes the store, the
                           key and the config
mfa/build-vib.sh           compile the module and package the VIB
mfa/mkvib.py               VIB + offline-bundle packager (see below)
mfa/tests/                 seed sealing, store authentication, layer-2 exemption,
                           interrupts and gate repair, sshd wiring, QR decode,
                           host login-path matrix
docs/                      design rationale and operational runbook
```

Nothing here needs anything outside ESXi's own stdlib: Python 3.11 and busybox are
already on the host, and the helper is stdlib-only on purpose — there is no pip on
ESXi, and the PAM module execs the helper with a scrubbed `PATH`.

### `mkvib.py` may be the most reusable thing here

Building a VIB normally means `vibauthor`, which is an x86-64 RPM from the ESXi 5.x
era. `mfa/mkvib.py` builds VIBs and offline bundles in **pure stdlib Python**, on
any platform, with no VMware tooling — and it is standalone, so lift it out if the
MFA is not what you came for:

```sh
python3 mkvib.py build --spec spec.json --root payload/ --out dist/
python3 mkvib.py dissect <file.vib|bundle.zip>    # verify a package, ours or not
python3 mkvib.py selftest                         # round-trip + reproducibility
```

The format was reverse-engineered from a published `CommunitySupported` VIB rather
than from documentation, and all three payload checksum schemes were confirmed by
recomputing them against that artefact — the header comment records exactly which
one. Builds are byte-reproducible (`SOURCE_DATE_EPOCH` honoured), and its output has
been **installed on a real ESXi 8.0U3 host**, not just self-verified. It does not
sign, because `PartnerSupported` and above are signed by Broadcom and cannot be
self-served.

## Support and contributions

**There is no support.** Issues and pull requests may go unanswered; treat this as a
published artefact rather than a maintained project. If you fork it and take it
somewhere better, we would genuinely like to hear about it.

If you find a security problem *in this code*, please open an issue describing it —
there is no private disclosure channel for a proof-of-concept, and anyone deploying
it should be able to see the finding.

## License

[Apache License 2.0](LICENSE). Note the disclaimer of warranty in section 7 — it is
not boilerplate here, it is the point.
