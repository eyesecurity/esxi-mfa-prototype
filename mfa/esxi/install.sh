#!/bin/sh
# install.sh — wire up ESXi TOTP MFA. Runs ON the ESXi host.
#
#   install.sh                enrol, prove it works, then enforce
#   install.sh --boot         re-apply config only (called from rc.local.d)
#   install.sh --sshd         re-add the sshd gate only (called from mfa-profile.sh)
#   install.sh --enforce      skip the interactive proof (unattended; risky)
#   install.sh --mode=optional|requisite
#
# The safety gate matters more than anything else here. The console and DCUI
# traverse the same PAM stack as SSH, so an MFA module that rejects everyone locks
# the host with no way back in short of a reinstall. This script therefore refuses
# to write a `requisite` PAM line until a real code has been verified in this
# session — you cannot lock yourself out by running it.
#
# Escape hatch if it ever goes wrong: delete the pam_esximfa line from
# /etc/pam.d/system-auth-tally. That file is hot-editable and takes effect on the
# next login. The VIB itself cannot be hot-removed (its tardisk stays busy while
# sshd holds the mapping), so config is the lever, not the package.

set -u

MODULE=/opt/esximfa/lib/pam_esximfa.so
HELPER=/opt/esximfa/bin/esximfa
PROFILE_SH=/opt/esximfa/bin/mfa-profile.sh
PAM_FILE=/etc/pam.d/system-auth-tally
PROFILE_LOCAL=/etc/profile.local
GATE_SH=/opt/esximfa/bin/mfa-gate.sh
SSHD_CONFIG=/etc/ssh/sshd_config
SSHD=/usr/lib/vmware/openssh/bin/sshd
LOCAL_SH=/etc/rc.local.d/local.sh
CONF_DIR=/etc/esxi-mfa
# The runtime copy. The canonical config lives beside the seed key on a persistent
# local volume — NOT on the datastore. EXEMPT_USERS is security policy, and hostd
# serves datastore files to the Host Client browser and /folder?dsName=... as root,
# so a datastore-resident config is writable by anyone who reaches that channel
# without ever holding a host shell. Ask the helper where it is (`esximfa
# confpath`) rather than hardcoding, exactly as for the key.
CONF=$CONF_DIR/esximfa.conf
# The key that seals the TOTP seeds. Resolved by the helper rather than hardcoded:
# it lives on OSDATA (persistent, local, and NOT published by hostd as a datastore,
# so the Host Client browser and /folder cannot reach it), or on /bootbank where a
# host has no OSDATA. It is deliberately NOT under /etc — auto-backup.sh only
# persists /etc files carrying a `.#` visorfs marker, which a new directory never
# gets, so a key there vanishes at the next reboot. See find_key_dir() in esximfa.
# Resolved lazily, because enrolment is what creates it.
keyfile() { "$HELPER" keypath 2>/dev/null; }
# Enforcing control flag. `module_unknown=ignore` is load-bearing, not cosmetic:
# hostd cannot dlopen the module from /opt, and a CommunitySupported VIB may not
# install into /lib/security. Without this, hostd's load failure would deny every
# vSphere API and Host Client login. `default=bad` keeps a genuine rejection fatal,
# so MFA is still enforced everywhere the module does load (sshd, console).
CTL_ENFORCE="[success=ok module_unknown=ignore default=bad]"
CTL_MONITOR="optional"
MARK_BEGIN="# --- esxi-mfa begin (managed, do not edit) ---"
MARK_END="# --- esxi-mfa end ---"
EXEMPT_DEFAULT="vpxuser,dcui"

BOOT=0
ENFORCE_NOPROOF=0
MODE=requisite
ALLOW_UNSYNCED=0
SSHD_ONLY=0

for arg in "$@"; do
	case "$arg" in
	--boot) BOOT=1 ;;
	--enforce) ENFORCE_NOPROOF=1 ;;
	--mode=optional) MODE=optional ;;
	--mode=requisite|--mode=enforce) MODE=requisite ;;
	--allow-unsynced) ALLOW_UNSYNCED=1 ;;
	# Logs like --boot: syslog, and the terminal when there is one.
	--sshd) SSHD_ONLY=1; BOOT=1 ;;
	*) echo "unknown option: $arg" >&2; exit 2 ;;
	esac
done

# --boot is normally called from rc.local.d with no terminal, where syslog is the
# only place a message can go. But it is also the documented way to apply a config
# change by hand, and in that mode it used to print nothing at all — including the
# warning when EXEMPT_USERS was rejected, which is exactly the message an operator
# editing the config needs to see. So: syslog always, and the terminal too when
# there is one.
log() {
	if [ "$BOOT" = "1" ]; then
		logger -t esximfa-install "$*"
		[ -t 1 ] && echo "$*"
	else
		echo "$*"
	fi
	return 0
}
die() { log "ERROR: $*"; exit 1; }

# What the PAM line actually carries, read back from the file rather than from the
# variable we hoped we wrote. This is the one line that tells an operator whether
# their break-glass edit took effect.
effective_exempt() {
	sed -n 's/^auth.*pam_esximfa\.so .*exempt=\([^ ]*\).*/\1/p' "$PAM_FILE" \
		2>/dev/null | sed -n '1p'
}

# --- preflight ---------------------------------------------------------------

[ -f "$MODULE" ] || die "$MODULE missing — install the esximfa VIB first"
[ -x "$HELPER" ] || die "$HELPER missing — install the esximfa VIB first"
[ -f "$PAM_FILE" ] || die "$PAM_FILE missing"

check_clock() {
	# TOTP is time-based: a host whose clock drifts stops accepting codes, and
	# every enrolled account is then locked out at once.
	enabled=$(esxcli system ntp get 2>/dev/null | sed -n 's/^ *Enabled: *//p')
	if [ "$enabled" != "true" ]; then
		if [ "$ALLOW_UNSYNCED" = "1" ]; then
			log "WARNING: NTP is not enabled; codes will drift out of sync"
			return 0
		fi
		log ""
		log "REFUSING: NTP is not enabled on this host, and TOTP depends on the clock."
		log "  Enable it, then re-run:"
		log "    esxcli system ntp set --server=<ntp-server> --enabled=true"
		log "  On 8.0 the ntpClient firewall ruleset opens with the NTP service."
		log "  Or re-run with --allow-unsynced if you accept the risk."
		exit 1
	fi
	return 0
}

# The seeds are useless without the key, and the key is the one piece of state a
# datastore backup will not bring back. Lose it and every sealed seed becomes
# undecryptable and MFA fails OPEN — silently, which is the whole problem. Detect
# that and say so, at boot as well as at install.
check_key() {
	sealed=$("$HELPER" status 2>/dev/null | awk '$4 == "sealed" { n++ } END { print n + 0 }')
	key=$(keyfile)
	if [ -n "$key" ] && [ -f "$key" ]; then
		[ "$BOOT" = "1" ] || log "key: $key ($sealed sealed seed(s))"
		return 0
	fi
	if [ "$sealed" -gt 0 ]; then
		log "WARNING: the seed key (${key:-unresolved}) is MISSING but $sealed sealed"
		log "         seed(s) exist. Verification FAILS OPEN until it is restored —"
		log "         MFA is not being enforced for those accounts. Restore the key"
		log "         from your off-host backup, or unenrol and re-enrol them."
	fi
	return 0
}

warn_secure_boot() {
	if /bin/vsish -e cat /secureBoot/status 2>/dev/null | grep -q 'successfully completed:1'; then
		log ""
		log "WARNING: secure boot is ENABLED."
		log "  /etc/profile.local does not run under secure boot, so layer 2 (the"
		log "  public-key path) will NOT be enforced, and this installer's boot hook"
		log "  will not re-apply the PAM line after a reboot."
	fi
}

# --- config ------------------------------------------------------------------

write_conf() {
	mkdir -p "$CONF_DIR" || die "cannot create $CONF_DIR"
	chmod 0700 "$CONF_DIR"

	canon=$("$HELPER" confpath 2>/dev/null)
	[ -n "$canon" ] || die "cannot resolve the config path — no persistent local volume?"
	canon_dir=$(dirname "$canon")

	# One-time migration for hosts installed before the config moved off the
	# datastore. The datastore copy is removed rather than left behind: leaving it
	# would leave a writable file that looks authoritative. The old copy sat beside
	# the store on the datastore: the old store directory on a host with OSDATA,
	# the current one on a host without.
	store_dir=$(dirname "$("$HELPER" storepath --legacy 2>/dev/null || "$HELPER" storepath 2>/dev/null)")
	if [ "$store_dir" != "." ] && [ "$store_dir/esximfa.conf" != "$canon" ] &&
	   [ -f "$store_dir/esximfa.conf" ]; then
		if [ ! -f "$canon" ]; then
			mkdir -p "$canon_dir" && chmod 0700 "$canon_dir"
			if cp -f "$store_dir/esximfa.conf" "$canon"; then
				chmod 0600 "$canon"
				log "config: moved off the datastore to $canon"
			fi
		else
			log "config: ignoring a stale datastore copy at $store_dir/esximfa.conf"
		fi
		rm -f "$store_dir/esximfa.conf" &&
			log "config: deleted the datastore copy (it was writable off-host)"
	fi

	if [ ! -f "$canon" ]; then
		mkdir -p "$canon_dir" || die "cannot create $canon_dir"
		chmod 0700 "$canon_dir"
		cat > "$canon" <<'EOF'
# esximfa configuration — the canonical copy.
#
# It lives beside the seed key on a persistent local volume, NOT on a datastore.
# EXEMPT_USERS below is security policy, and a datastore is writable through hostd
# (Host Client datastore browser, /folder?dsName=...) without a host shell, so a
# config kept there could be edited by an attacker to exempt an account of their
# own at the next boot. Back this file up wherever you keep the key.
#
# /etc/esxi-mfa/esximfa.conf is a copy, rebuilt from this file at every boot.
# Numeric values are clamped to sane ranges by the helper.
TOTP_SKEW_STEPS=1
TOTP_DIGITS=6
TOTP_PERIOD=30
BYPASS_CODE_COUNT=10
THROTTLE_MAX_FAILS=10
THROTTLE_WINDOW=900
# What to do if the enrolment store is not authenticated by the seed key:
#   deny  — refuse logins (default; a forged store must not be believed)
#   allow — downgrade to a fail-open, for hosts where lockout is the greater risk
ON_TAMPER=deny
# Accounts exempt from layer 1, comma-separated. Account names only — anything
# else is rejected by the installer, because PAM splits this into module
# arguments. Layer 2 reads this same list, so one edit covers both layers.
#EXEMPT_USERS=vpxuser,dcui
# SSH keys that log in without a code: commands with no terminal (`ssh host
# 'cmd'`, scp, sftp), where no code can be asked, and shells and `ssh -t` too.
# Comma-separated SHA256 fingerprints, as printed by `ssh-keygen -lf`. Every
# other key gets a code prompt with a terminal and is refused without one. List
# your automation keys and your break-glass key here — anyone holding one has
# root without a code.
#EXEMPT_KEYS=SHA256:...
EOF
		chmod 0600 "$canon"
	fi

	cp -f "$canon" "$CONF" || die "cannot write $CONF"
	chmod 0600 "$CONF"
}

# Validate the config before it takes effect. Not fatal: a config we cannot parse
# still falls back to safe defaults, and refusing to install over it would be worse
# than saying so. At boot the output goes through log(), so it reaches syslog.
check_conf() {
	if [ "$BOOT" = "1" ]; then
		"$HELPER" config-check --quiet 2>&1 | while IFS= read -r line; do
			[ -n "$line" ] && log "config-check: $line"
		done
	else
		"$HELPER" config-check || true
		echo
	fi
	return 0
}

# --- store location ----------------------------------------------------------

# The store moved from the datastore to OSDATA, beside the key: hostd serves
# datastore files to the Host Client browser and /folder?dsName=... as root, so a
# stolen password was enough to replace it. `relocate` moves an old datastore
# store and deletes the copy. It does nothing on a host with no OSDATA, where the
# store stays on the datastore — /bootbank is the wrong place for a file written
# on many logins, and an ESXi upgrade can lose it. Runs at install and at boot.
relocate_store() {
	out=$("$HELPER" relocate 2>&1)
	rc=$?
	[ -n "$out" ] && log "$out"
	if [ $rc -ne 0 ]; then
		log "WARNING: could not move the enrolment store off the datastore (rc $rc)."
		log "         See esximfa status."
	fi
	return $rc
}

warn_store_location() {
	"$HELPER" status 2>/dev/null | grep -q "on a datastore" || return 0
	log "WARNING: this host has no OSDATA volume, so the enrolment store stays on"
	log "         the datastore: $("$HELPER" storepath 2>/dev/null)"
	log "         hostd serves datastore files to the Host Client browser and to"
	log "         /folder?dsName=... as root. Anyone with a stolen password can"
	log "         replace the store there. That cannot bypass MFA (a forged or"
	log "         malformed store is refused), but it refuses SSH and console"
	log "         logins until an operator restores the store or re-enrols."
	log "         Keep a break-glass route that does not go through the store."
}

# A store that is not authenticated by the seed key means logins are being refused
# (ON_TAMPER=deny), which is not a state to discover from user reports. Say it at
# install time and at every boot.
check_store_tag() {
	tag=$("$HELPER" status 2>/dev/null | sed -n 's/^tag: *//p')
	case "$tag" in
	*"authenticated by the seed key"*)
		[ "$BOOT" = "1" ] || log "store: authenticated" ;;
	*MISSING*)
		log "WARNING: the enrolment store carries NO authentication tag."
		log "         Logins are refused while ON_TAMPER=deny. If this host"
		log "         predates store authentication, run: esximfa reseal" ;;
	*INVALID*)
		log "WARNING: the enrolment store FAILED authentication — it was modified"
		log "         by something that does not hold the seed key. Logins are"
		log "         refused. Treat as an incident; see esximfa status." ;;
	*MALFORMED*)
		log "WARNING: the enrolment store is MALFORMED — the file is present but is"
		log "         not a store (empty, not JSON, or a directory). Logins are"
		log "         refused. Treat as an incident; see esximfa status." ;;
	esac
}

# --- PAM ---------------------------------------------------------------------

# Insert as the FIRST rule of the auth stack. Ordering is not cosmetic: further
# down, system-auth-tally short-circuits on `sufficient pam_succeed_if service =
# login` and `= dcui`, so a line appended at the bottom would never fire for
# console or DCUI logins.
#
# Anything else that hooks ESXi authentication lands in this same file, because it
# is the only writable node every login traverses. Only ever add and remove our own
# marked lines — never rewrite the file wholesale.
patch_pam() {
	if [ "$MODE" = "optional" ]; then
		ctl=$CTL_MONITOR
	else
		ctl=$CTL_ENFORCE
	fi

	# sed, not tr: ESXi's busybox is built without tr(1). First match only — two
	# EXEMPT_USERS lines would otherwise yield a multi-line value and inject a
	# second line into a file that is in the authentication path of every service.
	exempt=$(sed -n 's/^EXEMPT_USERS=//p' "$CONF" 2>/dev/null | sed 's/"//g' | sed -n '1p')
	[ -n "$exempt" ] || exempt=$EXEMPT_DEFAULT

	# Validate before it reaches the PAM line. PAM splits module arguments on
	# whitespace, so an unvalidated value is not confined to being a list of
	# names: `EXEMPT_USERS=x allow_unenrolled` would append a module option that
	# switches off the refusal of unenrolled accounts — the property that makes an
	# attacker-created account useless. Account names only.
	case "$exempt" in
	*[!A-Za-z0-9_.,-]*)
		log "WARNING: EXEMPT_USERS contains characters that cannot appear in an"
		log "         account list; ignoring it and using '$EXEMPT_DEFAULT'."
		log "         Value was: $exempt"
		exempt=$EXEMPT_DEFAULT ;;
	esac

	want="auth     $ctl  $MODULE exempt=$exempt tries=3"

	if grep -qF "$want" "$PAM_FILE" 2>/dev/null; then
		log "PAM: already wired ($MODE), exempt=$exempt"
		return 0
	fi

	# Drop any previous line of ours, then insert. Only our own line is touched —
	# other tools may legitimately have hooks in this same file.
	tmp=/tmp/.mfa.pam.$$
	grep -v "pam_esximfa" "$PAM_FILE" > "$tmp" || { rm -f "$tmp"; die "PAM filter failed"; }

	tmp2=/tmp/.mfa.pam2.$$
	awk -v line="$want" '
	  /^auth[ \t]/ && !done { print line; done = 1 }
	  { print }
	  END { if (!done) exit 3 }
	' "$tmp" > "$tmp2" || { rm -f "$tmp" "$tmp2"; die "no auth stack found in $PAM_FILE"; }
	rm -f "$tmp"

	# Never write a system-auth-tally that has lost its real content: that file is
	# in the authentication path for every service on the host.
	[ -s "$tmp2" ] || { rm -f "$tmp2"; die "PAM patch produced an empty file"; }
	grep -q "pam_tally2.so" "$tmp2" || { rm -f "$tmp2"; die "PAM patch lost pam_tally2 — refusing"; }

	cat "$tmp2" > "$PAM_FILE" || { rm -f "$tmp2"; die "cannot write $PAM_FILE"; }
	rm -f "$tmp2"
	log "PAM: wired $MODE, control=$ctl (exempt=$exempt)"
}

# --- profile layer -----------------------------------------------------------

patch_profile() {
	[ -f "$PROFILE_LOCAL" ] || die "$PROFILE_LOCAL missing"
	if grep -q "esxi-mfa begin" "$PROFILE_LOCAL" 2>/dev/null; then
		log "profile: stanza already present"
		return 0
	fi
	{
		echo "$MARK_BEGIN"
		echo "[ -r $PROFILE_SH ] && . $PROFILE_SH"
		echo "$MARK_END"
	} >> "$PROFILE_LOCAL" || die "cannot append to $PROFILE_LOCAL"
	log "profile: layer 2 stanza added to $PROFILE_LOCAL"
}

# --- sshd gate ---------------------------------------------------------------

# Run layer 2 as sshd's ForceCommand, so the code is asked before any shell exists
# (see mfa-gate.sh for why profile.local alone is not enough on SSH).
#
# The config store owns sshd_config and has no key for ForceCommand, so the line
# is written into the file directly and re-applied by --boot, after the store has
# regenerated it. sshd runs per connection from inetd: the next login reads it.
#
# The line does not call the gate bare. If the VIB is removed while the line is
# still there, a bare path would fail every SSH login on the host; this falls back
# to what sshd does without a ForceCommand. Not a weakness — removing the VIB
# already takes root.
#
# `exposeauthinfo yes` hands the gate the key a session logged in with, which is
# how it tells an EXEMPT_KEYS key from any other on sessions without a terminal.
#
# `disableforwarding yes` closes the path around the gate (issue #11). ForceCommand
# runs only for session channels, and `ssh -N -L/-D/-R` opens none: a key that the
# gate refuses for `ssh host 'cmd'` could otherwise open a TCP tunnel or a SOCKS
# proxy with no code — to hostd on 127.0.0.1:443, or onward into the management
# and storage networks. ESXi ships `allowtcpforwarding no`, but that is a config
# store key an admin can turn on with esxcli, and the config store writes it above
# this stanza, where it would win over an `allowtcpforwarding no` of ours (sshd is
# first-wins). DisableForwarding overrides every forwarding option wherever it
# appears, so it holds either way. It also turns off agent and X11 forwarding.
#
# A stanza written by an older version lacks either line, and is replaced.
patch_sshd() {
	if [ ! -f "$SSHD_CONFIG" ] || [ ! -x "$SSHD" ]; then
		log "WARNING: $SSHD_CONFIG or $SSHD missing — sshd gate not wired;"
		log "         layer 2 is left to profile.local alone"
		return 0
	fi
	if sed -n '/esxi-mfa begin/,/esxi-mfa end/p' "$SSHD_CONFIG" 2>/dev/null \
	   | grep -q '^exposeauthinfo yes' &&
	   sed -n '/esxi-mfa begin/,/esxi-mfa end/p' "$SSHD_CONFIG" 2>/dev/null \
	   | grep -q '^disableforwarding yes'; then
		[ "$BOOT" = "1" ] || log "sshd: gate already present"
		return 0
	fi
	base=/tmp/.mfa.sshd.base.$$
	sed '/esxi-mfa begin/,/esxi-mfa end/d' "$SSHD_CONFIG" > "$base" ||
		{ rm -f "$base"; log "WARNING: cannot read $SSHD_CONFIG"; return 0; }
	# sshd honours only the first ForceCommand. Someone else's would win, or ours
	# would replace theirs — neither is ours to decide.
	if grep -qi '^[[:space:]]*forcecommand' "$base"; then
		rm -f "$base"
		log "WARNING: $SSHD_CONFIG already has a ForceCommand — sshd gate not wired;"
		log "         layer 2 is left to profile.local alone"
		return 0
	fi
	# Also first-wins. An earlier `exposeauthinfo no` leaves the gate unable to see
	# keys, so every key login without a terminal is refused, EXEMPT_KEYS or not.
	if grep -qi '^[[:space:]]*exposeauthinfo' "$base"; then
		log "WARNING: $SSHD_CONFIG already sets ExposeAuthInfo; if it is 'no', EXEMPT_KEYS"
		log "         cannot match and key logins without a terminal are all refused"
	fi
	# First-wins again: an earlier `disableforwarding no` would reopen the tunnels.
	if grep -qi '^[[:space:]]*disableforwarding' "$base"; then
		log "WARNING: $SSHD_CONFIG already sets DisableForwarding; if it is 'no', keys the"
		log "         gate refuses can still open tunnels with ssh -N (no code asked)"
	fi
	if grep -qi '^[[:space:]]*allowtcpforwarding[[:space:]][[:space:]]*yes' "$base"; then
		log "sshd: AllowTcpForwarding is on in the config store; the MFA gate's"
		log "      DisableForwarding overrides it, so SSH tunnels stay refused"
	fi
	tmp=/tmp/.mfa.sshd.$$
	# Before the first Match block, if any: appended after one, the line would
	# apply only to that block's matches.
	awk -v b="$MARK_BEGIN" -v e="$MARK_END" -v g="$GATE_SH" '
	  function gate() {
	     print b
	     print "exposeauthinfo yes"
	     print "disableforwarding yes"
	     print "forcecommand [ -x " g " ] && exec " g "; [ -n \"$SSH_ORIGINAL_COMMAND\" ] && exec \"$SHELL\" -c \"$SSH_ORIGINAL_COMMAND\"; exec \"$SHELL\" -l"
	     print e
	     done = 1
	  }
	  tolower($1) == "match" && !done { gate() }
	  { print }
	  END { if (!done) gate() }
	' "$base" > "$tmp" || { rm -f "$tmp" "$base"; log "WARNING: cannot patch $SSHD_CONFIG"; return 0; }
	rm -f "$base"
	# A config sshd rejects locks out every SSH login. Prove it parses first.
	if ! "$SSHD" -t -f "$tmp" >/dev/null 2>&1; then
		rm -f "$tmp"
		log "WARNING: patched $SSHD_CONFIG fails 'sshd -t' — left unchanged"
		return 0
	fi
	cat "$tmp" > "$SSHD_CONFIG" || { rm -f "$tmp"; log "WARNING: cannot write $SSHD_CONFIG"; return 0; }
	rm -f "$tmp"
	log "sshd: gate added to $SSHD_CONFIG"
}

# Every authorized key on the host, marked with whether EXEMPT_KEYS lets it log in
# without a code. Reads the applied config, as the gate does.
list_keys() {
	keygen=/usr/lib/vmware/openssh/bin/ssh-keygen
	exempt_keys=$(sed -n 's/^EXEMPT_KEYS=//p' "$CONF" 2>/dev/null | sed 's/"//g' | sed -n '1p')
	found=0
	for f in /etc/ssh/keys-*/authorized_keys; do
		[ -s "$f" ] || continue
		user=${f#/etc/ssh/keys-}; user=${user%/authorized_keys}
		"$keygen" -lf "$f" 2>/dev/null | while read -r bits fp rest; do
			case ",$exempt_keys," in
			*",$fp,"*) mark="exempt" ;;
			*) mark="code required" ;;
			esac
			echo "      $user  $fp  $rest  [$mark]"
		done
		found=1
	done
	[ "$found" = "1" ] || echo "      (none)"
	return 0
}

install_boot_hook() {
	[ -f "$LOCAL_SH" ] || die "$LOCAL_SH missing"
	if grep -q "esxi-mfa begin" "$LOCAL_SH" 2>/dev/null; then
		log "boot hook: already present"
		return 0
	fi
	tmp=/tmp/.mfa.local.$$
	# local.sh ends in `exit 0`; anything appended after it never runs.
	awk -v b="$MARK_BEGIN" -v e="$MARK_END" -v m="$MODE" '
	  /^exit 0/ && !done {
	     print b
	     print "[ -x /opt/esximfa/bin/install.sh ] && /opt/esximfa/bin/install.sh --boot --mode=" m " >/dev/null 2>&1"
	     print e
	     done = 1
	  }
	  { print }
	  END { if (!done) exit 3 }
	' "$LOCAL_SH" > "$tmp" || { rm -f "$tmp"; die "no 'exit 0' in $LOCAL_SH"; }
	cat "$tmp" > "$LOCAL_SH" || { rm -f "$tmp"; die "cannot write $LOCAL_SH"; }
	rm -f "$tmp"
	chmod +x "$LOCAL_SH"
	log "boot hook: added to $LOCAL_SH"
}

# --- sshd gate only -----------------------------------------------------------

# For when ESXi has rebuilt sshd_config and dropped the gate. Deliberately not
# --boot: that also re-reads the config, and would put an EXEMPT_USERS edit the
# operator has not applied yet into force as a side effect of running esxcli.
if [ "$SSHD_ONLY" = "1" ]; then
	patch_sshd
	exit 0
fi

# --- boot-time path ----------------------------------------------------------

if [ "$BOOT" = "1" ]; then
	write_conf
	check_conf
	relocate_store
	check_key
	check_store_tag
	patch_pam
	patch_profile
	patch_sshd
	exit 0
fi

# --- interactive install -----------------------------------------------------

check_clock
warn_secure_boot
write_conf
check_conf
# Fail the install rather than enforce while the store is in two places, or
# while the old one is malformed or forged.
relocate_store || die "could not move the enrolment store — see 'esximfa status'"
warn_store_location

echo
echo "ESXi MFA installer"
echo "  module : $MODULE"
echo "  helper : $HELPER"
echo "  store  : $("$HELPER" status 2>/dev/null | sed -n 's/^store: //p')"
echo

# Enrol root unless it already is.
if "$HELPER" probe root >/dev/null 2>&1; then
	echo "root is already enrolled (esximfa status to review)."
	echo "To re-enrol and invalidate the old authenticator entry: esximfa enroll root --force"
else
	"$HELPER" enroll root || die "enrolment failed"
fi

# Seals any seed still held in plaintext, and gives the store its authentication
# tag. Both are upgrade paths: plaintext seeds predate sealing, an untagged store
# predates store authentication, and neither is trusted at login time any more. It
# refuses outright if the store carries an *invalid* tag — that is not an upgrade,
# it is a store somebody edited without the key, and resealing it would launder the
# change. Fail the install rather than enforce on a store we cannot vouch for.
"$HELPER" migrate || die "could not seal and authenticate the seed store — see 'esximfa status'"
check_key
check_store_tag

# The safety gate: prove a code verifies before anything is enforced.
if [ "$ENFORCE_NOPROOF" = "1" ]; then
	log "WARNING: --enforce given, skipping the interactive proof"
else
	echo "Before MFA is enforced, confirm your authenticator works."
	echo "You will not be locked out: nothing is enforced until this succeeds."
	echo
	if ! "$HELPER" test root; then
		echo
		echo "Code did not verify — installing PAM line as 'optional' instead of"
		echo "'requisite', so logins keep working. Fix the authenticator, then run:"
		echo "    /opt/esximfa/bin/install.sh --mode=requisite"
		echo
		MODE=optional
	fi
fi

patch_pam
patch_profile
patch_sshd
install_boot_hook

# Persists the PAM line, the profile stanza and the boot hook. It does NOT carry the
# seed key — that is why the key lives on OSDATA and not in /etc.
log "persisting /etc to state.tgz"
/sbin/auto-backup.sh >/dev/null 2>&1 || log "WARNING: auto-backup failed"

echo
echo "Installed. MFA mode: $MODE"
echo
echo "  Seeds are sealed at rest, and the store is authenticated with the same"
echo "  key, so content it did not produce is refused rather than believed."
echo "  Key:   $(keyfile)"
echo "  Store: $("$HELPER" storepath 2>/dev/null)"
echo "  The key is deliberately NOT on the datastore, so a datastore backup, a Host"
echo "  Client download or a SAN-level read cannot reach it — and equally, they"
echo "  cannot restore it. On a host with OSDATA the store is beside it, so a"
echo "  datastore backup does not hold the store either. Copy both off-host now:"
echo "      $HELPER keypath | xargs cat        # store in the password manager"
echo
echo "  Layer 1 (PAM)     : password / keyboard-interactive SSH, console"
echo "  Layer 2 (sshd)    : any SSH session with a terminal, incl. public-key"
echo "  Layer 2 (profile) : interactive login shells (console; SSH fallback)"
echo
echo "  Exempt (as written to $PAM_FILE): $(effective_exempt)"
echo "  Both layers read that list from the config, so exempting an account is"
echo "  one edit plus 'install.sh --boot'. Note it exempts them on every path"
echo "  layer 1 covers, including 'ssh host cmd' and scp: an exemption is a"
echo "  complete, permanent bypass for that account. 'esximfa config-check'"
echo "  confirms what is actually in force."
echo
echo "  Web UI / vSphere API is NOT second-factored (no prompt channel exists,"
echo "  and hostd cannot load the module). Those logins are allowed on password"
echo "  alone, including for accounts that are not enrolled."
echo
echo "  Key logins without a terminal ('ssh host cmd', scp, sftp) cannot be"
echo "  asked for a code, so they are refused unless the key is in EXEMPT_KEYS."
echo "  A listed key is not asked for a code with a terminal either."
echo "  Keys allowed on this host, and their fingerprints:"
list_keys
echo "  To allow one: add 'EXEMPT_KEYS=SHA256:...' to the config below, then run"
echo "  'install.sh --boot'. Do this now for your break-glass key: the emergency"
echo "  disarm in the runbook runs over exactly that channel."
echo
echo "  Verify now, from a SECOND session, before closing this one:"
echo "      ssh root@<host>            # expect a Verification code: prompt"
echo
echo "  Config: $("$HELPER" confpath 2>/dev/null)"
echo "  It is NOT on the datastore, deliberately — EXEMPT_USERS is policy, and a"
echo "  datastore is writable through hostd without a host shell. Back it up with"
echo "  the key."
echo
echo "  If anything goes wrong, disarm instantly with:"
echo "      sed -i '/pam_esximfa/d' $PAM_FILE"
echo
exit 0
