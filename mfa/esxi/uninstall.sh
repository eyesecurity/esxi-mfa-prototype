#!/bin/sh
# uninstall.sh — remove ESXi TOTP MFA. Runs ON the ESXi host.
#
# Order is deliberate: the sshd gate goes first, then the PAM line, then the
# profile stanza, then the boot hook. Every step removes an enforcement point
# before anything it depends on disappears, so an interrupted uninstall always
# leaves the host *more* reachable, never less.
#
# Enrolment secrets on the datastore are left alone unless --purge is given, so an
# accidental uninstall does not force everyone to re-enrol.

set -u

PAM_FILE=/etc/pam.d/system-auth-tally
PROFILE_LOCAL=/etc/profile.local
SSHD_CONFIG=/etc/ssh/sshd_config
LOCAL_SH=/etc/rc.local.d/local.sh
CONF_DIR=/etc/esxi-mfa
HELPER=/opt/esximfa/bin/esximfa

PURGE=0
[ "${1:-}" = "--purge" ] && PURGE=1

log() { echo "$*"; }

# --- 1. sshd gate ------------------------------------------------------------
# The config store regenerates this file at boot anyway; removing the stanza
# makes it take effect from the next login rather than the next reboot.
if grep -q "esxi-mfa begin" "$SSHD_CONFIG" 2>/dev/null; then
	tmp=/tmp/.mfa.sshd.$$
	sed '/esxi-mfa begin/,/esxi-mfa end/d' "$SSHD_CONFIG" > "$tmp"
	[ -s "$tmp" ] && cat "$tmp" > "$SSHD_CONFIG" && log "sshd: gate removed"
	rm -f "$tmp"
else
	log "sshd: no gate present"
fi

# --- 2. PAM ------------------------------------------------------------------
# Other tools may share this file, so filter only our own line.
if grep -q "pam_esximfa" "$PAM_FILE" 2>/dev/null; then
	tmp=/tmp/.mfa.un.$$
	grep -v "pam_esximfa" "$PAM_FILE" > "$tmp"
	if [ -s "$tmp" ] && grep -q "pam_tally2.so" "$tmp"; then
		cat "$tmp" > "$PAM_FILE" && log "PAM: line removed"
	else
		rm -f "$tmp"
		log "ERROR: refusing to write a suspicious $PAM_FILE; left as-is"
		exit 1
	fi
	rm -f "$tmp"
	log "PAM: only pam_esximfa lines were removed; any other tool's hooks are intact"
else
	log "PAM: no line present"
fi

# --- 3. profile layer --------------------------------------------------------
if grep -q "esxi-mfa begin" "$PROFILE_LOCAL" 2>/dev/null; then
	tmp=/tmp/.mfa.prof.$$
	sed '/esxi-mfa begin/,/esxi-mfa end/d' "$PROFILE_LOCAL" > "$tmp"
	[ -s "$tmp" ] && cat "$tmp" > "$PROFILE_LOCAL" && log "profile: stanza removed"
	rm -f "$tmp"
else
	log "profile: no stanza present"
fi

# --- 4. boot hook ------------------------------------------------------------
if grep -q "esxi-mfa begin" "$LOCAL_SH" 2>/dev/null; then
	tmp=/tmp/.mfa.local.$$
	sed '/esxi-mfa begin/,/esxi-mfa end/d' "$LOCAL_SH" > "$tmp"
	[ -s "$tmp" ] && cat "$tmp" > "$LOCAL_SH" && log "boot hook: removed"
	rm -f "$tmp"
else
	log "boot hook: not present"
fi

# --- 5. secrets --------------------------------------------------------------
# Resolve both locations before deleting anything.
# The store is on OSDATA beside the key, or on the datastore on a host with no
# OSDATA. An old datastore copy can also remain if `relocate` never ran.
STORE_FILE=$("$HELPER" storepath 2>/dev/null)
OLD_STORE_FILE=$("$HELPER" storepath --legacy 2>/dev/null)
STORE_DIR=${STORE_FILE%/store.json}
KEY_FILE=$("$HELPER" keypath 2>/dev/null)
CONF_FILE=$("$HELPER" confpath 2>/dev/null)

rm -rf "$CONF_DIR" 2>/dev/null && log "removed $CONF_DIR"

if [ "$PURGE" = "1" ]; then
	# File by file, not rm -rf: on OSDATA the store directory is also the key's.
	for f in "$STORE_FILE" "$OLD_STORE_FILE"; do
		[ -n "$f" ] || continue
		d=$(dirname "$f")
		if [ -e "$f" ]; then
			rm -rf "$f" && log "purged enrolment store $f"
		fi
		rm -f "$f.tmp" "$d/.lock"
		rmdir "$d" 2>/dev/null
	done
	# The key is NOT under $CONF_DIR — it lives on OSDATA, so it has to be removed
	# explicitly or --purge would leave the seed key behind after deleting the
	# seeds it protects.
	# The config sits in the same directory as the key, so remove it before the
	# rmdir — otherwise --purge would leave the policy file behind.
	if [ -n "$CONF_FILE" ] && [ -f "$CONF_FILE" ]; then
		rm -f "$CONF_FILE" && log "purged config $CONF_FILE"
	fi
	if [ -n "$KEY_FILE" ] && [ -f "$KEY_FILE" ]; then
		rm -f "$KEY_FILE" && log "purged seed key $KEY_FILE"
		rmdir "$(dirname "$KEY_FILE")" 2>/dev/null
	fi
else
	# Both are kept, and they are kept *together* on purpose: the store is sealed
	# with that key, so discarding one would quietly turn "enrolment secrets kept"
	# into "everyone re-enrols".
	log "NOTE: enrolment secrets kept at ${STORE_DIR:-<osdata>/esxi-mfa}"
	log "      seed key kept at ${KEY_FILE:-<osdata>/esxi-mfa/seed.key}"
	log "      config kept at ${CONF_FILE:-<osdata>/esxi-mfa/esximfa.conf}"
	log "      re-run with --purge to delete all three"
fi

# Persists the removals — and, on a non-purge run, the kept key.
/sbin/auto-backup.sh >/dev/null 2>&1 || log "WARNING: auto-backup failed"

log ""
log "MFA removed from the login path. The VIB is still installed —"
log "removing it needs a reboot (its tardisk stays busy while sshd holds the"
log "mapping), but with the PAM line gone it is inert:"
log "    esxcli software vib remove -n esximfa"
exit 0
