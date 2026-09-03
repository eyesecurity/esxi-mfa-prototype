#!/bin/sh
# mfa-profile.sh — TOTP prompt for interactive login shells (layer 2).
#
# Sourced from /etc/profile.local, which /etc/profile sources for login shells.
# Its whole reason to exist is the public-key hole: OpenSSH never calls
# pam_authenticate for `publickey`, so layer 1 (pam_esximfa.so) is not invoked at
# all for key-based logins. Anyone who plants a key in
# /etc/ssh/keys-root/authorized_keys would otherwise walk straight past MFA — and
# planting a key is a standard ESXi persistence step.
#
# It fires only when EYE_MFA_PASSED is absent, so a password login that already
# satisfied layer 1 is not asked twice.
#
# KNOWN AND ACCEPTED GAP: this only runs for interactive *login* shells.
# `ssh host 'cmd'`, scp and sftp with a planted key are not covered. Closing that
# would mean denying pubkey outright at the account phase.
#
# Sourced, not executed — so it must not `exit` on the success path, and it must
# leave no stray variables or functions behind in the user's shell.

# Already satisfied by the PAM layer? Then stay silent.
# The flag is only ever published by pam_esximfa.so's pam_sm_authenticate; nothing
# sets it for pubkey logins (see the invariant in pam_esximfa.c).
if [ "${EYE_MFA_PASSED:-}" = "1" ]; then
	return 0 2>/dev/null || true
else

_eye_mfa_check() {
	_eye_helper=/opt/eyemfa/bin/esximfa
	_eye_user="${USER:-$(/bin/id -un 2>/dev/null)}"
	[ -n "$_eye_user" ] || _eye_user=root

	# Non-interactive shell, or no terminal to prompt on: nothing we can do here.
	# Do NOT fail closed — a shell with no tty is the accepted gap, and denying it
	# would break every automated path without actually adding security (the
	# attacker simply uses `ssh host 'cmd'`, which never sources this file).
	case $- in
	*i*) ;;
	*) return 0 ;;
	esac
	[ -t 0 ] || return 0

	# Helper missing or unusable: fail OPEN and say so loudly. The console and
	# DCUI reach this same code path, so a broken install must not lock the host.
	if [ ! -x "$_eye_helper" ]; then
		echo "WARNING: MFA helper missing ($_eye_helper) — second factor NOT enforced" >&2
		logger -t esximfa -p auth.crit "profile layer: helper missing, failing open user=$_eye_user" 2>/dev/null
		return 0
	fi

	# Exempt the service accounts. vpxuser and dcui never get an interactive login
	# shell in normal operation, but if they somehow do, gating them breaks vCenter
	# management and the console respectively.
	for _eye_x in vpxuser dcui; do
		if [ "$_eye_user" = "$_eye_x" ]; then
			return 0
		fi
	done

	# Unenrolled account: rc=2. Refuse it — this is what makes an
	# attacker-created backdoor account useless even over a planted key.
	# `probe`, not `verify`: a junk verify would count against the TOTP throttle.
	"$_eye_helper" probe "$_eye_user" >/dev/null 2>&1
	_eye_rc_probe=$?
	if [ $_eye_rc_probe -eq 2 ]; then
		echo
		echo "  This account is not enrolled for MFA and cannot open a shell."
		echo "  Enrol it from an already-authorised session:  esximfa enroll $_eye_user"
		echo
		logger -t esximfa -p auth.crit "profile layer: DENY unenrolled user=$_eye_user" 2>/dev/null
		return 1
	fi

	# rc=4: the enrolment store is not authenticated by the seed key, so nothing
	# in it can be trusted — including whether this account is enrolled at all.
	# This is the one condition that fails CLOSED rather than open, because the
	# store is writable off-host (Host Client datastore browser, /folder) and
	# failing open would hand over exactly what a forgery was for.
	if [ $_eye_rc_probe -eq 4 ]; then
		echo
		echo "  The MFA enrolment store is not authenticated and cannot be trusted."
		echo "  Refusing this login. Diagnose with:  esximfa status"
		echo
		logger -t esximfa -p auth.crit "profile layer: DENY store not authenticated user=$_eye_user" 2>/dev/null
		return 1
	fi

	_eye_n=0
	while [ $_eye_n -lt 3 ]; do
		_eye_n=$((_eye_n + 1))
		printf "Verification code: " >&2
		# Echo off while the code is typed. busybox ash has no `read -s`.
		stty -echo 2>/dev/null
		read -r _eye_code
		_eye_rc_read=$?
		stty echo 2>/dev/null
		echo >&2

		if [ $_eye_rc_read -ne 0 ]; then
			return 1
		fi

		"$_eye_helper" verify "$_eye_user" "$_eye_code" >/dev/null 2>&1
		_eye_rc=$?
		_eye_code=

		case $_eye_rc in
		0)
			logger -t esximfa -p auth.info "profile layer: OK user=$_eye_user" 2>/dev/null
			return 0
			;;
		3)
			echo "WARNING: MFA verification error — second factor NOT enforced" >&2
			logger -t esximfa -p auth.crit "profile layer: helper error, failing open user=$_eye_user" 2>/dev/null
			return 0
			;;
		4)
			# Store not authenticated. Deny immediately rather than retrying: no
			# number of correct codes can make an untrusted store trustworthy.
			echo "The MFA enrolment store is not authenticated — refusing this login." >&2
			logger -t esximfa -p auth.crit "profile layer: DENY store not authenticated user=$_eye_user" 2>/dev/null
			return 1
			;;
		*)
			echo "Invalid code." >&2
			logger -t esximfa -p auth.warning "profile layer: bad code user=$_eye_user attempt=$_eye_n" 2>/dev/null
			;;
		esac
	done

	logger -t esximfa -p auth.crit "profile layer: DENY user=$_eye_user (3 bad codes)" 2>/dev/null
	return 1
}

if ! _eye_mfa_check; then
	echo "MFA failed — closing session." >&2
	# This is a login shell, so exiting ends the session. `exit` is correct here
	# even though the file is sourced: we want the shell gone.
	sleep 1
	exit 1
fi

unset -f _eye_mfa_check 2>/dev/null
unset _eye_helper _eye_user _eye_code _eye_n _eye_rc _eye_rc_read _eye_rc_probe _eye_x 2>/dev/null

fi
