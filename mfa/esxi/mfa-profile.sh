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
# It fires only when ESXI_MFA_PASSED is absent, so a password login that already
# satisfied layer 1 is not asked twice.
#
# This only runs for interactive *login* shells. `ssh host 'cmd'`, scp and sftp
# with a key never reach it; mfa-gate.sh refuses those unless the key is in
# EXEMPT_KEYS.
#
# Sourced, not executed — so it must not `exit` on the success path, and it must
# leave no stray variables or functions behind in the user's shell, except the two
# below that exist to stay there.

# Put the sshd gate back when it is gone. It lives in /etc/ssh/sshd_config, which
# the config store rebuilds on any `esxcli system ssh server config set` —
# dropping the gate until the next boot, and leaving public-key shells guarded
# only by this file, which a well-timed Ctrl+C skips. ESXi's ash has no
# PROMPT_COMMAND, no DEBUG trap and does not expand PS1, so there is no hook after
# every command. Next best: check at login, and wrap esxcli, the command that
# rebuilds the file. The shell is root (see the note on the exempt list below),
# so it can re-add the gate itself; it warns only if that fails.
# Interactive shells only — mfa-gate.sh sources this too, and scripts do not need
# it. Placed above the ESXI_MFA_PASSED test, because a gated login sets that flag.
case $- in
*i*)
	if [ -x /opt/esximfa/bin/mfa-gate.sh ]; then
		# Current = the stanza is there AND carries `disableforwarding yes`. A stanza
		# from before that line still lets `ssh -N` tunnel past the gate (issue #11).
		_esximfa_gate_current() {
			sed -n '/esxi-mfa begin/,/esxi-mfa end/p' /etc/ssh/sshd_config 2>/dev/null \
				| grep -q '^disableforwarding yes'
		}
		_esximfa_gate_check() {
			_esximfa_gate_current && return 0
			# --sshd, not --boot: re-adds the gate and touches nothing else.
			/opt/esximfa/bin/install.sh --sshd >/dev/null 2>&1
			if _esximfa_gate_current; then
				echo "NOTE: /etc/ssh/sshd_config lacked the current MFA gate (ESXi rebuilds that file); the MFA gate was re-added." >&2
				return 0
			fi
			echo "WARNING: the MFA gate is missing from /etc/ssh/sshd_config, and could not be" >&2
			echo "         re-added. Public-key SSH shells now rely on the profile prompt alone." >&2
			echo "         See why:  /opt/esximfa/bin/install.sh --sshd" >&2
			logger -t esximfa -p auth.warning "sshd gate missing from sshd_config, re-add failed" 2>/dev/null
			return 0
		}
		esxcli() {
			local _esximfa_rc
			/bin/esxcli "$@"
			_esximfa_rc=$?
			_esximfa_gate_check
			return $_esximfa_rc
		}
	fi
	;;
esac

# Already satisfied by the PAM layer? Then stay silent.
# The flag is only ever published by pam_esximfa.so's pam_sm_authenticate; nothing
# sets it for pubkey logins (see the invariant in pam_esximfa.c).
#
# The gate check runs only once a code has been accepted, here and at the bottom.
# Before that, the warning would tell an unauthenticated key holder that the
# Ctrl+C window is open.
if [ "${ESXI_MFA_PASSED:-}" = "1" ]; then
	type _esximfa_gate_check >/dev/null 2>&1 && _esximfa_gate_check
	return 0 2>/dev/null || true
else

# Ctrl+C at the prompt must end the session, not skip the check. With no trap, an
# interactive ash that takes SIGINT while sourcing a startup file abandons the
# file and drops straight to the prompt — a shell with no code asked for at all.
# Set first, before anything that could be interrupted; cleared at the bottom.
trap 'stty echo 2>/dev/null; echo >&2; echo "MFA interrupted — closing session." >&2; exit 1' INT QUIT TSTP

_esximfa_check() {
	_esximfa_helper=/opt/esximfa/bin/esximfa
	_esximfa_conf=/etc/esxi-mfa/esximfa.conf
	# $USER is set in an ESXi login shell — measured on 8.0U3 build-24677879 for a
	# non-root account too (both set to the account name, $0=-sh). LOGNAME is
	# the fallback because ESXi has NO id(1): not at /bin/id and not a busybox
	# applet, so the `/bin/id -un` this used to call was dead code, and every
	# session without $USER silently resolved to root.
	_esximfa_user="${USER:-${LOGNAME:-}}"
	if [ -z "$_esximfa_user" ]; then
		# Cannot tell who this is. Assume root as before rather than deny — the
		# console reaches this same path and a lockout is the worse failure — but
		# do not do it quietly.
		_esximfa_user=root
		echo "WARNING: MFA cannot identify this session; assuming root" >&2
		logger -t esximfa -p auth.crit "profile layer: no USER/LOGNAME, assuming root" 2>/dev/null
	fi

	# Non-interactive shell, or no terminal to prompt on: nothing we can do here.
	# Do NOT fail closed — a session with no tty is mfa-gate.sh's to judge
	# (EXEMPT_KEYS), and `ssh host 'cmd'` never sources this file anyway.
	# mfa-gate.sh sources this from a non-interactive shell on purpose, with a
	# terminal; only the tty test applies there.
	if [ "${_esximfa_gate:-}" != "1" ]; then
		case $- in
		*i*) ;;
		*) return 0 ;;
		esac
	fi
	[ -t 0 ] || return 0

	# Helper missing or unusable: fail OPEN and say so loudly. The console and
	# DCUI reach this same code path, so a broken install must not lock the host.
	if [ ! -x "$_esximfa_helper" ]; then
		echo "WARNING: MFA helper missing ($_esximfa_helper) — second factor NOT enforced" >&2
		logger -t esximfa -p auth.crit "profile layer: helper missing, failing open user=$_esximfa_user" 2>/dev/null
		return 0
	fi

	# The exempt list, from the SAME runtime config install.sh built the PAM line
	# from, with the same validation and the same fallback — so both layers reach
	# the same answer instead of each keeping its own idea of who is exempt.
	#
	# This file is root-owned 0600 and layer 2 runs in the logging-in user's shell,
	# which looks like it should not be able to read it. It can: measured on 8.0U3,
	# an ESXi account that can obtain a shell holds the Admin role and its shell
	# runs euid 0 whatever its /etc/passwd uid says (uid 1000, euid 0, /etc/shadow
	# readable), while an account with no role is refused login outright. There are
	# no unprivileged shell users to worry about.
	#
	# Reading /etc rather than the canonical copy is deliberate: write_conf()
	# refreshes /etc immediately before patch_pam() reads it, so this sees exactly
	# the snapshot layer 1 was built from. An edit that has not been applied yet
	# changes neither.
	#
	# NOT overridable by an environment variable, and neither is $_esximfa_helper: this
	# runs inside the user's own shell, so an override would let them nominate
	# their own exempt list.
	_esximfa_exempt=$(sed -n 's/^EXEMPT_USERS=//p' "$_esximfa_conf" 2>/dev/null \
	              | sed 's/"//g' | sed -n '1p')
	# Same charset gate as install.sh's patch_pam, and the same default when it
	# fails. vpxuser and dcui are in the default because gating them breaks vCenter
	# management and the DCUI respectively.
	case "$_esximfa_exempt" in
	"" | *[!A-Za-z0-9_.,-]*) _esximfa_exempt="vpxuser,dcui" ;;
	esac
	for _esximfa_x in $(echo "$_esximfa_exempt" | sed 's/,/ /g'); do
		if [ "$_esximfa_user" = "$_esximfa_x" ]; then
			logger -t esximfa -p auth.info "profile layer: exempt user=$_esximfa_user" 2>/dev/null
			return 0
		fi
	done

	# Unenrolled account: rc=2. Refuse it — this is what makes an
	# attacker-created backdoor account useless even over a planted key.
	# `probe`, not `verify`: a junk verify would count against the TOTP throttle.
	"$_esximfa_helper" probe "$_esximfa_user" >/dev/null 2>&1
	_esximfa_rc_probe=$?
	if [ $_esximfa_rc_probe -eq 2 ]; then
		echo
		echo "  This account is not enrolled for MFA and cannot open a shell."
		echo "  Enrol it from an already-authorised session:  esximfa enroll $_esximfa_user"
		echo
		logger -t esximfa -p auth.crit "profile layer: DENY unenrolled user=$_esximfa_user" 2>/dev/null
		return 1
	fi

	# rc=4: the enrolment store is not authenticated by the seed key, so nothing
	# in it can be trusted — including whether this account is enrolled at all.
	# This is the one condition that fails CLOSED rather than open, because the
	# store is writable off-host (Host Client datastore browser, /folder) and
	# failing open would hand over exactly what a forgery was for.
	if [ $_esximfa_rc_probe -eq 4 ]; then
		echo
		echo "  The MFA enrolment store is not authenticated and cannot be trusted."
		echo "  Refusing this login. Diagnose with:  esximfa status"
		echo
		logger -t esximfa -p auth.crit "profile layer: DENY store not authenticated user=$_esximfa_user" 2>/dev/null
		return 1
	fi

	_esximfa_n=0
	while [ $_esximfa_n -lt 3 ]; do
		_esximfa_n=$((_esximfa_n + 1))
		printf "Verification code: " >&2
		# Echo off while the code is typed. busybox ash has no `read -s`.
		stty -echo 2>/dev/null
		read -r _esximfa_code
		_esximfa_rc_read=$?
		stty echo 2>/dev/null
		echo >&2

		if [ $_esximfa_rc_read -ne 0 ]; then
			return 1
		fi

		"$_esximfa_helper" verify "$_esximfa_user" "$_esximfa_code" >/dev/null 2>&1
		_esximfa_rc=$?
		_esximfa_code=

		case $_esximfa_rc in
		0)
			logger -t esximfa -p auth.info "profile layer: OK user=$_esximfa_user" 2>/dev/null
			return 0
			;;
		3)
			echo "WARNING: MFA verification error — second factor NOT enforced" >&2
			logger -t esximfa -p auth.crit "profile layer: helper error, failing open user=$_esximfa_user" 2>/dev/null
			return 0
			;;
		4)
			# Store not authenticated. Deny immediately rather than retrying: no
			# number of correct codes can make an untrusted store trustworthy.
			echo "The MFA enrolment store is not authenticated — refusing this login." >&2
			logger -t esximfa -p auth.crit "profile layer: DENY store not authenticated user=$_esximfa_user" 2>/dev/null
			return 1
			;;
		*)
			echo "Invalid code." >&2
			logger -t esximfa -p auth.warning "profile layer: bad code user=$_esximfa_user attempt=$_esximfa_n" 2>/dev/null
			;;
		esac
	done

	logger -t esximfa -p auth.crit "profile layer: DENY user=$_esximfa_user (3 bad codes)" 2>/dev/null
	return 1
}

if ! _esximfa_check; then
	echo "MFA failed — closing session." >&2
	# This is a login shell, so exiting ends the session. `exit` is correct here
	# even though the file is sourced: we want the shell gone.
	sleep 1
	exit 1
fi

trap - INT QUIT TSTP
type _esximfa_gate_check >/dev/null 2>&1 && _esximfa_gate_check
unset -f _esximfa_check 2>/dev/null
unset _esximfa_helper _esximfa_conf _esximfa_exempt _esximfa_user _esximfa_code _esximfa_n _esximfa_rc \
      _esximfa_rc_read _esximfa_rc_probe _esximfa_x 2>/dev/null

fi
