#!/bin/sh
# mfa-gate.sh — layer 2 for SSH, run as sshd's ForceCommand before any shell.
#
# mfa-profile.sh alone cannot hold the line on SSH. It runs from /etc/profile.local,
# so it only starts once the login shell is already up and working through
# /etc/profile — and an interactive ash that takes Ctrl+C while sourcing a startup
# file abandons the file and drops to its prompt. Its trap covers the code prompt,
# but not the time before the trap is set, and on ESXi that is not short: /etc/profile
# runs ps, esxcfg-advcfg and vsish first. Sending Ctrl+C non-stop at login gets a
# shell.
#
# Here the check runs in a NON-interactive shell, before the user's shell exists.
# SIGINT has nothing to fall back to: it ends this process, and the session with
# it. Only after a code verifies is the shell started (or the command run), with
# ESXI_MFA_PASSED set so profile.local does not ask a second time.
#
# It also covers `ssh -t host <cmd>`, which never reads /etc/profile and so was
# never prompted at all — an interactive shell for anyone with a planted key.
#
# Wired in by install.sh as a line in /etc/ssh/sshd_config. The config store owns
# that file (no esxcli key exists for ForceCommand), regenerates it at boot and on
# any `esxcli system ssh server config set`, and install.sh --boot puts the line
# back. The line itself falls back to plain sshd behaviour if this file is gone,
# so a removed VIB cannot leave SSH refusing every login.
#
# Sessions with no terminal cannot be prompted: `ssh host 'cmd'`, `ssh -T`, scp
# and sftp. With a password they arrive here having passed layer 1. With a key
# they used to pass straight through — a planted key was a full root command
# channel without a code. Key logins are now refused unless the account is in
# EXEMPT_USERS or the key's fingerprint is in EXEMPT_KEYS, and logged either way.
# The key comes from sshd (`exposeauthinfo yes`, written in the same stanza as
# the ForceCommand), not from anything in authorized_keys: whoever can plant a
# key can write any marker on the same line. EXEMPT_KEYS lives in the config on
# OSDATA, beside EXEMPT_USERS and for the same reason.

_esximfa_conf=/etc/esxi-mfa/esximfa.conf
_esximfa_keygen=/usr/lib/vmware/openssh/bin/ssh-keygen

# Returns only when the session may go on; otherwise ends it.
_esximfa_notty() {
	_esximfa_user="${USER:-${LOGNAME:-}}"
	_esximfa_from="${SSH_CONNECTION%% *}"
	# The command is the client's choice and goes to syslog: one line, bounded.
	# awk, not tr: ESXi's busybox has no tr.
	_esximfa_cmd=$(printf '%s\n' "${SSH_ORIGINAL_COMMAND:-(shell)}" \
	              | awk '{ gsub(/[\r\t]/, " "); printf "%s%s", (NR > 1 ? " " : ""), $0 }' \
	              | cut -c1-200)

	# Same parse, validation and fallback as mfa-profile.sh and install.sh.
	_esximfa_exempt=$(sed -n 's/^EXEMPT_USERS=//p' "$_esximfa_conf" 2>/dev/null \
	              | sed 's/"//g' | sed -n '1p')
	case "$_esximfa_exempt" in
	"" | *[!A-Za-z0-9_.,-]*) _esximfa_exempt="vpxuser,dcui" ;;
	esac
	for _esximfa_x in $(echo "$_esximfa_exempt" | sed 's/,/ /g'); do
		if [ "$_esximfa_user" = "$_esximfa_x" ]; then
			logger -t esximfa -p auth.info "sshd gate: no-tty ALLOW exempt user=$_esximfa_user from=$_esximfa_from cmd=$_esximfa_cmd" 2>/dev/null
			return 0
		fi
	done

	# No key in the session: a password or keyboard-interactive login, which is
	# layer 1's to judge. It normally arrives with ESXI_MFA_PASSED and never gets
	# here; it does when layer 1 is disarmed or in monitor mode, and refusing it
	# then would turn a disarm into a lockout of password scp.
	if [ -r "${SSH_USER_AUTH:-}" ] && ! grep -q '^publickey ' "$SSH_USER_AUTH"; then
		logger -t esximfa -p auth.info "sshd gate: no-tty ALLOW no key user=$_esximfa_user from=$_esximfa_from cmd=$_esximfa_cmd" 2>/dev/null
		return 0
	fi

	# The key(s) this session authenticated with. Unset when exposeauthinfo is
	# off, which leaves nothing to match: refused, and the log says why.
	_esximfa_fps=
	if [ -n "${SSH_USER_AUTH:-}" ] && [ -r "$SSH_USER_AUTH" ]; then
		_esximfa_fps=$(sed -n 's/^publickey //p' "$SSH_USER_AUTH" \
		              | "$_esximfa_keygen" -lf - 2>/dev/null | awk '{ print $2 }')
	fi

	# SHA256:<base64> entries, comma-separated. Anything else rejects the whole
	# value, like EXEMPT_USERS — but with no fallback, as there is no default key.
	# Blanks dropped: a space after a comma is an easy slip, and harmless here.
	_esximfa_keys=$(sed -n 's/^EXEMPT_KEYS=//p' "$_esximfa_conf" 2>/dev/null \
	              | awk '{ gsub(/[" \t\r]/, ""); print; exit }')
	case "$_esximfa_keys" in
	*[!A-Za-z0-9+/:,]*)
		logger -t esximfa -p auth.warning "sshd gate: EXEMPT_KEYS has invalid characters, ignored" 2>/dev/null
		_esximfa_keys= ;;
	esac
	for _esximfa_fp in $_esximfa_fps; do
		for _esximfa_x in $(echo "$_esximfa_keys" | sed 's/,/ /g'); do
			if [ "$_esximfa_fp" = "$_esximfa_x" ]; then
				logger -t esximfa -p auth.info "sshd gate: no-tty ALLOW exempt key=$_esximfa_fp user=$_esximfa_user from=$_esximfa_from cmd=$_esximfa_cmd" 2>/dev/null
				return 0
			fi
		done
	done

	_esximfa_fps=$(echo $_esximfa_fps)
	logger -t esximfa -p auth.crit "sshd gate: no-tty DENY user=$_esximfa_user from=$_esximfa_from key=${_esximfa_fps:-unknown} cmd=$_esximfa_cmd" 2>/dev/null
	echo "MFA: a key login without a terminal needs a key listed in EXEMPT_KEYS." >&2
	echo "     Use 'ssh -t' to be asked for a code instead.${_esximfa_fps:+ This key: $_esximfa_fps}" >&2
	exit 1
}

trap 'exit 1' INT QUIT TSTP

if [ "${ESXI_MFA_PASSED:-}" != "1" ]; then
	if [ -t 0 ]; then
		# Unexported, and this process is started by sshd with an environment the
		# client cannot add to (permituserenvironment no, no acceptenv). Lets the
		# check run in a shell that is not interactive.
		_esximfa_gate=1
		# On failure this exits, closing the session; it only returns on success.
		. /opt/esximfa/bin/mfa-profile.sh
		ESXI_MFA_PASSED=1
		export ESXI_MFA_PASSED
	else
		_esximfa_notty
	fi
fi

trap - INT QUIT TSTP
if [ -n "${SSH_ORIGINAL_COMMAND:-}" ]; then
	exec "${SHELL:-/bin/sh}" -c "$SSH_ORIGINAL_COMMAND"
fi
exec "${SHELL:-/bin/sh}" -l
