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

trap 'exit 1' INT QUIT TSTP

# No terminal, no prompt: `ssh host 'cmd'`, scp and sftp pass through exactly as
# they did before this gate existed. The known and accepted gap — see
# mfa-profile.sh.
if [ "${ESXI_MFA_PASSED:-}" != "1" ] && [ -t 0 ]; then
	# Unexported, and this process is started by sshd with an environment the
	# client cannot add to (permituserenvironment no, no acceptenv). Lets the
	# check run in a shell that is not interactive.
	_esximfa_gate=1
	# On failure this exits, closing the session; it only returns on success.
	. /opt/esximfa/bin/mfa-profile.sh
	ESXI_MFA_PASSED=1
	export ESXI_MFA_PASSED
fi

trap - INT QUIT TSTP
if [ -n "${SSH_ORIGINAL_COMMAND:-}" ]; then
	exec "${SHELL:-/bin/sh}" -c "$SSH_ORIGINAL_COMMAND"
fi
exec "${SHELL:-/bin/sh}" -l
