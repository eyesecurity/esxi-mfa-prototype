/* pam_esximfa — TOTP second factor for ESXi host logins (layer 1).
 *
 * Placed as the first rule of the `auth` stack in /etc/pam.d/system-auth-tally,
 * which is the only writable node in ESXi's PAM graph that every login traverses.
 *
 * Why a compiled module at all: VMware's pam_vmk_exec cannot reach the PAM
 * conversation (no tty, /dev/tty write fails, stdin read fails, stdout invisible,
 * no expose_authtok), so it can report and deny but never prompt. Only a real PAM
 * module can ask "Verification code:" inside the same SSH session.
 *
 * Delivery must be by VIB: execInstalledOnly=1 blocks dlopen of any shared object
 * not installed by one — proven with a byte-identical copy of pam_warn.so, which
 * is refused while the original loads. An unsigned CommunitySupported VIB is
 * enough; signing is only required under secure boot.
 *
 * Where it lands is a box with no clean way out. hostd cannot dlopen a PAM module
 * from /opt: with the module there, `requisite` denied every vSphere API login
 * even on branches that return PAM_SUCCESS immediately, while `optional` let them
 * through — the signature of a module PAM failed to load. sshd loads the same file
 * from /opt without complaint. /lib/security would be the natural home, but a
 * CommunitySupported VIB is not allowed to install there ('violates extensibility
 * rule checks'); third-party VIBs are confined to /opt. So the module ships to
 * /opt and the PAM line carries [success=ok module_unknown=ignore default=bad],
 * which ignores hostd's load failure while keeping a real rejection fatal wherever
 * the module does load. Consequence: the Web UI is not second-factored.
 *
 * ---------------------------------------------------------------------------
 * THE CRITICAL INVARIANT
 *
 * The "MFA already satisfied" flag is published with pam_putenv() from
 * pam_sm_authenticate ONLY, and pam_sm_setcred is a strict no-op.
 *
 * pam_env.so was tested for this job and leaks the flag to public-key logins:
 * OpenSSH calls pam_setcred() even for pubkey (where it never calls
 * pam_authenticate), pam_env implements setcred, and the variable duly appeared
 * in a pubkey session. Layer 2 would then have trusted a flag that pubkey logins
 * get for free — silently disabling MFA on the exact path layer 2 exists to
 * cover. Do not add setcred behaviour here.
 * ---------------------------------------------------------------------------
 *
 * Verification is delegated to /opt/eyemfa/bin/esximfa so the TOTP implementation
 * lives in one place rather than being written twice. Its exit codes are the
 * contract:
 *      0 accepted   1 rejected   2 not enrolled   3 internal error
 *      4 store not authenticated by the seed key
 *
 * Failure policy: wrong code fails CLOSED; our own malfunction fails OPEN. The
 * console and DCUI traverse this same stack, so a broken helper or unreadable
 * store must not lock every account out of the host with no way back in.
 *
 * rc 4 is the one exception to failing open. The enrolment store lives on a VMFS
 * datastore, which hostd serves to the Host Client and to /folder?dsName=... as
 * root, so it is writable by anyone who reaches that channel without a host shell
 * — and the Web UI is password-only by design. The helper therefore authenticates
 * the whole store with a subkey of the seed key, and rc 4 means the content was
 * not produced by a holder of that key: a forged enrolment, a plaintext seed
 * substituted for a sealed one, or an injected bypass hash. Failing open there
 * would grant exactly what the forgery was for, so it is a denial. The operator's
 * routes back in are unaffected: exempt accounts short-circuit above this,
 * public-key `ssh host 'cmd'` never enters the auth stack, and the PAM line itself
 * stays hot-editable.
 */

#include <security/pam_modules.h>

#include <ctype.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <syslog.h>
#include <unistd.h>

#define HELPER      "/opt/eyemfa/bin/esximfa"
#define FLAG_ENV    "EYE_MFA_PASSED=1"
#define MAX_CODE    64
#define PROMPT      "Verification code: "

/* exit codes from the helper */
#define HELPER_OK        0
#define HELPER_REJECT    1
#define HELPER_NOENROLL  2
#define HELPER_ERROR     3
#define HELPER_TAMPER    4
#define HELPER_TAMPER    4

struct opts {
    int require_enrollment; /* deny accounts with no seed (blocks backdoor accounts) */
    int deny_no_conv;       /* deny services that cannot carry a second factor       */
    int tries;
    const char *exempt;     /* comma-separated account names                          */
    const char *prompt_svcs;/* services where a prompt actually reaches a human       */
};

/* Services where the PAM conversation reaches a person who can type a code.
 *
 * This is an allowlist rather than "try prompting and see if it fails", because
 * on the vSphere API path the conversation does NOT fail: hostd installs a
 * conversation function that answers any ECHO_OFF prompt with the password it was
 * given. Our "Verification code:" prompt therefore comes back with the user's
 * password, which then fails validation — indistinguishable from a wrong code
 * unless we decide up front, by service, that no second factor is possible.
 *
 * Discovered the hard way: with a conv-failure-based check, allow_no_conv had no
 * effect and Web UI logins were denied through the retry loop instead. */
#define PROMPT_SVCS_DEFAULT "sshd,login,dcui"

/* Hand-rolled instead of atoi(). On a modern toolchain atoi() resolves to
 * __isoc23_strtol@GLIBC_2.38, which does not exist in ESXi's glibc 2.28 — the
 * module then fails to load with an opaque mapping error. Six lines here avoid a
 * whole class of build-host-versus-target skew. */
static int small_atoi(const char *s)
{
    int v = 0;

    if (!s)
        return 0;
    while (*s >= '0' && *s <= '9') {
        if (v > 99999)                 /* callers only ever want small numbers */
            return 999999;
        v = v * 10 + (*s - '0');
        s++;
    }
    return v;
}

static void parse_opts(int argc, const char **argv, struct opts *o)
{
    int i;
    o->require_enrollment = 1;
    /* Services that cannot carry a second factor (the Web UI / vSphere API) are
     * ALLOWED by default. Denying them blocks the Host Client outright, which is a
     * large operational cost for a path that grants no shell — and MFA there is
     * impossible anyway, since a SOAP login has nowhere to render a prompt.
     * Unenrolled accounts are still refused on those paths; see the ordering in
     * pam_sm_authenticate. Opt into denial with `deny_no_conv`. */
    o->deny_no_conv = 0;
    o->tries = 3;
    o->exempt = "vpxuser,dcui";
    o->prompt_svcs = PROMPT_SVCS_DEFAULT;

    for (i = 0; i < argc; i++) {
        if (!strncmp(argv[i], "exempt=", 7))
            o->exempt = argv[i] + 7;
        else if (!strncmp(argv[i], "tries=", 6))
            o->tries = small_atoi(argv[i] + 6);
        else if (!strcmp(argv[i], "allow_unenrolled"))
            o->require_enrollment = 0;
        else if (!strcmp(argv[i], "deny_no_conv"))
            o->deny_no_conv = 1;
        else if (!strncmp(argv[i], "prompt_services=", 16))
            o->prompt_svcs = argv[i] + 16;
    }
    if (o->tries < 1 || o->tries > 10)
        o->tries = 3;
}

static int in_list(const char *list, const char *name)
{
    const char *p = list;
    size_t n = strlen(name);

    while (p && *p) {
        const char *comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        if (len == n && !strncmp(p, name, n))
            return 1;
        if (!comma)
            break;
        p = comma + 1;
    }
    return 0;
}

/* Reject anything that is not a plausible code before it reaches the helper:
 * the value is attacker-controlled and ends up in an execv argument vector. */
static int code_is_sane(const char *s)
{
    size_t i, n = strlen(s);

    if (n == 0 || n >= MAX_CODE)
        return 0;
    for (i = 0; i < n; i++) {
        if (!isalnum((unsigned char)s[i]) && s[i] != '-')
            return 0;
    }
    return 1;
}

/* Run the helper. execv with a fixed argv and a scrubbed environment — never a
 * shell, so the code string can never be interpreted. */
static int run_helper(const char *verb, const char *user, const char *code)
{
    pid_t pid;
    int status;

    if (access(HELPER, X_OK) != 0)
        return HELPER_ERROR;

    pid = fork();
    if (pid < 0)
        return HELPER_ERROR;

    if (pid == 0) {
        char *const argv[] = { (char *)HELPER, (char *)verb,
                               (char *)user, (char *)code, NULL };
        char *const envp[] = { (char *)"PATH=/bin:/sbin", NULL };
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, 1);
            dup2(devnull, 2);
            if (devnull > 2)
                close(devnull);
        }
        execve(HELPER, argv, envp);
        _exit(HELPER_ERROR);
    }

    if (waitpid(pid, &status, 0) < 0)
        return HELPER_ERROR;
    if (!WIFEXITED(status))
        return HELPER_ERROR;
    return WEXITSTATUS(status);
}

static int ask(pam_handle_t *pamh, char **out)
{
    const struct pam_conv *conv = NULL;
    struct pam_message msg;
    const struct pam_message *msgp = &msg;
    struct pam_response *resp = NULL;

    *out = NULL;
    if (pam_get_item(pamh, PAM_CONV, (const void **)&conv) != PAM_SUCCESS || !conv || !conv->conv)
        return PAM_CONV_ERR;

    msg.msg_style = PAM_PROMPT_ECHO_OFF;
    msg.msg = PROMPT;

    if (conv->conv(1, &msgp, &resp, conv->appdata_ptr) != PAM_SUCCESS || !resp)
        return PAM_CONV_ERR;
    if (!resp->resp) {
        free(resp);
        return PAM_CONV_ERR;
    }
    *out = resp->resp;   /* caller frees */
    free(resp);
    return PAM_SUCCESS;
}

int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    struct opts o;
    const char *user = NULL, *svc = NULL, *rhost = NULL;
    int attempt, rc, verdict = PAM_AUTH_ERR;

    (void)flags;
    parse_opts(argc, argv, &o);

    if (pam_get_user(pamh, &user, NULL) != PAM_SUCCESS || !user)
        return PAM_SUCCESS;                         /* cannot identify: fail open */
    pam_get_item(pamh, PAM_SERVICE, (const void **)&svc);
    pam_get_item(pamh, PAM_RHOST, (const void **)&rhost);

    if (in_list(o.exempt, user)) {
        syslog(LOG_AUTH | LOG_INFO, "pam_esximfa: exempt user=%s svc=%s", user,
               svc ? svc : "?");
        return PAM_SUCCESS;
    }

    /* Is this account enrolled at all? A dedicated `probe` verb rather than a
     * junk `verify`: verify failures count against the helper's TOTP throttle, so
     * probing that way would lock an account out after a handful of ordinary
     * logins. Refusing unenrolled accounts is what makes an attacker-created
     * backdoor account unusable. */
    rc = run_helper("probe", user, "");
    if (rc == HELPER_TAMPER) {
        /* The store cannot answer "is this account enrolled?" either — the entry
         * being asked about may be the forgery. Deny rather than believe it. */
        syslog(LOG_AUTH | LOG_CRIT,
               "pam_esximfa: DENY store not authenticated user=%s svc=%s rhost=%s",
               user, svc ? svc : "?", rhost ? rhost : "local");
        return PAM_AUTH_ERR;
    }
    if (rc == HELPER_ERROR) {
        syslog(LOG_AUTH | LOG_ERR,
               "pam_esximfa: helper unusable, FAILING OPEN user=%s svc=%s", user,
               svc ? svc : "?");
        return PAM_SUCCESS;
    }
    if (rc == HELPER_NOENROLL) {
        if (o.require_enrollment) {
            syslog(LOG_AUTH | LOG_CRIT,
                   "pam_esximfa: DENY unenrolled user=%s svc=%s rhost=%s", user,
                   svc ? svc : "?", rhost ? rhost : "local");
            return PAM_USER_UNKNOWN;
        }
        syslog(LOG_AUTH | LOG_INFO, "pam_esximfa: allow unenrolled user=%s", user);
        return PAM_SUCCESS;
    }

    /* Only now consider whether this service can carry a second factor.
     *
     * Deliberately AFTER the enrolment check, not before. The Web UI is allowed by
     * default (it grants no shell, and a SOAP login has nowhere to render a
     * prompt), but an unenrolled account must still be refused there — logging in
     * to the Host Client with a freshly added backdoor account is exactly the
     * behaviour this is meant to stop. Checking the service first would have let
     * every unenrolled account straight through the API.
     *
     * The check is by service name rather than by "did the conversation fail",
     * because on the API path it does not fail: hostd answers any ECHO_OFF prompt
     * with the password it was given, so our prompt returns the password and looks
     * like a wrong code. */
    if (!in_list(o.prompt_svcs, svc ? svc : "")) {
        syslog(LOG_AUTH | LOG_INFO,
               "pam_esximfa: %s enrolled user=%s svc=%s rhost=%s (service cannot prompt)",
               o.deny_no_conv ? "DENY" : "allow", user, svc ? svc : "?",
               rhost ? rhost : "local");
        return o.deny_no_conv ? PAM_AUTH_ERR : PAM_SUCCESS;
    }

    for (attempt = 0; attempt < o.tries; attempt++) {
        char *code = NULL;

        if (ask(pamh, &code) != PAM_SUCCESS) {
            /* A service on the prompt allowlist whose conversation still failed:
             * the client hung up, or sshd could not reach the user. Fail closed —
             * we cannot have collected a factor. */
            syslog(LOG_AUTH | LOG_WARNING,
                   "pam_esximfa: conversation failed user=%s svc=%s rhost=%s", user,
                   svc ? svc : "?", rhost ? rhost : "local");
            return PAM_AUTH_ERR;
        }

        if (!code_is_sane(code)) {
            memset(code, 0, strlen(code));
            free(code);
            continue;
        }

        rc = run_helper("verify", user, code);
        memset(code, 0, strlen(code));
        free(code);

        if (rc == HELPER_OK) {
            verdict = PAM_SUCCESS;
            break;
        }
        if (rc == HELPER_TAMPER) {
            syslog(LOG_AUTH | LOG_CRIT,
                   "pam_esximfa: DENY store not authenticated mid-verify user=%s "
                   "svc=%s", user, svc ? svc : "?");
            return PAM_AUTH_ERR;
        }
        if (rc == HELPER_TAMPER) {
            syslog(LOG_AUTH | LOG_CRIT,
                   "pam_esximfa: DENY store not authenticated mid-verify user=%s "
                   "svc=%s", user, svc ? svc : "?");
            return PAM_AUTH_ERR;
        }
        if (rc == HELPER_ERROR) {
            syslog(LOG_AUTH | LOG_ERR,
                   "pam_esximfa: helper error mid-verify, FAILING OPEN user=%s", user);
            return PAM_SUCCESS;
        }
        syslog(LOG_AUTH | LOG_WARNING,
               "pam_esximfa: bad code user=%s svc=%s rhost=%s attempt=%d/%d", user,
               svc ? svc : "?", rhost ? rhost : "local", attempt + 1, o.tries);
    }

    if (verdict != PAM_SUCCESS) {
        syslog(LOG_AUTH | LOG_CRIT, "pam_esximfa: DENY user=%s svc=%s rhost=%s", user,
               svc ? svc : "?", rhost ? rhost : "local");
        return verdict;
    }

    /* Publish the flag so the profile prompt (layer 2) knows not to ask again.
     * ONLY here — see the invariant at the top of this file. */
    if (pam_putenv(pamh, FLAG_ENV) != PAM_SUCCESS)
        syslog(LOG_AUTH | LOG_ERR,
               "pam_esximfa: pam_putenv failed; layer 2 will prompt again for user=%s",
               user);

    syslog(LOG_AUTH | LOG_INFO, "pam_esximfa: OK user=%s svc=%s rhost=%s", user,
           svc ? svc : "?", rhost ? rhost : "local");
    return PAM_SUCCESS;
}

/* Deliberately does nothing. See the invariant at the top: OpenSSH calls
 * pam_setcred() for public-key logins too, so any environment set here would
 * hand pubkey sessions a forged "MFA passed" flag. */
int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    (void)pamh; (void)flags; (void)argc; (void)argv;
    return PAM_SUCCESS;
}
