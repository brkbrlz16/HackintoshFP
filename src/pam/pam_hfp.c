/* pam_hfp - fingerprint authentication through hfpd (OpenPAM module for macOS)
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Adapted from RidgeKey's pam_ridgekey (MIT, (c) labrouss): the XPC session,
 * the Ctrl-C handling and the module pinning are theirs.
 *
 * Use as a "sufficient" module in front of the password, in /etc/pam.d/sudo_local:
 *   auth       sufficient     /Library/Security/HackintoshFP/pam_hfp.so
 *
 * PAM_SUCCESS on a fingerprint match. Otherwise the stack falls through to the
 * normal password prompt:
 *   PAM_IGNORE    no fingers enrolled, remote session, daemon unreachable/busy,
 *                 timeout, Ctrl-C
 *   PAM_AUTH_ERR  fingers read but not recognised
 * When Touch ID's rules require the password (after a restart, after 48 hours,
 * after 5 unrecognised fingers), this module asks for it itself and, if it is
 * right, succeeds and turns fingerprint back on. A wrong one falls through to
 * the normal prompt.
 *
 * Options: timeout=N (seconds, default 20)  tries=N (default 3)
 *          allow_remote  nopassword (never prompt for the password here)
 *          debug  noop (load, then PAM_IGNORE - used by the load check)
 */
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <unistd.h>

#include <security/pam_appl.h>
#include <security/pam_modules.h>
#include <xpc/xpc.h>
#include <libproc.h>
#include <dispatch/dispatch.h>

#include "hfp-protocol.h"

#define HFP_PAM_EXPORT __attribute__((visibility("default")))

typedef struct {
    long timeout, tries;
    int  allow_remote, debug, noop, nopassword;
} Options;

static void parse_options(Options *o, int argc, const char **argv)
{
    o->timeout = 20; o->tries = 3;
    o->allow_remote = o->debug = o->noop = o->nopassword = 0;
    for (int i = 0; i < argc; i++) {
        if (!strncmp(argv[i], "timeout=", 8))      o->timeout = strtol(argv[i] + 8, NULL, 10);
        else if (!strncmp(argv[i], "tries=", 6))   o->tries = strtol(argv[i] + 6, NULL, 10);
        else if (!strcmp(argv[i], "allow_remote")) o->allow_remote = 1;
        else if (!strcmp(argv[i], "debug"))        o->debug = 1;
        else if (!strcmp(argv[i], "noop"))         o->noop = 1;
        else if (!strcmp(argv[i], "nopassword"))   o->nopassword = 1;
        else syslog(LOG_AUTHPRIV | LOG_WARNING, "pam_hfp: unknown option '%s'", argv[i]);
    }
    if (o->timeout < 3 || o->timeout > HFP_TIMEOUT_MAX) o->timeout = 20;
    if (o->tries < 1 || o->tries > HFP_TRIES_MAX) o->tries = 3;
}

static void dbg(const Options *o, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void dbg(const Options *o, const char *fmt, ...)
{
    if (!o->debug) return;
    va_list ap;
    va_start(ap, fmt);
    vsyslog(LOG_AUTHPRIV | LOG_DEBUG, fmt, ap);
    va_end(ap);
}

/* A line for the user: on the terminal when there is one (sudo). */
static int tty_say(const char *msg)
{
    int tty = open("/dev/tty", O_WRONLY | O_NOCTTY | O_CLOEXEC);
    if (tty < 0)
        return -1;
    dprintf(tty, "%s\n", msg);
    close(tty);
    return 0;
}

static void say(pam_handle_t *pamh, const char *msg)
{
    if (tty_say(msg) == 0)
        return;
    const void *item = NULL;
    if (pam_get_item(pamh, PAM_CONV, &item) != PAM_SUCCESS || !item)
        return;
    const struct pam_conv *conv = item;
    if (!conv->conv)
        return;
    struct pam_message m = { PAM_TEXT_INFO, (char *)msg };
    const struct pam_message *mp = &m;
    struct pam_response *resp = NULL;
    conv->conv(1, &mp, &resp, conv->appdata_ptr);
    if (resp) { free(resp->resp); free(resp); }
}

/* Ask for the password through the application (sudo prints "Password:"). */
static char *ask_password(pam_handle_t *pamh, const char *prompt)
{
    const void *item = NULL;
    if (pam_get_item(pamh, PAM_CONV, &item) != PAM_SUCCESS || !item)
        return NULL;
    const struct pam_conv *conv = item;
    if (!conv->conv)
        return NULL;
    struct pam_message m = { PAM_PROMPT_ECHO_OFF, (char *)prompt };
    const struct pam_message *mp = &m;
    struct pam_response *resp = NULL;
    if (conv->conv(1, &mp, &resp, conv->appdata_ptr) != PAM_SUCCESS || !resp)
        return NULL;
    char *pw = resp->resp;
    free(resp);
    return pw;
}

static int is_remote_session(pam_handle_t *pamh)
{
    const void *rhost = NULL;
    if (pam_get_item(pamh, PAM_RHOST, &rhost) == PAM_SUCCESS && rhost && *(const char *)rhost)
        return 1;
    return getenv("SSH_CONNECTION") || getenv("SSH_CLIENT") || getenv("SSH_TTY") ||
           pam_getenv(pamh, "SSH_CONNECTION") || pam_getenv(pamh, "SSH_TTY");
}

/* The XPC connection's last event can arrive after pam_end() dlclose()s us;
 * pin the module so its handler code stays mapped (RidgeKey saw sudo crash). */
static void pin_module(void)
{
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        Dl_info info;
        if (dladdr((const void *)pin_module, &info) && info.dli_fname)
            (void)dlopen(info.dli_fname, RTLD_LAZY | RTLD_NOLOAD | RTLD_NODELETE);
    });
}

typedef struct {
    xpc_connection_t     conn;
    dispatch_queue_t     queue;
    dispatch_semaphore_t done, closed;
    xpc_object_t         reply;
    volatile int         interrupted;
    int                  handler_pending;
} Session;

static void send_cancel(Session *s)
{
    xpc_object_t m = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_string(m, HFP_KEY_OP, HFP_OP_CANCEL);
    xpc_connection_send_message(s->conn, m);
    xpc_release(m);
}

static xpc_object_t call(Session *s, xpc_object_t msg, long wait_s)
{
    s->reply = NULL;
    xpc_connection_send_message_with_reply(s->conn, msg, s->queue, ^(xpc_object_t reply) {
        if (xpc_get_type(reply) == XPC_TYPE_DICTIONARY)
            s->reply = xpc_retain(reply);
        dispatch_semaphore_signal(s->done);
    });
    if (dispatch_semaphore_wait(s->done, dispatch_time(DISPATCH_TIME_NOW, wait_s * (int64_t)NSEC_PER_SEC)) != 0) {
        send_cancel(s);
        if (dispatch_semaphore_wait(s->done, dispatch_time(DISPATCH_TIME_NOW, 5 * (int64_t)NSEC_PER_SEC)) != 0) {
            s->handler_pending = 1;
            return NULL;
        }
        if (s->reply) xpc_release(s->reply);
        s->reply = NULL;
    }
    xpc_object_t r = s->reply;
    s->reply = NULL;
    return r;
}

/* 0.14.4: with no saved calibration hfpd first measures the empty reader - "keep your finger
 * off" is said instead of "Touch", and "Touch" once it's ready (its first "place" event). */
static int g_wait_ready;

static void on_event(xpc_object_t ev)
{
    const char *e = xpc_dictionary_get_string(ev, HFP_KEY_EVENT);
    const char *msg = xpc_dictionary_get_string(ev, HFP_KEY_MESSAGE);
    if (!e) return;
    if (!strcmp(e, HFP_EV_RETRY))
        tty_say(msg && !strcmp(msg, "not recognised - try again") ? "Fingerprint not recognised - try again"
                                                                   : (msg ? msg : "Try again"));
    else if (!strcmp(e, HFP_EV_PLACE) && g_wait_ready) {
        g_wait_ready = 0;
        tty_say("Touch the fingerprint reader now");
    } else if (!strcmp(e, HFP_EV_CALIBRATING)) {
        if (msg && strstr(msg, "keep your finger off"))
            return;                                   /* already said */
        if (!msg || strstr(msg, "no finger detected")) {
            tty_say("(Not feeling a finger - if one is resting on the reader, lift it off)");
        } else {
            char b[300];
            snprintf(b, sizeof(b), "(%s)", msg);
            tty_say(b);
        }
    }
}

/* The terminal app sudo was started from (for the GUI's panel): walk up the parent processes
 * to the first one inside an .app bundle. Empty when there is none (ssh, a script, ...). */
static void terminal_app(char *out, size_t cap)
{
    pid_t pid = getppid();
    out[0] = 0;
    for (int depth = 0; depth < 12 && pid > 1; depth++) {
        char path[PROC_PIDPATHINFO_MAXSIZE];
        if (proc_pidpath(pid, path, sizeof(path)) > 0) {
            char *a = strstr(path, ".app/");
            if (a) {
                a[4] = 0;
                snprintf(out, cap, "%s", path);
                return;
            }
        }
        struct proc_bsdinfo bi;
        if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bi, sizeof(bi)) != (int)sizeof(bi))
            return;
        pid = (pid_t)bi.pbi_ppid;
    }
}

static int run(pam_handle_t *pamh, const Options *o, const char *user)
{
    Session *s = calloc(1, sizeof(*s));
    if (!s)
        return PAM_IGNORE;
    int result = PAM_IGNORE;
    pin_module();
    s->queue = dispatch_queue_create("org.hackintoshfp.pam", DISPATCH_QUEUE_SERIAL);
    s->done = dispatch_semaphore_create(0);
    s->closed = dispatch_semaphore_create(0);
    s->conn = xpc_connection_create_mach_service(HFP_SERVICE_NAME, s->queue,
                                                 XPC_CONNECTION_MACH_SERVICE_PRIVILEGED);
    {
        dispatch_semaphore_t closed = s->closed;
        dispatch_retain(closed);
        xpc_connection_set_event_handler(s->conn, ^(xpc_object_t ev) {
            if (ev == XPC_ERROR_CONNECTION_INVALID) {
                dispatch_semaphore_signal(closed);
                dispatch_release(closed);
            } else if (xpc_get_type(ev) == XPC_TYPE_DICTIONARY) {
                on_event(ev);
            }
        });
    }
    xpc_connection_resume(s->conn);

    struct sigaction old_int, ign;
    memset(&ign, 0, sizeof(ign));
    ign.sa_handler = SIG_IGN;
    sigaction(SIGINT, &ign, &old_int);
    dispatch_source_t sigsrc = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, SIGINT, 0, s->queue);
    dispatch_source_set_event_handler(sigsrc, ^{ s->interrupted = 1; send_cancel(s); });
    dispatch_resume(sigsrc);

    xpc_object_t msg = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_string(msg, HFP_KEY_OP, HFP_OP_VERIFY);
    xpc_dictionary_set_string(msg, HFP_KEY_USER, user);
    xpc_dictionary_set_int64(msg, HFP_KEY_TIMEOUT, o->timeout);
    xpc_dictionary_set_int64(msg, HFP_KEY_TRIES, o->tries);
    {
        char app[1024];
        terminal_app(app, sizeof(app));
        xpc_dictionary_set_bool(msg, HFP_KEY_PROMPT, true);     /* the panel, if the GUI runs */
        xpc_dictionary_set_string(msg, HFP_KEY_CLIENT, app);
    }
    /* Only speak once we know there is something to touch: a quick list first. */
    xpc_object_t lm = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_string(lm, HFP_KEY_OP, HFP_OP_LIST);
    xpc_dictionary_set_string(lm, HFP_KEY_USER, user);
    xpc_object_t lr = call(s, lm, 5);
    xpc_release(lm);
    xpc_object_t fingers = lr ? xpc_dictionary_get_value(lr, HFP_KEY_FINGERS) : NULL;
    int have = fingers && xpc_get_type(fingers) == XPC_TYPE_ARRAY && xpc_array_get_count(fingers) > 0;
    if (lr) xpc_release(lr);

    xpc_object_t reply = NULL;
    if (have) {
        g_wait_ready = access(HFP_HOME "/baseline.bin", F_OK) != 0;
        say(pamh, g_wait_ready ? "Keep your finger off the reader for a moment (Ctrl-C to type your password)"
                               : "Touch the fingerprint reader (Ctrl-C to type your password)");
        reply = call(s, msg, o->timeout + 15);
    }
    xpc_release(msg);

    if (!have) {
        dbg(o, "pam_hfp: no fingers enrolled for %s (or daemon unreachable)", user);
    } else if (!reply) {
        dbg(o, "pam_hfp: no answer from hfpd");
    } else if (xpc_dictionary_get_bool(reply, HFP_KEY_OK)) {
        if (xpc_dictionary_get_bool(reply, HFP_KEY_MATCHED)) {
            syslog(LOG_AUTHPRIV | LOG_NOTICE, "pam_hfp: fingerprint match for %s (%s)", user,
                   xpc_dictionary_get_string(reply, HFP_KEY_LABEL));
            result = PAM_SUCCESS;
        } else {
            result = PAM_AUTH_ERR;
            say(pamh, "Fingerprint not recognised - type your password");
        }
    } else {
        const char *err = xpc_dictionary_get_string(reply, HFP_KEY_ERROR);
        dbg(o, "pam_hfp: %s: %s", err ? err : "?", xpc_dictionary_get_string(reply, HFP_KEY_MESSAGE));
        if (err && !strcmp(err, HFP_ERR_PASSWORD_REQUIRED) && !o->nopassword && !s->interrupted) {
            /* Touch ID's rules: the password now, and that turns fingerprint back on */
            const char *why = xpc_dictionary_get_string(reply, HFP_KEY_MESSAGE);
            say(pamh, why ? why : "Your password is required to enable fingerprint.");
            char *pw = ask_password(pamh, "Password:");
            if (pw && *pw) {
                xpc_object_t pm = xpc_dictionary_create(NULL, NULL, 0);
                xpc_dictionary_set_string(pm, HFP_KEY_OP, HFP_OP_PASSWORD);
                xpc_dictionary_set_string(pm, HFP_KEY_USER, user);
                xpc_dictionary_set_string(pm, HFP_KEY_PASSWORD, pw);
                xpc_object_t pr = call(s, pm, 15);
                xpc_release(pm);
                if (pr && xpc_dictionary_get_bool(pr, HFP_KEY_OK)) {
                    result = PAM_SUCCESS;
                    syslog(LOG_AUTHPRIV | LOG_NOTICE, "pam_hfp: password for %s; fingerprint re-enabled", user);
                } else {
                    result = PAM_AUTH_ERR;     /* the normal prompt asks again */
                }
                if (pr) xpc_release(pr);
            }
            if (pw) { memset(pw, 0, strlen(pw)); free(pw); }
        } else if (err && !strcmp(err, HFP_ERR_TIMEOUT)) {
            say(pamh, "No finger detected - type your password");
        } else if (err && !strcmp(err, HFP_ERR_USER_CANCELLED)) {
            /* Cancel in the panel: stop sudo here (PAM_ABORT ends the whole authentication) */
            say(pamh, "Cancelled.");
            result = PAM_ABORT;
        } else if (err && !strcmp(err, HFP_ERR_CANCELLED) && !s->interrupted) {
            say(pamh, "Type your password");          /* "Use Password..." in the panel */
        }
    }
    if (reply) xpc_release(reply);

    dispatch_source_cancel(sigsrc);
    dispatch_sync(s->queue, ^{ });
    dispatch_release(sigsrc);
    sigaction(SIGINT, &old_int, NULL);
    if (s->interrupted && result != PAM_SUCCESS && result != PAM_ABORT)
        result = PAM_IGNORE;

    xpc_connection_cancel(s->conn);
    dispatch_semaphore_wait(s->closed, dispatch_time(DISPATCH_TIME_NOW, 2 * (int64_t)NSEC_PER_SEC));
    if (!s->handler_pending) {
        xpc_release(s->conn);
        dispatch_release(s->done);
        dispatch_release(s->closed);
        dispatch_release(s->queue);
        free(s);
    }
    return result;
}

HFP_PAM_EXPORT int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    Options o;
    const char *user = NULL;
    (void)flags;
    parse_options(&o, argc, argv);
    if (o.noop)
        return PAM_IGNORE;
    if (pam_get_user(pamh, &user, NULL) != PAM_SUCCESS || !user || !*user)
        return PAM_IGNORE;
    if (!o.allow_remote && is_remote_session(pamh)) {
        dbg(&o, "pam_hfp: remote session for %s - skipping fingerprint", user);
        return PAM_IGNORE;
    }
    int rc = run(pamh, &o, user);
    dbg(&o, "pam_hfp: %s -> %d", user, rc);
    return rc;
}

HFP_PAM_EXPORT int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    (void)pamh; (void)flags; (void)argc; (void)argv;
    return PAM_SUCCESS;
}
