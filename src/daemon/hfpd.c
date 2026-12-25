/* hfpd - the fingerprint daemon: owns the Goodix reader and answers
 * enroll / verify requests from the sudo module, the command line tool and
 * (later) the lock screen, admin dialogs and the settings pane.
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * The request handling, permission model and XPC usage follow RidgeKey's
 * ridgekeyd (MIT, (c) labrouss); the sensor side is this project's own
 * (host-side matching, so templates live here, not on the reader).
 *
 * Threads: requests are handled on the main queue; anything that touches the
 * reader runs on one serial "sensor" queue, one operation at a time.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <signal.h>
#include <unistd.h>
#include <pwd.h>
#include <time.h>
#include <pthread.h>
#include <sys/stat.h>
#include <xpc/xpc.h>
#include <dispatch/dispatch.h>

#include "hfp-protocol.h"
#include "hfp_engine.h"
#include "hfp_store.h"
#include "hfp_policy.h"
#include "hfpd_sys.h"
#include "hfpd_secret.h"
#include "hfpd_peer.h"
#include "hfpd_prompt.h"
#include "hfp_settings.h"
#include "fp_base.h"
#include <grp.h>
#include <spawn.h>
#include <fcntl.h>
#include <dirent.h>
#include <sys/wait.h>
#include <membership.h>
#include "fp_usb.h"
#include "fp_enroll.h"
#include "fp_capture.h"
#include "hfp_logrotate.h"
#include "hfp_usbidle.h"
#include <utmpx.h>
#include <libproc.h>

/* ------------------------------------------------------------------ log */

static void logf_(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void logf_(const char *fmt, ...)
{
    char ts[32];
    time_t now = time(NULL);
    struct tm tmv;
    localtime_r(&now, &tmv);
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tmv);
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "%s hfpd: ", ts);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
}

/* ---------------------------------------------------------------- state */

static dispatch_queue_t q_main, q_sensor;
static hfp_engine       g_engine;             /* sensor queue only (cancel: any) */
static hfp_policy       g_policy;
static pthread_mutex_t  g_policy_lock = PTHREAD_MUTEX_INITIALIZER;
static hfp_console      g_console = { HFP_NO_CONSOLE_USER, 0 };
static uid_t            g_autologin = HFP_NO_CONSOLE_USER;
static int              g_first_console = 1;  /* the first session since boot not yet seen */
static int              g_device_ok = -1;     /* last known: -1 unknown, 0 missing, 1 ok */
/* Something hfpd itself changed that the lock-screen message depends on: check it on the next
 * one-second tick instead of waiting for the 15-second one. */
static volatile int      g_lm_kick;
static int              g_paired = -1;
static unsigned         g_idle_gen;           /* sensor queue */
static volatile int     g_sleeping;           /* between "will sleep" and the wake re-check */
static volatile time_t  g_sleep_at;
/* "going to sleep" expires on its own (by the wall clock), in case a wake event is missed */
static time_t g_wake_at;     /* wake notification; 0 while asleep */
/* Asleep, or awake but the reader isn't back yet (the safety limit: 30 s after wake). */
#define SLEEPING() (g_sleeping && (!g_wake_at || time(NULL) - g_wake_at < 30))

enum { OP_ENROLL = 1, OP_VERIFY, OP_IDENTIFY, OP_UNLOCK, OP_AUTHORIZE, OP_AUTOFILL, OP_WAKE,
       OP_CALIBRATE, OP_WHICH };

#define AUTH_TIMEOUT   20      /* admin dialogs: then the normal password dialog */
#define AUTH_TRIES     3       /* wrong fingers allowed there */
#define REUSE_SECONDS  15      /* one touch covers the follow-up requests of one action */
#define REUSE_MAX      6

typedef struct op {
    int               kind;
    xpc_connection_t  conn;
    xpc_object_t      req;
    uid_t             uid;          /* target user (verify/enroll/unlock) */
    char              user[64];
    char              label[HFP_LABEL_MAX + 1];
    int               timeout, tries, presses;
    char              right[256], client[1024];   /* authorize */
    int64_t           client_pid;
    hfp_prompt       *prompt;
    xpc_connection_t  prompt_conn;   /* the GUI's prompt app showing this request, if any */
    volatile int      user_cancel;   /* the prompt app's Cancel (not "Use Password") */
    int               want_pause;    /* enroll: stop between the rounds until "continue" */
    volatile int      cont;          /* ... and here it is */
    unsigned          gen;
} op;

static op *g_busy;                            /* main queue */
static volatile time_t g_last_use;            /* when an operation last ended (time(NULL)) */
static xpc_connection_t g_prompt_conn;        /* main queue: the GUI's prompt app, if running */
extern char **environ;
static unsigned g_op_gen;                     /* main queue */

/* a fingerprint unlock just happened: that unlock is not a password use */
static pthread_mutex_t g_misc_lock = PTHREAD_MUTEX_INITIALIZER;
static uid_t  g_finger_unlock_uid = (uid_t)-1;
static time_t g_finger_unlock_at;
static long   g_finger_unlock_ms;            /* CLOCK_MONOTONIC ms of that match (timing log) */

/* the last admin approval, for follow-up requests from the same app (g_misc_lock) */
static struct {
    char    user[64], client[1024];
    int64_t pid;
    uid_t   console;
    time_t  when;
    int     uses;
} g_reuse;

/* wrong-password throttling, per user (main queue) */
typedef struct { uid_t uid; int wrong; time_t first, until; } pw_throttle;
static pw_throttle g_throttle[32];

static int64_t now_s(void) { return (int64_t)time(NULL); }

static void policy_save_locked(void)
{
    g_lm_kick = 1;
    if (hfp_policy_save(HFP_POLICY_FILE, &g_policy) != 0)
        logf_("could not save the policy state");
}

static int policy_state(uid_t uid)
{
    pthread_mutex_lock(&g_policy_lock);
    int s = hfp_policy_check(&g_policy, uid, now_s());
    pthread_mutex_unlock(&g_policy_lock);
    return s;
}

static void policy_password(uid_t uid, const char *why)
{
    pthread_mutex_lock(&g_policy_lock);
    hfp_policy_password_ok(&g_policy, uid, now_s());
    policy_save_locked();
    pthread_mutex_unlock(&g_policy_lock);
    logf_("password used by uid %u (%s): fingerprint enabled", (unsigned)uid, why);
}

static int user_is_admin(uid_t uid)
{
    struct group *g = getgrnam("admin");
    uuid_t uu, gu;
    int member = 0;
    if (!g || mbr_uid_to_uuid(uid, uu) != 0 || mbr_gid_to_uuid(g->gr_gid, gu) != 0)
        return 0;
    return mbr_check_membership(uu, gu, &member) == 0 && member;
}

/* ------------------------------------------------------------ settings */

static void user_settings_path(uid_t uid, char *out, size_t cap)
{
    char d[400];
    snprintf(d, sizeof(d), "%s/%u", HFP_USERS_DIR, (unsigned)uid);
    mkdir(d, 0700);
    snprintf(out, cap, "%s/%s", d, HFP_USER_SETTINGS);
}

static int user_setting(uid_t uid, const char *key, int def)
{
    char p[512];
    user_settings_path(uid, p, sizeof(p));
    return hfp_settings_bool(p, key, def);
}

static int sudo_enabled(void)
{
    FILE *f = fopen("/etc/pam.d/sudo_local", "r");
    char line[512];
    int on = 0;
    if (!f)
        return 0;
    while (fgets(line, sizeof(line), f)) {
        const char *p = line + strspn(line, " \t");
        if (*p != '#' && strstr(p, "pam_hfp.so")) on = 1;
    }
    fclose(f);
    return on;
}

static int admin_enabled(void)
{
    DIR *d = opendir(HFP_SUPPORT_DIR "/authdb");
    struct dirent *e;
    int on = 0;
    if (!d)
        return 0;
    while (!on && (e = readdir(d))) {
        size_t n = strlen(e->d_name);
        on = n > 6 && !strcmp(e->d_name + n - 6, ".plist");
    }
    closedir(d);
    return on;
}

/* ------------------------------------------------------------ stored password out of date */

/* Users whose stored login password no longer works (they changed their login password). Main
 * queue. The lock screen then doesn't wait for a finger at all (typing it would fail), the
 * lock-screen hint goes, and the person is told once in a while to update it. */
static struct { uid_t uid; int outdated; time_t told; } g_pwstate[16];

static int pwstate_slot(uid_t uid, int create)
{
    int free_i = -1;
    for (int i = 0; i < 16; i++) {
        if (g_pwstate[i].uid == uid && (g_pwstate[i].outdated || g_pwstate[i].told)) return i;
        if (free_i < 0 && !g_pwstate[i].outdated && !g_pwstate[i].told) free_i = i;
    }
    if (!create || free_i < 0) return -1;
    g_pwstate[free_i].uid = uid;
    return free_i;
}

static int pw_outdated(uid_t uid)
{
    int i = pwstate_slot(uid, 0);
    return i >= 0 && g_pwstate[i].outdated;
}

/* Main queue. Tells the person (an on-screen notice) at most every 4 hours. */
static void pw_mark(uid_t uid, int outdated, const char *how)
{
    int i = pwstate_slot(uid, outdated);
    if (i < 0) return;
    int was = g_pwstate[i].outdated;
    g_pwstate[i].outdated = outdated;
    if (!outdated) {
        if (was) logf_("stored password of uid %u works again (%s)", (unsigned)uid, how);
        g_pwstate[i].told = 0;
        return;
    }
    if (!was) logf_("stored password of uid %u no longer works (%s): fingerprint unlock paused until "
                    "it's updated", (unsigned)uid, how);
    hfp_console cs = hfp_console_get();
    if (cs.uid == uid && !cs.locked && time(NULL) - g_pwstate[i].told > 4 * 3600) {
        g_pwstate[i].told = time(NULL);
        hfp_notice("Fingerprint unlock is paused",
                   "Your login password has changed, so the copy the lock screen types for you no "
                   "longer works.\n\nTo use your fingerprint again, open System Settings > "
                   "Fingerprint & Password and click Update next to \"Login password for the lock "
                   "screen\" (or run: hfpctl password set).");
    }
}

/* After the password was used (login, unlock): is the stored copy still right? Off the main
 * queue (PAM takes a moment). */
static void check_stored_password_later(uid_t uid, const char *why)
{
    struct passwd *pw = getpwuid(uid);
    if (!pw || !hfp_secret_exists(pw->pw_name))
        return;
    char *name = strdup(pw->pw_name);
    if (!name)
        return;
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_LOW, 0), ^{
        char *spw = hfp_secret_load(name, NULL);
        int ok = spw && hfp_check_password(name, spw);
        int known = spw != NULL;
        hfp_secret_free(spw);
        free(name);
        if (known)
            dispatch_async(q_main, ^{ pw_mark(uid, !ok, why); });
    });
}

/* ------------------------------------------------------------ lock-screen message */

#define LM_NORMAL "\xF0\x9F\xAB\x86 Touch the fingerprint sensor to unlock"
#define LM_NORMAL_OLD "\xF0\x9F\xAB\x86 Touch the fingerprint reader to unlock"   /* up to 0.14.14 */
#define LM_PASSWORD "\xF0\x9F\xAB\x86 Your password is required to turn on fingerprint unlock"
#define LM_MISS_OLD "\xF0\x9F\xAB\x86 Not recognised. Try again."   /* 0.13: recognised, never written */

static char   g_lm_last[256];    /* main queue: what we last wrote ("" = none of ours) */

static int lm_ours(const char *t)
{
    return !strcmp(t, LM_NORMAL) || !strcmp(t, LM_NORMAL_OLD) || !strcmp(t, LM_PASSWORD) ||
           !strcmp(t, LM_MISS_OLD);
}

/* The person's own message from before we took over (NULL when there was none). */
static const char *lm_original(void)
{
    static char saved[300];
    if (hfp_settings_get(HFP_SETTINGS_FILE, "lock-message-saved", saved, sizeof(saved)) == 0 &&
        saved[0] == '1' && saved[1])
        return saved + 1;
    return NULL;
}

static void lm_write(const char *text)
{
    /* compare with what's really there: System Settings may have replaced it meanwhile */
    char cur[256] = "";
    if (hfp_lw_text_get(cur, sizeof(cur)) != 0) cur[0] = 0;
    if (!strcmp(cur, text ? text : "")) {
        snprintf(g_lm_last, sizeof(g_lm_last), "%s", cur);    /* already right */
        return;
    }
    /* the same write at most every 30 s (if macOS reads back something else, don't spin) */
    static char   last_text[256] = "\x01";
    static time_t last_at;
    if (!strcmp(last_text, text ? text : "") && time(NULL) - last_at < 30)
        return;
    snprintf(last_text, sizeof(last_text), "%s", text ? text : "");
    last_at = time(NULL);
    /* A failed write is only reported when the retry 30 s later fails too: while macOS shuts
     * down or logs out it refuses the write, and nothing is wrong (startup writes it again). */
    static int failed;
    if (hfp_lw_text_set(text) == 0) {
        snprintf(g_lm_last, sizeof(g_lm_last), "%s", text ? text : "");
        char check[256] = "";
        int back = hfp_lw_text_get(check, sizeof(check));
        logf_("lock-screen message: %s%s%s", text ? "\"" : "(none)", text ? text : "", text ? "\"" : "");
        if (text && (back != 0 || strcmp(check, text))) {
            if (failed++)
                logf_("lock-screen message: written, but reading it back gives \"%s\"", back == 0 ? check : "(nothing)");
        } else
            failed = 0;
    } else if (failed++) {
        logf_("could not set the lock-screen message");
    }
}

static int pw_outdated(uid_t uid);

/* Keep the message in step with Touch ID's rules. Main queue, every second.
 * macOS reads the message once, as the screen locks, and never redraws it while locked. So it's
 * only changed while the screen is unlocked, to what will be true when it next locks:
 *   - "Touch the fingerprint sensor to unlock" when a finger can unlock;
 *   - "Your password is required..." when it's switched on but Touch ID's rules want the
 *     password (48 hours, a logout);
 *   - the person's own message (or none) when fingerprint unlock can't be used at all, and at
 *     the login window (macOS says itself that the password is needed there). */
static void lm_update(hfp_console now)
{
    if (!hfp_settings_bool(HFP_SETTINGS_FILE, HFP_SET_LOCK_MESSAGE, 0))
        return;
    /* Someone (System Settings > Lock Screen) set their own text since our last write: that's
     * the person's message now - keep it, to show when ours doesn't apply and to put back when
     * our switch goes off. (Our own writes are recognised by g_lm_last.) */
    char cur[256] = "";
    if (hfp_lw_text_get(cur, sizeof(cur)) == 0 && cur[0] && !lm_ours(cur) && strcmp(cur, g_lm_last)) {
        const char *orig = lm_original();
        if (!orig || strcmp(orig, cur)) {
            char rec[300];
            snprintf(rec, sizeof(rec), "1%s", cur);
            hfp_settings_set(HFP_SETTINGS_FILE, "lock-message-saved", rec);
            logf_("lock-screen message: kept your own message \"%s\" for when ours doesn't apply", cur);
        }
        snprintf(g_lm_last, sizeof(g_lm_last), "%s", cur);
    }

    uid_t u = now.uid;
    if (u == HFP_NO_CONSOLE_USER) {
        lm_write(lm_original());           /* login window: macOS asks for the password itself */
        return;
    }
    if (now.locked)
        return;                            /* already shown: a change now would never appear */
    struct passwd *pw = getpwuid(u);
    int ready = pw && hfp_store_count(u) > 0 && user_setting(u, HFP_SET_UNLOCK, 0) &&
                hfp_secret_exists(pw->pw_name) && !pw_outdated(u) && g_device_ok != 0;
    if (!ready)
        lm_write(lm_original());           /* can't unlock by fingerprint at all */
    else if (policy_state(u) == HFP_POL_OK)
        lm_write(LM_NORMAL);
    else
        lm_write(LM_PASSWORD);             /* 48 hours / logout (a restart: login window above) */
}

static void lm_enable(int on)
{
    char cur[256] = "";
    if (on) {
        if (hfp_lw_text_get(cur, sizeof(cur)) != 0) cur[0] = 0;
        if (!lm_ours(cur)) {          /* keep the person's own message to put it back later */
            char saved[300];
            snprintf(saved, sizeof(saved), "%c%s", cur[0] ? '1' : '0', cur);
            hfp_settings_set(HFP_SETTINGS_FILE, "lock-message-saved", saved);
        }
        hfp_settings_set(HFP_SETTINGS_FILE, HFP_SET_LOCK_MESSAGE, "1");
        g_lm_last[0] = 1;             /* force a write */
        g_lm_last[1] = 0;
        lm_update(hfp_console_get());
    } else {
        /* one last look while still on: a message of your own set since the last check (every
         * 15 s since 0.14.16) is kept and is what goes back */
        lm_update(hfp_console_get());
        hfp_settings_set(HFP_SETTINGS_FILE, HFP_SET_LOCK_MESSAGE, "0");
        hfp_lw_text_set(lm_original());
        g_lm_last[0] = 0;
    }
}

/* ------------------------------------------------------------ replies */

static xpc_object_t reply_new(xpc_object_t req)
{
    xpc_object_t r = xpc_dictionary_create_reply(req);
    if (r)
        xpc_dictionary_set_bool(r, HFP_KEY_OK, true);
    return r;
}

static void reply_send(xpc_connection_t c, xpc_object_t r)
{
    if (!r)
        return;
    xpc_connection_send_message(c, r);
    xpc_release(r);
}

static void reply_error(xpc_connection_t c, xpc_object_t req, const char *code,
                        const char *fmt, ...) __attribute__((format(printf, 4, 5)));
static void reply_error(xpc_connection_t c, xpc_object_t req, const char *code,
                        const char *fmt, ...)
{
    char msg[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    xpc_object_t r = xpc_dictionary_create_reply(req);
    if (!r)
        return;
    xpc_dictionary_set_bool(r, HFP_KEY_OK, false);
    xpc_dictionary_set_string(r, HFP_KEY_ERROR, code);
    xpc_dictionary_set_string(r, HFP_KEY_MESSAGE, msg);
    reply_send(c, r);
}

static void reply_pw_required(xpc_connection_t c, xpc_object_t req, int state)
{
    const char *why = hfp_policy_reason(state);
    const char *text =
        state == HFP_POL_RESTART  ? "Your password is required to enable fingerprint." :
        state == HFP_POL_48H      ? "Your password is required: it hasn't been used for 48 hours." :
                                    "Your password is required after too many attempts.";
    xpc_object_t r = xpc_dictionary_create_reply(req);
    if (!r)
        return;
    xpc_dictionary_set_bool(r, HFP_KEY_OK, false);
    xpc_dictionary_set_string(r, HFP_KEY_ERROR, HFP_ERR_PASSWORD_REQUIRED);
    xpc_dictionary_set_string(r, HFP_KEY_REASON, why ? why : "");
    xpc_dictionary_set_string(r, HFP_KEY_MESSAGE, text);
    reply_send(c, r);
}

static void send_event(xpc_connection_t c, const hfp_event *e)
{
    xpc_object_t m = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_string(m, HFP_KEY_EVENT, e->ev);
    if (e->stages) {
        xpc_dictionary_set_int64(m, HFP_KEY_STAGE, e->stage);
        xpc_dictionary_set_int64(m, HFP_KEY_STAGES, e->stages);
    }
    if (e->round)
        xpc_dictionary_set_int64(m, HFP_KEY_ROUND, e->round);
    if (e->message)
        xpc_dictionary_set_string(m, HFP_KEY_MESSAGE, e->message);
    xpc_connection_send_message(c, m);
    xpc_release(m);
}

static const char *engine_err_code(int r)
{
    switch (r) {
    case HFP_E_TIMEOUT:   return HFP_ERR_TIMEOUT;
    case HFP_E_CANCELLED: return HFP_ERR_CANCELLED;
    case HFP_E_NO_DEVICE: return HFP_ERR_NO_DEVICE;
    default:              return HFP_ERR_FAILED;
    }
}

/* -------------------------------------------------------------- users */

/* The user a request is about. Non-root callers may only name themselves. */
static int resolve_user(xpc_connection_t c, xpc_object_t req, uid_t *uid, char *name, size_t cap)
{
    uid_t caller = xpc_connection_get_euid(c);
    const char *u = xpc_dictionary_get_string(req, HFP_KEY_USER);
    struct passwd *pw = u && *u ? getpwnam(u) : getpwuid(caller);
    if (!pw) {
        reply_error(c, req, HFP_ERR_NOT_FOUND, "no such user");
        return -1;
    }
    if (caller != 0 && pw->pw_uid != caller) {
        reply_error(c, req, HFP_ERR_PERMISSION, "only root can act for another user");
        return -1;
    }
    *uid = pw->pw_uid;
    snprintf(name, cap, "%s", pw->pw_name);
    return 0;
}

static pw_throttle *throttle_for(uid_t uid)
{
    pw_throttle *free_slot = NULL;
    for (size_t i = 0; i < sizeof(g_throttle) / sizeof(g_throttle[0]); i++) {
        int used = g_throttle[i].wrong || g_throttle[i].until;
        if (used && g_throttle[i].uid == uid) return &g_throttle[i];
        if (!used && !free_slot) free_slot = &g_throttle[i];
    }
    if (!free_slot) free_slot = &g_throttle[0];
    memset(free_slot, 0, sizeof(*free_slot));
    free_slot->uid = uid;
    return free_slot;
}

/* Check a password against the account, with throttling. Replies on failure.
 * On success it counts as using the password (fingerprint back on). 0 = ok. */
static int check_password_req(xpc_connection_t c, xpc_object_t req, uid_t uid, const char *user,
                              const char *why)
{
    pw_throttle *t = throttle_for(uid);
    time_t now = time(NULL);
    if (t->until > now) {
        reply_error(c, req, HFP_ERR_LOCKED_OUT, "too many wrong passwords - try again in %ld s",
                    (long)(t->until - now));
        return -1;
    }
    const char *pw = xpc_dictionary_get_string(req, HFP_KEY_PASSWORD);
    if (!pw || !*pw) {
        reply_error(c, req, HFP_ERR_BAD_PASSWORD, "your password is required");
        return -1;
    }
    if (!hfp_check_password(user, pw)) {
        if (!t->wrong || now - t->first > 600) { t->wrong = 0; t->first = now; }
        t->uid = uid;
        if (++t->wrong >= 5) { t->until = now + 60; t->wrong = 0; }
        logf_("wrong password for %s (%s)", user, why);
        reply_error(c, req, HFP_ERR_BAD_PASSWORD, "that is not the login password of %s", user);
        return -1;
    }
    memset(t, 0, sizeof(*t));
    policy_password(uid, why);                      /* a password use re-enables fingerprint */
    return 0;
}

/* Non-root callers must send their password; root may act without one. */
static int require_password(xpc_connection_t c, xpc_object_t req, uid_t uid, const char *user,
                            const char *why)
{
    if (xpc_connection_get_euid(c) == 0 && !xpc_dictionary_get_string(req, HFP_KEY_PASSWORD))
        return 0;
    return check_password_req(c, req, uid, user, why);
}

/* ---------------------------------------------------------- sensor ops */

static int usage_last_hour(void);
static int suspended_last_hour(void);
static int g_awake_idle;        /* seconds the reader has stayed powered while released */
static volatile int g_trace;           /* "sudo hfpctl debug on": the detailed reader log */

/* USB suspend (default on): macOS's own idle suspend (hfp_usbidle). hfpd holds interface 0 of
 * the reader with a 2 s idle timeout; once the session is closed (5 s after the last use) macOS
 * suspends the reader - and the whole XHC1 controller with it - and resumes it by itself when
 * the next session starts. hfpd never suspends or resumes it by hand. */
static int usb_suspend_on(void)
{
    return hfp_settings_bool(HFP_SETTINGS_FILE, HFP_SET_USB_SUSPEND, 1);
}

static void trace_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void trace_log(const char *fmt, ...)
{
    if (!g_trace)
        return;
    char b[600];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(b, sizeof(b), fmt, ap);
    va_end(ap);
    logf_("debug: %s", b);
}

static void engine_log(const char *msg)
{
    logf_("reader: %s", msg);
}

/* fp_usb: the reader refused the CDC set-up without interface 0 - lend it to the session */
static int lend_iface0(void)
{
    int r = hfp_usbidle_yield();
    static int said;
    if (r == 0 && !said++)
        logf_("USB: the reader wanted interface 0 for its set-up - lent to each session "
              "(said once)");
    return r;
}

/* Sensor queue: a few seconds after the reader was last used (or appeared: startup, wake),
 * let go of it and suspend it. */
static void schedule_idle_close(void)
{
    unsigned gen = ++g_idle_gen;
    int delay = usb_suspend_on() ? 5 : 20;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)delay * NSEC_PER_SEC), q_sensor, ^{
        if (gen != g_idle_gen)
            return;
        int was_open = g_engine.open;
        if (was_open)
            hfp_engine_idle(&g_engine);    /* not watching for a finger: it can't wake itself */
        int held = usb_suspend_on() && hfp_usbidle_take();
        if (was_open)
            logf_("idle: reader released%s", held ? " (macOS suspends it when idle)" : "");
    });
}

static const char *op_name(int kind);

static void ev_cb(void *ctx, const hfp_event *e)
{
    op *o = ctx;
    send_event(o->conn, e);
    /* what the reader reports while waiting: so a touch that "does nothing" shows up here */
    if (!strcmp(e->ev, HFP_EV_CALIBRATING) || (!strcmp(e->ev, HFP_EV_LIFT) && e->message))
        logf_("%s: %s", op_name(o->kind), e->message ? e->message : "measuring the empty reader");
    if ((o->prompt || o->prompt_conn) && !strcmp(e->ev, HFP_EV_RETRY)) {
        char msg[400];
        snprintf(msg, sizeof(msg), "Not recognized. Try again (%d of %d).", e->stage + 1, e->stages);
        if (o->prompt_conn) {
            xpc_object_t m = xpc_dictionary_create(NULL, NULL, 0);
            xpc_dictionary_set_string(m, HFP_KEY_EVENT, HFP_EV_PROMPT_UPDATE);
            xpc_dictionary_set_int64(m, HFP_KEY_GEN, o->gen);
            xpc_dictionary_set_string(m, HFP_KEY_MESSAGE, msg);
            xpc_connection_send_message(o->prompt_conn, m);
            xpc_release(m);
        } else {
            char full[480];
            snprintf(full, sizeof(full), "%s\n\nOr choose Use Password.", msg);
            hfp_prompt_update(o->prompt, full);
        }
    }
}

static const char *op_name(int kind)
{
    switch (kind) {
    case OP_ENROLL: return "enroll";
    case OP_VERIFY: return "verify";
    case OP_IDENTIFY: return "identify";
    case OP_UNLOCK: return "unlock";
    case OP_AUTHORIZE: return "authorize";
    case OP_AUTOFILL: return "autofill";
    case OP_WAKE: return "wake";
    case OP_CALIBRATE: return "calibrate";
    case OP_WHICH: return "which-finger";
    default: return "op";
    }
}

static int fail_cb(void *ctx)
{
    op *o = ctx;
    logf_("%s: press not recognised (score %d, needs %d)", op_name(o->kind), g_engine.last_score,
          g_engine.threshold);
    if (o->kind != OP_VERIFY && o->kind != OP_UNLOCK && o->kind != OP_AUTOFILL)
        return 0;
    pthread_mutex_lock(&g_policy_lock);
    int st = hfp_policy_failed(&g_policy, o->uid, now_s());
    policy_save_locked();
    pthread_mutex_unlock(&g_policy_lock);
    return st != HFP_POL_OK;
}

static void op_free(op *o)
{
    if (o->prompt)
        hfp_prompt_close(o->prompt);
    if (o->prompt_conn) {
        xpc_object_t m = xpc_dictionary_create(NULL, NULL, 0);
        xpc_dictionary_set_string(m, HFP_KEY_EVENT, HFP_EV_PROMPT_CLOSE);
        xpc_dictionary_set_int64(m, HFP_KEY_GEN, o->gen);
        xpc_connection_send_message(o->prompt_conn, m);
        xpc_release(m);
        xpc_release(o->prompt_conn);
    }
    xpc_release(o->conn);
    xpc_release(o->req);
    free(o);
}

/* unlock: after a match for the locked console user, hand the stored password to the agent */
static void release_password(op *o)
{
    hfp_console cs = hfp_console_get();
    int autofill = o->kind == OP_AUTOFILL;
    if (cs.uid != o->uid || (autofill ? cs.locked : !cs.locked)) {
        reply_error(o->conn, o->req, HFP_ERR_NOT_LOCKED, autofill ? "the screen is locked now"
                    : "the screen is no longer locked for this user");
        return;
    }
    int missing = 0;
    char *pw = hfp_secret_load(o->user, &missing);
    if (!pw) {
        reply_error(o->conn, o->req, missing ? HFP_ERR_NO_PASSWORD : HFP_ERR_STORAGE,
                    missing ? "no stored password - run: hfpctl password set" : "cannot read the stored password");
        return;
    }
    if (!hfp_check_password(o->user, pw)) {
        hfp_secret_free(pw);
        reply_error(o->conn, o->req, HFP_ERR_PASSWORD_OUTDATED,
                    "the stored password no longer works - run: hfpctl password set");
        uid_t u = o->uid;
        dispatch_async(q_main, ^{ pw_mark(u, 1, "a finger matched, but the stored password failed"); });
        return;
    }
    if (!autofill) {
        pthread_mutex_lock(&g_misc_lock);
        g_finger_unlock_uid = o->uid;
        g_finger_unlock_at = time(NULL);
        g_finger_unlock_ms = hfp_engine_now_ms();
        pthread_mutex_unlock(&g_misc_lock);
    }
    xpc_object_t rep = reply_new(o->req);
    xpc_dictionary_set_bool(rep, HFP_KEY_MATCHED, true);
    xpc_dictionary_set_string(rep, HFP_KEY_PASSWORD, pw);
    hfp_secret_free(pw);
    reply_send(o->conn, rep);
    logf_("%s: fingerprint matched for %s - password released to the agent",
          autofill ? "autofill" : "unlock", o->user);
}

/* authorize: an administrator's finger matched - their password, for macOS to verify */
static void release_admin_password(op *o, uid_t uid)
{
    struct passwd *pwd = getpwuid(uid);
    if (!pwd || !user_is_admin(uid)) {
        reply_error(o->conn, o->req, HFP_ERR_NOT_ADMIN, "%s is not an administrator",
                    pwd ? pwd->pw_name : "the matched user");
        return;
    }
    char name[64];
    snprintf(name, sizeof(name), "%s", pwd->pw_name);
    int missing = 0;
    char *pw = hfp_secret_load(name, &missing);
    if (!pw) {
        reply_error(o->conn, o->req, missing ? HFP_ERR_NO_PASSWORD : HFP_ERR_STORAGE,
                    "no usable stored password for %s", name);
        return;
    }
    if (!hfp_check_password(name, pw)) {
        hfp_secret_free(pw);
        reply_error(o->conn, o->req, HFP_ERR_PASSWORD_OUTDATED, "the stored password of %s no longer works", name);
        dispatch_async(q_main, ^{ pw_mark(uid, 1, "an admin finger matched, but the stored password failed"); });
        return;
    }
    xpc_object_t rep = reply_new(o->req);
    xpc_dictionary_set_string(rep, HFP_KEY_USER, name);
    xpc_dictionary_set_string(rep, HFP_KEY_PASSWORD, pw);
    hfp_secret_free(pw);
    reply_send(o->conn, rep);
    logf_("authorize: fingerprint matched admin %s for %s - password released to the plugin",
          name, o->right[0] ? o->right : "?");
    pthread_mutex_lock(&g_misc_lock);
    memset(&g_reuse, 0, sizeof(g_reuse));
    if (o->client[0] && o->client_pid > 0) {      /* otherwise follow-ups can't be told apart */
        snprintf(g_reuse.user, sizeof(g_reuse.user), "%s", name);
        snprintf(g_reuse.client, sizeof(g_reuse.client), "%s", o->client);
        g_reuse.pid = o->client_pid;
        g_reuse.console = hfp_console_get().uid;
        g_reuse.when = time(NULL);
    }
    pthread_mutex_unlock(&g_misc_lock);
}

static void reply_match(op *o, const hfp_cand *m, int score)
{
    char label[HFP_LABEL_MAX + 1] = "";
    hfp_finger f[HFP_FINGERS_MAX];
    int nf = hfp_store_list(m->uid, f, HFP_FINGERS_MAX);
    for (int i = 0; i < nf; i++)
        if (f[i].id == m->id) snprintf(label, sizeof(label), "%s", f[i].label);
    struct passwd *pw = getpwuid(m->uid);
    xpc_object_t rep = reply_new(o->req);
    xpc_dictionary_set_bool(rep, HFP_KEY_MATCHED, true);
    xpc_dictionary_set_string(rep, HFP_KEY_USER, pw ? pw->pw_name : "");
    xpc_dictionary_set_int64(rep, HFP_KEY_ID, m->id);
    xpc_dictionary_set_string(rep, HFP_KEY_LABEL, label);
    xpc_dictionary_set_int64(rep, HFP_KEY_SCORE, score);
    reply_send(o->conn, rep);
    logf_("%s: match for %s (finger %d, score %d)",
          o->kind == OP_VERIFY ? "verify" : "identify", pw ? pw->pw_name : "?", m->id, score);
}

/* Runs on the sensor queue; always replies. */
/* enroll: "Adjust Your Grip" - wait for the client's "continue" (2 minutes at most). */
static int pause_cb(void *ctx)
{
    op *o = ctx;
    if (!o->want_pause)
        return 0;
    logf_("enroll: round 1 done - waiting for Continue");
    for (int i = 0; i < 1200; i++) {
        if (g_engine.cancel) return HFP_E_CANCELLED;
        if (o->cont) return 0;
        usleep(100 * 1000);
    }
    logf_("enroll: nobody continued - stopped");
    return HFP_E_TIMEOUT;
}

static int  g_wake_armed;          /* main queue: the reader watched for a touch over this sleep */
static long g_wake_ms;             /* CLOCK_MONOTONIC ms of the last wake (timing log) */

static void run_op(op *o)
{
    int r = 0;
    long t_wait = hfp_engine_now_ms();
    unsigned frames0 = fp_capture_frames;
    g_engine.quiet_recals = 0;
    /* one full reset at most every 10 minutes: an empty lock screen is silent too */
    if (g_engine.full_resets && hfp_engine_now_ms() - g_engine.full_reset_ms > 10 * 60 * 1000L)
        g_engine.full_resets = 0;
    /* sudo touch /usr/local/hackintoshfp/debug-images: keep every image in the log folder */
    if (access(HFP_HOME "/debug-images", F_OK) == 0)
        snprintf(g_engine.dump_dir, sizeof(g_engine.dump_dir), "%s/images", HFP_LOG_DIR);
    else
        g_engine.dump_dir[0] = 0;
    /* No saved calibration: the session about to open measures the empty reader first (well
     * under a second). Say so, so nobody touches the reader during it. */
    if (!g_engine.open && access(fp_base_path(), F_OK) != 0) {
        hfp_event ev = { .ev = HFP_EV_CALIBRATING, .message = "keep your finger off the reader" };
        if (o->kind != OP_WAKE && o->kind != OP_WHICH) ev_cb(o, &ev);
        if (o->kind != OP_WHICH)
            logf_("calibrating the reader (no saved calibration) - finger off, please");
    }
    if (o->kind == OP_CALIBRATE) {
        g_engine.press_quiet_ms = 5000;
        r = hfp_engine_calibrate(&g_engine, ev_cb, o);
        if (r == 0) {
            reply_send(o->conn, reply_new(o->req));
            logf_("calibrate: new calibration measured and confirmed");
        } else {
            reply_error(o->conn, o->req, engine_err_code(r), "%s",
                        r == HFP_E_TIMEOUT ? "no touch to confirm - the previous calibration is kept"
                                           : (g_engine.err[0] ? g_engine.err : "calibration failed"));
            logf_("calibrate: not completed (%d)", r);
        }
    } else if (o->kind == OP_WAKE) {
        g_engine.press_quiet_ms = 30000;
        r = hfp_engine_wait_touch(&g_engine, o->timeout, NULL, NULL);
        if (r == 0) {
            reply_send(o->conn, reply_new(o->req));
            logf_("wake: touch on a dark display");
        } else {
            reply_error(o->conn, o->req, engine_err_code(r), "no touch");
        }
    } else if (o->kind == OP_ENROLL) {
        fp_tmpl t;
        g_engine.press_quiet_ms = 5000;   /* as the command line had it (not a leftover 30 s) */
        g_engine.pause = pause_cb;
        r = hfp_engine_enroll(&g_engine, o->presses, &t, ev_cb, o);
        g_engine.pause = NULL;
        if (r == 0) {
            int id = 0;
            if (hfp_store_add(o->uid, o->label, &t, &id) != 0) {
                reply_error(o->conn, o->req, HFP_ERR_STORAGE, "could not save the fingerprint");
            } else {
                xpc_object_t rep = reply_new(o->req);
                xpc_dictionary_set_int64(rep, HFP_KEY_ID, id);
                xpc_dictionary_set_string(rep, HFP_KEY_LABEL, o->label);
                reply_send(o->conn, rep);
                logf_("enrolled '%s' (id %d) for %s", o->label, id, o->user);
                g_lm_kick = 1;
            }
            fp_tmpl_free(&t);
        } else {
            reply_error(o->conn, o->req, engine_err_code(r), "%s",
                        g_engine.err[0] ? g_engine.err : "enrollment did not finish");
        }
    } else {
        /* candidates: one user's fingers (verify) or every enabled user's (identify) */
        static hfp_cand cands[256];
        int n = 0;
        uid_t users[64];
        int nu = 0;
        if (o->kind == OP_VERIFY || o->kind == OP_UNLOCK || o->kind == OP_AUTOFILL ||
            o->kind == OP_WHICH) { users[0] = o->uid; nu = 1; }
        else nu = hfp_store_users(users, 64);
        for (int u = 0; u < nu; u++) {
            if ((o->kind == OP_IDENTIFY || o->kind == OP_AUTHORIZE) &&
                policy_state(users[u]) != HFP_POL_OK)
                continue;                                /* that user must type a password */
            if (o->kind == OP_AUTHORIZE) {
                struct passwd *pw = getpwuid(users[u]);
                if (!pw || !user_is_admin(users[u]) || !hfp_secret_exists(pw->pw_name))
                    continue;                            /* can't approve admin requests */
            }
            hfp_finger f[HFP_FINGERS_MAX];
            int nf = hfp_store_list(users[u], f, HFP_FINGERS_MAX);
            for (int i = 0; i < nf && n < 256; i++) {
                memset(&cands[n], 0, sizeof(cands[n]));
                if (hfp_store_load(users[u], f[i].id, &cands[n].t) == 0) {
                    cands[n].uid = users[u];
                    cands[n].id = f[i].id;
                    n++;
                }
            }
        }
        if (n == 0 && o->kind == OP_WHICH) {
            reply_error(o->conn, o->req, HFP_ERR_NO_PRINTS, "no fingerprints enrolled");
        } else if (o->kind == OP_WHICH) {
            /* the pane, while open: which of this person's fingers is on the reader. Nothing is
             * approved, learned or counted (no attempt, no policy change), and nothing logged -
             * it runs in a loop for as long as the pane is open */
            int match = -1, score = 0;
            g_engine.press_quiet_ms = 30000;
            r = hfp_engine_verify(&g_engine, cands, n, o->timeout, 1, NULL, NULL, NULL,
                                  &match, &score);
            if (r == 0 && match >= 0) {
                hfp_cand *m = &cands[match];
                char label[HFP_LABEL_MAX + 1] = "";
                hfp_finger f[HFP_FINGERS_MAX];
                int nf = hfp_store_list(m->uid, f, HFP_FINGERS_MAX);
                for (int i = 0; i < nf; i++)
                    if (f[i].id == m->id) snprintf(label, sizeof(label), "%s", f[i].label);
                xpc_object_t rep = reply_new(o->req);
                xpc_dictionary_set_bool(rep, HFP_KEY_MATCHED, true);
                xpc_dictionary_set_int64(rep, HFP_KEY_ID, m->id);
                xpc_dictionary_set_string(rep, HFP_KEY_LABEL, label);
                reply_send(o->conn, rep);
            } else if (r == HFP_E_NO_MATCH) {
                xpc_object_t rep = reply_new(o->req);
                xpc_dictionary_set_bool(rep, HFP_KEY_MATCHED, false);
                reply_send(o->conn, rep);
            } else {
                reply_error(o->conn, o->req, engine_err_code(r), "%s",
                            g_engine.err[0] ? g_engine.err : "no finger read");
            }
        } else if (n == 0) {
            reply_error(o->conn, o->req, HFP_ERR_NO_PRINTS,
                        o->kind == OP_AUTHORIZE ? "no administrator with fingers and a stored password"
                                                : "no fingerprints enrolled");
        } else {
            int match = -1, score = 0;
            logf_("%s: waiting for a finger (%d fingerprint%s, %d s, %d %s)", op_name(o->kind), n,
                  n == 1 ? "" : "s", o->timeout, o->tries, o->tries == 1 ? "try" : "tries");
            /* the lock screen can wait a long time: don't recalibrate every few seconds */
            g_engine.press_quiet_ms = o->kind == OP_UNLOCK ? 30000 : 5000;
            if (o->kind == OP_UNLOCK)
                o->tries = 1;
            r = hfp_engine_verify(&g_engine, cands, n, o->timeout, o->tries, ev_cb,
                                  fail_cb, o, &match, &score);
            if (r == 0 && match >= 0) {
                hfp_cand *m = &cands[match];
                if (o->kind == OP_UNLOCK || o->kind == OP_AUTOFILL) {
                    long now = hfp_engine_now_ms(), since_wake = now - g_wake_ms;
                    char extra[64] = "";
                    if (g_wake_ms && since_wake < 120000)
                        snprintf(extra, sizeof(extra), ", %.1f s after wake", since_wake / 1000.0);
                    logf_("%s: finger read %.1f s after it started waiting%s, matched in %ld ms%s",
                          op_name(o->kind), (g_engine.finger_ms - t_wait) / 1000.0,
                          g_engine.polled ? " (by picture)" : "", now - g_engine.finger_ms, extra);
                }
                if (m->dirty && hfp_store_save(m->uid, m->id, &m->t) == 0)
                    logf_("learned a new area of finger %d (uid %u)", m->id, (unsigned)m->uid);
                pthread_mutex_lock(&g_policy_lock);
                hfp_policy_matched(&g_policy, m->uid);
                policy_save_locked();
                pthread_mutex_unlock(&g_policy_lock);
                if (o->kind == OP_UNLOCK || o->kind == OP_AUTOFILL)
                    release_password(o);
                else if (o->kind == OP_AUTHORIZE)
                    release_admin_password(o, m->uid);
                else
                    reply_match(o, m, score);
            } else if (r == HFP_E_NO_MATCH && o->kind == OP_AUTHORIZE) {
                reply_error(o->conn, o->req, HFP_ERR_FAILED, "no administrator's finger recognised");
                logf_("authorize: no enrolled admin finger after %d tries", o->tries);
            } else if (r == HFP_E_NO_MATCH) {
                xpc_object_t rep = reply_new(o->req);
                xpc_dictionary_set_bool(rep, HFP_KEY_MATCHED, false);
                reply_send(o->conn, rep);

                logf_("%s: no match (best score %d, needs %d)",
                      o->kind == OP_UNLOCK ? "unlock" : o->kind == OP_AUTOFILL ? "autofill" :
                      o->kind == OP_VERIFY ? "verify" : "identify", score, g_engine.threshold);
            } else if (r == HFP_E_STOPPED) {
                reply_pw_required(o->conn, o->req, policy_state(o->uid));
                logf_("%s: too many attempts for %s - password required",
                      o->kind == OP_UNLOCK ? "unlock" : o->kind == OP_AUTOFILL ? "autofill" : "verify",
                      o->user);
            } else if (r == HFP_E_CANCELLED && o->user_cancel) {
                reply_error(o->conn, o->req, HFP_ERR_USER_CANCELLED, "cancelled");
                logf_("%s: cancelled by the person", o->kind == OP_VERIFY ? "sudo" : "authorize");
            } else {
                reply_error(o->conn, o->req, engine_err_code(r), "%s",
                            g_engine.err[0] ? g_engine.err : "no finger read");
                if (r != HFP_E_TIMEOUT || o->kind != OP_UNLOCK)   /* the lock screen times out every minute */
                    logf_("%s: ended - %s (%s)", op_name(o->kind), engine_err_code(r),
                          g_engine.err[0] ? g_engine.err : "no finger read");
            }
        }
        for (int i = 0; i < n; i++)
            fp_tmpl_free(&cands[i].t);
    }
    /* Nothing felt for a long time, not even after measuring the empty reader again: start a
     * fresh session next time (USB, sensor setup, encryption), in case the reader stopped
     * reporting touches. Costs about a second at the lock screen, once a minute. */
    if (r == HFP_E_TIMEOUT && g_engine.quiet_recals > 0 && g_engine.open) {
        static time_t last_said;
        hfp_engine_end(&g_engine);
        if (time(NULL) - last_said > 1800) {
            last_said = time(NULL);
            logf_("%s: no touch felt for %ld s (%u messages from the reader) - reconnecting it "
                  "in case it stopped reporting touches (said at most every 30 min)",
                  op_name(o->kind), (hfp_engine_now_ms() - t_wait) / 1000, fp_capture_frames - frames0);
        }
    }
    if (g_engine.recal_after_wake) {
        g_engine.recal_after_wake = 0;
        logf_("%s: touch-wake window over - measured the empty reader again", op_name(o->kind));
    }
    g_last_use = time(NULL);
    g_device_ok = g_engine.open ? 1 : (r == HFP_E_NO_DEVICE ? 0 : g_device_ok);
    if (r == HFP_E_IO || r == HFP_E_TLS || r == HFP_E_PAIRING || r == HFP_E_NO_DEVICE) {
        hfp_engine_end(&g_engine);                     /* start clean next time */
        logf_("%s: reader connection closed after an error - it's reopened on the next request",
              op_name(o->kind));
    }
    schedule_idle_close();
}

static void start_op(op *o)
{
    o->gen = ++g_op_gen;
    g_busy = o;
    g_engine.cancel = 0;
    dispatch_async(q_sensor, ^{
        run_op(o);
        dispatch_async(q_main, ^{
            if (g_busy == o) g_busy = NULL;
            op_free(o);
        });
    });
}

/* --------------------------------------------------------- request ops */

static void do_status(xpc_connection_t c, xpc_object_t req)
{
    xpc_object_t r = reply_new(req);
    uid_t caller = xpc_connection_get_euid(c);
    xpc_dictionary_set_string(r, HFP_KEY_VERSION, HFP_VERSION);
    xpc_dictionary_set_bool(r, HFP_KEY_DEVICE, g_device_ok == 1);
    xpc_dictionary_set_bool(r, HFP_KEY_PAIRED, g_paired == 1);
    xpc_dictionary_set_bool(r, HFP_KEY_BUSY, g_busy != NULL);
    struct passwd *pw = g_console.uid != HFP_NO_CONSOLE_USER ? getpwuid(g_console.uid) : NULL;
    xpc_dictionary_set_string(r, HFP_KEY_CONSOLE_USER, pw ? pw->pw_name : "");
    xpc_dictionary_set_bool(r, HFP_KEY_SCREEN_LOCKED, g_console.locked != 0);
    int st = policy_state(caller);
    xpc_dictionary_set_bool(r, HFP_KEY_PW_REQUIRED, st != HFP_POL_OK);
    if (st != HFP_POL_OK)
        xpc_dictionary_set_string(r, HFP_KEY_REASON, hfp_policy_reason(st));
    struct passwd *me = getpwuid(caller);
    xpc_dictionary_set_bool(r, HFP_KEY_PW_STORED, me && hfp_secret_exists(me->pw_name));
    reply_send(c, r);
}

static void do_list(xpc_connection_t c, xpc_object_t req)
{
    uid_t uid; char name[64];
    if (resolve_user(c, req, &uid, name, sizeof(name)) != 0)
        return;
    hfp_finger f[HFP_FINGERS_MAX];
    int n = hfp_store_list(uid, f, HFP_FINGERS_MAX);
    xpc_object_t arr = xpc_array_create(NULL, 0);
    for (int i = 0; i < n; i++) {
        xpc_object_t d = xpc_dictionary_create(NULL, NULL, 0);
        xpc_dictionary_set_int64(d, HFP_KEY_ID, f[i].id);
        xpc_dictionary_set_string(d, HFP_KEY_LABEL, f[i].label);
        xpc_dictionary_set_int64(d, HFP_KEY_LEARNED, f[i].learned);
        xpc_array_append_value(arr, d);
        xpc_release(d);
    }
    xpc_object_t r = reply_new(req);
    xpc_dictionary_set_string(r, HFP_KEY_USER, name);
    xpc_dictionary_set_value(r, HFP_KEY_FINGERS, arr);
    xpc_dictionary_set_bool(r, HFP_KEY_PW_STORED, hfp_secret_exists(name) != 0);
    xpc_release(arr);
    int st = policy_state(uid);
    xpc_dictionary_set_bool(r, HFP_KEY_PW_REQUIRED, st != HFP_POL_OK);
    if (st != HFP_POL_OK)
        xpc_dictionary_set_string(r, HFP_KEY_REASON, hfp_policy_reason(st));
    reply_send(c, r);
}

static int clamp(int64_t v, int lo, int hi, int def)
{
    if (v <= 0) return def;
    return v < lo ? lo : v > hi ? hi : (int)v;
}

/* Ask the GUI's panel (if the person at the screen runs it) to show request "gen".
 * kind: "admin" or "sudo". Returns 1 when the panel takes it. Main queue. */
static int panel_show(op *o, unsigned gen, uid_t for_uid, const char *kind, const char *app,
                      const char *right, const char *client)
{
    hfp_console cs = hfp_console_get();
    if (!g_prompt_conn || cs.locked || xpc_connection_get_euid(g_prompt_conn) != cs.uid ||
        (for_uid != (uid_t)-1 && for_uid != cs.uid))
        return 0;
    o->prompt_conn = xpc_retain(g_prompt_conn);
    xpc_object_t m = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_string(m, HFP_KEY_EVENT, HFP_EV_PROMPT_SHOW);
    xpc_dictionary_set_int64(m, HFP_KEY_GEN, gen);
    xpc_dictionary_set_string(m, HFP_KEY_KIND, kind);
    xpc_dictionary_set_string(m, HFP_KEY_APP, app && *app ? app : "An app");
    xpc_dictionary_set_string(m, HFP_KEY_RIGHT, right ? right : "");
    xpc_dictionary_set_string(m, HFP_KEY_CLIENT, client ? client : "");
    xpc_dictionary_set_int64(m, HFP_KEY_TIMEOUT, o->timeout);
    xpc_connection_send_message(o->prompt_conn, m);
    xpc_release(m);
    return 1;
}

static void do_sensor_op(xpc_connection_t c, xpc_object_t req, int kind)
{
    if (g_busy || SLEEPING()) {
        reply_error(c, req, HFP_ERR_BUSY, "the reader is busy");
        return;
    }
    op *o = calloc(1, sizeof(*o));
    if (!o) { reply_error(c, req, HFP_ERR_FAILED, "out of memory"); return; }
    o->kind = kind;
    o->timeout = clamp(xpc_dictionary_get_int64(req, HFP_KEY_TIMEOUT), 3, HFP_TIMEOUT_MAX, HFP_TIMEOUT_DEFAULT);
    o->tries = clamp(xpc_dictionary_get_int64(req, HFP_KEY_TRIES), 1, HFP_TRIES_MAX, HFP_TRIES_DEFAULT);
    o->presses = clamp(xpc_dictionary_get_int64(req, HFP_KEY_PRESSES), 4, FP_TMPL_MAX_ENROLLED, HFP_PRESSES_DEFAULT);
    o->want_pause = kind == OP_ENROLL && xpc_dictionary_get_bool(req, HFP_KEY_PAUSE);

    if (kind == OP_IDENTIFY) {
        if (xpc_connection_get_euid(c) != 0) {
            reply_error(c, req, HFP_ERR_PERMISSION, "identify is for root only");
            free(o); return;
        }
    } else if (resolve_user(c, req, &o->uid, o->user, sizeof(o->user)) != 0) {
        free(o); return;
    }

    if (kind == OP_VERIFY) {
        int st = policy_state(o->uid);
        if (st != HFP_POL_OK) {
            reply_pw_required(c, req, st);
            free(o); return;
        }
        /* sudo (pam_hfp, running as root) for the person at the screen: show the panel too */
        if (xpc_dictionary_get_bool(req, HFP_KEY_PROMPT) && xpc_connection_get_euid(c) == 0) {
            const char *client = xpc_dictionary_get_string(req, HFP_KEY_CLIENT);
            char app[128] = "Terminal";
            if (client && *client) {
                const char *b = strrchr(client, '/');
                snprintf(app, sizeof(app), "%s", b ? b + 1 : client);
                size_t l = strlen(app);
                if (l > 4 && !strcmp(app + l - 4, ".app")) app[l - 4] = 0;
            }
            if (panel_show(o, g_op_gen + 1, o->uid, HFP_KIND_SUDO, app, "", client))
                logf_("sudo: panel shown for %s (%s)", o->user, app);
        }
    }
    if (kind == OP_ENROLL) {
        const char *label = xpc_dictionary_get_string(req, HFP_KEY_LABEL);
        hfp_finger f[HFP_FINGERS_MAX];
        int nf = hfp_store_list(o->uid, f, HFP_FINGERS_MAX);
        if (label && *label) {
            if (!hfp_label_ok(label)) {
                reply_error(c, req, HFP_ERR_BAD_REQUEST, "finger names are 1-64 characters, one line");
                free(o); return;
            }
            snprintf(o->label, sizeof(o->label), "%s", label);
        } else {
            snprintf(o->label, sizeof(o->label), "Finger %d", nf + 1);
        }
        if (nf >= HFP_FINGERS_MAX) {
            reply_error(c, req, HFP_ERR_STORAGE, "too many fingers");
            free(o); return;
        }
        if (require_password(c, req, o->uid, o->user, "enroll") != 0) {
            free(o); return;
        }
    }
    o->conn = xpc_retain(c);
    o->req = xpc_retain(req);
    start_op(o);
}

static void do_delete(xpc_connection_t c, xpc_object_t req)
{
    uid_t uid; char name[64];
    if (resolve_user(c, req, &uid, name, sizeof(name)) != 0)
        return;
    int id = (int)xpc_dictionary_get_int64(req, HFP_KEY_ID);
    if (id <= 0) { reply_error(c, req, HFP_ERR_BAD_REQUEST, "which finger? (id)"); return; }
    if (require_password(c, req, uid, name, "delete") != 0)
        return;
    int r = hfp_store_remove(uid, id);
    if (r == -2) { reply_error(c, req, HFP_ERR_NOT_FOUND, "no finger %d", id); return; }
    if (r != 0)  { reply_error(c, req, HFP_ERR_STORAGE, "could not delete finger %d", id); return; }
    logf_("deleted finger %d of %s", id, name);
    g_lm_kick = 1;
    reply_send(c, reply_new(req));
}

static void do_rename(xpc_connection_t c, xpc_object_t req)
{
    uid_t uid; char name[64];
    if (resolve_user(c, req, &uid, name, sizeof(name)) != 0)
        return;
    int id = (int)xpc_dictionary_get_int64(req, HFP_KEY_ID);
    const char *label = xpc_dictionary_get_string(req, HFP_KEY_LABEL);
    if (id <= 0 || !hfp_label_ok(label)) {
        reply_error(c, req, HFP_ERR_BAD_REQUEST, "need a finger id and a 1-64 character name");
        return;
    }
    int r = hfp_store_rename(uid, id, label);
    if (r == -2) { reply_error(c, req, HFP_ERR_NOT_FOUND, "no finger %d", id); return; }
    if (r != 0)  { reply_error(c, req, HFP_ERR_STORAGE, "could not rename finger %d", id); return; }
    reply_send(c, reply_new(req));
}

static void do_password(xpc_connection_t c, xpc_object_t req)
{
    uid_t uid; char name[64];
    if (resolve_user(c, req, &uid, name, sizeof(name)) != 0)
        return;
    if (!xpc_dictionary_get_string(req, HFP_KEY_PASSWORD)) {
        reply_error(c, req, HFP_ERR_BAD_PASSWORD, "your password is required");
        return;
    }
    if (require_password(c, req, uid, name, "password") != 0)
        return;
    reply_send(c, reply_new(req));
}

static void do_continue(xpc_connection_t c, xpc_object_t req)
{
    if (g_busy && g_busy->conn == c && g_busy->kind == OP_ENROLL)
        g_busy->cont = 1;
    reply_send(c, reply_new(req));
}

static void do_cancel(xpc_connection_t c, xpc_object_t req)
{
    if (g_busy && (g_busy->conn == c || xpc_connection_get_euid(c) == 0))
        g_engine.cancel = 1;
    reply_send(c, reply_new(req));
}

static void do_repair(xpc_connection_t c, xpc_object_t req)
{
    if (xpc_connection_get_euid(c) != 0) {
        reply_error(c, req, HFP_ERR_PERMISSION, "repair is for root only");
        return;
    }
    if (g_busy) { reply_error(c, req, HFP_ERR_BUSY, "the reader is busy"); return; }
    xpc_retain(c); xpc_retain(req);
    dispatch_async(q_sensor, ^{
        int rep = 0;
        int r = hfp_engine_repair(&g_engine, &rep);
        g_device_ok = r == HFP_E_NO_DEVICE ? 0 : 1;
        g_paired = r == 0;
        if (r == 0) {
            xpc_object_t rr = reply_new(req);
            xpc_dictionary_set_bool(rr, HFP_KEY_REPAIRED, rep != 0);
            reply_send(c, rr);
            if (rep) logf_("reader re-paired to macOS");
        } else {
            reply_error(c, req, engine_err_code(r), "%s", g_engine.err);
        }
        xpc_release(c); xpc_release(req);
    });
}


/* ------------------------------------------- stored password, lock screen, admin */

static void do_password_set(xpc_connection_t c, xpc_object_t req)
{
    uid_t uid; char name[64];
    if (resolve_user(c, req, &uid, name, sizeof(name)) != 0)
        return;
    if (check_password_req(c, req, uid, name, "password set") != 0)   /* root too: it must be right */
        return;
    if (hfp_secret_store(name, xpc_dictionary_get_string(req, HFP_KEY_PASSWORD)) != 0) {
        reply_error(c, req, HFP_ERR_STORAGE, "could not store the password in the System keychain");
        return;
    }
    logf_("stored the login password of %s (lock screen / admin dialogs)", name);
    g_lm_kick = 1;
    pw_mark(uid, 0, "updated");
    reply_send(c, reply_new(req));
}

static void do_password_check(xpc_connection_t c, xpc_object_t req)
{
    uid_t uid; char name[64];
    if (resolve_user(c, req, &uid, name, sizeof(name)) != 0)
        return;
    int stored = hfp_secret_exists(name), valid = 0;
    if (stored) {
        char *pw = hfp_secret_load(name, NULL);
        valid = pw && hfp_check_password(name, pw);
        if (pw) pw_mark(uid, !valid, "checked");
        hfp_secret_free(pw);
    }
    xpc_object_t r = reply_new(req);
    xpc_dictionary_set_bool(r, HFP_KEY_PW_STORED, stored != 0);
    xpc_dictionary_set_bool(r, HFP_KEY_PW_VALID, valid != 0);
    reply_send(c, r);
}

static void do_password_clear(xpc_connection_t c, xpc_object_t req)
{
    uid_t uid; char name[64];
    if (resolve_user(c, req, &uid, name, sizeof(name)) != 0)
        return;
    if (hfp_secret_clear(name) != 0) {
        reply_error(c, req, HFP_ERR_STORAGE, "could not remove the stored password");
        return;
    }
    logf_("removed the stored password of %s", name);
    g_lm_kick = 1;
    reply_send(c, reply_new(req));
}

/* The lock-screen helpers that said hello (one per logged-in user), and whether macOS lets
 * them type (Accessibility). Main queue. */
typedef struct { uid_t uid; xpc_connection_t conn; int ax; } agent_rec;
static agent_rec g_agents[8];

static agent_rec *agent_for(uid_t uid)
{
    for (size_t i = 0; i < sizeof(g_agents) / sizeof(g_agents[0]); i++)
        if (g_agents[i].conn && g_agents[i].uid == uid) return &g_agents[i];
    return NULL;
}

static void do_agent_hello(xpc_connection_t c, xpc_object_t req)
{
    char why[300] = "";
    uid_t euid = 0; pid_t pid = 0;
    if (!hfp_peer_is_agent(c, &euid, &pid, why, sizeof(why))) {
        logf_("agent check FAILED for pid %d (uid %u): %s", (int)pid, (unsigned)euid, why);
        reply_error(c, req, HFP_ERR_PERMISSION, "%s", why);
        return;
    }
    int ax = xpc_dictionary_get_bool(req, HFP_KEY_ACCESSIBILITY);
    logf_("agent verified: pid %d, uid %u, Accessibility %s", (int)pid, (unsigned)euid,
          ax ? "allowed" : "NOT allowed");
    agent_rec *a = agent_for(euid);
    for (size_t i = 0; !a && i < sizeof(g_agents) / sizeof(g_agents[0]); i++)
        if (!g_agents[i].conn) a = &g_agents[i];
    if (a) {
        if (a->conn && a->conn != c) xpc_release(a->conn);
        if (a->conn != c) a->conn = xpc_retain(c);
        a->uid = euid;
        a->ax = ax;
    }
    reply_send(c, reply_new(req));
}

/* Only the verified agent, for the console user, while the screen is locked. */
static void do_unlock(xpc_connection_t c, xpc_object_t req)
{
    char why[300] = "";
    uid_t euid = 0; pid_t pid = 0;
    if (!hfp_peer_is_agent(c, &euid, &pid, why, sizeof(why))) {
        logf_("unlock refused for pid %d: %s", (int)pid, why);
        reply_error(c, req, HFP_ERR_PERMISSION, "%s", why);
        return;
    }
    hfp_console cs = hfp_console_get();
    if (cs.uid != euid || !cs.locked) {
        reply_error(c, req, HFP_ERR_NOT_LOCKED, "the screen is not locked for uid %u", (unsigned)euid);
        return;
    }
    if (!user_setting(euid, HFP_SET_UNLOCK, 0)) {
        reply_error(c, req, HFP_ERR_DISABLED, "fingerprint unlock is switched off");
        return;
    }
    struct passwd *pw = getpwuid(euid);
    if (!pw || !hfp_secret_exists(pw->pw_name)) {
        reply_error(c, req, HFP_ERR_NO_PASSWORD, "no stored password - run: hfpctl password set");
        return;
    }
    if (pw_outdated(euid)) {                    /* it would be typed and fail: don't ask for a finger */
        reply_error(c, req, HFP_ERR_PASSWORD_OUTDATED,
                    "the stored password no longer works - update it in Fingerprint & Password");
        return;
    }
    int st = policy_state(euid);
    if (st != HFP_POL_OK) {                     /* Touch ID's rules: the lock screen wants the password */
        reply_pw_required(c, req, st);
        return;
    }
    if (SLEEPING()) {      /* the agent waits for "reader-ready" instead of asking again */
        reply_error(c, req, HFP_ERR_SLEEPING, "the Mac is asleep or just waking up");
        return;
    }
    if (g_busy) { reply_error(c, req, HFP_ERR_BUSY, "the reader is busy"); return; }
    op *o = calloc(1, sizeof(*o));
    if (!o) { reply_error(c, req, HFP_ERR_FAILED, "out of memory"); return; }
    o->kind = OP_UNLOCK;
    o->uid = euid;
    snprintf(o->user, sizeof(o->user), "%s", pw->pw_name);
    o->timeout = clamp(xpc_dictionary_get_int64(req, HFP_KEY_TIMEOUT), 3, HFP_TIMEOUT_MAX, 60);
    o->tries = 1;                               /* the agent counts the wrong fingers */
    o->conn = xpc_retain(c);
    o->req = xpc_retain(req);
    start_op(o);
}

static void on_prompt_button(void *ctx)
{
    unsigned gen = (unsigned)(uintptr_t)ctx;
    dispatch_async(q_main, ^{
        if (g_busy && g_busy->gen == gen) {
            g_engine.cancel = 1;
            logf_("%s: 'Use Password' chosen", g_busy->kind == OP_VERIFY ? "sudo" : "authorize");
        }
    });
}

/* An App Store install in the background: Apple's installd asks for the right on behalf of
 * appstoreagent, without allowing a dialog (flags 4, partial rights only). macOS's own rule
 * then says no without showing anything. But authd doesn't check that flag for a rule made of
 * mechanisms, like ours, and doesn't tell the plugin either - so these are recognised by who
 * asks. If appstoreagent asks by itself, the caller is the same process and the panel shows. */
static int background_store_install(const char *client, int64_t client_pid, int64_t caller_pid)
{
    static const char agent[] =
        "/System/Library/PrivateFrameworks/AppStoreDaemon.framework/Support/appstoreagent";
    char path[PROC_PIDPATHINFO_MAXSIZE] = "";
    if (!client || strcmp(client, agent) || caller_pid <= 0 || caller_pid == client_pid)
        return 0;
    if (proc_pidpath((int)caller_pid, path, sizeof(path)) <= 0)
        return 0;
    const char *base = strrchr(path, '/');
    return !strncmp(path, "/System/", 8) && base && !strcmp(base, "/installd");
}

/* Root only (the plugin runs as root in authorizationhost), and only with someone at the
 * console with the screen unlocked: admin dialogs are for the person at the Mac. */
static void do_authorize(xpc_connection_t c, xpc_object_t req)
{
    if (xpc_connection_get_euid(c) != 0) {
        reply_error(c, req, HFP_ERR_PERMISSION, "authorize is only available to root");
        return;
    }
    hfp_console cs = hfp_console_get();
    if (cs.uid == HFP_NO_CONSOLE_USER || cs.locked) {
        reply_error(c, req, HFP_ERR_NO_CONSOLE, "nobody is at the console with the screen unlocked");
        return;
    }
    const char *right = xpc_dictionary_get_string(req, HFP_KEY_RIGHT);
    const char *client = xpc_dictionary_get_string(req, HFP_KEY_CLIENT);
    int64_t cpid = xpc_dictionary_get_int64(req, HFP_KEY_CLIENT_PID);
    logf_("authorize: %s requested by %s (pid %lld, submitted by pid %lld)", right ? right : "?",
          client ? client : "?", (long long)cpid,
          (long long)xpc_dictionary_get_int64(req, HFP_KEY_CALLER_PID));
    if (background_store_install(client, cpid, xpc_dictionary_get_int64(req, HFP_KEY_CALLER_PID))) {
        logf_("authorize: background App Store install - left to macOS, no panel");
        reply_error(c, req, HFP_ERR_PERMISSION, "background App Store install: left to macOS");
        return;
    }

    /* the follow-up requests of one action, moments after a touch */
    char ruser[64] = "";
    pthread_mutex_lock(&g_misc_lock);
    if (g_reuse.user[0] && client && cpid > 0 && cpid == g_reuse.pid && cs.uid == g_reuse.console &&
        !strcmp(client, g_reuse.client) && g_reuse.uses < REUSE_MAX &&
        time(NULL) - g_reuse.when <= REUSE_SECONDS) {
        snprintf(ruser, sizeof(ruser), "%s", g_reuse.user);
        g_reuse.uses++;
    }
    pthread_mutex_unlock(&g_misc_lock);
    if (ruser[0]) {
        struct passwd *pwd = getpwnam(ruser);
        char *pw = pwd && user_is_admin(pwd->pw_uid) ? hfp_secret_load(ruser, NULL) : NULL;
        if (pw && hfp_check_password(ruser, pw)) {
            xpc_object_t r = reply_new(req);
            xpc_dictionary_set_bool(r, HFP_KEY_REUSED, true);
            xpc_dictionary_set_string(r, HFP_KEY_USER, ruser);
            xpc_dictionary_set_string(r, HFP_KEY_PASSWORD, pw);
            hfp_secret_free(pw);
            reply_send(c, r);
            logf_("authorize: %s approved for %s from the touch moments ago", right ? right : "?", ruser);
            return;
        }
        hfp_secret_free(pw);
        pthread_mutex_lock(&g_misc_lock);
        memset(&g_reuse, 0, sizeof(g_reuse));
        pthread_mutex_unlock(&g_misc_lock);
    }

    if (g_busy || SLEEPING()) { reply_error(c, req, HFP_ERR_BUSY, "the reader is busy"); return; }
    op *o = calloc(1, sizeof(*o));
    if (!o) { reply_error(c, req, HFP_ERR_FAILED, "out of memory"); return; }
    o->kind = OP_AUTHORIZE;
    o->timeout = clamp(xpc_dictionary_get_int64(req, HFP_KEY_TIMEOUT), 3, HFP_TIMEOUT_MAX, AUTH_TIMEOUT);
    o->tries = AUTH_TRIES;
    snprintf(o->right, sizeof(o->right), "%s", right ? right : "");
    snprintf(o->client, sizeof(o->client), "%s", client ? client : "");
    o->client_pid = cpid;

    /* "/System/Applications/System Settings.app" -> "System Settings" */
    char app[256] = "";
    if (client && *client) {
        const char *b = strrchr(client, '/');
        snprintf(app, sizeof(app), "%s", b ? b + 1 : client);
        size_t l = strlen(app);
        if (l > 4 && !strcmp(app + l - 4, ".app")) app[l - 4] = 0;
    }
    char msg[700];
    snprintf(msg, sizeof(msg), "Touch the fingerprint sensor to approve.\n\n%s%s%s\n\nOr choose Use Password.",
             app, app[0] ? " - " : "", right && *right ? right : "administrator access");
    unsigned gen = g_op_gen + 1;               /* start_op gives the op this number */
    /* the GUI's panel, when the person at the screen runs it (fast user switching: the last
     * session to say hello owns g_prompt_conn, so check it's this console's) */
    if (!panel_show(o, gen, (uid_t)-1, HFP_KIND_ADMIN, app, right, client)) {
        o->prompt = hfp_prompt_show("Fingerprint", msg, "Use Password", o->timeout,
                                    on_prompt_button, (void *)(uintptr_t)gen);
    }
    o->conn = xpc_retain(c);
    o->req = xpc_retain(req);
    start_op(o);
}


/* ------------------------------------------- settings, autofill, wake, prompt app */

static void do_settings_get(xpc_connection_t c, xpc_object_t req)
{
    uid_t uid; char name[64];
    if (resolve_user(c, req, &uid, name, sizeof(name)) != 0)
        return;
    xpc_object_t r = reply_new(req);
    int nf = hfp_store_count(uid);
    xpc_dictionary_set_bool(r, HFP_SET_UNLOCK, user_setting(uid, HFP_SET_UNLOCK, 0) != 0);
    xpc_dictionary_set_bool(r, HFP_SET_AUTOFILL, user_setting(uid, HFP_SET_AUTOFILL, 0) != 0);
    xpc_dictionary_set_bool(r, HFP_SET_LOCK_MESSAGE, hfp_settings_bool(HFP_SETTINGS_FILE, HFP_SET_LOCK_MESSAGE, 0) != 0);
    xpc_dictionary_set_bool(r, HFP_SET_SUDO, sudo_enabled() != 0);
    xpc_dictionary_set_bool(r, HFP_SET_ADMIN, admin_enabled() != 0);
    xpc_dictionary_set_bool(r, HFP_SET_WAKE, hfp_settings_bool(HFP_SETTINGS_FILE, HFP_SET_WAKE, 0) != 0);
    xpc_dictionary_set_bool(r, HFP_SET_USB_SUSPEND,
                            usb_suspend_on() != 0);
    xpc_dictionary_set_bool(r, HFP_SET_WAKE_KEEP,
                            hfp_settings_bool(HFP_SETTINGS_FILE, HFP_SET_WAKE_KEEP, 1) != 0);
    xpc_dictionary_set_bool(r, HFP_KEY_PW_STORED, hfp_secret_exists(name) != 0);
    xpc_dictionary_set_bool(r, HFP_KEY_IS_ADMIN, user_is_admin(uid) != 0);
    xpc_dictionary_set_int64(r, HFP_KEY_FINGER_COUNT, nf > 0 ? nf : 0);
    int st = policy_state(uid);
    xpc_dictionary_set_bool(r, HFP_KEY_PW_REQUIRED, st != HFP_POL_OK);
    if (st != HFP_POL_OK)
        xpc_dictionary_set_string(r, HFP_KEY_REASON, hfp_policy_reason(st));
    xpc_dictionary_set_bool(r, HFP_KEY_DEVICE, g_device_ok == 1);
    xpc_dictionary_set_bool(r, HFP_KEY_PAIRED, g_paired == 1);
    xpc_dictionary_set_string(r, HFP_KEY_VERSION, HFP_VERSION);
    agent_rec *a = agent_for(uid);
    xpc_dictionary_set_bool(r, HFP_KEY_AGENT_RUNNING, a != NULL);
    xpc_dictionary_set_bool(r, HFP_KEY_ACCESSIBILITY, a && a->ax);
    xpc_dictionary_set_bool(r, HFP_KEY_PANEL_RUNNING, g_prompt_conn &&
                            xpc_connection_get_euid(g_prompt_conn) == uid);
    reply_send(c, r);
}

/* Run one of our root scripts (sudo / admin-dialog switches) off the main queue and reply. */
static void run_script(xpc_connection_t c, xpc_object_t req, const char *script, const char *arg,
                       const char *user, const char *what)
{
    char path[300], sudo_user[96];
    snprintf(path, sizeof(path), "%s/bin/%s", HFP_HOME, script);
    snprintf(sudo_user, sizeof(sudo_user), "SUDO_USER=%s", user);
    char *argv[] = { path, (char *)arg, NULL };
    char *envp[] = { "PATH=/usr/bin:/bin:/usr/sbin:/sbin", sudo_user, NULL };
    pid_t pid = 0;
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0);
    if (posix_spawn(&pid, path, &fa, NULL, argv, envp) != 0) {
        posix_spawn_file_actions_destroy(&fa);
        reply_error(c, req, HFP_ERR_FAILED, "could not run %s", script);
        return;
    }
    posix_spawn_file_actions_destroy(&fa);
    xpc_retain(c); xpc_retain(req);
    char *whatc = strdup(what);
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        int status = 0;
        while (waitpid(pid, &status, 0) < 0) { }
        int ok = WIFEXITED(status) && WEXITSTATUS(status) == 0;
        dispatch_async(q_main, ^{
            if (ok) {
                logf_("%s: done", whatc);
                reply_send(c, reply_new(req));
            } else {
                logf_("%s: the script failed (status %d) - see the lines above", whatc, status);
                reply_error(c, req, HFP_ERR_FAILED, "%s did not complete - see %s/hfpd.log", whatc, HFP_LOG_DIR);
            }
            xpc_release(c); xpc_release(req);
            free(whatc);
        });
    });
}

static void do_settings_set(xpc_connection_t c, xpc_object_t req)
{
    g_lm_kick = 1;
    uid_t uid; char name[64];
    if (resolve_user(c, req, &uid, name, sizeof(name)) != 0)
        return;
    const char *key = xpc_dictionary_get_string(req, HFP_KEY_SETTING);
    int on = xpc_dictionary_get_bool(req, HFP_KEY_VALUE);
    if (!key) { reply_error(c, req, HFP_ERR_BAD_REQUEST, "which setting?"); return; }

    if (!strcmp(key, HFP_SET_UNLOCK) || !strcmp(key, HFP_SET_AUTOFILL)) {
        if (on && !hfp_secret_exists(name)) {
            reply_error(c, req, HFP_ERR_NO_PASSWORD, "store your login password first");
            return;
        }
        char p[512];
        user_settings_path(uid, p, sizeof(p));
        if (hfp_settings_set(p, key, on ? "1" : "0") != 0) {
            reply_error(c, req, HFP_ERR_STORAGE, "could not save the setting");
            return;
        }
        logf_("%s: %s %s", name, key, on ? "on" : "off");
        reply_send(c, reply_new(req));
        return;
    }

    /* system-wide switches: an administrator, with their password (root needs neither) */
    int is_lm = !strcmp(key, HFP_SET_LOCK_MESSAGE), is_sudo = !strcmp(key, HFP_SET_SUDO),
        is_admin = !strcmp(key, HFP_SET_ADMIN), is_wake = !strcmp(key, HFP_SET_WAKE),
        is_susp = !strcmp(key, HFP_SET_USB_SUSPEND), is_keep = !strcmp(key, HFP_SET_WAKE_KEEP);
    if (!is_lm && !is_sudo && !is_admin && !is_wake && !is_susp && !is_keep) {
        reply_error(c, req, HFP_ERR_BAD_REQUEST, "unknown setting '%s'", key);
        return;
    }
    if (xpc_connection_get_euid(c) != 0) {
        if (!user_is_admin(uid)) {
            reply_error(c, req, HFP_ERR_NOT_ADMIN, "only an administrator can change this");
            return;
        }
        if (check_password_req(c, req, uid, name, key) != 0)
            return;
    }
    if (is_wake || is_susp || is_keep) {
        if (hfp_settings_set(HFP_SETTINGS_FILE, key, on ? "1" : "0") != 0) {
            reply_error(c, req, HFP_ERR_STORAGE, "could not save the setting");
            return;
        }
        logf_("%s %s (by %s)", is_wake ? "wake by touch" : is_susp ? "USB suspend" :
              "keeping the sensor on touch-wake", on ? "on" : "off", name);
        if (is_susp)
            dispatch_async(q_sensor, ^{
                hfp_usbidle_set(on);                   /* off: let go - it stays powered */
                if (on && !g_engine.open) hfp_usbidle_busy(0);
                char why[160];
                int st = hfp_usbidle_state(why, sizeof(why));
                if (on && st != 2) logf_("USB suspend: not holding the reader yet: %s", why);
            });
        reply_send(c, reply_new(req));
    } else if (is_lm) {
        lm_enable(on);
        logf_("lock-screen message %s (by %s)", on ? "on" : "off", name);
        reply_send(c, reply_new(req));
    } else if (is_sudo) {
        run_script(c, req, "hfp-sudo", on ? "enable" : "disable", name, on ? "sudo: enable" : "sudo: disable");
    } else {
        run_script(c, req, "hfp-admin", on ? "enable" : "disable", name,
                   on ? "admin dialogs: enable" : "admin dialogs: disable");
    }
}

/* The agent, for the console user with the screen unlocked: autofill's password prompt. */
static void do_autofill(xpc_connection_t c, xpc_object_t req)
{
    char why[300] = "";
    uid_t euid = 0; pid_t pid = 0;
    if (!hfp_peer_is_agent(c, &euid, &pid, why, sizeof(why))) {
        reply_error(c, req, HFP_ERR_PERMISSION, "%s", why);
        return;
    }
    hfp_console cs = hfp_console_get();
    if (cs.uid != euid || cs.locked) {
        reply_error(c, req, HFP_ERR_NOT_LOCKED, "not the console user with the screen unlocked");
        return;
    }
    if (!user_setting(euid, HFP_SET_AUTOFILL, 0)) {
        reply_error(c, req, HFP_ERR_DISABLED, "fingerprint for autofill is switched off");
        return;
    }
    struct passwd *pw = getpwuid(euid);
    if (!pw || !hfp_secret_exists(pw->pw_name)) {
        reply_error(c, req, HFP_ERR_NO_PASSWORD, "no stored password");
        return;
    }
    if (pw_outdated(euid)) {
        reply_error(c, req, HFP_ERR_PASSWORD_OUTDATED,
                    "the stored password no longer works - update it in Fingerprint & Password");
        return;
    }
    int st = policy_state(euid);
    if (st != HFP_POL_OK) { reply_pw_required(c, req, st); return; }
    if (g_busy || SLEEPING()) { reply_error(c, req, HFP_ERR_BUSY, "the reader is busy"); return; }
    op *o = calloc(1, sizeof(*o));
    if (!o) { reply_error(c, req, HFP_ERR_FAILED, "out of memory"); return; }
    o->kind = OP_AUTOFILL;
    o->uid = euid;
    snprintf(o->user, sizeof(o->user), "%s", pw->pw_name);
    o->timeout = clamp(xpc_dictionary_get_int64(req, HFP_KEY_TIMEOUT), 3, HFP_TIMEOUT_MAX, 30);
    o->tries = clamp(xpc_dictionary_get_int64(req, HFP_KEY_TRIES), 1, HFP_TRIES_MAX, 3);
    o->conn = xpc_retain(c);
    o->req = xpc_retain(req);
    pid_t cpid = (pid_t)xpc_dictionary_get_int64(req, HFP_KEY_CLIENT_PID);
    logf_("autofill: waiting for %s's finger (prompt of pid %lld)", o->user, (long long)cpid);
    /* The panel, as for admin requests ("Passwords wants to fill in your password"). It must
     * not take the focus from the prompt's field - the panel app knows that from the kind. No
     * fallback dialog when the panel app isn't running: that one would take the focus. */
    char path[PROC_PIDPATHINFO_MAXSIZE] = "", app[256] = "";
    if (cpid > 0 && proc_pidpath(cpid, path, sizeof(path)) > 0) {
        const char *b = strstr(path, ".app/");
        if (b) {                                   /* ".../Passwords.app/Contents/MacOS/x" */
            const char *s = b;
            while (s > path && s[-1] != '/') s--;
            snprintf(app, sizeof(app), "%.*s", (int)(b - s), s);
            path[b - path + 4] = 0;                /* the .app bundle, for its icon */
        }
    }
    panel_show(o, g_op_gen + 1, euid, HFP_KIND_AUTOFILL, app, "", path);
    start_op(o);
}

/* The agent, display dark and screen not locked: any touch wakes it. */
static void do_wake(xpc_connection_t c, xpc_object_t req)
{
    char why[300] = "";
    uid_t euid = 0; pid_t pid = 0;
    if (!hfp_peer_is_agent(c, &euid, &pid, why, sizeof(why))) {
        reply_error(c, req, HFP_ERR_PERMISSION, "%s", why);
        return;
    }
    if (hfp_console_get().uid != euid) {
        reply_error(c, req, HFP_ERR_NOT_LOCKED, "not the console user");
        return;
    }
    if (g_busy || SLEEPING()) { reply_error(c, req, HFP_ERR_BUSY, "the reader is busy"); return; }
    op *o = calloc(1, sizeof(*o));
    if (!o) { reply_error(c, req, HFP_ERR_FAILED, "out of memory"); return; }
    o->kind = OP_WAKE;
    o->uid = euid;
    o->timeout = clamp(xpc_dictionary_get_int64(req, HFP_KEY_TIMEOUT), 3, HFP_TIMEOUT_MAX, 60);
    o->conn = xpc_retain(c);
    o->req = xpc_retain(req);
    start_op(o);
}

/* The GUI's prompt app: shows admin requests in a proper window. It never sees a password;
 * the worst it could do is press "Use Password", which falls back to macOS's own dialog. */
static void do_prompt_hello(xpc_connection_t c, xpc_object_t req)
{
    uid_t euid = xpc_connection_get_euid(c);
    if (euid != hfp_console_get().uid) {
        reply_error(c, req, HFP_ERR_PERMISSION, "only the console user's prompt app");
        return;
    }
    if (g_prompt_conn) xpc_release(g_prompt_conn);
    g_prompt_conn = xpc_retain(c);
    logf_("prompt app connected (uid %u)", (unsigned)euid);
    reply_send(c, reply_new(req));
}

static void do_prompt_answer(xpc_connection_t c, xpc_object_t req)
{
    unsigned gen = (unsigned)xpc_dictionary_get_int64(req, HFP_KEY_GEN);
    const char *a = xpc_dictionary_get_string(req, HFP_KEY_ANSWER);
    if (c == g_prompt_conn && g_busy && g_busy->prompt_conn && g_busy->gen == gen && a &&
        (g_busy->kind == OP_AUTHORIZE || g_busy->kind == OP_VERIFY || g_busy->kind == OP_AUTOFILL)) {
        if (!strcmp(a, HFP_ANSWER_CANCEL)) {
            g_busy->user_cancel = 1;            /* the whole request, like Cancel in macOS's dialog */
            g_engine.cancel = 1;
        } else if (!strcmp(a, HFP_ANSWER_USE_PASSWORD)) {
            g_engine.cancel = 1;
            logf_("%s: 'Use Password' chosen", op_name(g_busy->kind));
        }
    }
    reply_send(c, reply_new(req));
}

/* ------------------------------------------- calibrate, doctor, debug images */

#define DEBUG_FLAG   HFP_HOME "/debug-images"
#define DEBUG_DIR    HFP_LOG_DIR "/images"
#define DEBUG_MAX_S  (24 * 3600)
#define PAM_MODULE   "/Library/Security/HackintoshFP/pam_hfp.so"
#define AUTH_PLUGIN  "/Library/Security/SecurityAgentPlugins/HackintoshFP.bundle"

/* The person at the screen, or root: measure the empty reader again. */
static void do_calibrate(xpc_connection_t c, xpc_object_t req)
{
    uid_t euid = xpc_connection_get_euid(c);
    if (euid != 0 && euid != hfp_console_get().uid) {
        reply_error(c, req, HFP_ERR_PERMISSION, "only the person at the screen (or root) can recalibrate");
        return;
    }
    if (g_busy || SLEEPING()) { reply_error(c, req, HFP_ERR_BUSY, "the reader is busy"); return; }
    op *o = calloc(1, sizeof(*o));
    if (!o) { reply_error(c, req, HFP_ERR_FAILED, "out of memory"); return; }
    o->kind = OP_CALIBRATE;
    o->uid = euid;
    o->timeout = 30;
    o->conn = xpc_retain(c);
    o->req = xpc_retain(req);
    logf_("calibrate: requested by uid %u", (unsigned)euid);
    start_op(o);
}

/* Images older than a day go, and so does the switch itself (main queue, once a minute). */
static void debug_cleanup(void)
{
    struct stat st;
    time_t now = time(NULL);
    if (stat(DEBUG_FLAG, &st) == 0 && now - st.st_mtime > DEBUG_MAX_S) {
        unlink(DEBUG_FLAG);
        g_trace = 0;
        logf_("debug: switched off after 24 hours");
    }
    DIR *d = opendir(DEBUG_DIR);
    struct dirent *e;
    int gone = 0;
    if (!d)
        return;
    while ((e = readdir(d))) {
        char p[600];
        if (e->d_name[0] == '.') continue;
        snprintf(p, sizeof(p), "%s/%s", DEBUG_DIR, e->d_name);
        if (stat(p, &st) == 0 && S_ISREG(st.st_mode) && now - st.st_mtime > DEBUG_MAX_S && unlink(p) == 0)
            gone++;
    }
    closedir(d);
    if (gone)
        logf_("debug images: deleted %d older than 24 hours", gone);
}

static int debug_image_count(void)
{
    DIR *d = opendir(DEBUG_DIR);
    struct dirent *e;
    int n = 0;
    if (!d) return 0;
    while ((e = readdir(d))) n += e->d_name[0] != '.';
    closedir(d);
    return n;
}

/* Root only: sudo hfpctl debug on|off (status for anyone). */
static void do_debug(xpc_connection_t c, xpc_object_t req)
{
    if (xpc_dictionary_get_value(req, HFP_KEY_VALUE)) {
        if (xpc_connection_get_euid(c) != 0) {
            reply_error(c, req, HFP_ERR_PERMISSION, "run it with sudo");
            return;
        }
        if (xpc_dictionary_get_bool(req, HFP_KEY_VALUE)) {
            int fd = open(DEBUG_FLAG, O_WRONLY | O_CREAT | O_TRUNC, 0600);
            if (fd < 0) { reply_error(c, req, HFP_ERR_STORAGE, "could not switch it on"); return; }
            close(fd);
            g_trace = 1;
            logf_("debug: on for 24 hours - pictures kept, and a detailed reader log (lines "
                  "starting with \"debug:\")");
        } else {
            unlink(DEBUG_FLAG);
            g_trace = 0;
            logf_("debug: off");
        }
    }
    xpc_object_t r = reply_new(req);
    xpc_dictionary_set_bool(r, HFP_KEY_DEBUG, access(DEBUG_FLAG, F_OK) == 0);
    xpc_dictionary_set_int64(r, HFP_KEY_IMAGES, debug_image_count());
    xpc_dictionary_set_string(r, HFP_KEY_PATH, DEBUG_DIR);
    reply_send(c, r);
}

static void check_add(xpc_object_t arr, const char *name, const char *state, const char *fix,
                      const char *fmt, ...) __attribute__((format(printf, 5, 6)));
static void check_add(xpc_object_t arr, const char *name, const char *state, const char *fix,
                      const char *fmt, ...)
{
    char detail[400];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(detail, sizeof(detail), fmt, ap);
    va_end(ap);
    xpc_object_t d = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_string(d, HFP_KEY_NAME, name);
    xpc_dictionary_set_string(d, HFP_KEY_STATE, state);
    xpc_dictionary_set_string(d, HFP_KEY_MESSAGE, detail);
    if (fix) xpc_dictionary_set_string(d, HFP_KEY_FIX, fix);
    xpc_array_append_value(arr, d);
    xpc_release(d);
}

/* Is every pam_hfp line in sudo_local pointing at a module that exists? 1 on, 0 off, -1 broken */
static int sudo_local_state(char *bad, size_t cap)
{
    FILE *f = fopen("/etc/pam.d/sudo_local", "r");
    char line[512];
    int on = 0;
    if (!f) return 0;
    while (fgets(line, sizeof(line), f)) {
        char *p = line + strspn(line, " \t");
        if (*p == '#' || !strstr(p, "pam_hfp")) continue;
        on = 1;
        char *tok = strtok(p, " \t\n");
        while (tok && tok[0] != '/') tok = strtok(NULL, " \t\n");
        if (tok && access(tok, R_OK) != 0) {
            snprintf(bad, cap, "%s", tok);
            fclose(f);
            return -1;
        }
    }
    fclose(f);
    return on;
}

/* launchd's view of a job: "disabled" (switched off: kept stopped, even across restarts),
 * "not loaded" or "loaded". */
static const char *launchd_state(const char *domain, const char *label)
{
    char cmd[300], line[512], want[200];
    snprintf(want, sizeof(want), "\"%s\"", label);
    snprintf(cmd, sizeof(cmd), "/bin/launchctl print-disabled %s 2>/dev/null", domain);
    int disabled = 0;
    FILE *f = popen(cmd, "r");
    if (f) {
        while (fgets(line, sizeof(line), f))
            if (strstr(line, want) && (strstr(line, "=> disabled") || strstr(line, "=> true")))
                disabled = 1;
        pclose(f);
    }
    if (disabled)
        return "disabled";
    snprintf(cmd, sizeof(cmd), "/bin/launchctl print %s/%s >/dev/null 2>&1", domain, label);
    return system(cmd) == 0 ? "loaded" : "not loaded";
}

#define PROMPT_LABEL  "org.hackintoshfp.prompt"       /* HackintoshFPGUI's panel (default name) */

static void do_doctor(xpc_connection_t c, xpc_object_t req)
{
    uid_t uid; char name[64];
    if (resolve_user(c, req, &uid, name, sizeof(name)) != 0)
        return;
    xpc_object_t arr = xpc_array_create(NULL, 0);
    hfp_console cs = hfp_console_get();

    check_add(arr, "service", "ok", NULL, "hfpd %s is running", HFP_VERSION);

    if (g_device_ok == 1 && g_paired == 1)
        check_add(arr, "reader", "ok", NULL, "found and paired to this Mac");
    else if (g_device_ok == 0)
        check_add(arr, "reader", "fail", "check the reader shows in System Information > USB (27c6:5125)",
                  "not found");
    else
        check_add(arr, "reader", "warn", "sudo hfpctl repair", "found, pairing not confirmed yet");

    if (access(fp_base_path(), F_OK) == 0)
        check_add(arr, "calibration", "ok", NULL, "saved");
    else
        check_add(arr, "calibration", "warn", "hfpctl calibrate (finger off the reader)",
                  "none saved yet - it's measured the next time the reader is used");

    hfp_finger f[HFP_FINGERS_MAX];
    int nf = hfp_store_list(uid, f, HFP_FINGERS_MAX);
    if (nf > 0) check_add(arr, "fingers", "ok", NULL, "%d enrolled for %s", nf, name);
    else check_add(arr, "fingers", "fail", "add one in Fingerprint & Password, or: hfpctl enroll",
                   "none enrolled for %s", name);

    int st = policy_state(uid);
    if (st == HFP_POL_OK) check_add(arr, "fingerprint", "ok", NULL, "on");
    else check_add(arr, "fingerprint", "warn", "hfpctl password", "off until you use your password (%s)",
                   hfp_policy_reason(st));

    int stored = hfp_secret_exists(name), valid = 0;
    if (stored) {
        char *pw = hfp_secret_load(name, NULL);
        valid = pw && hfp_check_password(name, pw);
        hfp_secret_free(pw);
    }
    if (stored) pw_mark(uid, !valid, "checked by doctor");
    if (!stored) check_add(arr, "stored password", "warn", "hfpctl password set",
                           "none - the lock screen, admin requests and password prompts need it");
    else if (!valid) check_add(arr, "stored password", "fail", "hfpctl password set",
                               "out of date (your login password changed)");
    else check_add(arr, "stored password", "ok", NULL, "stored and valid");

    agent_rec *a = agent_for(uid);
    char dom[32];
    snprintf(dom, sizeof(dom), "gui/%u", (unsigned)uid);
    if (!a) {
        const char *ls = launchd_state(dom, "org.hackintoshfp.agent");
        const char *lvl = cs.uid == uid ? "fail" : "info";
        if (!strcmp(ls, "disabled"))
            check_add(arr, "lock-screen helper", lvl, "sudo hfpctl resume",
                      "switched off in launchd for %s (it stays stopped, even after a restart)", name);
        else if (!strcmp(ls, "not loaded"))
            check_add(arr, "lock-screen helper", lvl,
                      "launchctl bootstrap gui/$(id -u) /Library/LaunchAgents/org.hackintoshfp.agent.plist",
                      "not loaded for %s", name);
        else
            check_add(arr, "lock-screen helper", lvl,
                      "launchctl kickstart -k gui/$(id -u)/org.hackintoshfp.agent",
                      "loaded but not connected for %s (starting up, or failing: see "
                      "~/Library/Logs/HackintoshFP-agent.log)", name);
    } else if (!a->ax) check_add(arr, "lock-screen helper", "fail",
                               "Privacy & Security > Accessibility: turn on HFP Agent",
                               "running, but Accessibility is off - it can't type");
    else check_add(arr, "lock-screen helper", "ok", NULL, "running, Accessibility allowed");

    if (g_prompt_conn && xpc_connection_get_euid(g_prompt_conn) == uid) {
        check_add(arr, "panel (GUI)", "ok", NULL, "connected");
    } else if (access("/Library/LaunchAgents/" PROMPT_LABEL ".plist", F_OK) != 0) {
        check_add(arr, "panel (GUI)", "info", NULL,
                  "not installed - admin requests and sudo use the small built-in notice");
    } else {
        const char *ls = launchd_state(dom, PROMPT_LABEL);
        if (!strcmp(ls, "disabled"))
            check_add(arr, "panel (GUI)", "warn", "sudo hfpctl resume",
                      "switched off in launchd (it stays stopped, even after a restart)");
        else if (!strcmp(ls, "not loaded"))
            check_add(arr, "panel (GUI)", "warn",
                      "launchctl bootstrap gui/$(id -u) /Library/LaunchAgents/" PROMPT_LABEL ".plist",
                      "installed but not loaded");
        else
            check_add(arr, "panel (GUI)", "info", NULL, "loaded but not connected (starting up?)");
    }

    check_add(arr, "unlock", "info", NULL, "%s", user_setting(uid, HFP_SET_UNLOCK, 0) ? "on" : "off");
    check_add(arr, "macOS password prompts", "info", NULL, "%s",
              user_setting(uid, HFP_SET_AUTOFILL, 0) ? "on" : "off");

    char bad[300] = "";
    int ss = sudo_local_state(bad, sizeof(bad));
    if (ss < 0)
        check_add(arr, "sudo", "fail", "sudo hfp-sudo disable && sudo hfp-sudo enable",
                  "sudo_local points at a missing module %s - sudo may stop working", bad);
    else if (ss == 1 && access(PAM_MODULE, R_OK) != 0)
        check_add(arr, "sudo", "warn", "reinstall the package", "on, but %s is missing", PAM_MODULE);
    else
        check_add(arr, "sudo", ss ? "ok" : "info", NULL, "%s", ss ? "on" : "off");

    int adm = admin_enabled();
    if (adm && access(AUTH_PLUGIN, R_OK) != 0)
        check_add(arr, "admin requests", "fail", "sudo hfp-admin disable", "on, but the plugin is missing");
    else
        check_add(arr, "admin requests", adm ? "ok" : "info", NULL, "%s", adm ? "on" : "off");

    char cur[256] = "";
    int have = hfp_lw_text_get(cur, sizeof(cur)) == 0;
    if (hfp_settings_bool(HFP_SETTINGS_FILE, HFP_SET_LOCK_MESSAGE, 0)) {
        if (have && lm_ours(cur))
            check_add(arr, "lock-screen message", "ok", NULL, "on: \"%s\"", cur);
        else
            check_add(arr, "lock-screen message", "info", NULL, "on, showing %s%s%s (fingerprint unlock isn't ready for the person at the screen, or a moment ago)",
                      have ? "\"" : "nothing", have ? cur : "", have ? "\"" : "");
    } else {
        check_add(arr, "lock-screen message", "info", NULL, "off%s%s%s", have ? " (yours: \"" : "",
                  have ? cur : "", have ? "\")" : "");
    }

    {
        int used = usage_last_hour(), susp = suspended_last_hour(), ps = hfp_usb_power_state();
        check_add(arr, "reader use", "info", NULL,
                  "open %d min %d s in the last hour (%d%%); USB power state now: %s", used / 60,
                  used % 60, used * 100 / 3600,
                  ps < 0 ? "unknown" : ps >= 2 ? "on" : ps == 1 ? "low power (suspended)" : "off");
        char why[160];
        int hs = hfp_usbidle_state(why, sizeof(why));
        if (usb_suspend_on() && hs == 2 && g_awake_idle >= 120)
            check_add(arr, "USB suspend", "warn", NULL,
                      "on, but the reader has stayed powered for %d min while idle - something "
                      "else keeps it awake (hfpd.log says what's attached); a sleep usually "
                      "clears it", g_awake_idle / 60);
        else if (usb_suspend_on() && hs == 2)
            check_add(arr, "USB suspend", "info", NULL,
                      "on: suspended %d min (%d%%) of the last hour - by macOS, about 7 s after "
                      "each use", susp / 60, susp * 100 / 3600);
        else if (usb_suspend_on())
            check_add(arr, "USB suspend", ps >= 0 && !g_engine.open ? "warn" : "info", NULL,
                      "on, but not holding the reader right now (%s) - suspended %d min (%d%%) of "
                      "the last hour", why, susp / 60, susp * 100 / 3600);
        else
            check_add(arr, "USB suspend", "info", NULL, "off: the reader stays powered "
                      "(sudo hfpctl set usb-suspend on)");
    }
    if (hfp_settings_bool(HFP_SETTINGS_FILE, HFP_SET_WAKE, 0))
        check_add(arr, "wake by touch", "info", NULL, "on: the reader stays watching during sleep");

    if (access(DEBUG_FLAG, F_OK) == 0 || debug_image_count())
        check_add(arr, "debug images", "warn", "sudo hfpctl debug off",
                  "%s, %d image(s) in %s (deleted after 24 hours)",
                  access(DEBUG_FLAG, F_OK) == 0 ? "on" : "off", debug_image_count(), DEBUG_DIR);

    xpc_object_t r = reply_new(req);
    xpc_dictionary_set_value(r, HFP_KEY_CHECKS, arr);
    xpc_release(arr);
    reply_send(c, r);
}

static void handle(xpc_connection_t c, xpc_object_t req);
static int usage_last_hour(void);
static void handle_after_preempt(xpc_connection_t c, xpc_object_t req);

/* A wake wait only exists while nothing else wants the reader: a real request stops it and is
 * handled once the reader is free (a few hundred milliseconds). */
static int preempt_wake(xpc_connection_t c, xpc_object_t req, const char *opn, int depth)
{
    static const char *sensor_ops[] = { HFP_OP_ENROLL, HFP_OP_VERIFY, HFP_OP_IDENTIFY, HFP_OP_REPAIR,
                                        HFP_OP_UNLOCK, HFP_OP_AUTHORIZE, HFP_OP_AUTOFILL,
                                        HFP_OP_CALIBRATE, NULL };
    if (!g_busy || (g_busy->kind != OP_WAKE && g_busy->kind != OP_WHICH))
        return 0;
    int wants = 0;
    for (int i = 0; sensor_ops[i]; i++) wants |= !strcmp(opn, sensor_ops[i]);
    if (g_busy->kind == OP_WHICH && !strcmp(opn, HFP_OP_WAKE))
        wants = 1;                      /* the pane's finger check gives way to everything */
    if (!wants)
        return 0;
    if (depth > 20) {                   /* ~3 s and the wake wait still hasn't ended: give up */
        logf_("%s: the reader didn't free up in time", opn);
        reply_error(c, req, HFP_ERR_BUSY, "the reader is busy");
        return 1;
    }
    g_engine.cancel = 1;
    xpc_retain(c); xpc_retain(req);
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 150 * NSEC_PER_MSEC), q_main, ^{
        /* keep counting: handle() would start again at 0 and could wait forever */
        if (!preempt_wake(c, req, opn, depth + 1))
            handle_after_preempt(c, req);
        xpc_release(c); xpc_release(req);
    });
    return 1;
}

static void handle(xpc_connection_t c, xpc_object_t req)
{
    const char *opn = xpc_dictionary_get_string(req, HFP_KEY_OP);
    if (!opn) { reply_error(c, req, HFP_ERR_BAD_REQUEST, "no op"); return; }
    if (preempt_wake(c, req, opn, 0))
        return;
    handle_after_preempt(c, req);
}

static void handle_after_preempt(xpc_connection_t c, xpc_object_t req)
{
    const char *opn = xpc_dictionary_get_string(req, HFP_KEY_OP);
    if (!strcmp(opn, HFP_OP_STATUS))        do_status(c, req);
    else if (!strcmp(opn, HFP_OP_LIST))     do_list(c, req);
    else if (!strcmp(opn, HFP_OP_ENROLL))   do_sensor_op(c, req, OP_ENROLL);
    else if (!strcmp(opn, HFP_OP_VERIFY))   do_sensor_op(c, req, OP_VERIFY);
    else if (!strcmp(opn, HFP_OP_IDENTIFY)) do_sensor_op(c, req, OP_IDENTIFY);
    else if (!strcmp(opn, HFP_OP_WHICH))    do_sensor_op(c, req, OP_WHICH);
    else if (!strcmp(opn, HFP_OP_DELETE))   do_delete(c, req);
    else if (!strcmp(opn, HFP_OP_RENAME))   do_rename(c, req);
    else if (!strcmp(opn, HFP_OP_PASSWORD)) do_password(c, req);
    else if (!strcmp(opn, HFP_OP_CANCEL))   do_cancel(c, req);
    else if (!strcmp(opn, HFP_OP_REPAIR))   do_repair(c, req);
    else if (!strcmp(opn, HFP_OP_PW_SET))   do_password_set(c, req);
    else if (!strcmp(opn, HFP_OP_PW_CHECK)) do_password_check(c, req);
    else if (!strcmp(opn, HFP_OP_PW_CLEAR)) do_password_clear(c, req);
    else if (!strcmp(opn, HFP_OP_AGENT_HELLO)) do_agent_hello(c, req);
    else if (!strcmp(opn, HFP_OP_UNLOCK))   do_unlock(c, req);
    else if (!strcmp(opn, HFP_OP_AUTHORIZE)) do_authorize(c, req);
    else if (!strcmp(opn, HFP_OP_SETTINGS_GET)) do_settings_get(c, req);
    else if (!strcmp(opn, HFP_OP_SETTINGS_SET)) do_settings_set(c, req);
    else if (!strcmp(opn, HFP_OP_AUTOFILL)) do_autofill(c, req);
    else if (!strcmp(opn, HFP_OP_WAKE))     do_wake(c, req);
    else if (!strcmp(opn, HFP_OP_PROMPT_HELLO))  do_prompt_hello(c, req);
    else if (!strcmp(opn, HFP_OP_PROMPT_ANSWER)) do_prompt_answer(c, req);
    else if (!strcmp(opn, HFP_OP_CALIBRATE)) do_calibrate(c, req);
    else if (!strcmp(opn, HFP_OP_CONTINUE))  do_continue(c, req);
    else if (!strcmp(opn, HFP_OP_DOCTOR))    do_doctor(c, req);
    else if (!strcmp(opn, HFP_OP_DEBUG))     do_debug(c, req);
    else reply_error(c, req, HFP_ERR_BAD_REQUEST, "unknown op '%s'", opn);
}

static void peer_gone(xpc_connection_t c)
{
    for (size_t i = 0; i < sizeof(g_agents) / sizeof(g_agents[0]); i++)
        if (g_agents[i].conn == c) {
            xpc_release(g_agents[i].conn);
            memset(&g_agents[i], 0, sizeof(g_agents[i]));
        }
    if (c == g_prompt_conn) {
        xpc_release(g_prompt_conn);
        g_prompt_conn = NULL;
        logf_("prompt app disconnected");
    }
    if (g_busy && g_busy->conn == c)
        g_engine.cancel = 1;                 /* nobody is waiting for the result */
}

/* ------------------------------------------------------ console + power */

/* How long the reader was open, and how long it was suspended: seconds per minute for the last
 * hour (main queue, 1 Hz). */
static unsigned short g_usage[60], g_susp[60];
static long g_stamp[60];        /* which minute (time/60) each slot holds: slots not revisited
                                 * since a sleep are older than an hour and don't count */

static void usage_tick(void)
{
    static unsigned n;
    long nm = time(NULL) / 60;
    int m = (int)(nm % 60);
    if (g_stamp[m] != nm) { g_usage[m] = 0; g_susp[m] = 0; g_stamp[m] = nm; }
    if (g_engine.open && g_usage[m] < 60) g_usage[m]++;
    if (g_engine.open || g_busy || g_sleeping)
        g_awake_idle = 0;
    /* the reader's real power state, every 5 s (an IORegistry lookup) */
    if (++n % 5 == 0 && !g_engine.open) {
        int ps = hfp_usb_power_state();
        if (ps >= 0 && ps < 2) g_susp[m] = (unsigned short)(g_susp[m] + 5 > 60 ? 60 : g_susp[m] + 5);
        /* Watchdog: released and held with an idle timeout, yet still powered - something else
         * keeps it awake (seen once, after a wake where a macOS driver had taken interface 1).
         * After 2 minutes: say what's attached to it, and take the hold again. */
        if (ps >= 2 && !g_busy && !g_sleeping && usb_suspend_on() &&
            hfp_usbidle_state(NULL, 0) == 2)
            g_awake_idle += 5;
        else
            g_awake_idle = 0;
        if (g_awake_idle == 120) {
            static time_t last_said;
            time_t t = time(NULL);
            if (t - last_said >= 30 * 60) {
                last_said = t;
                char who[512];
                hfp_usb_clients(who, sizeof(who));
                logf_("USB suspend: the reader has stayed powered for 2 min while idle - attached: "
                      "%s - taking the hold again", who);
            }
            dispatch_async(q_sensor, ^{
                if (!g_engine.open && !g_busy) {
                    hfp_usbidle_set(0);
                    hfp_usbidle_set(1);
                }
            });
        }
        /* Not holding the reader although the switch is on (it came back as a new device and
         * nothing has used it since, or taking it failed): try again, every 30 s */
        if (n % 30 == 0 && !g_busy && !g_sleeping && usb_suspend_on() &&
            hfp_usbidle_state(NULL, 0) == 1)
            dispatch_async(q_sensor, ^{
                if (!g_engine.open && !g_busy) hfp_usbidle_busy(0);
            });
    }
}

static int usage_last_hour(void)
{
    int t = 0;
    long nm = time(NULL) / 60;
    for (int i = 0; i < 60; i++)
        if (nm - g_stamp[i] < 60) t += g_usage[i];
    return t;
}

static int suspended_last_hour(void)
{
    int t = 0;
    long nm = time(NULL) / 60;
    for (int i = 0; i < 60; i++)
        if (nm - g_stamp[i] < 60) t += g_susp[i];
    return t;
}

/* Is this user still logged in (a console session in utmpx)? Fast user switching keeps the
 * session; logging out ends it. */
static int user_has_session(uid_t uid)
{
    struct passwd *pw = getpwuid(uid);
    if (!pw)
        return 0;
    int found = 0;
    struct utmpx *u;
    setutxent();
    while (!found && (u = getutxent()))
        found = u->ut_type == USER_PROCESS && !strncmp(u->ut_line, "console", sizeof(u->ut_line)) &&
                !strncmp(u->ut_user, pw->pw_name, sizeof(u->ut_user));
    endutxent();
    return found;
}

static void check_stored_password_later(uid_t uid, const char *why);

/* Keep the log a sensible size: hfpd.log -> .1 -> .2 -> .3 (launchd opened the file for us, so
 * point stdout/stderr at the fresh one ourselves). */
static void log_rotate_check(void)
{
    hfp_log_rotate(HFP_LOG_DIR "/hfpd.log", 2 * 1024 * 1024, 3, 1);
}

static void console_poll(void)
{
    hfp_console now = hfp_console_get();
    hfp_console was = g_console;
    static unsigned ticks;
    if (++ticks % 60 == 1)
        debug_cleanup();
    if (ticks % 600 == 2)
        log_rotate_check();
    /* The lock-screen message: every 15 s for what happens without hfpd (the 48 hours running
     * out, your own message set in System Settings), right away after hfpd's own changes and
     * when the console user or the lock changes. Was every second: each check reads the
     * preferences and the keychain. */
    if (g_lm_kick || ticks % 15 == 1 || now.uid != was.uid || now.locked != was.locked) {
        g_lm_kick = 0;
        lm_update(now);
    }
    usage_tick();
    if (now.uid == was.uid && now.locked == was.locked)
        return;
    g_console = now;
    if (was.uid != HFP_NO_CONSOLE_USER && now.uid != was.uid) {
        /* left the console: logged out, or another user switched in. Logging out ends the
         * session (utmpx); check once loginwindow has had a moment to record it. */
        uid_t gone = was.uid;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 4 * NSEC_PER_SEC), q_main, ^{
            if (user_has_session(gone) || g_console.uid == gone)
                return;
            pthread_mutex_lock(&g_policy_lock);
            hfp_policy_logout(&g_policy, gone);
            policy_save_locked();
            pthread_mutex_unlock(&g_policy_lock);
            logf_("uid %u logged out: fingerprint waits for the password again", (unsigned)gone);
        });
    }
    if (now.uid == HFP_NO_CONSOLE_USER)
        return;
    if (now.uid != was.uid && !now.locked) {
        /* someone logged in or switched in at the login window: that takes the
         * password - except the automatic login right after startup */
        if (g_first_console && now.uid == g_autologin) {
            logf_("automatic login of uid %u: fingerprint stays off until the password is used",
                  (unsigned)now.uid);
        } else {
            policy_password(now.uid, "login");
            check_stored_password_later(now.uid, "login");
        }
        g_first_console = 0;
    } else if (now.uid == was.uid && was.locked && !now.locked) {
        pthread_mutex_lock(&g_misc_lock);
        int by_finger = g_finger_unlock_uid == now.uid && time(NULL) - g_finger_unlock_at < 30;
        long since_match = g_finger_unlock_ms ? hfp_engine_now_ms() - g_finger_unlock_ms : -1;
        g_finger_unlock_uid = (uid_t)-1;
        pthread_mutex_unlock(&g_misc_lock);
        if (by_finger) {
            logf_("screen unlocked by fingerprint (uid %u), %.1f s after the match", (unsigned)now.uid,
                  since_match / 1000.0);
        } else {
            policy_password(now.uid, "screen unlock");      /* typed at the lock screen */
            check_stored_password_later(now.uid, "screen unlock");
        }
    }
}

/* Tell the lock-screen helpers the reader is back (after wake): they start waiting again. */
static void notify_agents_ready(void)
{
    for (size_t i = 0; i < sizeof(g_agents) / sizeof(g_agents[0]); i++) {
        if (!g_agents[i].conn) continue;
        xpc_object_t m = xpc_dictionary_create(NULL, NULL, 0);
        xpc_dictionary_set_string(m, HFP_KEY_EVENT, HFP_EV_READY);
        xpc_connection_send_message(g_agents[i].conn, m);
        xpc_release(m);
    }
}

static void on_power(int waking)
{
    if (!waking) {
        /* Stop anything running. Then, by the "wake by touch" switch, leave the reader watching
         * for a finger (a touch wakes the Mac) or put it to idle, and let go of it. */
        int arm = hfp_settings_bool(HFP_SETTINGS_FILE, HFP_SET_WAKE, 0);
        g_sleep_at = time(NULL);
        g_wake_at = 0;
        g_sleeping = 1;
        g_engine.cancel = 1;
        __block int pr = 0;
        dispatch_semaphore_t done = dispatch_semaphore_create(0);
        dispatch_async(q_sensor, ^{
            g_idle_gen++;                          /* no idle timer runs into the sleep */
            g_engine.cancel = 0;
            g_engine.poll_until_ms = 0;
            pr = hfp_engine_prepare_sleep(&g_engine, arm);
            dispatch_semaphore_signal(done);
        });
        long timed_out = dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 4 * NSEC_PER_SEC));
        dispatch_release(done);
        g_wake_armed = arm && !timed_out && pr == 0;
        logf_("sleep: reader %s and released%s", arm ? "left watching for a touch (wake by touch)"
                                                    : "set to idle", timed_out ? " (timed out)" :
                                                    pr ? " (it didn't answer)" : "");
        return;
    }
    /* macOS power-cycles the reader's port on wake: it comes back as a new device shortly.
     * Nothing may use it until then; reconnect as soon as it's there. */
    g_wake_at = time(NULL);
    g_wake_ms = hfp_engine_now_ms();
    int armed = g_wake_armed;
    g_wake_armed = 0;
    logf_("wake: waiting for the reader to come back");
    dispatch_async(q_sensor, ^{
        struct timespec t0;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        hfp_engine_end(&g_engine);                 /* the old device is gone */
        g_engine.cancel = 0;
        int r = HFP_E_NO_DEVICE, rep = 0, tries = 0;
        while (tries++ < 40) {                     /* up to ~10 s */
            usleep(250 * 1000);
            r = hfp_engine_repair(&g_engine, &rep);
            if (r != HFP_E_NO_DEVICE) break;
        }
        /* After a touch woke the Mac, the reader's finger detection may not report at first (it
         * can stay in the state the waking touch left it in). For the first seconds, look for a
         * finger by taking pictures - which also lets the finger that woke the Mac unlock it. */
        if (armed && r == 0) {
            g_engine.poll_until_ms = hfp_engine_now_ms() + 15000;
            /* 0.14.9 experiment: start that session without resetting the sensor - a reset with
             * the finger resting on it seems to make the finger invisible until it moves.
             * "sudo hfpctl set wake-keep-sensor off" goes back to 0.14.8's way. */
            g_engine.keep_sensor_once =
                hfp_settings_bool(HFP_SETTINGS_FILE, HFP_SET_WAKE_KEEP, 1) != 0;
        }
        struct timespec t1;
        clock_gettime(CLOCK_MONOTONIC, &t1);
        long ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
        trace_log("wake: reader is device 0x%llx now", (unsigned long long)hfp_usb_device_id());
        schedule_idle_close();                     /* suspended again if nobody needs it */
        dispatch_async(q_main, ^{
            g_device_ok = r == HFP_E_NO_DEVICE ? 0 : 1;
            g_paired = r == 0;
            if (rep) logf_("wake: reader re-paired to macOS");
            if (r) logf_("wake: reader not ready after %ld ms: %s", ms, g_engine.err);
            else logf_("wake: reader ready after %ld ms%s", ms,
                       armed ? " - woken by touch: looking for the finger by picture for 15 s" : "");
            g_sleeping = 0;
            notify_agents_ready();
        });
    });
}

/* At startup the reader may still be enumerating; Windows may have re-paired it. */
/* 0.14.5: after macOS shuts down or restarts, the reader feels touches but sends no pictures
 * until it gets a fresh pairing key (Windows writes one on every boot, which is why booting it
 * cured this). So once per boot, at startup, hfpd writes a fresh key too. The boot it was done
 * for is kept in BOOT_FILE (kern.boottime), so restarting hfpd alone doesn't do it again. */
#define BOOT_FILE HFP_HOME "/paired-boot"

static long long boot_time(void)
{
    return (long long)hfp_boot_time();
}

static int paired_this_boot(void)
{
    long long bt = boot_time(), saved = 0;
    FILE *f = fopen(BOOT_FILE, "r");
    if (!f)
        return 0;
    if (fscanf(f, "%lld", &saved) != 1) saved = 0;
    fclose(f);
    return bt && saved == bt;
}

static void mark_paired_this_boot(void)
{
    long long bt = boot_time();
    FILE *f = bt ? fopen(BOOT_FILE, "w") : NULL;
    if (!f)
        return;
    fprintf(f, "%lld\n", bt);
    fclose(f);
}

static void startup_repair(int attempt)
{
    dispatch_async(q_sensor, ^{
        int rep = 0;
        int fresh = !paired_this_boot();
        g_engine.force_pair = fresh;
        int r = hfp_engine_repair(&g_engine, &rep);
        g_engine.force_pair = 0;
        g_device_ok = r == HFP_E_NO_DEVICE ? 0 : 1;
        g_paired = r == 0;
        if (r == 0) {
            if (fresh && rep)
                mark_paired_this_boot();
            logf_(fresh && rep ? "startup: wrote a fresh pairing key for this boot (as Windows does)" :
                  rep ? "startup: reader re-paired to macOS" : "startup: reader already paired to macOS");
            schedule_idle_close();
        } else if (attempt < 6) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC), q_main, ^{
                startup_repair(attempt + 1);
            });
        } else {
            logf_("startup: giving up on the pairing check for now: %s", g_engine.err);
            schedule_idle_close();
        }
    });
}

/* -------------------------------------------------------------- main */

static int usb_open(void *ctx, fp_io *io)
{
    (void)ctx;
    int ps = hfp_usb_power_state();
    long t0 = hfp_engine_now_ms();
    hfp_usbidle_busy(1);           /* idle timeout 0: macOS resumes the reader if it's suspended */
    int ps2 = ps;
    if (ps >= 0 && ps < 2)
        for (int i = 0; i < 30 && (ps2 = hfp_usb_power_state()) >= 0 && ps2 < 2; i++)
            usleep(10 * 1000);
    if (g_trace) {
        char why[160];
        int hs = hfp_usbidle_state(why, sizeof(why));
        trace_log("opening the reader: device 0x%llx, power state %d -> %d after %ld ms, %s%s%s",
                  (unsigned long long)hfp_usb_device_id(), ps, ps2, hfp_engine_now_ms() - t0,
                  hs == 2 ? "idle hold on" : hs == 1 ? "idle hold off (" : "usb-suspend off",
                  hs == 1 ? why : "", hs == 1 ? ")" : "");
    }
    return fp_usb_open(io, NULL, 0);
}
static void usb_close(void *ctx, fp_io *io)
{
    (void)ctx;
    fp_usb_close(io);
    hfp_usbidle_busy(0);           /* idle timeout 2 s again (and the hold back, if lent) */
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "--version")) {
        printf("hfpd %s\n", HFP_VERSION);
        return 0;
    }
    if (geteuid() != 0) {
        fprintf(stderr, "hfpd must run as root (it is started by launchd)\n");
        return 1;
    }
    setvbuf(stderr, NULL, _IOLBF, 0);
    umask(077);
    mkdir(HFP_HOME, 0755);
    if (hfp_store_init(HFP_USERS_DIR) != 0)
        logf_("cannot create %s", HFP_USERS_DIR);
    log_rotate_check();

    /* 0.14.1: every switch starts off on a new install (the pane offers them after the first
     * finger). Before, "unlock" was on unless switched off: keep it on for anyone who had it. */
    if (access(HFP_HOME "/defaults-v2", F_OK) != 0) {
        uid_t users[64];
        int nu = hfp_store_users(users, 64);
        for (int i = 0; i < nu; i++) {
            char p[512];
            if (hfp_store_count(users[i]) <= 0) continue;
            user_settings_path(users[i], p, sizeof(p));
            if (hfp_settings_get(p, HFP_SET_UNLOCK, NULL, 0) != 0 &&
                hfp_settings_set(p, HFP_SET_UNLOCK, "1") == 0)
                logf_("kept fingerprint unlock on for uid %u (it was on by default)", (unsigned)users[i]);
        }
        int fd = open(HFP_HOME "/defaults-v2", O_WRONLY | O_CREAT, 0600);
        if (fd >= 0) close(fd);
    }

    int64_t boot = hfp_boot_time();
    int pl = hfp_policy_load(HFP_POLICY_FILE, &g_policy, boot);
    g_autologin = hfp_autologin_uid();
    g_console = hfp_console_get();
    /* Started after someone was already logged in (install, crash restart):
     * keep this boot's saved state, but don't credit a login we didn't see. */
    g_first_console = g_console.uid == HFP_NO_CONSOLE_USER;
    logf_("hfpd %s starting (policy %s, console uid %d)", HFP_VERSION,
          pl == 0 ? "restored" : "fresh", (int)g_console.uid);

    q_main = dispatch_get_main_queue();
    q_sensor = dispatch_queue_create("org.hackintoshfp.hfpd.sensor", DISPATCH_QUEUE_SERIAL);

    hfp_transport tr = { usb_open, usb_close, NULL };
    hfp_engine_init(&g_engine, &tr, HFP_KEY_FILE);
    g_trace = access(DEBUG_FLAG, F_OK) == 0;
    fp_trace = trace_log;
    hfp_engine_log = engine_log;
    fp_usb_free_iface0 = lend_iface0;
    {
        /* 0.14.2 and older suspended the reader by hand: one left that way stays suspended
         * (nothing resumes it by itself) - wake it once. From now on macOS does it. */
        int ps = hfp_usb_power_state();
        if (ps >= 0 && ps < 2) {
            int rr = hfp_usb_suspend(0);
            logf_("startup: the reader was suspended (by an older hfpd?) - %s",
                  rr ? "waking it failed" : "woke it");
        }
        int on = usb_suspend_on();
        hfp_usbidle_set(on);
        char why[160];
        int hs = hfp_usbidle_state(why, sizeof(why));
        logf_("USB suspend: %s", !on ? "off" : hs == 2 ? "on (macOS idle suspend, 2 s)" : why);
    }

    signal(SIGTERM, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);
    dispatch_source_t term = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, SIGTERM, 0, q_main);
    dispatch_source_set_event_handler(term, ^{
        logf_("stopping");
        g_engine.cancel = 1;
        dispatch_async(q_sensor, ^{ hfp_engine_end(&g_engine); exit(0); });
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 4 * NSEC_PER_SEC), q_main, ^{ exit(0); });
    });
    dispatch_resume(term);

    dispatch_source_t poll = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, q_main);
    dispatch_source_set_timer(poll, dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC),
                              NSEC_PER_SEC, NSEC_PER_SEC / 4);
    dispatch_source_set_event_handler(poll, ^{ console_poll(); });
    dispatch_resume(poll);

    if (hfp_power_watch(q_main, on_power) != 0)
        logf_("could not register for sleep/wake notifications");

    xpc_connection_t listener = xpc_connection_create_mach_service(HFP_SERVICE_NAME, q_main,
                                    XPC_CONNECTION_MACH_SERVICE_LISTENER);
    xpc_connection_set_event_handler(listener, ^(xpc_object_t peer) {
        if (xpc_get_type(peer) != XPC_TYPE_CONNECTION)
            return;
        xpc_connection_t c = (xpc_connection_t)peer;
        xpc_connection_set_target_queue(c, q_main);
        xpc_connection_set_event_handler(c, ^(xpc_object_t msg) {
            if (xpc_get_type(msg) == XPC_TYPE_DICTIONARY)
                handle(c, msg);
            else if (msg == XPC_ERROR_CONNECTION_INVALID)
                peer_gone(c);
        });
        xpc_connection_resume(c);
    });
    xpc_connection_resume(listener);

    startup_repair(0);
    dispatch_main();
}
