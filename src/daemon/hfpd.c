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
static int              g_paired = -1;
static unsigned         g_idle_gen;           /* sensor queue */
static volatile int     g_sleeping;           /* between "will sleep" and the wake re-check */
static volatile time_t  g_sleep_at;
/* "going to sleep" expires on its own (by the wall clock), in case a wake event is missed */
#define SLEEPING() (g_sleeping && time(NULL) - g_sleep_at < 60)

enum { OP_ENROLL = 1, OP_VERIFY, OP_IDENTIFY, OP_UNLOCK, OP_AUTHORIZE, OP_AUTOFILL, OP_WAKE };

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
    unsigned          gen;
} op;

static op *g_busy;                            /* main queue */
static xpc_connection_t g_prompt_conn;        /* main queue: the GUI's prompt app, if running */
extern char **environ;
static unsigned g_op_gen;                     /* main queue */

/* a fingerprint unlock just happened: that unlock is not a password use */
static pthread_mutex_t g_misc_lock = PTHREAD_MUTEX_INITIALIZER;
static uid_t  g_finger_unlock_uid = (uid_t)-1;
static time_t g_finger_unlock_at;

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

/* ------------------------------------------------------------ lock-screen message */

#define LM_NORMAL "\xF0\x9F\xAB\x86 Touch the fingerprint reader to unlock"
#define LM_PASSWORD "\xF0\x9F\xAB\x86 Your password is required to turn on fingerprint unlock"
#define LM_MISS "\xF0\x9F\xAB\x86 Not recognised. Try again."

static char   g_lm_last[256];    /* main queue: what we last wrote ("" = none of ours) */
static time_t g_lm_miss_until;

static int lm_ours(const char *t)
{
    return !strcmp(t, LM_NORMAL) || !strcmp(t, LM_PASSWORD) || !strcmp(t, LM_MISS);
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
    if (strcmp(cur, g_lm_last) && g_lm_last[0] != 1)
        logf_("lock-screen message: changed elsewhere to \"%s\" - setting it again", cur);
    if (hfp_lw_text_set(text) == 0) {
        snprintf(g_lm_last, sizeof(g_lm_last), "%s", text ? text : "");
        char check[256] = "";
        int back = hfp_lw_text_get(check, sizeof(check));
        logf_("lock-screen message: %s%s%s", text ? "\"" : "(none)", text ? text : "", text ? "\"" : "");
        if (text && (back != 0 || strcmp(check, text)))
            logf_("lock-screen message: written, but reading it back gives \"%s\"", back == 0 ? check : "(nothing)");
    } else {
        logf_("could not set the lock-screen message");
    }
}

/* Keep the message in step with Touch ID's rules. Main queue, every second. */
static void lm_update(void)
{
    if (!hfp_settings_bool(HFP_SETTINGS_FILE, HFP_SET_LOCK_MESSAGE, 0))
        return;
    /* At the login window (after a restart) macOS already says the password is needed:
     * show the person's own message there, not ours. */
    const char *want = lm_original();
    uid_t u = g_console.uid;
    if (u != HFP_NO_CONSOLE_USER) {
        struct passwd *pw = getpwuid(u);
        hfp_finger f[1];
        int ready = pw && hfp_store_list(u, f, 1) > 0 && user_setting(u, HFP_SET_UNLOCK, 1) &&
                    hfp_secret_exists(pw->pw_name);
        int st = ready ? policy_state(u) : HFP_POL_OK;
        if (!ready)
            want = lm_original();          /* can't unlock by fingerprint at all */
        else if (st == HFP_POL_OK)
            want = time(NULL) < g_lm_miss_until ? LM_MISS : LM_NORMAL;
        else if (st == HFP_POL_RESTART)
            want = lm_original();          /* macOS says this itself */
        else
            want = LM_PASSWORD;            /* 48 hours / too many attempts */
    }
    lm_write(want);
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
        lm_update();
    } else {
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

static void schedule_idle_close(void)
{
    unsigned gen = ++g_idle_gen;                    /* sensor queue */
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 20 * NSEC_PER_SEC), q_sensor, ^{
        if (gen == g_idle_gen && g_engine.open) {
            hfp_engine_end(&g_engine);
            logf_("idle: reader released");
        }
    });
}

static void ev_cb(void *ctx, const hfp_event *e)
{
    op *o = ctx;
    send_event(o->conn, e);
    if ((o->prompt || o->prompt_conn) && !strcmp(e->ev, HFP_EV_RETRY)) {
        char msg[400];
        snprintf(msg, sizeof(msg), "Not recognised. Try again (%d of %d).", e->stage + 1, e->stages);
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

static int fail_cb(void *ctx)
{
    op *o = ctx;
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
        return;
    }
    if (!autofill) {
        pthread_mutex_lock(&g_misc_lock);
        g_finger_unlock_uid = o->uid;
        g_finger_unlock_at = time(NULL);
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
static void run_op(op *o)
{
    int r = 0;
    /* sudo touch /usr/local/hack-touchid/debug-images: keep every image in the log folder */
    if (access(HFP_HOME "/debug-images", F_OK) == 0)
        snprintf(g_engine.dump_dir, sizeof(g_engine.dump_dir), "%s/images", HFP_LOG_DIR);
    else
        g_engine.dump_dir[0] = 0;
    /* No saved calibration: the session about to open measures the empty reader first (well
     * under a second). Say so, so nobody touches the reader during it. */
    if (!g_engine.open && access(fp_base_path(), F_OK) != 0) {
        hfp_event ev = { .ev = HFP_EV_CALIBRATING, .message = "keep your finger off the reader" };
        if (o->kind != OP_WAKE) ev_cb(o, &ev);
        logf_("calibrating the reader (no saved calibration) - finger off, please");
    }
    if (o->kind == OP_WAKE) {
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
        r = hfp_engine_enroll(&g_engine, o->presses, &t, ev_cb, o);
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
        if (o->kind == OP_VERIFY || o->kind == OP_UNLOCK || o->kind == OP_AUTOFILL) { users[0] = o->uid; nu = 1; }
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
        if (n == 0) {
            reply_error(o->conn, o->req, HFP_ERR_NO_PRINTS,
                        o->kind == OP_AUTHORIZE ? "no administrator with fingers and a stored password"
                                                : "no fingerprints enrolled");
        } else {
            int match = -1, score = 0;
            /* the lock screen can wait a long time: don't recalibrate every few seconds */
            g_engine.press_quiet_ms = o->kind == OP_UNLOCK ? 30000 : 5000;
            if (o->kind == OP_UNLOCK)
                o->tries = 1;
            r = hfp_engine_verify(&g_engine, cands, n, o->timeout, o->tries, ev_cb,
                                  fail_cb, o, &match, &score);
            if (r == 0 && match >= 0) {
                hfp_cand *m = &cands[match];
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
                if (o->kind == OP_UNLOCK)
                    dispatch_async(q_main, ^{ g_lm_miss_until = time(NULL) + 4; lm_update(); });
                logf_("%s: no match (best score %d, needs %d)",
                      o->kind == OP_UNLOCK ? "unlock" : o->kind == OP_AUTOFILL ? "autofill" :
                      o->kind == OP_VERIFY ? "verify" : "identify", score, g_engine.threshold);
            } else if (r == HFP_E_STOPPED) {
                reply_pw_required(o->conn, o->req, policy_state(o->uid));
                logf_("%s: too many attempts for %s - password required",
                      o->kind == OP_UNLOCK ? "unlock" : o->kind == OP_AUTOFILL ? "autofill" : "verify",
                      o->user);
            } else if (r == HFP_E_CANCELLED && o->kind == OP_AUTHORIZE && o->user_cancel) {
                reply_error(o->conn, o->req, HFP_ERR_USER_CANCELLED, "cancelled");
                logf_("authorize: cancelled by the person");
            } else {
                reply_error(o->conn, o->req, engine_err_code(r), "%s",
                            g_engine.err[0] ? g_engine.err : "no finger read");
            }
        }
        for (int i = 0; i < n; i++)
            fp_tmpl_free(&cands[i].t);
    }
    g_device_ok = g_engine.open ? 1 : (r == HFP_E_NO_DEVICE ? 0 : g_device_ok);
    if (r == HFP_E_IO || r == HFP_E_TLS || r == HFP_E_PAIRING)
        hfp_engine_end(&g_engine);                     /* start clean next time */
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
    reply_send(c, reply_new(req));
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
    logf_("agent verified: pid %d, uid %u", (int)pid, (unsigned)euid);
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
    if (!user_setting(euid, HFP_SET_UNLOCK, 1)) {
        reply_error(c, req, HFP_ERR_DISABLED, "fingerprint unlock is switched off");
        return;
    }
    struct passwd *pw = getpwuid(euid);
    if (!pw || !hfp_secret_exists(pw->pw_name)) {
        reply_error(c, req, HFP_ERR_NO_PASSWORD, "no stored password - run: hfpctl password set");
        return;
    }
    int st = policy_state(euid);
    if (st != HFP_POL_OK) {                     /* Touch ID's rules: the lock screen wants the password */
        reply_pw_required(c, req, st);
        return;
    }
    if (g_busy || SLEEPING()) { reply_error(c, req, HFP_ERR_BUSY, "the reader is busy"); return; }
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
            logf_("authorize: 'Use Password' chosen");
        }
    });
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
    snprintf(msg, sizeof(msg), "Touch the fingerprint reader to approve.\n\n%s%s%s\n\nOr choose Use Password.",
             app, app[0] ? " - " : "", right && *right ? right : "administrator access");
    unsigned gen = g_op_gen + 1;               /* start_op gives the op this number */
    /* the GUI's panel, when the person at the screen runs it (fast user switching: the last
     * session to say hello owns g_prompt_conn, so check it's this console's) */
    if (g_prompt_conn && xpc_connection_get_euid(g_prompt_conn) == hfp_console_get().uid) {
        o->prompt_conn = xpc_retain(g_prompt_conn);
        xpc_object_t m = xpc_dictionary_create(NULL, NULL, 0);
        xpc_dictionary_set_string(m, HFP_KEY_EVENT, HFP_EV_PROMPT_SHOW);
        xpc_dictionary_set_int64(m, HFP_KEY_GEN, gen);
        xpc_dictionary_set_string(m, HFP_KEY_APP, app[0] ? app : "An app");
        xpc_dictionary_set_string(m, HFP_KEY_RIGHT, right ? right : "");
        xpc_dictionary_set_string(m, HFP_KEY_CLIENT, client ? client : "");
        xpc_dictionary_set_int64(m, HFP_KEY_TIMEOUT, o->timeout);
        xpc_connection_send_message(o->prompt_conn, m);
        xpc_release(m);
    } else {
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
    hfp_finger f[HFP_FINGERS_MAX];
    int nf = hfp_store_list(uid, f, HFP_FINGERS_MAX);
    xpc_dictionary_set_bool(r, HFP_SET_UNLOCK, user_setting(uid, HFP_SET_UNLOCK, 1) != 0);
    xpc_dictionary_set_bool(r, HFP_SET_AUTOFILL, user_setting(uid, HFP_SET_AUTOFILL, 0) != 0);
    xpc_dictionary_set_bool(r, HFP_SET_LOCK_MESSAGE, hfp_settings_bool(HFP_SETTINGS_FILE, HFP_SET_LOCK_MESSAGE, 0) != 0);
    xpc_dictionary_set_bool(r, HFP_SET_SUDO, sudo_enabled() != 0);
    xpc_dictionary_set_bool(r, HFP_SET_ADMIN, admin_enabled() != 0);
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
        is_admin = !strcmp(key, HFP_SET_ADMIN);
    if (!is_lm && !is_sudo && !is_admin) {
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
    if (is_lm) {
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
    logf_("autofill: waiting for %s's finger (prompt of pid %lld)", o->user,
          (long long)xpc_dictionary_get_int64(req, HFP_KEY_CLIENT_PID));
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
    if (c == g_prompt_conn && g_busy && g_busy->kind == OP_AUTHORIZE && g_busy->gen == gen && a) {
        if (!strcmp(a, HFP_ANSWER_CANCEL)) {
            g_busy->user_cancel = 1;            /* the whole request, like Cancel in macOS's dialog */
            g_engine.cancel = 1;
        } else if (!strcmp(a, HFP_ANSWER_USE_PASSWORD)) {
            g_engine.cancel = 1;
            logf_("authorize: 'Use Password' chosen");
        }
    }
    reply_send(c, reply_new(req));
}

static void handle(xpc_connection_t c, xpc_object_t req);

/* A wake wait only exists while nothing else wants the reader: a real request stops it and is
 * handled once the reader is free (a few hundred milliseconds). */
static int preempt_wake(xpc_connection_t c, xpc_object_t req, const char *opn, int depth)
{
    static const char *sensor_ops[] = { HFP_OP_ENROLL, HFP_OP_VERIFY, HFP_OP_IDENTIFY, HFP_OP_REPAIR,
                                        HFP_OP_UNLOCK, HFP_OP_AUTHORIZE, HFP_OP_AUTOFILL, NULL };
    if (!g_busy || g_busy->kind != OP_WAKE)
        return 0;
    int wants = 0;
    for (int i = 0; sensor_ops[i]; i++) wants |= !strcmp(opn, sensor_ops[i]);
    if (!wants || depth > 20)
        return 0;
    g_engine.cancel = 1;
    xpc_retain(c); xpc_retain(req);
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 150 * NSEC_PER_MSEC), q_main, ^{
        if (!preempt_wake(c, req, opn, depth + 1))
            handle(c, req);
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
    if (!strcmp(opn, HFP_OP_STATUS))        do_status(c, req);
    else if (!strcmp(opn, HFP_OP_LIST))     do_list(c, req);
    else if (!strcmp(opn, HFP_OP_ENROLL))   do_sensor_op(c, req, OP_ENROLL);
    else if (!strcmp(opn, HFP_OP_VERIFY))   do_sensor_op(c, req, OP_VERIFY);
    else if (!strcmp(opn, HFP_OP_IDENTIFY)) do_sensor_op(c, req, OP_IDENTIFY);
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
    else reply_error(c, req, HFP_ERR_BAD_REQUEST, "unknown op '%s'", opn);
}

static void peer_gone(xpc_connection_t c)
{
    if (c == g_prompt_conn) {
        xpc_release(g_prompt_conn);
        g_prompt_conn = NULL;
        logf_("prompt app disconnected");
    }
    if (g_busy && g_busy->conn == c)
        g_engine.cancel = 1;                 /* nobody is waiting for the result */
}

/* ------------------------------------------------------ console + power */

static void console_poll(void)
{
    hfp_console now = hfp_console_get();
    hfp_console was = g_console;
    lm_update();
    if (now.uid == was.uid && now.locked == was.locked)
        return;
    g_console = now;
    if (now.uid == HFP_NO_CONSOLE_USER)
        return;
    if (now.uid != was.uid && !now.locked) {
        /* someone logged in or switched in at the login window: that takes the
         * password - except the automatic login right after startup */
        if (g_first_console && now.uid == g_autologin)
            logf_("automatic login of uid %u: fingerprint stays off until the password is used",
                  (unsigned)now.uid);
        else
            policy_password(now.uid, "login");
        g_first_console = 0;
    } else if (now.uid == was.uid && was.locked && !now.locked) {
        pthread_mutex_lock(&g_misc_lock);
        int by_finger = g_finger_unlock_uid == now.uid && time(NULL) - g_finger_unlock_at < 30;
        g_finger_unlock_uid = (uid_t)-1;
        pthread_mutex_unlock(&g_misc_lock);
        if (by_finger)
            logf_("screen unlocked by fingerprint (uid %u)", (unsigned)now.uid);
        else
            policy_password(now.uid, "screen unlock");      /* typed at the lock screen */
    }
}

static void on_power(int waking)
{
    if (!waking) {
        /* stop anything running and let go of the reader before sleeping */
        g_sleep_at = time(NULL);
        g_sleeping = 1;
        g_engine.cancel = 1;
        dispatch_semaphore_t done = dispatch_semaphore_create(0);
        dispatch_async(q_sensor, ^{
            hfp_engine_end(&g_engine);
            dispatch_semaphore_signal(done);
        });
        dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC));
        dispatch_release(done);
        logf_("sleep: reader released");
        return;
    }
    logf_("wake: checking the pairing shortly");
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC), q_sensor, ^{
        g_engine.cancel = 0;
        int rep = 0;
        int r = hfp_engine_repair(&g_engine, &rep);
        g_device_ok = r == HFP_E_NO_DEVICE ? 0 : 1;
        g_paired = r == 0;
        if (rep) logf_("wake: reader re-paired to macOS");
        else if (r) logf_("wake: pairing check failed: %s", g_engine.err);
        g_sleeping = 0;
    });
}

/* At startup the reader may still be enumerating; Windows may have re-paired it. */
static void startup_repair(int attempt)
{
    dispatch_async(q_sensor, ^{
        int rep = 0;
        int r = hfp_engine_repair(&g_engine, &rep);
        g_device_ok = r == HFP_E_NO_DEVICE ? 0 : 1;
        g_paired = r == 0;
        if (r == 0) {
            logf_(rep ? "startup: reader re-paired to macOS" : "startup: reader already paired to macOS");
        } else if (attempt < 6) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC), q_main, ^{
                startup_repair(attempt + 1);
            });
        } else {
            logf_("startup: giving up on the pairing check for now: %s", g_engine.err);
        }
    });
}

/* -------------------------------------------------------------- main */

static int usb_open(void *ctx, fp_io *io) { (void)ctx; return fp_usb_open(io, NULL, 0); }
static void usb_close(void *ctx, fp_io *io) { (void)ctx; fp_usb_close(io); }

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
