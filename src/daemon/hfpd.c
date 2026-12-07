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

enum { OP_ENROLL = 1, OP_VERIFY, OP_IDENTIFY };

typedef struct op {
    int               kind;
    xpc_connection_t  conn;
    xpc_object_t      req;
    uid_t             uid;          /* target user (verify/enroll) */
    char              user[64];
    char              label[HFP_LABEL_MAX + 1];
    int               timeout, tries, presses;
} op;

static op *g_busy;                            /* main queue */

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

/* Check the password a non-root caller sent. Replies on failure. 0 = ok. */
static int require_password(xpc_connection_t c, xpc_object_t req, uid_t uid, const char *user,
                            const char *why)
{
    if (xpc_connection_get_euid(c) == 0 && !xpc_dictionary_get_string(req, HFP_KEY_PASSWORD))
        return 0;                                   /* root may act without one */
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
}

static int fail_cb(void *ctx)
{
    op *o = ctx;
    if (o->kind != OP_VERIFY)
        return 0;
    pthread_mutex_lock(&g_policy_lock);
    int st = hfp_policy_failed(&g_policy, o->uid, now_s());
    policy_save_locked();
    pthread_mutex_unlock(&g_policy_lock);
    return st != HFP_POL_OK;
}

static void op_free(op *o)
{
    xpc_release(o->conn);
    xpc_release(o->req);
    free(o);
}

/* Runs on the sensor queue; always replies. */
static void run_op(op *o)
{
    int r = 0;
    if (o->kind == OP_ENROLL) {
        fp_tmpl t;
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
        if (o->kind == OP_VERIFY) { users[0] = o->uid; nu = 1; }
        else nu = hfp_store_users(users, 64);
        for (int u = 0; u < nu; u++) {
            if (o->kind == OP_IDENTIFY && policy_state(users[u]) != HFP_POL_OK)
                continue;                                /* that user must type a password */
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
            reply_error(o->conn, o->req, HFP_ERR_NO_PRINTS, "no fingerprints enrolled");
        } else {
            int match = -1, score = 0;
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
                      o->kind == OP_VERIFY ? "verify" : "identify", pw ? pw->pw_name : "?",
                      m->id, score);
            } else if (r == HFP_E_NO_MATCH) {
                xpc_object_t rep = reply_new(o->req);
                xpc_dictionary_set_bool(rep, HFP_KEY_MATCHED, false);
                reply_send(o->conn, rep);
                logf_("%s: no match", o->kind == OP_VERIFY ? "verify" : "identify");
            } else if (r == HFP_E_STOPPED) {
                reply_pw_required(o->conn, o->req, policy_state(o->uid));
                logf_("verify: too many attempts for %s - password required", o->user);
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
    if (g_busy) {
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

static void handle(xpc_connection_t c, xpc_object_t req)
{
    const char *opn = xpc_dictionary_get_string(req, HFP_KEY_OP);
    if (!opn) { reply_error(c, req, HFP_ERR_BAD_REQUEST, "no op"); return; }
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
    else reply_error(c, req, HFP_ERR_BAD_REQUEST, "unknown op '%s'", opn);
}

static void peer_gone(xpc_connection_t c)
{
    if (g_busy && g_busy->conn == c)
        g_engine.cancel = 1;                 /* nobody is waiting for the result */
}

/* ------------------------------------------------------ console + power */

static void console_poll(void)
{
    hfp_console now = hfp_console_get();
    hfp_console was = g_console;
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
        /* unlocked without us (no lock-screen fingerprint yet): the password */
        policy_password(now.uid, "screen unlock");
    }
}

static void on_power(int waking)
{
    if (!waking) {
        /* stop anything running and let go of the reader before sleeping */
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
