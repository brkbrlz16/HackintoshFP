/* hfp_engine.c - the daemon's use of the reader: session, pairing, enroll, verify
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <time.h>
#include <stdint.h>
#include <sys/random.h>
#include <sys/stat.h>
#include "hfp_engine.h"
#include "hfp-protocol.h"
#include "fp_probe.h"
#include "fp_pair.h"
#include "fp_base.h"
#include "fp_img.h"
#include "fp_enroll.h"

static void dump_image(hfp_engine *e, const char *tag, const uint8_t *gray, int score);

static long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

long hfp_engine_now_ms(void) { return now_ms(); }

void hfp_engine_init(hfp_engine *e, const hfp_transport *tr, const char *key_path)
{
    memset(e, 0, sizeof(*e));
    e->tr = *tr;
    snprintf(e->key_path, sizeof(e->key_path), "%s", key_path ? key_path : HFP_KEY_FILE);
    e->use_tls = 1;
    e->dup_score = fp_enroll_dup_threshold();
    e->learn_min = fp_learn_min_score();
    e->threshold = fp_sigfm_threshold();
    e->press_quiet_ms = 5000;
    e->calib_wait_ms = 1500;
}

/* ---------------- key file ---------------- */

int hfp_key_load(const char *path, uint8_t key[32])
{
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    ssize_t n = read(fd, key, 32);
    close(fd);
    return n == 32 ? 0 : -1;
}

int hfp_key_save(const char *path, const uint8_t key[32])
{
    char tmp[300];
    snprintf(tmp, sizeof(tmp), "%s.new", path);
    unlink(tmp);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0)
        return -1;
    int ok = write(fd, key, 32) == 32 && fsync(fd) == 0;
    close(fd);
    if (ok && rename(tmp, path) != 0) ok = 0;
    if (!ok) unlink(tmp);
    return ok ? 0 : -1;
}

/* ---------------- pairing ---------------- */

static int read_hash(fp_io *io, uint8_t hash[32], int *present)
{
    uint8_t buf[256];
    uint16_t bl = sizeof(buf);
    int st = -1;
    *present = 0;
    int r = fp_mcu_read(io, FP_DT_PSK_HASH, buf, &bl, &st);
    if (r < 0)
        return r;
    if (st != 0)
        return 0;
    if (bl < 40)
        return -2;
    memcpy(hash, buf + 8, 32);
    *present = 1;
    return 0;
}

/* Make sure the reader uses our key; re-pair (key slot only) if it doesn't.
 * Same safety as `fppair --ensure`: refuses when the reader is in its
 * bootloader, and firmware/calibration commands can't be sent at all. */
static int ensure_paired(hfp_engine *e)
{
    uint8_t key[32], want[32], got[32];
    int present = 0;
    e->repaired = 0;
    if (!e->force_pair && hfp_key_load(e->key_path, key) == 0 && fp_key_hash(key, want) == 0 &&
        read_hash(&e->io, got, &present) == 0 && present && memcmp(want, got, 32) == 0) {
        memset(key, 0, sizeof(key));
        return 0;
    }
    memset(key, 0, sizeof(key));

    /* not ours: identify the reader first (read-only) */
    fp_probe_result res;
    FILE *null = fopen("/dev/null", "w");
    if (!null)
        return HFP_E_PAIRING;
    int saved = fp_write_enabled;
    fp_write_enabled = 0;
    int pr = fp_probe_run(&e->io, NULL, NULL, null, &res);
    fp_write_enabled = saved;
    fclose(null);
    if (pr < 0 || !res.answered) {
        snprintf(e->err, sizeof(e->err), "the reader did not answer");
        return HFP_E_PAIRING;
    }
    if (res.in_bootloader) {
        snprintf(e->err, sizeof(e->err), "the reader is in its bootloader - not pairing");
        return HFP_E_PAIRING;
    }

    uint8_t psk[32], tlv[FP_PAIR_TLV_MAX];
    if (getentropy(psk, sizeof(psk)) != 0)
        return HFP_E_PAIRING;
    int tl = fp_pair_build_tlv(psk, tlv, sizeof(tlv));
    int r = -1;
    if (tl > 0) {
        fp_write_enabled = 1;
        r = fp_mcu_write(&e->io, tlv, (uint16_t)tl);
        fp_write_enabled = 0;
    }
    memset(tlv, 0, sizeof(tlv));
    int ok = 0;
    if (r == 0 && fp_key_hash(psk, want) == 0 && read_hash(&e->io, got, &present) == 0 &&
        present && memcmp(want, got, 32) == 0)
        ok = hfp_key_save(e->key_path, psk) == 0;
    memset(psk, 0, sizeof(psk));
    if (!ok) {
        snprintf(e->err, sizeof(e->err), "re-pairing the reader did not complete");
        return HFP_E_PAIRING;
    }
    e->repaired = 1;
    return 0;
}

/* ---------------- session ---------------- */

static int open_transport(hfp_engine *e)
{
    memset(&e->io, 0, sizeof(e->io));
    int r = e->tr.open(e->tr.ctx, &e->io);
    if (r != 0) {
        snprintf(e->err, sizeof(e->err), r == -2 ? "no reader found" : "could not open the reader (%d)", r);
        return HFP_E_NO_DEVICE;
    }
    e->io.cancel = &e->cancel;
    return 0;
}

static void note_cb(void *ctx, int n)
{
    void **pair = ctx;                     /* { hfp_event_fn, user ctx, engine (or NULL) } */
    hfp_event_fn fn = (hfp_event_fn)(uintptr_t)pair[0];
    if (n == FP_NOTE_NO_FINGER && pair[2])
        ((hfp_engine *)pair[2])->quiet_recals++;
    if (!fn)
        return;
    hfp_event ev = { 0 };
    if (n == FP_NOTE_NO_FINGER) {
        ev.ev = HFP_EV_CALIBRATING;
        ev.message = "no finger detected for a while - measuring the empty reader again";
    } else if (n == FP_NOTE_REJECTS) {
        ev.ev = HFP_EV_CALIBRATING;
        ev.message = "touches didn't register as a finger - measuring the empty reader again";
    }
    else if (n == FP_NOTE_BAD_TABLE) {
        ev.ev = HFP_EV_CALIBRATING;
        ev.message = "the reader was calibrated with a finger on it - measuring the empty reader again";
    }
    else if (n == FP_NOTE_FINGER_ON) { ev.ev = HFP_EV_LIFT; ev.message = "a finger is on the reader"; }
    else if (n == FP_NOTE_READY) ev.ev = HFP_EV_PLACE;
    else return;
    fn(pair[1], &ev);
}

void (*hfp_engine_log)(const char *msg);

static void elog(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void elog(const char *fmt, ...)
{
    char b[300];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(b, sizeof(b), fmt, ap);
    va_end(ap);
    if (hfp_engine_log) hfp_engine_log(b);
    else if (fp_trace) fp_trace("%s", b);
}

/* Chip ID and factory data (OTP): the sensor settings and the saved calibration depend on them.
 * Right after a wake a read can fail; they never change, so the values from earlier in this run
 * stand in. Without either, nothing is saved (a calibration filed under the wrong reader would
 * never load again). */
/* The identity is remembered on disk next to the pairing key (0.14.6): the chip ID read fails
 * often - after a restart in every session - and without it the saved calibration was never
 * used. "HFID", chip ID, length, factory data. */
static void id_path(const hfp_engine *e, char *out, size_t cap)
{
    const char *slash = strrchr(e->key_path, '/');
    int dl = slash ? (int)(slash - e->key_path) : 0;
    snprintf(out, cap, "%.*s%sreader-id", dl, e->key_path, slash ? "/" : "");
}

static void id_load(hfp_engine *e)
{
    char p[300];
    uint8_t b[8 + sizeof(e->good_otp)];
    id_path(e, p, sizeof(p));
    int fd = open(p, O_RDONLY);
    if (fd < 0)
        return;
    ssize_t n = read(fd, b, sizeof(b));
    close(fd);
    if (n < 8 || memcmp(b, "HFID", 4) != 0)
        return;
    uint16_t chip = (uint16_t)(b[4] | (b[5] << 8)), len = (uint16_t)(b[6] | (b[7] << 8));
    if (!chip || len < 16 || len > sizeof(e->good_otp) || n != 8 + len)
        return;
    e->good_chipid = chip;
    memcpy(e->good_otp, b + 8, len);
    e->good_otp_len = len;
    e->have_good = 1;
}

static void id_save(const hfp_engine *e)
{
    char p[300], tmp[310];
    uint8_t b[8 + sizeof(e->good_otp)];
    id_path(e, p, sizeof(p));
    snprintf(tmp, sizeof(tmp), "%s.new", p);
    memcpy(b, "HFID", 4);
    b[4] = (uint8_t)e->good_chipid; b[5] = (uint8_t)(e->good_chipid >> 8);
    b[6] = (uint8_t)e->good_otp_len; b[7] = (uint8_t)(e->good_otp_len >> 8);
    memcpy(b + 8, e->good_otp, e->good_otp_len);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0)
        return;
    int ok = write(fd, b, 8u + e->good_otp_len) == (ssize_t)(8u + e->good_otp_len);
    close(fd);
    if (!ok || rename(tmp, p) != 0)
        unlink(tmp);
}

/* Factory data first, then the sensor settings (a sensor reset and the settings download),
 * then the chip ID: a register read before that answers zeros when the sensor was left idle
 * (0.14.2+ idles it when a session closes) - which is why the chip ID read failed so often. */
static void read_identity(hfp_engine *e)
{
    if (!e->have_good)
        id_load(e);
    uint16_t chip = 0, len = 0;
    uint8_t otp[sizeof(e->otp)];
    int tries_c = 0, tries_o = 0;
    for (; tries_o < 3 && !len; tries_o++) {
        uint8_t z[2] = { 0, 0 };
        uint16_t rl = sizeof(otp);
        if (fp_cmd_wait(&e->io, FP_CMD_READ_OTP, z, 2, otp, &rl, 800) == 0 && rl >= 16)
            len = rl;
    }
    if (len) { memcpy(e->otp, otp, len); e->otp_len = len; }
    else if (e->have_good) { memcpy(e->otp, e->good_otp, e->good_otp_len); e->otp_len = e->good_otp_len; }
    else e->otp_len = 0;
    e->chipid = e->have_good ? e->good_chipid : 0;
    e->kept_sensor = e->keep_sensor_once && e->have_good;
    e->keep_sensor_once = 0;
    fp_sensor_config_ex(&e->io, e->otp, e->otp_len, e->chipid, &e->st, !e->kept_sensor);
    if (e->kept_sensor && fp_trace)
        fp_trace("session: touch-wake - the sensor is left as it was (no reset, no settings)");
    for (; tries_c < 3 && !chip; tries_c++) {
        uint8_t q[5] = { 0, 0, 0, 4, 0 }, rsp[16];
        uint16_t rl = sizeof(rsp);
        int cr = fp_cmd_wait(&e->io, FP_CMD_CHIPREG_READ, q, 5, rsp, &rl, 500);
        if (cr == 0 && rl >= 3)
            chip = (uint16_t)(rsp[1] | (rsp[2] << 8));
        if (!chip && fp_trace) {
            char h[64] = "";
            int hn = 0;
            for (int k = 0; cr == 0 && k < rl && k < 12; k++)
                hn += snprintf(h + hn, sizeof(h) - (size_t)hn, "%02x", rsp[k]);
            fp_trace("session: chip ID read %d: %s%s", tries_c + 1,
                     cr == 0 ? "answer " : cr == -2 ? "no answer" : "failed", h);
        }
    }
    int fresh = chip && len;
    if (fresh) {
        int changed = !e->have_good || chip != e->good_chipid || len != e->good_otp_len ||
                      memcmp(otp, e->good_otp, len) != 0;
        if (changed && e->have_good && fp_trace)
            fp_trace("session: the reader's identity differs from the remembered one - using the new");
        e->good_chipid = chip;
        memcpy(e->good_otp, otp, len);
        e->good_otp_len = len;
        e->have_good = 1;
        if (changed) id_save(e);
    }
    e->otp_ok = fresh || e->have_good;
    e->chipid = e->have_good ? e->good_chipid : chip;
    e->otp_len = e->have_good ? e->good_otp_len : len;
    if (e->have_good) memcpy(e->otp, e->good_otp, e->good_otp_len);
    if (fp_trace)
        fp_trace("session: chip 0x%04x, factory data %u bytes (%s; %d+%d reads)", e->chipid,
                 e->otp_len, fresh ? "read now" : e->have_good ? "read failed - using the remembered values" :
                 "READ FAILED - nothing will be saved", tries_c, tries_o);
}

static int begin_once(hfp_engine *e)
{
    e->st.wake_window = 0;
    static const uint8_t ds[2] = { 1, 2 }, z2[2] = { 0, 0 };
    if (e->open)
        return 0;
    e->err[0] = 0;
    e->no_picture = 0;
    int r = open_transport(e);
    if (r)
        return r;
    fp_send_nop(&e->io);
    if (e->io.sleep_ms) e->io.sleep_ms(e->io.ctx, 10);
    (void)fp_cmd_wait(&e->io, FP_CMD_SET_DRV_STATE, ds, 2, NULL, NULL, 200);

    r = ensure_paired(e);
    if (r) { e->tr.close(e->tr.ctx, &e->io); return r; }

    if (e->repaired && fp_trace)
        fp_trace("session: wrote a fresh pairing key to the reader");
    read_identity(e);                 /* also sends the sensor settings */

    e->tls = NULL;
    if (e->use_tls) {
        uint8_t psk[32];
        char err[200] = "";
        if (hfp_key_load(e->key_path, psk) != 0) {
            e->tr.close(e->tr.ctx, &e->io);
            snprintf(e->err, sizeof(e->err), "no pairing key");
            return HFP_E_PAIRING;
        }
        e->tls = fp_tls_server_new(psk);
        memset(psk, 0, sizeof(psk));
        if (!e->tls) { e->tr.close(e->tr.ctx, &e->io); return HFP_E_TLS; }
        fp_send_cmd(&e->io, FP_CMD_TLS_INIT, z2, 2);
        if (fp_tls_pump_handshake(e->tls, &e->io, err, sizeof(err)) != 0) {
            snprintf(e->err, sizeof(e->err), "TLS handshake failed: %s", err);
            fp_tls_free(e->tls); e->tls = NULL;
            e->tr.close(e->tr.ctx, &e->io);
            return HFP_E_TLS;
        }
        fp_send_cmd(&e->io, FP_CMD_TLS_CONFIRM, z2, 2);
    }

    int loaded = !e->skip_base_load && fp_base_load(&e->st, e->chipid, e->otp, e->otp_len) == 0;
    if (!loaded && !e->skip_base_load && !e->otp_ok && fp_base_load_any(&e->st) == 0) {
        loaded = 1;                 /* identity unknown: this laptop has one reader */
        if (fp_trace) fp_trace("session: reader identity unknown - using the saved calibration anyway");
    }
    if (loaded) {
        fp_fdt_set_reference(e->st.down_base);
        if (fp_trace) {
            char t[64];
            fp_trace("session: saved calibration %s (table %s)", fp_base_path(),
                     fp_fdt_text(e->st.down_base, 1, t, sizeof(t)));
        }
    } else {
        void *pair[3] = { NULL, NULL, NULL };
        uint8_t ref[12];
        if (fp_trace) fp_trace(e->skip_base_load ? "session: recalibrating - measuring the empty reader" :
                               "session: no saved calibration - measuring the empty reader");
        if (fp_base_peek_table(ref) == 0)
            fp_fdt_set_reference(ref);      /* the file's levels, even if it's not for this read */
        r = fp_fdt_recalibrate(e->tls, &e->io, &e->st, note_cb, pair);
        if (r == -4) {
            if (e->tls) { fp_tls_free(e->tls); e->tls = NULL; }
            e->tr.close(e->tr.ctx, &e->io);
            return HFP_E_CANCELLED;
        }
        if (r == FP_CAPTURE_NO_PICTURE)
            e->no_picture = 1;
        /* any other failure heals during capture (self-repairing press wait) */
    }
    e->open = 1;
    return 0;
}

/* The reader takes commands but sends no pictures (seen after a shutdown; booting Windows,
 * which re-pairs it, cured it): write a fresh pairing key and start a new session. At most once
 * an hour. HFP_E_* */
static int recover_pictures(hfp_engine *e)
{
    long now = now_ms();
    if (e->pic_repair_ms && now - e->pic_repair_ms < 3600 * 1000L) {
        snprintf(e->err, sizeof(e->err), "the reader sends no pictures (it was re-paired less "
                 "than an hour ago)");
        elog("the reader sends no pictures - not re-pairing again within the hour");
        return HFP_E_IO;
    }
    e->pic_repair_ms = now;
    elog("the reader sends no pictures - writing a fresh pairing key and starting over");
    if (e->open) hfp_engine_end(e);
    e->force_pair = 1;
    int r = begin_once(e);
    e->force_pair = 0;
    if (r)
        elog("re-pairing for missing pictures failed: %s", e->err[0] ? e->err : "?");
    else if (e->no_picture)
        elog("re-paired, but the reader still sends no pictures");
    else
        elog("re-paired%s - pictures are coming again", e->repaired ? "" : " (key unchanged)");
    return r;
}

int hfp_engine_begin(hfp_engine *e)
{
    if (e->open)
        return 0;
    int r = begin_once(e);
    if (r == 0 && e->no_picture) {
        int rr = recover_pictures(e);
        if (rr == HFP_E_IO && !e->open)
            return begin_once(e);    /* within the hour: open anyway, the waits say the rest */
        return rr;
    }
    return r;
}

static void save_base(hfp_engine *e)
{
    if (e->st.base_proven && e->st.base_valid)
        fp_fdt_set_reference(e->st.meas_valid ? e->st.meas_base : e->st.down_base);   /* proven */
    if (e->st.base_proven && e->st.base_dirty && e->otp_ok &&
        fp_base_save(&e->st, e->chipid, e->otp, e->otp_len) == 0) {
        e->st.base_dirty = 0;
        if (fp_trace) {
            char t[64];
            fp_trace("calibration saved (table %s)", fp_fdt_text(e->st.down_base, 1, t, sizeof(t)));
        }
    }
}

void hfp_engine_end(hfp_engine *e)
{
    if (!e->open)
        return;
    save_base(e);
    if (e->tls) { fp_tls_free(e->tls); e->tls = NULL; }
    e->tr.close(e->tr.ctx, &e->io);
    e->open = 0;
}

int hfp_engine_repair(hfp_engine *e, int *repaired)
{
    static const uint8_t ds[2] = { 1, 2 };
    if (repaired) *repaired = 0;
    if (e->open)
        hfp_engine_end(e);
    int r = open_transport(e);
    if (r)
        return r;
    fp_send_nop(&e->io);
    if (e->io.sleep_ms) e->io.sleep_ms(e->io.ctx, 10);
    (void)fp_cmd_wait(&e->io, FP_CMD_SET_DRV_STATE, ds, 2, NULL, NULL, 200);
    r = ensure_paired(e);
    if (repaired) *repaired = e->repaired;
    e->tr.close(e->tr.ctx, &e->io);
    return r;
}

/* ---------------- capture ---------------- */

static void emit(hfp_event_fn fn, void *ctx, const char *ev, int stage, int stages,
                 int round, const char *msg)
{
    if (!fn)
        return;
    hfp_event x = { ev, stage, stages, round, msg };
    fn(ctx, &x);
}

#define E_NO_PICTURE (-1000)        /* internal: the reader sends no pictures */

/* A new session the usual way (sensor reset and settings) - after a touch-wake session that left
 * the sensor as it was. HFP_E_* */
static int reset_session(hfp_engine *e)
{
    hfp_engine_end(e);
    e->keep_sensor_once = 0;
    return hfp_engine_begin(e);
}

/* Start over: close the session and open a new one (sensor reset, settings sent again, new TLS
 * session), then measure the empty reader from scratch - not seeded with the old table, as on
 * the very first run. The saved calibration is replaced only once a finger proves the new one. */
static int full_reset(hfp_engine *e)
{
    if (fp_trace) fp_trace("full reset: closing the session and starting over");
    hfp_engine_end(e);
    usleep(200 * 1000);
    int r = hfp_engine_begin(e);
    if (r == 0) {
        void *p3[3] = { NULL, NULL, NULL };
        memset(e->st.down_base, 0, sizeof(e->st.down_base));
        memset(e->st.up_base, 0, sizeof(e->st.up_base));
        e->st.base_valid = 0;
        int rr = fp_fdt_recalibrate(e->tls, &e->io, &e->st, note_cb, p3);
        if (rr == -4 || e->cancel) r = HFP_E_CANCELLED;
        else if (rr == -3) r = HFP_E_IO;
        else if (rr == FP_CAPTURE_NO_PICTURE) r = E_NO_PICTURE;
        else if (rr == 0) e->st.base_dirty = 1;          /* saved once a finger proves it */
        else if (fp_trace) fp_trace("full reset: measuring the empty reader failed (%d) - "
                                    "carrying on with the old measurement", rr);
    }
    if (fp_trace) fp_trace("full reset: %s", r == E_NO_PICTURE ? "the reader sends no pictures" :
                           r ? (e->err[0] ? e->err : "failed") : "reader ready");
    return r;
}

/* One press -> the 8-bit image the matcher wants. HFP_E_*, or E_NO_PICTURE */
static int capture_once(hfp_engine *e, uint8_t *gray8, int total_ms, hfp_event_fn ev, void *ctx)
{
    static uint8_t img16[FP_IMG16_BYTES];
    uint16_t size = 0;
    void *pair[3] = { (void *)(uintptr_t)ev, ctx, e };
    long start = now_ms();
    int r = -2;
    e->polled = 0;
    e->st.wake_window = 0;
    /* right after a touch woke the Mac: look by taking pictures first (see poll_until_ms), for
     * the whole window - an empty picture only means the finger isn't there yet */
    if (e->poll_until_ms && start < e->poll_until_ms) {
        int restarted = 0;
        /* 0.14.10: the first pictures catch a finger still resting from the waking touch; after
         * that the reader's own finger detection watches (it catches a quick tap, which can fall
         * between two pictures), with one picture each second in between for a resting finger */
        int first_pictures = 2, picture_next = 1;
        e->st.wake_window = 1;
        for (;;) {
            long now = now_ms();
            long win = e->poll_until_ms - now, left = total_ms - (now - start);
            if (win > left) win = left;
            if (win <= 0 || e->cancel) { r = -2; break; }
            int by_picture = first_pictures > 0 || picture_next;
            if (by_picture) {
                if (first_pictures > 0) first_pictures--;
                picture_next = 0;
                r = fp_capture_poll_finger(e->tls, &e->io, &e->st, img16, &size,
                                           (int)(win < 300 ? win : 300));
            } else {
                picture_next = 1;
                r = fp_capture_image_fdt(e->tls, &e->io, &e->st, img16, &size,
                                         (int)(win < 1000 ? win : 1000));
                if (r == 0 && fp_trace) fp_trace("touch-wake: a touch, by the reader's finger detection");
                if (r == FP_CAPTURE_REJECTED) r = -2;   /* not a finger after all: keep looking */
            }
            if (e->kept_sensor && !restarted && (r == FP_CAPTURE_NO_PICTURE || r == -1 || r == -3)) {
                /* the sensor left unreset doesn't answer as it should: start over the normal
                 * way (reset and settings) and keep looking */
                restarted = 1;
                if (fp_trace) fp_trace("touch-wake: the unreset sensor didn't answer (%d) - "
                                       "starting over with a reset", r);
                int rr = reset_session(e);
                if (rr) return rr;
                continue;
            }
            if (r == FP_CAPTURE_BAD_TABLE) {
                /* the "empty" picture had a finger on it: measure again (it waits for a lift)
                 * and keep looking */
                void *p3[3] = { (void *)(uintptr_t)ev, ctx, NULL };
                note_cb(p3, FP_NOTE_BAD_TABLE);
                int rr = fp_fdt_recalibrate(e->tls, &e->io, &e->st, note_cb, p3);
                if (rr == -4 || e->cancel) return HFP_E_CANCELLED;
                if (rr == -3) return HFP_E_IO;
                if (rr == FP_CAPTURE_NO_PICTURE) return E_NO_PICTURE;
                continue;
            }
            if (r == -5 || r == -2)
                continue;                       /* empty, or nothing yet: look again */
            break;
        }
        e->st.wake_window = 0;
        if (r == FP_CAPTURE_NO_PICTURE) return E_NO_PICTURE;
        if (r == 0) {
            e->polled = 1;
        } else if (r == -5 || r == -2) {
            if (e->kept_sensor && !e->cancel) {
                /* the window is over: from here on, the usual reset sensor */
                if (fp_trace) fp_trace("touch-wake window over - resetting the sensor as usual");
                int rr = reset_session(e);
                if (rr) return rr;
            }
            /* the window is over: measure the empty reader again now - after a touch-wake its
             * finger detection keeps using the old measurement and can stay silent until it's
             * redone (it waits while a finger is still on the reader) */
            e->poll_until_ms = 0;
            if (!e->cancel) {
                void *p3[3] = { NULL, NULL, NULL };
                int rr = fp_fdt_recalibrate(e->tls, &e->io, &e->st, note_cb, p3);
                if (rr == -4 || e->cancel) return HFP_E_CANCELLED;
                if (rr == -3) return HFP_E_IO;
                if (rr == FP_CAPTURE_NO_PICTURE) return E_NO_PICTURE;
                if (rr == 0) e->recal_after_wake = 1;
            }
            r = -2;
        } else if (r == -1) {
            e->poll_until_ms = 0;
        }
        total_ms = (int)(total_ms - (now_ms() - start));
    }
    if (r != 0 && r != -3 && r != -4 && !e->cancel) {
        long t1 = now_ms();
        int budget = total_ms;
        if (budget < 1000) return HFP_E_TIMEOUT;
        r = fp_capture_press_ex(e->tls, &e->io, &e->st, img16, &size, budget,
                                e->press_quiet_ms, note_cb, pair, e->full_resets == 0);
        if (r == FP_CAPTURE_STILL_QUIET) {
            /* silent even after measuring the empty reader again: reset it completely, once -
             * a new session from scratch, without the saved calibration */
            e->full_resets++;
            e->full_reset_ms = now_ms();
            emit(ev, ctx, HFP_EV_CALIBRATING, 0, 0, 0,
                 "still no finger detected - resetting the reader completely");
            int rr = full_reset(e);
            if (rr) return rr;                 /* incl. E_NO_PICTURE */
            if (e->cancel) return HFP_E_CANCELLED;
            emit(ev, ctx, HFP_EV_PLACE, 0, 0, 0, NULL);
            budget -= (int)(now_ms() - t1);
            if (budget < 1000) return HFP_E_TIMEOUT;
            r = fp_capture_press(e->tls, &e->io, &e->st, img16, &size, budget,
                                 e->press_quiet_ms, note_cb, pair);
        }
    }
    if (r == FP_CAPTURE_NO_PICTURE) return E_NO_PICTURE;
    if (r == -4 || e->cancel) return HFP_E_CANCELLED;
    if (r == -3) return HFP_E_IO;
    if (r != 0 || size != FP_IMG16_BYTES) return HFP_E_TIMEOUT;
    e->finger_ms = now_ms();
    save_base(e);
    fp_img16_to8_sigfm(img16, e->st.img_base_valid ? e->st.img_base : NULL,
                       FP_IMG_W, FP_IMG_H, 1, gray8);
    return 0;
}

/* capture_once, and if the reader sends no pictures: re-pair it once and wait again */
static int capture(hfp_engine *e, uint8_t *gray8, int total_ms, hfp_event_fn ev, void *ctx)
{
    long t0 = now_ms();
    int r = capture_once(e, gray8, total_ms, ev, ctx);
    if (r != E_NO_PICTURE)
        return r;
    emit(ev, ctx, HFP_EV_CALIBRATING, 0, 0, 0,
         "the reader stopped sending pictures - pairing it again");
    int rr = recover_pictures(e);
    if (rr == 0 && e->no_picture) rr = HFP_E_IO;
    if (rr) {
        if (!e->err[0]) snprintf(e->err, sizeof(e->err), "the reader sends no pictures");
        return rr == HFP_E_CANCELLED ? rr : HFP_E_IO;
    }
    if (e->cancel) return HFP_E_CANCELLED;
    emit(ev, ctx, HFP_EV_PLACE, 0, 0, 0, NULL);
    int left = total_ms - (int)(now_ms() - t0);
    if (left < 1000) return HFP_E_TIMEOUT;
    r = capture_once(e, gray8, left, ev, ctx);
    if (r == E_NO_PICTURE) {
        snprintf(e->err, sizeof(e->err), "the reader sends no pictures, even after re-pairing");
        elog("the reader still sends no pictures after re-pairing");
        return HFP_E_IO;
    }
    return r;
}

static void wait_lift(hfp_engine *e, hfp_event_fn ev, void *ctx)
{
    emit(ev, ctx, HFP_EV_LIFT, 0, 0, 0, NULL);
    if (e->polled)
        return;                  /* found by a picture: the next picture waits for the lift */
    fp_fdt_wait_finger_up(e->tls, &e->io, &e->st, 10000);
    if (e->io.sleep_ms && !e->cancel) e->io.sleep_ms(e->io.ctx, 300);
}

int hfp_engine_enroll(hfp_engine *e, int presses, fp_tmpl *out, hfp_event_fn ev, void *ctx)
{
    fp_tmpl_init(out);
    if (presses < 1) presses = 1;
    if (presses > FP_TMPL_MAX_ENROLLED) presses = FP_TMPL_MAX_ENROLLED;
    int r = hfp_engine_begin(e);
    if (r)
        return r;
    int n1 = (presses * 3 + 4) / 5;
    if (n1 < 1) n1 = 1;
    int got = 0, tries = 0, paused = 0;
    while (got < presses && tries < presses * 4) {
        uint8_t gray[FP_IMG_PX];
        int round = got < n1 ? 1 : 2;
        tries++;
        emit(ev, ctx, HFP_EV_PLACE, got, presses, round, NULL);
        r = capture(e, gray, 30000, ev, ctx);
        if (r) {
            fp_tmpl_free(out);
            return r;
        }
        int best = 0;
        int kp = fp_enroll_add_image_ex(out, gray, FP_IMG_W, FP_IMG_H, e->dup_score, &best);
        dump_image(e, "enroll", gray, kp);
        if (kp == FP_ENROLL_DUPLICATE)
            emit(ev, ctx, HFP_EV_RETRY, got, presses, round, "same spot as before - move your finger a little");
        else if (kp < 0)
            emit(ev, ctx, HFP_EV_RETRY, got, presses, round, "couldn't read that - try again");
        else if (kp < FP_ENROLL_MIN_KEYPOINTS)
            emit(ev, ctx, HFP_EV_RETRY, got, presses, round, "too light - press a little more firmly");
        else {
            got++;
            emit(ev, ctx, HFP_EV_PROGRESS, got, presses, got < n1 ? 1 : 2, NULL);
        }
        if (got < presses)
            wait_lift(e, ev, ctx);
        if (e->cancel) { fp_tmpl_free(out); return HFP_E_CANCELLED; }
        if (got == n1 && got < presses && !paused && e->pause) {
            /* "Adjust Your Grip": wait until the person continues (or gives up) */
            paused = 1;
            emit(ev, ctx, HFP_EV_ADJUST, got, presses, 2, NULL);
            int pr = e->pause(ctx);
            if (pr) { fp_tmpl_free(out); return pr; }
        }
    }
    if (got < presses) {
        fp_tmpl_free(out);
        return HFP_E_TIMEOUT;
    }
    return 0;
}

/* Debugging aid: the processed image as it goes to the matcher. Root-only files. */
static void dump_image(hfp_engine *e, const char *tag, const uint8_t *gray, int score)
{
    if (!e->dump_dir[0])
        return;
    char path[400], ts[32];
    time_t t = time(NULL);
    strftime(ts, sizeof(ts), "%Y%m%d-%H%M%S", localtime(&t));
    mkdir(e->dump_dir, 0700);
    snprintf(path, sizeof(path), "%s/%s-%s-%03u-s%d.pgm", e->dump_dir, tag, ts, ++e->dump_seq, score);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0)
        return;
    FILE *f = fdopen(fd, "wb");
    if (!f) { close(fd); return; }
    fprintf(f, "P5\n%d %d\n255\n", FP_IMG_W, FP_IMG_H);
    fwrite(gray, 1, FP_IMG_PX, f);
    fclose(f);
}

int hfp_engine_verify(hfp_engine *e, hfp_cand *c, int n, int timeout_s, int tries,
                      hfp_event_fn ev, hfp_fail_fn fail, void *ctx, int *match, int *score)
{
    *match = -1;
    *score = 0;
    if (n <= 0)
        return HFP_E_NO_MATCH;
    if (timeout_s <= 0) timeout_s = HFP_TIMEOUT_DEFAULT;
    if (tries <= 0) tries = HFP_TRIES_DEFAULT;
    int r = hfp_engine_begin(e);
    if (r)
        return r;
    long end = now_ms() + (long)timeout_s * 1000L;
    for (int a = 1; a <= tries; a++) {
        long left = end - now_ms();
        if (left < 1000)
            return HFP_E_TIMEOUT;
        uint8_t gray[FP_IMG_PX];
        emit(ev, ctx, HFP_EV_PLACE, 0, 0, 0, NULL);
        r = capture(e, gray, (int)left, ev, ctx);
        if (r)
            return r;
        int best = 0, bi = -1;
        for (int i = 0; i < n; i++) {
            int s = fp_verify_image(&c[i].t, gray, FP_IMG_W, FP_IMG_H);
            if (s > best) { best = s; bi = i; }
        }
        dump_image(e, "verify", gray, best);
        *score = best;                    /* also on a miss: how close it came */
        e->last_score = best;
        if (e->polled && !(bi >= 0 && best >= e->threshold) && e->poll_until_ms &&
            now_ms() < e->poll_until_ms) {
            a--;            /* a picture from the touch-wake window: try the next one quietly */
            continue;       /* (no miss counted, no sound: the finger may still be settling) */
        }
        if (bi >= 0 && best >= e->threshold) {
            int learned = 0;
            if (e->learn_min > 0 && best >= e->learn_min && best < e->dup_score) {
                fp_verify_learn(&c[bi].t, gray, FP_IMG_W, FP_IMG_H, e->learn_min,
                                e->dup_score, &learned);
                if (learned) c[bi].dirty = 1;
            }
            *match = bi;
            *score = best;
            return 0;
        }
        if (fail && fail(ctx))
            return HFP_E_STOPPED;
        if (a < tries) {
            emit(ev, ctx, HFP_EV_RETRY, a, tries, 0, "not recognised - try again");
            wait_lift(e, ev, ctx);
            if (e->cancel) return HFP_E_CANCELLED;
        }
    }
    return HFP_E_NO_MATCH;
}

int hfp_engine_calibrate(hfp_engine *e, hfp_event_fn ev, void *ctx)
{
    hfp_engine_end(e);
    e->skip_base_load = 1;          /* measure anew; the saved one is kept until a touch confirms */
    emit(ev, ctx, HFP_EV_CALIBRATING, 0, 0, 0, "keep your finger off the reader");
    for (int waited = 0; waited < e->calib_wait_ms && !e->cancel; waited += 100)
        usleep(100 * 1000);
    if (e->cancel)
        return HFP_E_CANCELLED;
    int r = hfp_engine_begin(e);              /* measures the empty reader */
    e->skip_base_load = 0;
    if (r)
        return r;
    uint8_t gray[FP_IMG_PX];
    emit(ev, ctx, HFP_EV_PLACE, 0, 0, 0, "touch the reader once to confirm");
    r = capture(e, gray, 30000, ev, ctx);     /* a real touch proves it, then it's saved */
    memset(gray, 0, sizeof(gray));
    if (r == 0)
        save_base(e);
    return r;
}

void hfp_engine_idle(hfp_engine *e)
{
    if (e->open)
        fp_fdt_prepare_sleep(&e->io, &e->st, 0);
    hfp_engine_end(e);
}

int hfp_engine_prepare_sleep(hfp_engine *e, int arm)
{
    int r = hfp_engine_begin(e);
    if (r == 0 && fp_fdt_prepare_sleep(&e->io, &e->st, arm) != 0)
        r = HFP_E_IO;
    hfp_engine_end(e);
    return r;
}

int hfp_engine_wait_touch(hfp_engine *e, int timeout_s, hfp_event_fn ev, void *ctx)
{
    uint8_t gray[FP_IMG_PX];
    if (timeout_s <= 0) timeout_s = HFP_TIMEOUT_DEFAULT;
    int r = hfp_engine_begin(e);
    if (r)
        return r;
    r = capture(e, gray, timeout_s * 1000, ev, ctx);
    memset(gray, 0, sizeof(gray));
    return r;
}
