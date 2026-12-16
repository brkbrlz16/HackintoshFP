/* fp_capture.c - sensor bring-up and single-frame capture
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Ported from Rockytkg/goodix-linux-27c6-5125 (goodix_capture.c, goodix_otp.c,
 * goodix_init.c), GPL-2.0-or-later.
 */
#include <stdio.h>
#include <string.h>
#include "fp_capture.h"
#include "fp_img.h"
#include <time.h>

/* Real elapsed time. Loops count down on timeouts AND stop at a wall-clock
 * cap, so a sensor that keeps sending events (e.g. a finger resting on it)
 * can never keep a loop alive forever. */
void (*fp_trace)(const char *fmt, ...);
#define TRACE(...) do { if (fp_trace) fp_trace(__VA_ARGS__); } while (0)

/* table = 0: a reading from an event (value << 1); 1: a table hfpd sends (value << 8 | 0x80) */
const char *fp_fdt_text(const uint8_t raw[12], int table, char *buf, int cap)
{
    int n = 0;
    buf[0] = 0;
    for (int i = 0; i < 12 && n < cap; i += 2) {
        unsigned w = (unsigned)(raw[i] | (raw[i + 1] << 8));
        n += snprintf(buf + n, (size_t)(cap - n), "%s%u", i ? " " : "", table ? w >> 8 : w >> 1);
    }
    return buf;
}

static long mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

/* ---- ChicagoHS (type 12) static config table ---- */
static const uint8_t cfg_type12[224] = {
    0x70,0x11,0x74,0x85,0x00,0x85,0x2c,0xb1,0x18,0xc9,0x14,0xdd,0x00,0xdd,0x00,0xdd,
    0x00,0xba,0x00,0x01,0x80,0xca,0x00,0x04,0x00,0x84,0x00,0x15,0xb3,0x86,0x00,0x00,
    0xc4,0x88,0x00,0x00,0xba,0x8a,0x00,0x00,0xb2,0x8c,0x00,0x00,0xaa,0x8e,0x00,0x00,
    0xc1,0x90,0x00,0xbb,0xbb,0x92,0x00,0xb1,0xb1,0x94,0x00,0x00,0xa8,0x96,0x00,0x00,
    0xb6,0x98,0x00,0x00,0x00,0x9a,0x00,0x00,0x00,0xd2,0x00,0x00,0x00,0xd4,0x00,0x00,
    0x00,0xd6,0x00,0x00,0x00,0xd8,0x00,0x00,0x00,0x50,0x00,0x01,0x05,0xd0,0x00,0x00,
    0x00,0x70,0x00,0x00,0x00,0x72,0x00,0x78,0x56,0x74,0x00,0x34,0x12,0x20,0x00,0x10,
    0x40,0x5c,0x00,0x80,0x01,0x20,0x02,0x08,0x08,0x36,0x02,0x80,0x00,0x38,0x02,0x80,
    0x00,0x3a,0x02,0x80,0x00,0x2a,0x01,0x82,0x03,0x22,0x00,0x01,0x20,0x24,0x00,0x14,
    0x00,0x80,0x00,0x01,0x00,0x5c,0x00,0x00,0x01,0x56,0x00,0x04,0x20,0x58,0x00,0x03,
    0x02,0x32,0x00,0x0c,0x02,0x66,0x00,0x03,0x00,0x7c,0x00,0x00,0x58,0x82,0x00,0x80,
    0x15,0x2a,0x01,0x08,0x00,0x54,0x00,0x10,0x01,0x62,0x00,0x04,0x03,0x64,0x00,0x19,
    0x00,0x66,0x00,0x03,0x00,0x7c,0x00,0x00,0x58,0x2a,0x01,0x08,0x00,0x52,0x00,0x08,
    0x00,0x54,0x00,0x00,0x01,0x66,0x00,0x03,0x00,0x7c,0x00,0x00,0x58,0x00,0x00,0x00,
};

static uint8_t crc8(const uint8_t *d, int len)
{
    uint8_t c = 0;
    for (int i = 0; i < len; i++) {
        c ^= d[i];
        for (int k = 0; k < 8; k++)
            c = (c & 0x80) ? (uint8_t)((c << 1) ^ 0x07) : (uint8_t)(c << 1);
    }
    return (uint8_t)~c;
}

static void cfg_fix_checksum(uint8_t *cfg)
{
    int16_t v = (int16_t)0xA5A5;
    for (int i = 0; i < 111; i++)
        v = (int16_t)(v + (int16_t)(cfg[2 * i] | (cfg[2 * i + 1] << 8)));
    uint16_t cks = (uint16_t)(-v);
    cfg[222] = (uint8_t)cks;
    cfg[223] = (uint8_t)(cks >> 8);
}

static void cfg_modify(uint8_t *cfg, uint16_t reg, uint16_t val, int section, int mode)
{
    if (section < 0 || section > 7)
        return;
    uint8_t off = cfg[2 * section + 1];
    uint8_t cnt = cfg[2 * section + 2];
    if (cnt % 4 != 0 || (uint16_t)off + cnt > 224)
        return;
    for (int i = 0; i < cnt; i += 4) {
        uint16_t r = (uint16_t)(cfg[off + i] | (cfg[off + i + 1] << 8));
        if (r != reg)
            continue;
        if (mode == 1)      cfg[off + i + 2] = (uint8_t)val;
        else if (mode == 2) cfg[off + i + 3] = (uint8_t)(val >> 8);
        else { cfg[off + i + 2] = (uint8_t)val; cfg[off + i + 3] = (uint8_t)(val >> 8); }
        cfg_fix_checksum(cfg);
        return;
    }
}

/* Patch exposure DAC + tcode/delta from OTP (Rockytkg gx_otp_patch_config).
 * When st is non-NULL, fills st->fdt_delta / st->fdt_tcode. */
static void otp_patch(uint8_t *cfg, const uint8_t *otp, uint16_t otp_len,
                      uint16_t chipid, fp_sensor_state *st)
{
    uint8_t dac[4];
    int have_dac = 0;

    if (st) { st->fdt_delta = 21; st->fdt_tcode = 128; }
    if (otp_len < 64)
        return;
    if (otp[50] && otp[51] && otp[52] && otp[53] && crc8(otp + 50, 4) == otp[62]) {
        memcpy(dac, otp + 50, 4); have_dac = 1;
    } else if (otp[46] && otp[47] && otp[48] && otp[49] && crc8(otp + 46, 4) == otp[22]) {
        memcpy(dac, otp + 46, 4); have_dac = 1;
    } else {
        int same = 0;
        for (int i = 0; i < 4; i++)
            if (otp[46 + i] == otp[50 + i] && otp[50 + i]) same++;
        if (same >= 3) {
            for (int i = 0; i < 4; i++)
                dac[i] = (otp[46 + i] == otp[50 + i]) ? otp[50 + i]
                    : (uint8_t)((otp[46 + (i + 2) % 4] + otp[46 + (i + 3) % 4]
                                 + otp[46 + (i + 1) % 4]) / 3);
            have_dac = 1;
        }
    }
    if (!have_dac)
        return;

    cfg_modify(cfg, 0x220, (uint16_t)((16 * dac[0]) | 8), 0, 0);
    cfg_modify(cfg, 0x236, dac[1], 0, 0);
    cfg_modify(cfg, 0x238, dac[2], 0, 0);
    cfg_modify(cfg, 0x23A, dac[3], 0, 0);

    uint8_t td = 0;
    if (otp[42] && otp[42] == (uint8_t)~otp[43]) td = otp[42];
    else if (otp[45] && otp[45] == (uint8_t)~otp[43]) td = otp[45];
    else if (otp[42] && otp[45] == otp[42]) td = otp[42];
    if (td) {
        uint16_t tcode = (uint16_t)(16 * (((td >> 4) & 0xF) + 1) + 64);
        cfg_modify(cfg, 0x5C, tcode, 0, 0);
        uint8_t delta = (uint8_t)((((100u * ((td & 0xF) + 2)) << 8) / tcode / 3) >> 4);
        cfg_modify(cfg, 0x82, (uint16_t)(delta << 8), 2, 2);
        if (st) { st->fdt_tcode = tcode; st->fdt_delta = delta; }
    }
    if (otp[27] && (chipid == 0x2504 || chipid == 0x2503)) {
        uint8_t b = otp[27], o;
        if ((b & 3) == ((b >> 4) & 3)) o = b & 3;
        else if ((b & 3) == ((uint8_t)(~b >> 2) & 3)) o = b & 3;
        else if (((b >> 4) & 3) == ((uint8_t)(~b >> 2) & 3)) o = (b >> 4) & 3;
        else o = 0;
        if (o)
            cfg_modify(cfg, 0x56, (uint16_t)(o + 4), 2, 1);
    }
}

int fp_sensor_config(fp_io *io, const uint8_t *otp, uint16_t otp_len,
                     uint16_t chipid, fp_sensor_state *st)
{
    return fp_sensor_config_ex(io, otp, otp_len, chipid, st, 1);
}

int fp_sensor_config_ex(fp_io *io, const uint8_t *otp, uint16_t otp_len,
                        uint16_t chipid, fp_sensor_state *st, int send)
{
    uint8_t cfg[224];
    uint8_t rsp[8], rr[8];
    uint16_t rl, rrl;
    static const uint8_t rst[2] = { 1, 20 };

    if (st) {
        memset(st, 0, sizeof(*st));
        st->sensor_type = 12;
        st->w = FP_IMG_W;
        st->h = FP_IMG_H;
        st->fdt_delta = 21;
        st->fdt_tcode = 128;
    }
    memcpy(cfg, cfg_type12, sizeof(cfg));
    otp_patch(cfg, otp, otp_len, chipid, st);
    if (!send)
        return 0;                 /* the sensor keeps what it has: only the state is set up */

    rrl = sizeof(rr);
    (void)fp_cmd_wait(io, FP_CMD_RESET_SENSOR, rst, 2, rr, &rrl, 1000);
    if (io->sleep_ms) io->sleep_ms(io->ctx, 50);
    rl = sizeof(rsp);
    return fp_cmd_wait(io, FP_CMD_DOWNLOAD_CONFIG, cfg, sizeof(cfg), rsp, &rl, 800);
}

int fp_parse_image_payload(const uint8_t *p, uint16_t plen,
                           uint8_t *img16, uint16_t cap, uint16_t *size)
{
    if (plen < 4)
        return -1;
    uint8_t cmd0 = (uint8_t)(p[0] >> 4);
    uint16_t v19 = (uint16_t)(p[1] | (p[2] << 8));
    if (v19 < 4 || 3 + v19 > plen)
        return -1;
    const uint8_t *data = &p[3];
    if (cmd0 != 2)              /* image frames are device-data cmd0==2 */
        return -1;
    if (data[0] == 0xAA)        /* POV frame, not pixels */
        return -1;
    uint16_t ilen = (uint16_t)(v19 - 6);
    if (ilen < 10)
        return -1;
    const uint8_t *w = &data[5];
    if (((ilen - 4) % 6) == 0) {
        uint32_t cw = (uint32_t)w[ilen - 3] | ((uint32_t)w[ilen - 4] << 8) |
                      ((uint32_t)w[ilen - 1] << 16) | ((uint32_t)w[ilen - 2] << 24);
        uint32_t cc = fp_crc32_mpeg2(w, ilen - 4u, 0xFFFFFFFFu);
        (void)cw; (void)cc;     /* mismatch is logged by the caller, not fatal */
        unsigned packed = ilen - 4u;
        unsigned npix = packed / 6 * 4;
        if (npix * 2 <= cap) {
            fp_unpack12_transpose(w, packed, img16);
            if (size)
                *size = (uint16_t)(npix * 2);
            return 0;
        }
    }
    return -1;
}

/* Pull the next device payload, demuxing plaintext A0 frames and (when tls is
 * set) decrypted B0 records. Accumulator carries partial TLS payloads. */
struct acc { uint8_t buf[3 + 0x6C00]; size_t len; };

unsigned fp_capture_frames;      /* every frame the reader sent (diagnostics) */

/* What the reader sent while a picture was awaited (diagnostics, see pic_report) */
static struct {
    int frames, tls_frames, tls_rejected, tls_errors, other;
    long tls_bytes;
    uint8_t cmds[8];
    int ncmds;
} g_ps;

static void pic_reset(void) { memset(&g_ps, 0, sizeof(g_ps)); }

static void pic_report(const char *what)
{
    if (!fp_trace)
        return;
    char c[64] = "";
    int n = 0;
    for (int i = 0; i < g_ps.ncmds && n < (int)sizeof(c) - 6; i++)
        n += snprintf(c + n, sizeof(c) - (size_t)n, "%s0x%02x", i ? " " : "", g_ps.cmds[i]);
    fp_trace("%s - meanwhile the reader sent %d frames: %d encrypted (%ld bytes decrypted, %d "
             "refused by decryption, %d channel errors), %d plain%s%s%s", what, g_ps.frames,
             g_ps.tls_frames, g_ps.tls_bytes, g_ps.tls_rejected, g_ps.tls_errors, g_ps.other,
             n ? " (commands " : "", c, n ? ")" : "");
}

/* The reader's empty levels known to be right (table form), from a proven calibration: an
 * "empty" measurement far below them had a finger on the reader. */
static uint8_t g_ref[12];
static int g_ref_valid;

void fp_fdt_set_reference(const uint8_t table[12])
{
    if (table) memcpy(g_ref, table, 12);
    g_ref_valid = table != NULL;
}

static int tbl_val(const uint8_t t[12], int i) { return t[2 * i + 1]; }
static int raw_val(const uint8_t r[12], int i) { return ((r[2 * i] | (r[2 * i + 1] << 8)) >> 1) & 0xFF; }

static int far_below_reference(const uint8_t raw[12])
{
    if (!g_ref_valid)
        return 0;
    int low = 0;
    for (int i = 0; i < 6; i++)
        low += raw_val(raw, i) * 100 < tbl_val(g_ref, i) * 85;
    return low >= 3;
}

/* readings far above the table in use: that table was measured with a finger on the reader */
static int far_above_table(const fp_sensor_state *st, const uint8_t raw[12])
{
    if (!st->base_valid)
        return 0;
    int high = 0, zone = 0;
    for (int i = 0; i < 6; i++) {
        int r = raw_val(raw, i), t = tbl_val(st->down_base, i);
        high += r * 100 > t * 125;
        /* one zone far above: the table is stale there, and a finger on that zone can't
         * register (seen: 126 in the table, 174 on the empty reader). Not right after a
         * touch-wake, where the reader's readings aren't settled yet. */
        zone += !st->wake_window && r * 100 > t * 125 && r - t > 30;
    }
    return high >= 4 || zone >= 1;
}

static int acc_take(struct acc *a, uint8_t *out, uint16_t *outlen, uint16_t cap)
{
    if (a->len < 3)
        return 0;
    uint16_t v19 = (uint16_t)(a->buf[1] | (a->buf[2] << 8));
    size_t total = 3u + v19;
    if (v19 < 4 || total > sizeof(a->buf)) { a->len = 0; return 0; }
    if (a->len < total)
        return 0;
    int ok = total <= cap;
    if (ok) { memcpy(out, a->buf, total); *outlen = (uint16_t)total; }
    memmove(a->buf, a->buf + total, a->len - total);
    a->len -= total;
    return ok;
}

static int next_payload(fp_tls *tls, fp_io *io, struct acc *a,
                        uint8_t *out, uint16_t *outlen, uint16_t cap, int tmo_ms)
{
    static uint8_t frame[FP_MAX_FRAME];
    int deadline = tmo_ms > 0 ? tmo_ms : 200;
    long hard_end = mono_ms() + deadline + 200;
    while (deadline > 0 && mono_ms() < hard_end) {
        if (io->cancel && *io->cancel)
            return -4;                 /* the caller gave up (daemon cancel) */
        if (acc_take(a, out, outlen, cap))
            return 1;
        uint16_t flen = 0;
        int slice = deadline < 1000 ? deadline : 1000;
        int r = fp_read_frame(io, frame, &flen, slice);
        if (r == FP_IO_ERROR) return FP_IO_ERROR;    /* -> -3 for the callers, never -4 */
        if (r < 0) { deadline -= slice; continue; }
        fp_capture_frames++;
        g_ps.frames++;
        if (flen < 5)
            continue;
        if (tls && frame[0] == 0xB0) {
            uint16_t rl = (uint16_t)(frame[1] | (frame[2] << 8));
            g_ps.tls_frames++;
            if ((4 + rl) <= flen && fp_tls_feed(tls, frame + 4, rl) == 0) {
                for (;;) {
                    uint8_t tmp[2048];
                    int n = fp_tls_recv(tls, tmp, sizeof(tmp));
                    if (n < 0) g_ps.tls_errors++;
                    if (n <= 0)
                        break;
                    g_ps.tls_bytes += n;
                    if (a->len + (size_t)n > sizeof(a->buf)) { a->len = 0; break; }
                    memcpy(a->buf + a->len, tmp, (size_t)n);
                    a->len += (size_t)n;
                }
            } else {
                g_ps.tls_rejected++;
            }
            continue;
        }
        g_ps.other++;
        {
            int known = 0;
            for (int i = 0; i < g_ps.ncmds; i++) known |= g_ps.cmds[i] == frame[0];
            if (!known && g_ps.ncmds < 8) g_ps.cmds[g_ps.ncmds++] = frame[0];
        }
        if (flen - 4 > cap)
            continue;
        memcpy(out, &frame[4], (size_t)(flen - 4));
        *outlen = (uint16_t)(flen - 4);
        return 1;
    }
    return 0;
}

int fp_capture_image_direct(fp_tls *tls, fp_io *io, uint8_t *img16,
                            uint16_t *size, int tmo_ms)
{
    static struct acc a;
    static uint8_t pl[3 + 0x6C00];
    static const uint8_t im[2] = { 1, 0 };
    int deadline = tmo_ms > 0 ? tmo_ms : 8000;
    long hard_end = mono_ms() + deadline;

    a.len = 0;
    pic_reset();
    if (fp_send_cmd(io, FP_CMD_SETMODE_IMAGE, im, 2) < 0) {
        TRACE("picture: the request didn't go out");
        return -1;
    }
    while (deadline > 0 && mono_ms() < hard_end) {
        uint16_t plen = sizeof(pl);
        int r = next_payload(tls, io, &a, pl, &plen, sizeof(pl), 200);
        if (r < 0)
            return r == -4 ? -4 : -3;
        if (r == 0) { deadline -= 200; continue; }
        if (fp_parse_image_payload(pl, plen, img16, FP_IMG16_BYTES, size) == 0)
            return 0;
    }
    pic_report("picture: none came");
    return -2;
}

/* ===================== finger-detection (FDT) capture ===================== */

struct fdt_disc { uint8_t need, brows, bcols; uint8_t row_off[5], col_off[5]; uint16_t tdiv; };
static const struct fdt_disc DISC12 = { 4, 2, 3, { 12, 44 }, { 4, 36, 68 }, 128 };

static uint16_t px16(const uint8_t *img, uint32_t idx)
{
    return (uint16_t)(img[2 * idx] | (img[2 * idx + 1] << 8));
}

static int fdt_base_check(const uint8_t raw[12])
{
    for (int i = 0; i < 12; i += 2) {
        uint8_t b = (uint8_t)(((raw[i] | (raw[i + 1] << 8)) >> 1));
        if (b == 0 || b == 0xFF)
            return 0;
    }
    return 1;
}

static int fdt_learn_down(fp_sensor_state *st, const uint8_t raw[12])
{
    if (!fdt_base_check(raw))
        return -1;
    for (int i = 0; i < 12; i += 2) {
        uint16_t v = (uint16_t)(raw[i] | (raw[i + 1] << 8));
        uint16_t w = (uint16_t)(((v >> 1) << 8) | 0x80);
        st->down_base[i] = (uint8_t)w;
        st->down_base[i + 1] = (uint8_t)(w >> 8);
    }
    return 0;
}

/* A lift event carries a fresh no-finger reading, which tracks slow drift.
 * But on a quick tap the event can fire while the finger is still partly on
 * the sensor; learning that reading would hide the next press (the reader
 * compares against it and sees no change). So only follow small moves: each
 * channel within half the reader's own finger threshold of the current table.
 * A larger real drift is caught by the press wait's recalibration. */
int fp_fdt_lift_reading_ok(const fp_sensor_state *st, const uint8_t raw[12])
{
    if (!st->base_valid || !fdt_base_check(raw))
        return 0;
    int lim = (st->fdt_delta ? st->fdt_delta : 21) / 2;
    if (lim < 3) lim = 3;
    for (int i = 0; i < 12; i += 2) {
        int now = (int)(((uint16_t)(raw[i] | (raw[i + 1] << 8))) >> 1);
        int cur = (int)(((uint16_t)(st->down_base[i] | (st->down_base[i + 1] << 8))) >> 8);
        if (now - cur > lim || cur - now > lim)
            return 0;
    }
    return 1;
}

static int fdt_learn_lift(fp_sensor_state *st, const uint8_t raw[12])
{
    if (!fp_fdt_lift_reading_ok(st, raw))
        return -1;
    return fdt_learn_down(st, raw);
}

static int fdt_learn_up(fp_sensor_state *st, const uint8_t raw[12], uint16_t touchflag)
{
    uint8_t delta = st->fdt_delta ? st->fdt_delta : 21;
    if (!fdt_base_check(raw))
        return -1;
    for (int i = 0; i < 6; i++) {
        uint16_t w;
        if (!((touchflag >> i) & 1))
            w = (uint16_t)(((delta - 2) << 8) | 0x80);
        else {
            uint16_t v = (uint16_t)(raw[2 * i] | (raw[2 * i + 1] << 8));
            w = (uint16_t)(((delta + (v >> 1)) << 8) | 0x80);
        }
        st->up_base[2 * i] = (uint8_t)w;
        st->up_base[2 * i + 1] = (uint8_t)(w >> 8);
    }
    return 0;
}

int fp_fdt_check_finger(const fp_sensor_state *st, const uint8_t *img)
{
    const struct fdt_disc *p = &DISC12;
    if (!st->img_base_valid || st->w != FP_IMG_W || st->h != FP_IMG_H)
        return -1;
    uint32_t t = (uint32_t)st->fdt_tcode * 16u * st->fdt_delta / p->tdiv;
    int hi = (int)(t * 1.4), lo = (int)(t * 0.6);
    uint8_t v38 = 0, v40 = 0;
    int v39 = 0, v41 = 0;

    for (uint8_t br = 0; br < p->brows; br++) {
        for (uint8_t bc = 0; bc < p->bcols; bc++) {
            uint32_t sum_new = 0, sum_base = 0, sum_diff = 0;
            int16_t di[64]; uint32_t di_n = 0;
            for (uint8_t m = 0; m < 8; m++)
                for (uint8_t n = 0; n < 8; n++) {
                    uint32_t idx = (uint32_t)FP_IMG_W * (m + p->row_off[br]) + n + p->col_off[bc];
                    uint16_t a = px16(st->img_base, idx), b = px16(img, idx);
                    int16_t diff = (int16_t)((a > b) ? (a - b) : (b - a));
                    sum_base += a; sum_new += b; sum_diff += (uint32_t)diff;
                    di[di_n++] = diff;
                }
            uint32_t mean_base = sum_base / 64, mean_new = sum_new / 64, mean_diff = sum_diff / 64;
            uint64_t var = 0;
            for (uint32_t k = 0; k < 64; k++) {
                int dd = (int)mean_diff - (int)di[k];
                var += (uint64_t)(dd * dd);
            }
            var /= 63;
            if (var > (uint32_t)hi) v38++;
            if ((int)mean_diff > hi) v39 = 1;
            if ((int)mean_diff < hi && (int)mean_diff > lo) v40++;
            if (mean_new > mean_base + (uint32_t)hi) v41 = 1;
        }
    }
    uint32_t v53 = 0, v54 = 0;
    for (int r = 1; r < st->h - 1; r++)
        for (int c = 1; c < st->w - 1; c++) {
            uint32_t idx = (uint32_t)c + FP_IMG_W * r;
            uint16_t a = px16(st->img_base, idx), b = px16(img, idx);
            if (b > a + 32) v53++;
            if (a > b + 32) v54++;
        }
    uint32_t plim = (uint32_t)((st->w * st->h - 2 * (st->w + st->h) + 4) * 0.1);
    int v51 = v53 >= plim, v52 = v54 >= plim;
    if (v38 >= p->need) return (v51 && !v52) ? 3 : 1;
    if (v39) return v41 ? 3 : 1;
    if (v40 < p->need) return 2;
    return 0;
}

/* Share (per mille) of pixels that differ from the empty-reader picture by more than 24, in
 * either direction. A finger resting lightly after a touch-wake can be judged "empty" by
 * fp_fdt_check_finger for seconds while still clearly differing from the empty reader. */
int fp_fdt_difference(const fp_sensor_state *st, const uint8_t *img)
{
    if (!st->img_base_valid)
        return -1;
    uint32_t n = 0, tot = 0;
    for (int r = 1; r < st->h - 1; r++)
        for (int c = 1; c < st->w - 1; c++) {
            uint32_t idx = (uint32_t)c + FP_IMG_W * r;
            uint16_t a = px16(st->img_base, idx), b = px16(img, idx);
            n += (a > b + 24) || (b > a + 24);
            tot++;
        }
    return tot ? (int)(n * 1000 / tot) : 0;
}

static int fdt_irq_status(const uint8_t *p, uint16_t plen)
{
    if (plen < 5 || (p[0] >> 4) != 3)
        return -1;
    return p[3] | (p[4] << 8);
}

int fp_fdt_sample_base(fp_tls *tls, fp_io *io, fp_sensor_state *st)
{
    static struct acc a;
    static uint8_t pl[3 + 0x6C00];
    int disturbed = 0;
    for (int attempt = 0; attempt < 3; attempt++) {
        uint8_t req[14];
        req[0] = 9; req[1] = 1;
        memcpy(&req[2], st->down_base, 12);
        a.len = 0;
        disturbed = 0;
        if (fp_send_cmd(io, 0x36, req, sizeof(req)) < 0) {
            TRACE("empty-reader sample: the command didn't go out");
            continue;
        }
        int deadline = 1500;
        long hard_end = mono_ms() + deadline;
        while (deadline > 0 && mono_ms() < hard_end) {
            uint16_t plen = sizeof(pl);
            int r = next_payload(tls, io, &a, pl, &plen, sizeof(pl), 200);
            if (r == -4) return -4;
            if (r == FP_IO_ERROR) return -3;
            if (r <= 0) { deadline -= 200; continue; }
            int irq = fdt_irq_status(pl, plen);
            if (irq < 0) continue;
            if (fp_trace && plen >= 3 + 16) {
                char t1[64], t2[64];
                TRACE("empty-reader sample: event 0x%x, readings %s (sent table %s)", irq,
                      fp_fdt_text(&pl[3 + 4], 0, t1, sizeof(t1)),
                      fp_fdt_text(st->down_base, 1, t2, sizeof(t2)));
            }
            if (irq == 0x100 && plen >= 3 + 17) {
                if (far_below_reference(&pl[3 + 4])) {
                    char t[64];
                    TRACE("empty-reader sample: far below the reader's known empty levels (%s) - "
                          "a finger is on it", fp_fdt_text(g_ref, 1, t, sizeof(t)));
                    return -2;
                }
                if (fdt_learn_down(st, &pl[3 + 4]) == 0) {
                    st->base_valid = 1;
                    memcpy(st->meas_base, st->down_base, 12);   /* a real measurement */
                    st->meas_valid = 1;
                    return 0;
                }
                TRACE("empty-reader sample: readings out of range - not used");
                break;
            }
            if (irq == 2 || irq == 0x200) {
                disturbed = 1;   /* finger on the sensor during baseline */
                break;
            }
        }
    }
    TRACE("empty-reader sample: %s", disturbed ? "a finger was on the reader" : "no answer");
    return disturbed ? -2 : -1;
}

int fp_fdt_capture_base_image(fp_tls *tls, fp_io *io, fp_sensor_state *st)
{
    uint16_t sz = 0;
    int r = fp_capture_image_direct(tls, io, st->img_base, &sz, 4000);
    if (r == -4)
        return -4;
    if (r != 0 || sz != FP_IMG16_BYTES) {
        TRACE("empty-reader picture: failed (%d, %u bytes)", r, sz);
        return r == -3 ? -3 : r == -2 ? FP_CAPTURE_NO_PICTURE : -1;
    }
    st->img_base_valid = 1;
    return 0;
}

static void arm_fdt_down(fp_io *io, fp_sensor_state *st)
{
    if (fp_trace) {
        char t[64];
        TRACE("watching for a finger: table %s%s", fp_fdt_text(st->down_base, 1, t, sizeof(t)),
              st->base_valid ? "" : " (not measured)");
    }
    if (st->base_valid) {
        uint8_t fdt[16] = { 0 };
        fdt[0] = 8; fdt[1] = 1;
        memcpy(&fdt[2], st->down_base, 12);
        fp_send_cmd(io, 0x32, fdt, sizeof(fdt));
    } else {
        uint8_t fdt[4] = { 8, 0, st->down_base[0], st->down_base[1] };
        fp_send_cmd(io, 0x32, fdt, sizeof(fdt));
    }
}

/* Shared by finger-detection capture and the wait for lift, so an event
 * that arrives between the two calls is not lost. */
static struct acc fdt_acc;

int fp_capture_image_fdt(fp_tls *tls, fp_io *io, fp_sensor_state *st,
                         uint8_t *img16, uint16_t *size, int tmo_ms)
{
    struct acc *const ap = &fdt_acc;
    static uint8_t pl[3 + 0x6C00];
    int deadline = tmo_ms > 0 ? tmo_ms : 15000;
    long hard_end = mono_ms() + deadline;
    int rejects = 0;

    /* Throw away anything still queued from an earlier press (an operation
     * that was cancelled, a lift event): an old image must never be taken as
     * a new touch. */
    ap->len = 0;
    for (int i = 0; i < 64; i++) {
        uint16_t dl = sizeof(pl);
        int d = next_payload(tls, io, ap, pl, &dl, sizeof(pl), 30);
        if (d == -4) return -4;
        if (d == FP_IO_ERROR) return -3;
        if (d <= 0) break;
    }
    ap->len = 0;
    arm_fdt_down(io, st);
    int img_req = 0, re_asked = 0;
    long t_req = 0, spent = 0;       /* spent: read time waited since the request */
    while (deadline > 0 && mono_ms() < hard_end) {
        uint16_t plen = sizeof(pl);
        if (img_req) {
            /* a finger was felt and the picture was asked for: it comes within ~100 ms */
            long waited = mono_ms() - t_req;
            if (waited < spent) waited = spent;
            if (waited > 1000 && !re_asked) {
                static const uint8_t im[2] = { 1, 0 };
                re_asked = 1;
                pic_report("picture after finger-down: none after 1 s - asking again");
                int sr = fp_send_cmd(io, FP_CMD_SETMODE_IMAGE, im, 2);
                if (sr < 0) TRACE("picture: the request didn't go out");
            } else if (waited > 2500) {
                pic_report("picture after finger-down: none after 2.5 s - the reader sends no pictures");
                return FP_CAPTURE_NO_PICTURE;
            }
        }
        /* waiting for a finger: one read a second (cancel still answered within a second) */
        int slice = img_req ? 200 : 1000;
        int r = next_payload(tls, io, ap, pl, &plen, sizeof(pl), slice);
        if (r < 0) {
            TRACE("waiting for a finger: %s", r == -4 ? "cancelled" : "I/O error");
            return r == -4 ? -4 : -3;
        }
        if (r == 0) { deadline -= slice; if (img_req) spent += slice; continue; }

        int irq = fdt_irq_status(pl, plen);
        if (irq >= 0) {
            if (fp_trace) {
                char t[64] = "-";
                if (plen >= 3 + 16) fp_fdt_text(&pl[3 + 4], 0, t, sizeof(t));
                TRACE("reader event 0x%x (%s), touch flags 0x%x, readings %s", irq,
                      irq == 2 ? "finger down" : irq == 0x200 ? "finger up" :
                      irq == 0x100 ? "sample" : "other",
                      plen >= 3 + 4 ? (unsigned)(pl[3 + 2] | (pl[3 + 3] << 8)) : 0u, t);
            }
            if (plen >= 3 + 16) {
                uint16_t tf = (uint16_t)(pl[3 + 2] | (pl[3 + 3] << 8));
                if (irq == 2)      fdt_learn_up(st, &pl[3 + 4], tf);
                else if (irq == 0x200)
                    fdt_learn_lift(st, &pl[3 + 4]);   /* this session only - never saved */
            }
            if (irq == 2 && !img_req) {       /* finger down: ask for the image */
                uint8_t im[2] = { 1, 0 };
                img_req = 1;
                t_req = mono_ms();
                spent = 0;
                if (deadline < 2700) deadline = 2700;     /* time to see whether it comes */
                if (hard_end < t_req + 2700) hard_end = t_req + 2700;
                pic_reset();
                if (fp_send_cmd(io, FP_CMD_SETMODE_IMAGE, im, 2) < 0)
                    TRACE("picture: the request didn't go out");
            } else if (irq != 2 && irq != 0x200 && irq != 0x100 && plen >= 3 + 16 &&
                       far_above_table(st, &pl[3 + 4])) {
                TRACE("the reader reads far above the table in use - that table was measured "
                      "with a finger on the reader");
                return FP_CAPTURE_BAD_TABLE;
            }
            continue;
        }
        if (fp_parse_image_payload(pl, plen, img16, FP_IMG16_BYTES, size) == 0) {
            int v = fp_fdt_check_finger(st, img16);
            TRACE("picture after finger-down: %s", v == 1 ? "a finger" : v == 2 ? "empty" :
                  v == 3 ? "brighter than the empty reader" : v == 0 ? "drift" : "can't judge");
            if (v == 1 || v == -1) {
                uint8_t fup[14];                  /* arm finger-up for next time */
                fup[0] = 10; fup[1] = 1;
                memcpy(&fup[2], st->up_base, 12);
                fp_send_cmd(io, 0x34, fup, sizeof(fup));
                if (v == 1 && st->base_valid && !st->base_proven) {
                    st->base_proven = 1;          /* a real finger registered */
                    st->base_dirty = 1;
                }
                return 0;
            }
            if (++rejects > 4)
                return FP_CAPTURE_REJECTED;
            img_req = 0;
            arm_fdt_down(io, st);              /* void/bad/drift: re-arm */
        }
    }
    TRACE("waiting for a finger: nothing for %d ms%s", tmo_ms > 0 ? tmo_ms : 15000,
          img_req ? " (a picture was asked for and never came)" : "");
    return -2;
}

static void pause_ms(fp_io *io, int ms)
{
    if (!io->sleep_ms)
        return;
    for (int left = ms; left > 0 && !(io->cancel && *io->cancel); left -= 50)
        io->sleep_ms(io->ctx, left < 50 ? left : 50);
}

int fp_fdt_recalibrate(fp_tls *tls, fp_io *io, fp_sensor_state *st,
                       fp_note_fn note, void *ctx)
{
    int r = -1;
    pause_ms(io, 1500);
    for (int tries = 0; tries < 4; tries++) {
        if (io->cancel && *io->cancel)
            return -4;
        r = fp_fdt_sample_base(tls, io, st);
        if (r != -2)
            break;
        if (note) note(ctx, FP_NOTE_FINGER_ON);
        pause_ms(io, 1500);
    }
    if (r != 0) {
        TRACE("measuring the empty reader: failed (%d)", r);
        if (r == -2 && g_ref_valid) {
            /* a finger stayed on throughout: watch with the reader's known empty levels rather
             * than an empty table (which would never report a touch) */
            memcpy(st->down_base, g_ref, 12);
            memcpy(st->meas_base, g_ref, 12);
            st->meas_valid = 1;
            st->base_valid = 1;
            char t[64];
            TRACE("using the reader's known empty levels instead (table %s)",
                  fp_fdt_text(g_ref, 1, t, sizeof(t)));
        }
        return r;
    }
    r = fp_fdt_capture_base_image(tls, io, st);
    if (r != 0)
        return r == -4 ? -4 : r == -3 ? -3 : r == FP_CAPTURE_NO_PICTURE ? r : -1;
    st->base_proven = 0;          /* trusted once a finger registers against it */
    st->base_dirty = 0;
    if (fp_trace) {
        char t[64];
        TRACE("measured the empty reader: table %s", fp_fdt_text(st->down_base, 1, t, sizeof(t)));
    }
    return 0;
}

int fp_capture_press(fp_tls *tls, fp_io *io, fp_sensor_state *st,
                     uint8_t *img16, uint16_t *size, int total_ms, int quiet_ms,
                     fp_note_fn note, void *ctx)
{
    return fp_capture_press_ex(tls, io, st, img16, size, total_ms, quiet_ms, note, ctx, 0);
}

int fp_capture_press_ex(fp_tls *tls, fp_io *io, fp_sensor_state *st,
                        uint8_t *img16, uint16_t *size, int total_ms, int quiet_ms,
                        fp_note_fn note, void *ctx, int stop_if_still_quiet)
{
    long end = mono_ms() + (total_ms > 0 ? total_ms : 30000);
    int just_measured = 0;
    if (quiet_ms <= 0)
        quiet_ms = 7000;
    for (;;) {
        long left = end - mono_ms();
        if (left <= 0)
            return -2;
        int slice = quiet_ms < left ? quiet_ms : (int)left;
        int r = fp_capture_image_fdt(tls, io, st, img16, size, slice);
        if (r == 0 || r == -3 || r == -4 || r == FP_CAPTURE_NO_PICTURE)
            return r;
        if (end - mono_ms() < 3000)
            return -2;                /* no time left to recalibrate and wait */
        if (stop_if_still_quiet && just_measured && r == -2 && slice == quiet_ms)
            return FP_CAPTURE_STILL_QUIET;   /* silent even after measuring again */
        just_measured = r != FP_CAPTURE_BAD_TABLE;
        if (note) note(ctx, r == FP_CAPTURE_REJECTED ? FP_NOTE_REJECTS :
                            r == FP_CAPTURE_BAD_TABLE ? FP_NOTE_BAD_TABLE : FP_NOTE_NO_FINGER);
        int c = fp_fdt_recalibrate(tls, io, st, note, ctx);
        if (c == -3 || c == -4 || c == FP_CAPTURE_NO_PICTURE)
            return c;
        if (note) note(ctx, FP_NOTE_READY);
    }
}

/* Look for a finger by taking pictures, without the reader's finger detection: right after a
 * touch woke the Mac the reader's own detection may not report (the finger that woke it is
 * already there, or the detection is still in the state the touch left it in). A picture
 * always answers. Anything that isn't clearly an empty reader is handed back: the comparison
 * with the empty reader measured before the sleep isn't reliable right after it (the reader
 * often reads "brighter" then), so the caller simply tries to match it. */
int fp_capture_poll_finger(fp_tls *tls, fp_io *io, fp_sensor_state *st,
                           uint8_t *img16, uint16_t *size, int tmo_ms)
{
    if (!st->img_base_valid)
        return -1;                     /* nothing to compare a picture with */
    static int brighter;               /* "brighter" pictures in a row, across calls */
    long end = mono_ms() + (tmo_ms > 0 ? tmo_ms : 1000);
    int missing = 0;
    fdt_acc.len = 0;
    while (mono_ms() < end) {
        if (io->cancel && *io->cancel)
            return -4;
        uint16_t sz = 0;
        int r = fp_capture_image_direct(tls, io, img16, &sz, 1500);
        if (r == -4) return -4;
        if (r == -3) return -3;
        if (r == 0 && sz == FP_IMG16_BYTES) {
            missing = 0;
            int v = fp_fdt_check_finger(st, img16);
            int dif = fp_fdt_difference(st, img16);
            TRACE("touch-wake picture: %s (%d.%d%% of pixels differ from the empty reader)",
                  v == 1 ? "a finger" : v == 2 ? "empty" :
                  v == 3 ? "brighter than the empty reader" : v == 0 ? "drift" : "can't judge",
                  dif / 10, dif % 10);
            if (v == 2 && dif >= FP_POLL_TRY_PERMILLE) {
                /* judged empty, yet clearly not the empty reader: a finger resting lightly -
                 * let the matcher decide (a miss costs ~0.1 s and no attempt) */
                brighter = 0;
                *size = sz;
                return 0;
            }
            brighter = v == 3 ? brighter + 1 : 0;
            if (brighter >= 4) {
                /* again and again brighter than the "empty" picture: that one had a finger on */
                brighter = 0;
                TRACE("touch-wake: the empty-reader picture looks wrong - measuring again");
                return FP_CAPTURE_BAD_TABLE;
            }
            if (v == 2)
                return -5;             /* the reader is empty */
            *size = sz;
            return 0;                  /* a finger, or maybe one: try it */
        }
        if (r == -2 && ++missing >= 2)
            return FP_CAPTURE_NO_PICTURE;   /* two requests in a row went unanswered */
        pause_ms(io, 120);
    }
    return -2;
}

int fp_fdt_prepare_sleep(fp_io *io, fp_sensor_state *st, int arm)
{
    fdt_acc.len = 0;
    if (arm) {
        arm_fdt_down(io, st);
        return 0;
    }
    static const uint8_t rst[2] = { 1, 20 };
    uint8_t rr[16];
    uint16_t rrl = sizeof(rr);
    return fp_cmd_wait(io, FP_CMD_RESET_SENSOR, rst, 2, rr, &rrl, 1000) == 0 ? 0 : -1;
}

int fp_fdt_wait_finger_up(fp_tls *tls, fp_io *io, fp_sensor_state *st, int tmo_ms)
{
    static uint8_t pl[3 + 0x6C00];
    int deadline = tmo_ms > 0 ? tmo_ms : 10000;
    long hard_end = mono_ms() + deadline;
    while (deadline > 0 && mono_ms() < hard_end) {
        uint16_t plen = sizeof(pl);
        int r = next_payload(tls, io, &fdt_acc, pl, &plen, sizeof(pl), 1000);
        if (r < 0) return r == -4 ? -4 : -3;
        if (r == 0) { deadline -= 1000; continue; }
        int irq = fdt_irq_status(pl, plen);
        if (irq < 0)
            continue;              /* stray image/ack frame: ignore */
        if (plen >= 3 + 16 && irq == 0x200)
            fdt_learn_lift(st, &pl[3 + 4]);   /* follows drift in this session; never saved */
        if (irq == 0x200)
            return 0;              /* finger lifted */
    }
    return -2;
}
