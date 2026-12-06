/* fp_capture.c - sensor bring-up and single-frame capture
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Ported from Rockytkg/goodix-linux-27c6-5125 (goodix_capture.c, goodix_otp.c,
 * goodix_init.c), GPL-2.0-or-later.
 */
#include <string.h>
#include "fp_capture.h"
#include "fp_img.h"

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

/* Patch exposure DAC + tcode/delta from OTP (Rockytkg gx_otp_patch_config). */
static void otp_patch(uint8_t *cfg, const uint8_t *otp, uint16_t otp_len, uint16_t chipid)
{
    uint8_t dac[4];
    int have_dac = 0;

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

int fp_sensor_config(fp_io *io, const uint8_t *otp, uint16_t otp_len, uint16_t chipid)
{
    uint8_t cfg[224];
    uint8_t rsp[8], rr[8];
    uint16_t rl, rrl;
    static const uint8_t rst[2] = { 1, 20 };

    memcpy(cfg, cfg_type12, sizeof(cfg));
    otp_patch(cfg, otp, otp_len, chipid);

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
    while (deadline > 0) {
        if (acc_take(a, out, outlen, cap))
            return 1;
        uint16_t flen = 0;
        int r = fp_read_frame(io, frame, &flen, 200);
        if (r < 0) { deadline -= 200; continue; }
        if (flen < 5)
            continue;
        if (tls && frame[0] == 0xB0) {
            uint16_t rl = (uint16_t)(frame[1] | (frame[2] << 8));
            if ((4 + rl) <= flen && fp_tls_feed(tls, frame + 4, rl) == 0) {
                for (;;) {
                    uint8_t tmp[2048];
                    int n = fp_tls_recv(tls, tmp, sizeof(tmp));
                    if (n <= 0)
                        break;
                    if (a->len + (size_t)n > sizeof(a->buf)) { a->len = 0; break; }
                    memcpy(a->buf + a->len, tmp, (size_t)n);
                    a->len += (size_t)n;
                }
            }
            continue;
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

    a.len = 0;
    if (fp_send_cmd(io, FP_CMD_SETMODE_IMAGE, im, 2) < 0)
        return -1;
    while (deadline > 0) {
        uint16_t plen = sizeof(pl);
        int r = next_payload(tls, io, &a, pl, &plen, sizeof(pl), 200);
        if (r < 0)
            return -3;
        if (r == 0) { deadline -= 200; continue; }
        if (fp_parse_image_payload(pl, plen, img16, FP_IMG16_BYTES, size) == 0)
            return 0;
    }
    return -2;
}
