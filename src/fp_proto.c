/* fp_proto.c - Goodix 27c6:5125 plain-text (A0) command layer
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Frame format (Rockytkg docs/protocol.md section 1.3 / 2.1):
 *   [0]    0xA0 (plain) | 0xB0 (TLS)
 *   [1..2] payload length LE (= datalen + 4 for commands)
 *   [3]    header checksum (b0+b1+b2) & 0xFF
 *   [4]    command byte
 *   [5..6] datalen + 1 (LE)
 *   [7..]  data
 *   [last] 0xAA - (sum(data) + (len+1) + ((len+1)>>8) + (cmd & 0xFE))
 * Sent in zero-padded 64-byte USB packets.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "fp_proto.h"

int fp_verbose = 0;
int fp_write_enabled = 0;

int fp_cmd_allowed(uint8_t cmd)
{
    switch (cmd) {
    /* Firmware erase / flash: never sendable, whatever the gate says. */
    case 0xA4:   /* ClearApp (erase application firmware) */
    case 0xF0:   /* firmware slice */
    case 0xF4:   /* firmware finish */
        return 0;

    /* Sensor runtime setup and finger detection, needed to expose and capture.
     * Not firmware and not persistent (re-sent on every init, as the
     * Windows/Linux drivers do). */
    case FP_CMD_DOWNLOAD_CONFIG:   /* 0x90 */
    case FP_CMD_SETMODE_IMAGE:     /* 0x20 */
    case 0x32:                     /* FDT down arm */
    case 0x34:                     /* FDT up arm */
    case 0x36:                     /* FDT manual baseline sample */
        return 1;

    /* The single write command, only when a tool has opted in. */
    case FP_CMD_MCU_WRITE:
        return fp_write_enabled ? 1 : 0;

    /* TLS session setup: establishes an encrypted channel, changes nothing
     * persistent on the reader, so always allowed. */
    case FP_CMD_TLS_INIT:
    case FP_CMD_TLS_CONFIRM:
        return 1;

    /* Read-only set: always allowed. */
    case FP_CMD_NOP:
    case FP_CMD_RESET_SENSOR:
    case FP_CMD_READ_OTP:
    case FP_CMD_EVK_VERSION:
    case FP_CMD_MCU_STATE:
    case FP_CMD_CHIPREG_READ:
    case FP_CMD_SET_DRV_STATE:
    case FP_CMD_MCU_READ:
        return 1;
    default:
        return 0;
    }
}

static void hexdump(const char *tag, const uint8_t *b, size_t n, size_t max)
{
    fprintf(stderr, "[fp] %s %zuB:", tag, n);
    for (size_t i = 0; i < n && i < max; i++)
        fprintf(stderr, " %02X", b[i]);
    if (n > max)
        fprintf(stderr, " ...");
    fprintf(stderr, "\n");
}

static void fp_sleep(fp_io *io, int ms)
{
    if (io->sleep_ms)
        io->sleep_ms(io->ctx, ms);
}

static uint8_t data_cks(uint8_t cmd, const uint8_t *data, uint16_t len)
{
    uint8_t s = (uint8_t)((cmd & 0xFE) + (uint8_t)(len + 1) + (uint8_t)((len + 1) >> 8));
    for (uint16_t i = 0; i < len; i++)
        s = (uint8_t)(s + data[i]);
    return (uint8_t)(0xAA - s);
}

int fp_build_cmd_frame(uint8_t cmd, const uint8_t *data, uint16_t len,
                       uint8_t *out, size_t cap)
{
    size_t total = (size_t)len + 8;
    uint16_t paylen = (uint16_t)(len + 4);
    if (total > cap || total > FP_MAX_FRAME)
        return -1;
    out[0] = 0xA0;
    out[1] = (uint8_t)paylen;
    out[2] = (uint8_t)(paylen >> 8);
    out[3] = (uint8_t)(out[0] + out[1] + out[2]);
    out[4] = cmd;
    out[5] = (uint8_t)(len + 1);
    out[6] = (uint8_t)((len + 1) >> 8);
    if (len)
        memcpy(&out[7], data, len);
    out[7 + len] = data_cks(cmd, data, len);
    return (int)total;
}

static int send_chunks(fp_io *io, const uint8_t *frame, size_t total)
{
    size_t off = 0;
    while (off < total) {
        uint8_t chunk[64];
        size_t n = total - off;
        if (n > 64)
            n = 64;
        memset(chunk, 0, sizeof(chunk));
        memcpy(chunk, frame + off, n);
        int r = io->write(io->ctx, chunk, 64);
        if (r != 64)
            return r < 0 ? r : -2;
        off += n;
    }
    return 0;
}

/* NOP is special: more=1 and a fixed 0x88 trailer (Rockytkg pcap pkt 17):
 * A0 08 00 A8 01 05 00 00 00 00 00 88 */
int fp_send_nop(fp_io *io)
{
    static const uint8_t f[12] = { 0xA0, 0x08, 0x00, 0xA8, 0x01, 0x05,
                                   0x00, 0x00, 0x00, 0x00, 0x00, 0x88 };
    if (fp_verbose)
        hexdump("TX", f, sizeof(f), 32);
    return send_chunks(io, f, sizeof(f));
}

int fp_send_cmd(fp_io *io, uint8_t cmd, const uint8_t *data, uint16_t len)
{
    uint8_t frame[256];
    int total;
    if (!fp_cmd_allowed(cmd)) {
        fprintf(stderr, "[fp] REFUSED command 0x%02X (not allowed in this build)\n", cmd);
        return -10;
    }
    total = fp_build_cmd_frame(cmd, data, len, frame, sizeof(frame));
    if (total < 0)
        return -1;
    if (fp_verbose)
        hexdump("TX", frame, (size_t)total, 32);
    return send_chunks(io, frame, (size_t)total);
}

int fp_send_tls_frame(fp_io *io, const uint8_t *record, uint16_t rlen)
{
    uint8_t *frame;
    size_t total = (size_t)rlen + 4;
    int r;
    if (rlen == 0 || total > FP_MAX_FRAME)
        return -1;
    frame = malloc(total);
    if (!frame)
        return -1;
    frame[0] = 0xB0;
    frame[1] = (uint8_t)rlen;
    frame[2] = (uint8_t)(rlen >> 8);
    frame[3] = (uint8_t)(frame[0] + frame[1] + frame[2]);
    memcpy(frame + 4, record, rlen);
    if (fp_verbose)
        hexdump("TX-TLS", frame, total, 16);
    r = send_chunks(io, frame, total);
    free(frame);
    return r;
}

int fp_read_frame(fp_io *io, uint8_t *frame, uint16_t *len, int tmo_ms)
{
    uint8_t buf[64];
    int budget = tmo_ms > 0 ? tmo_ms : 2000;

    while (budget > 0) {
        /* one read for the whole wait (up to 1 s): every timed-out read is a kernel log line */
        int slice = budget < 1000 ? budget : 1000;
        int r = io->read(io->ctx, buf, sizeof(buf), slice);
        if (r < 0)
            return FP_IO_ERROR;     /* the reader is gone: never wait on it */
        if (r == 0) {               /* timeout: spend budget */
            budget -= slice;
            continue;
        }
        uint8_t hi = (uint8_t)(buf[0] >> 4);
        if (r < 4 || (hi != 0xA && hi != 0xB && hi != 0xC) ||
            buf[3] != (uint8_t)(buf[0] + buf[1] + buf[2])) {
            budget -= 100;          /* noise / not a frame start */
            continue;
        }
        uint16_t paylen = (uint16_t)(buf[1] | (buf[2] << 8));
        if (paylen < 1 || paylen > FP_MAX_FRAME - 4) {
            budget -= 100;
            continue;
        }
        uint16_t total = (uint16_t)(paylen + 4);
        size_t first = (size_t)r < 64 ? (size_t)r : 64;
        if (first > total)
            first = total;
        memcpy(frame, buf, first);
        uint16_t have = (uint16_t)first;
        while (have < total) {
            r = io->read(io->ctx, buf, sizeof(buf), 100);
            if (r < 0)
                return FP_IO_ERROR;
            if (r == 0) {
                budget -= 100;
                if (budget <= 0)
                    return -1;
                continue;
            }
            uint16_t n = (uint16_t)r;
            if (n > total - have)
                n = (uint16_t)(total - have);
            memcpy(frame + have, buf, n);
            have = (uint16_t)(have + n);
        }
        *len = total;
        if (fp_verbose) {
            /* production reads carry key material: show the header only */
            int prod = total > 4 && (frame[4] >> 4) == 0xE;
            hexdump(prod ? "RX(redacted)" : "RX", frame, total, prod ? 16 : 48);
        }
        return 0;
    }
    return -1;
}

int fp_cmd_wait(fp_io *io, uint8_t cmd, const uint8_t *data, uint16_t len,
                uint8_t *rsp, uint16_t *rsp_len, int tmo_ms)
{
    static uint8_t frame[FP_MAX_FRAME];
    uint16_t flen = 0;
    uint8_t want = (uint8_t)(cmd & 0xFE);
    int budget = tmo_ms > 0 ? tmo_ms : 1500;
    int r = fp_send_cmd(io, cmd, data, len);
    if (r < 0)
        return r;

    while (budget > 0) {
        r = fp_read_frame(io, frame, &flen, 200);
        if (r == FP_IO_ERROR)
            return r;
        if (r < 0) {
            budget -= 200;
            continue;
        }
        if (flen < 7)
            continue;
        uint8_t cb = frame[4];
        uint8_t c0 = (uint8_t)(cb >> 4);
        if (cb & 1)
            continue;                       /* "more": not final */
        if (c0 == 0xB || c0 == 0xC)
            continue;                       /* ACK / notice */
        if ((want >> 4) == 0xE) {
            if (c0 != 0xE)                  /* 0xE4 answers as 0xE4/0xE6 */
                continue;
        } else if (cb != want) {
            continue;
        }
        uint16_t dlen = (uint16_t)(frame[5] | (frame[6] << 8));
        if (dlen < 1)
            continue;
        if (dlen > 1)
            dlen--;                         /* drop trailing checksum */
        if (dlen > flen - 7)
            dlen = (uint16_t)(flen - 7);
        if (rsp && rsp_len) {
            uint16_t n = dlen < *rsp_len ? dlen : *rsp_len;
            memcpy(rsp, frame + 7, n);
            *rsp_len = n;
        } else if (rsp_len) {
            *rsp_len = dlen;
        }
        return 0;
    }
    return -3;
}

int fp_mcu_read(fp_io *io, uint32_t type, uint8_t *out, uint16_t *len,
                int *mcu_status)
{
    uint8_t data[8] = { 0 };
    uint8_t rsp[1024];
    int r = -3;
    data[0] = (uint8_t)type;
    data[1] = (uint8_t)(type >> 8);
    data[2] = (uint8_t)(type >> 16);
    data[3] = (uint8_t)(type >> 24);

    for (int attempt = 0; attempt < 2; attempt++) {
        uint16_t rl = sizeof(rsp);
        r = fp_cmd_wait(io, FP_CMD_MCU_READ, data, sizeof(data), rsp, &rl, 1500);
        if (r == -10)
            return r;
        if (r < 0 || rl < 1) {
            fp_sleep(io, 200);
            r = r < 0 ? r : -4;
            continue;
        }
        *mcu_status = rsp[0];
        if (rsp[0] != 0) {
            *len = 0;
            return 0;
        }
        uint16_t n = (uint16_t)(rl - 1);
        if (n > *len)
            n = *len;
        memcpy(out, rsp + 1, n);
        *len = n;
        return 0;
    }
    return r;
}

int fp_mcu_write(fp_io *io, const uint8_t *tlv, uint16_t len)
{
    uint8_t rsp[16];
    int r = -3;
    if (!fp_write_enabled || !fp_cmd_allowed(FP_CMD_MCU_WRITE)) {
        fprintf(stderr, "[fp] REFUSED write 0x%02X (write gate off)\n", FP_CMD_MCU_WRITE);
        return -10;
    }
    for (int attempt = 0; attempt < 2; attempt++) {
        uint16_t rl = sizeof(rsp);
        r = fp_cmd_wait(io, FP_CMD_MCU_WRITE, tlv, len, rsp, &rl, 3000);
        if (r == -10)
            return r;
        if (r == 0) {
            if (rl >= 1 && rsp[0] == 0)
                return 0;
            return -5;              /* MCU rejected the write */
        }
        if (io->sleep_ms)
            io->sleep_ms(io->ctx, 200);
    }
    return r;
}

static uint32_t crc32_tab[256];
static int crc32_ready;

uint32_t fp_crc32_mpeg2(const uint8_t *data, size_t len, uint32_t crc)
{
    if (!crc32_ready) {
        for (int i = 0; i < 256; i++) {
            uint32_t c = (uint32_t)i << 24;
            for (int k = 0; k < 8; k++)
                c = (c & 0x80000000u) ? ((c << 1) ^ 0x04C11DB7u) : (c << 1);
            crc32_tab[i] = c;
        }
        crc32_ready = 1;
    }
    for (size_t i = 0; i < len; i++)
        crc = (crc << 8) ^ crc32_tab[(uint8_t)((data[i]) ^ (crc >> 24))];
    return crc;
}
