/* fp_base.c - remember the reader's no-finger baseline between runs
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include "fp_base.h"

#define MAGIC 0x42465448u    /* "HTFB" LE */

static uint64_t otp_fpr(const uint8_t *otp, uint16_t len)
{
    uint64_t h = 1469598103934665603ULL;          /* FNV-1a */
    for (uint16_t i = 0; i < len; i++) { h ^= otp[i]; h *= 1099511628211ULL; }
    return h ^ len;
}

static void put32(uint8_t *o, uint32_t v)
{
    o[0]=(uint8_t)v; o[1]=(uint8_t)(v>>8); o[2]=(uint8_t)(v>>16); o[3]=(uint8_t)(v>>24);
}
static uint32_t get32(const uint8_t *o)
{
    return (uint32_t)o[0] | ((uint32_t)o[1]<<8) | ((uint32_t)o[2]<<16) | ((uint32_t)o[3]<<24);
}

int fp_base_serialize(const fp_sensor_state *st, uint16_t chipid,
                      const uint8_t *otp, uint16_t otp_len,
                      uint8_t *out, size_t cap)
{
    if (!st->base_valid || !st->img_base_valid || cap < FP_BASE_FILE_BYTES)
        return -1;
    uint64_t f = otp_fpr(otp, otp_len);
    put32(out, MAGIC); put32(out + 4, 1);
    out[8] = (uint8_t)chipid; out[9] = (uint8_t)(chipid >> 8); out[10] = out[11] = 0;
    put32(out + 12, (uint32_t)f); put32(out + 16, (uint32_t)(f >> 32));
    memcpy(out + 20, st->meas_valid ? st->meas_base : st->down_base, 12);
    memcpy(out + 32, st->img_base, FP_IMG16_BYTES);
    return FP_BASE_FILE_BYTES;
}

int fp_base_parse(const uint8_t *buf, size_t len, uint16_t chipid,
                  const uint8_t *otp, uint16_t otp_len, fp_sensor_state *st)
{
    if (len != FP_BASE_FILE_BYTES || get32(buf) != MAGIC || get32(buf + 4) != 1)
        return -1;
    uint64_t f = otp_fpr(otp, otp_len);
    uint16_t c = (uint16_t)(buf[8] | (buf[9] << 8));
    if (c != chipid || get32(buf + 12) != (uint32_t)f || get32(buf + 16) != (uint32_t)(f >> 32))
        return -2;
    memcpy(st->down_base, buf + 20, 12);
    memcpy(st->meas_base, buf + 20, 12);
    st->meas_valid = 1;
    memcpy(st->img_base, buf + 32, FP_IMG16_BYTES);
    st->base_valid = 1;
    st->img_base_valid = 1;
    st->base_proven = 1;
    st->base_dirty = 0;
    return 0;
}

const char *fp_base_path(void)
{
    static char p[512];
    const char *ov = getenv("FP_BASE_PATH");      /* tests */
    if (ov && *ov) {
        snprintf(p, sizeof(p), "%s", ov);
        return p;
    }
    if (geteuid() == 0) {
        mkdir("/usr/local/hackintoshfp", 0755);
        snprintf(p, sizeof(p), "/usr/local/hackintoshfp/baseline.bin");
    } else {
        const char *home = getenv("HOME") ? getenv("HOME") : "/tmp";
        char parent[480];
        snprintf(parent, sizeof(parent), "%s/.config", home);
        mkdir(parent, 0700);
        snprintf(p, sizeof(p), "%s/.config/hackintoshfp-baseline.bin", home);
    }
    return p;
}

int fp_base_save(const fp_sensor_state *st, uint16_t chipid,
                 const uint8_t *otp, uint16_t otp_len)
{
    static uint8_t buf[FP_BASE_FILE_BYTES];
    int n = fp_base_serialize(st, chipid, otp, otp_len, buf, sizeof(buf));
    if (n < 0)
        return -1;
    char tmp[600];
    const char *path = fp_base_path();
    snprintf(tmp, sizeof(tmp), "%s.new", path);
    unlink(tmp);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0)
        return -1;
    int ok = write(fd, buf, (size_t)n) == n && fsync(fd) == 0;
    close(fd);
    if (ok && rename(tmp, path) != 0) ok = 0;
    if (!ok) unlink(tmp);
    return ok ? 0 : -1;
}

int fp_base_load(fp_sensor_state *st, uint16_t chipid,
                 const uint8_t *otp, uint16_t otp_len)
{
    static uint8_t buf[FP_BASE_FILE_BYTES + 1];
    int fd = open(fp_base_path(), O_RDONLY);
    if (fd < 0)
        return -1;
    ssize_t n = read(fd, buf, sizeof(buf));
    close(fd);
    if (n < 0)
        return -1;
    return fp_base_parse(buf, (size_t)n, chipid, otp, otp_len, st);
}

int fp_base_load_any(fp_sensor_state *st)
{
    static uint8_t buf[FP_BASE_FILE_BYTES + 1];
    int fd = open(fp_base_path(), O_RDONLY);
    if (fd < 0)
        return -1;
    ssize_t n = read(fd, buf, sizeof(buf));
    close(fd);
    if (n != FP_BASE_FILE_BYTES || get32(buf) != MAGIC || get32(buf + 4) != 1)
        return -1;
    memcpy(st->down_base, buf + 20, 12);
    memcpy(st->meas_base, buf + 20, 12);
    st->meas_valid = 1;
    memcpy(st->img_base, buf + 32, FP_IMG16_BYTES);
    st->base_valid = 1;
    st->img_base_valid = 1;
    st->base_proven = 1;
    st->base_dirty = 0;
    return 0;
}

int fp_base_peek_table(uint8_t table[12])
{
    uint8_t buf[32];
    int fd = open(fp_base_path(), O_RDONLY);
    if (fd < 0)
        return -1;
    ssize_t n = read(fd, buf, sizeof(buf));
    close(fd);
    if (n != (ssize_t)sizeof(buf) || get32(buf) != MAGIC || get32(buf + 4) != 1)
        return -1;
    memcpy(table, buf + 20, 12);
    return 0;
}

int fp_base_forget(void)
{
    return unlink(fp_base_path()) == 0 ? 0 : -1;
}
