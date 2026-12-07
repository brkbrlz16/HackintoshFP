/* fp_tmpl.c - on-disk fingerprint template store
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>
#include <fcntl.h>
#include "fp_tmpl.h"

#define MAGIC 0x50465448u    /* "HTFP" LE */

void fp_tmpl_init(fp_tmpl *t) { memset(t, 0, sizeof(*t)); }

void fp_tmpl_free(fp_tmpl *t)
{
    for (int i = 0; i < t->count; i++)
        free(t->blob[i]);
    memset(t, 0, sizeof(*t));
}

int fp_tmpl_count_learned(const fp_tmpl *t)
{
    int n = 0;
    for (int i = 0; i < t->count; i++)
        n += t->learned[i] ? 1 : 0;
    return n;
}

static int add_kind(fp_tmpl *t, const uint8_t *blob, int len, int learned)
{
    if (len <= 0 || t->count >= FP_TMPL_MAX_BLOBS)
        return -1;
    int enrolled = t->count - fp_tmpl_count_learned(t);
    if (!learned && enrolled >= FP_TMPL_MAX_ENROLLED)
        return -1;
    if (learned && t->count - enrolled >= FP_TMPL_MAX_LEARNED)
        return -1;
    uint8_t *c = malloc((size_t)len);
    if (!c)
        return -1;
    memcpy(c, blob, (size_t)len);
    t->blob[t->count] = c;
    t->blob_len[t->count] = len;
    t->learned[t->count] = learned ? 1 : 0;
    t->count++;
    return 0;
}

int fp_tmpl_add(fp_tmpl *t, const uint8_t *blob, int len)
{
    return add_kind(t, blob, len, 0);
}

int fp_tmpl_add_learned(fp_tmpl *t, const uint8_t *blob, int len)
{
    if (len <= 0)
        return -1;
    if (fp_tmpl_count_learned(t) >= FP_TMPL_MAX_LEARNED) {
        int oldest = -1;                 /* learned blobs are kept in age order */
        for (int i = 0; i < t->count; i++)
            if (t->learned[i]) { oldest = i; break; }
        if (oldest < 0)
            return -1;
        free(t->blob[oldest]);
        for (int i = oldest; i + 1 < t->count; i++) {
            t->blob[i] = t->blob[i + 1];
            t->blob_len[i] = t->blob_len[i + 1];
            t->learned[i] = t->learned[i + 1];
        }
        t->count--;
        t->blob[t->count] = NULL; t->blob_len[t->count] = 0; t->learned[t->count] = 0;
    }
    return add_kind(t, blob, len, 1);
}

static void put32(uint8_t *o, uint32_t v)
{
    o[0]=(uint8_t)v; o[1]=(uint8_t)(v>>8); o[2]=(uint8_t)(v>>16); o[3]=(uint8_t)(v>>24);
}
static uint32_t get32(const uint8_t *o)
{
    return (uint32_t)o[0] | ((uint32_t)o[1]<<8) | ((uint32_t)o[2]<<16) | ((uint32_t)o[3]<<24);
}

int fp_tmpl_serialize(const fp_tmpl *t, uint8_t **out, size_t *outlen)
{
    size_t n = 12;
    for (int i = 0; i < t->count; i++)
        n += 8 + (size_t)t->blob_len[i];
    uint8_t *b = malloc(n);
    if (!b)
        return -1;
    put32(b, MAGIC); put32(b + 4, 2); put32(b + 8, (uint32_t)t->count);
    size_t o = 12;
    for (int i = 0; i < t->count; i++) {
        put32(b + o, t->learned[i] ? 1u : 0u); o += 4;
        put32(b + o, (uint32_t)t->blob_len[i]); o += 4;
        memcpy(b + o, t->blob[i], (size_t)t->blob_len[i]); o += t->blob_len[i];
    }
    *out = b; *outlen = n;
    return 0;
}

int fp_tmpl_parse(const uint8_t *buf, size_t len, fp_tmpl *t)
{
    fp_tmpl_init(t);
    if (len < 12 || get32(buf) != MAGIC)
        return -1;
    uint32_t ver = get32(buf + 4);
    if (ver != 1 && ver != 2)
        return -1;
    uint32_t count = get32(buf + 8);
    if (count > FP_TMPL_MAX_BLOBS)
        return -1;
    size_t o = 12;
    for (uint32_t i = 0; i < count; i++) {
        uint32_t flags = 0;
        if (ver == 2) {
            if (len - o < 4) { fp_tmpl_free(t); return -1; }
            flags = get32(buf + o); o += 4;
        }
        if (len - o < 4) { fp_tmpl_free(t); return -1; }
        uint32_t bl = get32(buf + o); o += 4;
        if (bl == 0 || bl > len - o) { fp_tmpl_free(t); return -1; }
        if (add_kind(t, buf + o, (int)bl, (int)(flags & 1)) != 0) { fp_tmpl_free(t); return -1; }
        o += bl;
    }
    return 0;
}

const char *fp_tmpl_dir(void)
{
    static char dir[512];
    if (geteuid() == 0) {
        mkdir("/usr/local/hack-touchid", 0755);
        snprintf(dir, sizeof(dir), "/usr/local/hack-touchid/prints");
    } else {
        const char *home = getenv("HOME") ? getenv("HOME") : "/tmp";
        char parent[480];
        snprintf(parent, sizeof(parent), "%s/.config", home);
        mkdir(parent, 0700);
        snprintf(dir, sizeof(dir), "%s/.config/hack-touchid-prints", home);
    }
    mkdir(dir, 0700);
    return dir;
}

static int safe_name(const char *n)
{
    if (!n || !*n || strlen(n) > 48)
        return 0;
    for (const char *p = n; *p; p++)
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
              (*p >= '0' && *p <= '9') || *p == '-' || *p == '_'))
            return 0;
    return 1;
}

static void name_path(const char *name, char *out, size_t cap)
{
    snprintf(out, cap, "%s/%s.tmpl", fp_tmpl_dir(), name);
}

int fp_tmpl_write_path(const char *path, const fp_tmpl *t)
{
    uint8_t *buf; size_t len;
    if (fp_tmpl_serialize(t, &buf, &len) != 0)
        return -1;
    char tmp[700];
    snprintf(tmp, sizeof(tmp), "%s.new", path);
    /* Write a new file (root-only from the start), then swap it in, so a
     * crash mid-write never leaves a damaged template behind. */
    unlink(tmp);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0600);
    int ok = fd >= 0;
    size_t off = 0;
    while (ok && off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w <= 0) ok = 0; else off += (size_t)w;
    }
    if (fd >= 0) { if (ok && fsync(fd) != 0) ok = 0; close(fd); }
    free(buf);
    if (ok && rename(tmp, path) != 0) ok = 0;
    if (!ok) unlink(tmp);
    return ok ? 0 : -1;
}

int fp_tmpl_read_path(const char *path, fp_tmpl *t)
{
    fp_tmpl_init(t);
    FILE *f = fopen(path, "rb");
    if (!f)
        return -1;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n <= 0 || n > 16 * 1024 * 1024) { fclose(f); return -1; }
    uint8_t *buf = malloc((size_t)n);
    int ok = buf && fread(buf, 1, (size_t)n, f) == (size_t)n;
    fclose(f);
    int r = ok ? fp_tmpl_parse(buf, (size_t)n, t) : -1;
    free(buf);
    return r;
}

int fp_tmpl_save(const char *name, const fp_tmpl *t)
{
    if (!safe_name(name))
        return -1;
    char path[600];
    name_path(name, path, sizeof(path));
    return fp_tmpl_write_path(path, t);
}

int fp_tmpl_load(const char *name, fp_tmpl *t)
{
    fp_tmpl_init(t);
    if (!safe_name(name))
        return -1;
    char path[600];
    name_path(name, path, sizeof(path));
    return fp_tmpl_read_path(path, t);
}

int fp_tmpl_delete(const char *name)
{
    if (!safe_name(name))
        return -1;
    char path[600];
    name_path(name, path, sizeof(path));
    return unlink(path) == 0 ? 0 : -1;
}

int fp_tmpl_list(char names[][64], int max)
{
    DIR *d = opendir(fp_tmpl_dir());
    if (!d)
        return 0;
    struct dirent *e;
    int n = 0;
    while (n < max && (e = readdir(d))) {
        size_t l = strlen(e->d_name);
        if (l > 5 && strcmp(e->d_name + l - 5, ".tmpl") == 0) {
            size_t base = l - 5;
            if (base > 63) base = 63;
            memcpy(names[n], e->d_name, base);
            names[n][base] = 0;
            n++;
        }
    }
    closedir(d);
    return n;
}
