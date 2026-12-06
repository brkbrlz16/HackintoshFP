/* fp_tmpl.c - on-disk fingerprint template store
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>
#include "fp_tmpl.h"

#define MAGIC 0x50465448u    /* "HTFP" LE */

void fp_tmpl_init(fp_tmpl *t) { memset(t, 0, sizeof(*t)); }

void fp_tmpl_free(fp_tmpl *t)
{
    for (int i = 0; i < t->count; i++)
        free(t->blob[i]);
    memset(t, 0, sizeof(*t));
}

int fp_tmpl_add(fp_tmpl *t, const uint8_t *blob, int len)
{
    if (t->count >= FP_TMPL_MAX_BLOBS || len <= 0)
        return -1;
    uint8_t *c = malloc((size_t)len);
    if (!c)
        return -1;
    memcpy(c, blob, (size_t)len);
    t->blob[t->count] = c;
    t->blob_len[t->count] = len;
    t->count++;
    return 0;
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
        n += 4 + (size_t)t->blob_len[i];
    uint8_t *b = malloc(n);
    if (!b)
        return -1;
    put32(b, MAGIC); put32(b + 4, 1); put32(b + 8, (uint32_t)t->count);
    size_t o = 12;
    for (int i = 0; i < t->count; i++) {
        put32(b + o, (uint32_t)t->blob_len[i]); o += 4;
        memcpy(b + o, t->blob[i], (size_t)t->blob_len[i]); o += t->blob_len[i];
    }
    *out = b; *outlen = n;
    return 0;
}

int fp_tmpl_parse(const uint8_t *buf, size_t len, fp_tmpl *t)
{
    fp_tmpl_init(t);
    if (len < 12 || get32(buf) != MAGIC || get32(buf + 4) != 1)
        return -1;
    uint32_t count = get32(buf + 8);
    size_t o = 12;
    for (uint32_t i = 0; i < count; i++) {
        if (o + 4 > len) { fp_tmpl_free(t); return -1; }
        uint32_t bl = get32(buf + o); o += 4;
        if (bl == 0 || o + bl > len) { fp_tmpl_free(t); return -1; }
        if (fp_tmpl_add(t, buf + o, (int)bl) != 0) { fp_tmpl_free(t); return -1; }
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

int fp_tmpl_save(const char *name, const fp_tmpl *t)
{
    if (!safe_name(name))
        return -1;
    uint8_t *buf; size_t len;
    if (fp_tmpl_serialize(t, &buf, &len) != 0)
        return -1;
    char path[600];
    name_path(name, path, sizeof(path));
    FILE *f = fopen(path, "wb");
    int ok = f && fwrite(buf, 1, len, f) == len;
    if (f) fclose(f);
    free(buf);
    if (ok) chmod(path, 0600);
    return ok ? 0 : -1;
}

int fp_tmpl_load(const char *name, fp_tmpl *t)
{
    if (!safe_name(name))
        return -1;
    char path[600];
    name_path(name, path, sizeof(path));
    FILE *f = fopen(path, "rb");
    if (!f)
        return -1;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n <= 0 || n > 4 * 1024 * 1024) { fclose(f); return -1; }
    uint8_t *buf = malloc((size_t)n);
    int ok = buf && fread(buf, 1, (size_t)n, f) == (size_t)n;
    fclose(f);
    int r = ok ? fp_tmpl_parse(buf, (size_t)n, t) : -1;
    free(buf);
    return r;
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
