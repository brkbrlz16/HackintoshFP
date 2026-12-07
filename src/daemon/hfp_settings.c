/* hfp_settings.c - small key=value settings files
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include "hfp_settings.h"

#define MAX_LINES 64
#define LINE_MAX_ 1024

int hfp_settings_key_ok(const char *key)
{
    if (!key || !*key || strlen(key) > 48)
        return 0;
    for (const char *p = key; *p; p++)
        if (!((*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9') || *p == '-'))
            return 0;
    return 1;
}

static int read_all(const char *path, char lines[][LINE_MAX_], int max)
{
    FILE *f = fopen(path, "r");
    if (!f)
        return 0;
    int n = 0;
    while (n < max && fgets(lines[n], LINE_MAX_, f)) {
        lines[n][strcspn(lines[n], "\n")] = 0;
        if (strchr(lines[n], '='))
            n++;
    }
    fclose(f);
    return n;
}

int hfp_settings_get(const char *path, const char *key, char *out, size_t cap)
{
    static char lines[MAX_LINES][LINE_MAX_];
    if (!hfp_settings_key_ok(key))
        return -1;
    int n = read_all(path, lines, MAX_LINES);
    size_t kl = strlen(key);
    for (int i = 0; i < n; i++)
        if (!strncmp(lines[i], key, kl) && lines[i][kl] == '=') {
            if (out && cap) snprintf(out, cap, "%s", lines[i] + kl + 1);
            return 0;
        }
    return -1;
}

int hfp_settings_bool(const char *path, const char *key, int def)
{
    char v[16];
    if (hfp_settings_get(path, key, v, sizeof(v)) != 0)
        return def;
    return !strcmp(v, "1") || !strcmp(v, "on") || !strcmp(v, "true");
}

int hfp_settings_set(const char *path, const char *key, const char *value)
{
    static char lines[MAX_LINES][LINE_MAX_];
    if (!hfp_settings_key_ok(key) || (value && (strchr(value, '\n') || strlen(value) > LINE_MAX_ - 64)))
        return -1;
    int n = read_all(path, lines, MAX_LINES);
    size_t kl = strlen(key);
    char tmp[600];
    snprintf(tmp, sizeof(tmp), "%s.new", path);
    unlink(tmp);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0)
        return -1;
    FILE *f = fdopen(fd, "w");
    if (!f) { close(fd); unlink(tmp); return -1; }
    int written = 0;
    for (int i = 0; i < n; i++) {
        if (!strncmp(lines[i], key, kl) && lines[i][kl] == '=') {
            if (value && !written) { fprintf(f, "%s=%s\n", key, value); written = 1; }
            continue;
        }
        fprintf(f, "%s\n", lines[i]);
    }
    if (value && !written)
        fprintf(f, "%s=%s\n", key, value);
    int ok = fflush(f) == 0 && fsync(fileno(f)) == 0;
    ok = fclose(f) == 0 && ok;
    if (ok && rename(tmp, path) != 0) ok = 0;
    if (!ok) unlink(tmp);
    return ok ? 0 : -1;
}
