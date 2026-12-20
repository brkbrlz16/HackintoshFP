/* hfp_store.c - each user's enrolled fingers, on disk
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <errno.h>
#include <sys/stat.h>
#include "hfp_store.h"

static char g_root[512];

int hfp_store_init(const char *root)
{
    if (!root || strlen(root) >= sizeof(g_root) - 64)
        return -1;
    snprintf(g_root, sizeof(g_root), "%s", root);
    if (mkdir(g_root, 0700) != 0 && errno != EEXIST)
        return -1;
    chmod(g_root, 0700);
    return 0;
}

int hfp_label_ok(const char *label)
{
    if (!label)
        return 0;
    size_t n = strlen(label);
    if (n == 0 || n > HFP_LABEL_MAX)
        return 0;
    for (const unsigned char *p = (const unsigned char *)label; *p; p++)
        if (*p < 0x20 || *p == 0x7F)
            return 0;
    return 1;
}

static void user_dir(uid_t uid, char *out, size_t cap)
{
    snprintf(out, cap, "%s/%u", g_root, (unsigned)uid);
}

static void tmpl_path(uid_t uid, int id, char *out, size_t cap)
{
    snprintf(out, cap, "%s/%u/%d.tmpl", g_root, (unsigned)uid, id);
}

static int ensure_user_dir(uid_t uid)
{
    char d[600];
    user_dir(uid, d, sizeof(d));
    if (mkdir(d, 0700) != 0 && errno != EEXIST)
        return -1;
    chmod(d, 0700);
    return 0;
}

/* labels file: read all entries */
static int read_labels(uid_t uid, hfp_finger *out, int max)
{
    char p[640], line[256];
    snprintf(p, sizeof(p), "%s/%u/labels", g_root, (unsigned)uid);
    FILE *f = fopen(p, "r");
    if (!f)
        return errno == ENOENT ? 0 : -1;
    int n = 0;
    while (n < max && fgets(line, sizeof(line), f)) {
        char *tab = strchr(line, '\t');
        if (!tab)
            continue;
        *tab = 0;
        char *lab = tab + 1;
        lab[strcspn(lab, "\n")] = 0;
        int id = atoi(line);
        if (id <= 0 || !hfp_label_ok(lab))
            continue;
        out[n].id = id;
        snprintf(out[n].label, sizeof(out[n].label), "%s", lab);
        out[n].learned = 0;
        n++;
    }
    fclose(f);
    return n;
}

static int write_labels(uid_t uid, const hfp_finger *in, int n)
{
    char p[640], tmp[660];
    snprintf(p, sizeof(p), "%s/%u/labels", g_root, (unsigned)uid);
    snprintf(tmp, sizeof(tmp), "%s.new", p);
    unlink(tmp);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0)
        return -1;
    FILE *f = fdopen(fd, "w");
    if (!f) { close(fd); unlink(tmp); return -1; }
    for (int i = 0; i < n; i++)
        fprintf(f, "%d\t%s\n", in[i].id, in[i].label);
    int ok = fflush(f) == 0 && fsync(fileno(f)) == 0;
    ok = (fclose(f) == 0) && ok;
    if (ok && rename(tmp, p) != 0) ok = 0;
    if (!ok) unlink(tmp);
    return ok ? 0 : -1;
}

static int cmp_id(const void *a, const void *b)
{
    return ((const hfp_finger *)a)->id - ((const hfp_finger *)b)->id;
}

int hfp_store_list(uid_t uid, hfp_finger *out, int max)
{
    static hfp_finger all[HFP_FINGERS_MAX];
    int n = read_labels(uid, all, HFP_FINGERS_MAX);
    if (n < 0)
        return n;
    int k = 0;
    for (int i = 0; i < n && k < max; i++) {
        fp_tmpl t;
        char p[640];
        tmpl_path(uid, all[i].id, p, sizeof(p));
        if (fp_tmpl_read_path(p, &t) != 0)
            continue;                  /* label without a template: not a finger */
        out[k] = all[i];
        out[k].learned = fp_tmpl_count_learned(&t);
        fp_tmpl_free(&t);
        k++;
    }
    qsort(out, (size_t)k, sizeof(*out), cmp_id);
    return k;
}

int hfp_store_count(uid_t uid)
{
    static hfp_finger all[HFP_FINGERS_MAX];
    int n = read_labels(uid, all, HFP_FINGERS_MAX);
    if (n < 0)
        return n;
    int k = 0;
    for (int i = 0; i < n; i++) {
        char p[640];
        struct stat sb;
        tmpl_path(uid, all[i].id, p, sizeof(p));
        if (stat(p, &sb) == 0 && S_ISREG(sb.st_mode) && sb.st_size > 0)
            k++;                       /* label without a template: not a finger */
    }
    return k;
}

int hfp_store_load(uid_t uid, int id, fp_tmpl *t)
{
    char p[640];
    fp_tmpl_init(t);
    if (id <= 0)
        return -1;
    tmpl_path(uid, id, p, sizeof(p));
    return fp_tmpl_read_path(p, t);
}

int hfp_store_save(uid_t uid, int id, const fp_tmpl *t)
{
    char p[640];
    if (id <= 0 || ensure_user_dir(uid) != 0)
        return -1;
    tmpl_path(uid, id, p, sizeof(p));
    if (access(p, F_OK) != 0)
        return -1;                     /* only for fingers that exist */
    return fp_tmpl_write_path(p, t);
}

int hfp_store_add(uid_t uid, const char *label, const fp_tmpl *t, int *id_out)
{
    static hfp_finger all[HFP_FINGERS_MAX + 1];
    if (!hfp_label_ok(label) || ensure_user_dir(uid) != 0)
        return -1;
    int n = read_labels(uid, all, HFP_FINGERS_MAX);
    if (n < 0 || n >= HFP_FINGERS_MAX)
        return -1;
    int id = 1;
    for (int i = 0; i < n; i++)
        if (all[i].id >= id) id = all[i].id + 1;
    /* never reuse an id whose template file is still around */
    char p[640];
    for (tmpl_path(uid, id, p, sizeof(p)); access(p, F_OK) == 0; tmpl_path(uid, ++id, p, sizeof(p)))
        ;
    if (fp_tmpl_write_path(p, t) != 0)
        return -1;
    all[n].id = id;
    snprintf(all[n].label, sizeof(all[n].label), "%s", label);
    all[n].learned = 0;
    if (write_labels(uid, all, n + 1) != 0) {
        unlink(p);
        return -1;
    }
    if (id_out)
        *id_out = id;
    return 0;
}

int hfp_store_remove(uid_t uid, int id)
{
    static hfp_finger all[HFP_FINGERS_MAX];
    int n = read_labels(uid, all, HFP_FINGERS_MAX);
    if (n < 0)
        return -1;
    int k = 0, found = 0;
    for (int i = 0; i < n; i++) {
        if (all[i].id == id) { found = 1; continue; }
        all[k++] = all[i];
    }
    char p[640];
    tmpl_path(uid, id, p, sizeof(p));
    int had_file = access(p, F_OK) == 0;
    if (!found && !had_file)
        return -2;                     /* no such finger */
    if (found && write_labels(uid, all, k) != 0)
        return -1;
    if (had_file && unlink(p) != 0)
        return -1;
    return 0;
}

int hfp_store_rename(uid_t uid, int id, const char *label)
{
    static hfp_finger all[HFP_FINGERS_MAX];
    if (!hfp_label_ok(label))
        return -1;
    int n = read_labels(uid, all, HFP_FINGERS_MAX);
    if (n < 0)
        return -1;
    for (int i = 0; i < n; i++)
        if (all[i].id == id) {
            snprintf(all[i].label, sizeof(all[i].label), "%s", label);
            return write_labels(uid, all, n);
        }
    return -2;
}

int hfp_store_users(uid_t *out, int max)
{
    DIR *d = opendir(g_root);
    if (!d)
        return 0;
    struct dirent *e;
    int n = 0;
    while (n < max && (e = readdir(d))) {
        char *end = NULL;
        unsigned long u = strtoul(e->d_name, &end, 10);
        if (!e->d_name[0] || (end && *end) || e->d_name[0] == '.')
            continue;
        if (hfp_store_count((uid_t)u) > 0)
            out[n++] = (uid_t)u;
    }
    closedir(d);
    return n;
}
