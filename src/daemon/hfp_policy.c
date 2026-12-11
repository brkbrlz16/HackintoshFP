/* hfp_policy.c - when the password is required instead of a finger
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include "hfp_policy.h"
#include "hfp-protocol.h"

void hfp_policy_init(hfp_policy *p, int64_t boot_time)
{
    memset(p, 0, sizeof(*p));
    p->boot_time = boot_time;
}

static hfp_pol_user *find(hfp_policy *p, uid_t uid, int create)
{
    for (int i = 0; i < p->n; i++)
        if (p->u[i].uid == uid)
            return &p->u[i];
    if (!create)
        return NULL;
    if (p->n >= HFP_POLICY_USERS) {
        /* full: drop the entry least recently confirmed */
        int old = 0;
        for (int i = 1; i < p->n; i++)
            if (p->u[i].last_password < p->u[old].last_password) old = i;
        p->u[old] = p->u[--p->n];
    }
    hfp_pol_user *e = &p->u[p->n++];
    memset(e, 0, sizeof(*e));
    e->uid = uid;
    return e;
}

int hfp_policy_check(const hfp_policy *p, uid_t uid, int64_t now)
{
    const hfp_pol_user *e = find((hfp_policy *)p, uid, 0);
    if (!e || e->last_password <= 0)
        return HFP_POL_RESTART;
    if (e->logged_out)
        return HFP_POL_LOGOUT;
    if (e->failures >= HFP_POLICY_MAX_FAILS)
        return HFP_POL_ATTEMPTS;
    if (now - e->last_password > HFP_POLICY_PW_SECS || now < e->last_password - 300)
        return HFP_POL_48H;            /* also if the clock jumped far backwards */
    return HFP_POL_OK;
}

const char *hfp_policy_reason(int code)
{
    switch (code) {
    case HFP_POL_RESTART:  return HFP_REASON_RESTART;
    case HFP_POL_48H:      return HFP_REASON_48H;
    case HFP_POL_ATTEMPTS: return HFP_REASON_ATTEMPTS;
    case HFP_POL_LOGOUT:   return HFP_REASON_LOGOUT;
    default:               return NULL;
    }
}

void hfp_policy_password_ok(hfp_policy *p, uid_t uid, int64_t now)
{
    hfp_pol_user *e = find(p, uid, 1);
    e->last_password = now > 0 ? now : 1;
    e->failures = 0;
    e->logged_out = 0;
}

void hfp_policy_logout(hfp_policy *p, uid_t uid)
{
    hfp_pol_user *e = find(p, uid, 0);
    if (e && e->last_password > 0)
        e->logged_out = 1;
}

void hfp_policy_matched(hfp_policy *p, uid_t uid)
{
    hfp_pol_user *e = find(p, uid, 0);
    if (e)
        e->failures = 0;
}

int hfp_policy_failed(hfp_policy *p, uid_t uid, int64_t now)
{
    hfp_pol_user *e = find(p, uid, 1);
    if (e->failures < 1000)
        e->failures++;
    return hfp_policy_check(p, uid, now);
}

#define POL_MAGIC 0x504C4648u   /* "HFLP" */
/* the saved records keep 0.14.0's size (logged_out took the padding) */
_Static_assert(sizeof(hfp_pol_user) == 24, "policy record size changed: bump POL_MAGIC");

int hfp_policy_save(const char *path, const hfp_policy *p)
{
    char tmp[600];
    snprintf(tmp, sizeof(tmp), "%s.new", path);
    unlink(tmp);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0)
        return -1;
    uint32_t hdr[2] = { POL_MAGIC, (uint32_t)p->n };
    int ok = write(fd, hdr, sizeof(hdr)) == (ssize_t)sizeof(hdr) &&
             write(fd, &p->boot_time, sizeof(p->boot_time)) == (ssize_t)sizeof(p->boot_time) &&
             write(fd, p->u, sizeof(p->u[0]) * (size_t)p->n) == (ssize_t)(sizeof(p->u[0]) * (size_t)p->n);
    ok = (fsync(fd) == 0) && ok;
    close(fd);
    if (ok && rename(tmp, path) != 0) ok = 0;
    if (!ok) unlink(tmp);
    return ok ? 0 : -1;
}

int hfp_policy_load(const char *path, hfp_policy *p, int64_t boot_time)
{
    hfp_policy_init(p, boot_time);
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return 1;
    uint32_t hdr[2];
    int64_t bt = 0;
    int r = 1;
    if (read(fd, hdr, sizeof(hdr)) == (ssize_t)sizeof(hdr) && hdr[0] == POL_MAGIC &&
        hdr[1] <= HFP_POLICY_USERS &&
        read(fd, &bt, sizeof(bt)) == (ssize_t)sizeof(bt) && bt == boot_time) {
        size_t want = sizeof(p->u[0]) * hdr[1];
        if (read(fd, p->u, want) == (ssize_t)want) {
            p->n = (int)hdr[1];
            r = 0;
        } else {
            hfp_policy_init(p, boot_time);
        }
    }
    close(fd);
    return r;
}
