/* hfp_policy.h - when the password is required instead of a finger
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Touch ID's rules, per user:
 *   - after every startup, until the password has been used once ("restart");
 *   - when the password hasn't been used for 48 hours ("48-hours");
 *   - after 5 unrecognised fingers in a row ("attempts");
 *   - after the user logged out ("logout").
 * Using the password clears all four. A recognised finger resets the count.
 *
 * Pure logic with the clock passed in, so it is testable. The state is saved
 * with the boot time it belongs to; state from an earlier boot is ignored.
 */
#ifndef HFP_POLICY_H
#define HFP_POLICY_H

#include <stdint.h>
#include <sys/types.h>

#define HFP_POLICY_USERS     64
#define HFP_POLICY_MAX_FAILS 5
#define HFP_POLICY_PW_SECS   (48 * 3600)

enum { HFP_POL_OK = 0, HFP_POL_RESTART, HFP_POL_48H, HFP_POL_ATTEMPTS, HFP_POL_LOGOUT };

typedef struct {
    uid_t   uid;
    int64_t last_password;   /* 0 = not since this boot */
    int     failures;
    int     logged_out;      /* fits the old padding: files from 0.14.0 load unchanged */
} hfp_pol_user;

typedef struct {
    int64_t      boot_time;
    int          n;
    hfp_pol_user u[HFP_POLICY_USERS];
} hfp_policy;

void hfp_policy_init(hfp_policy *p, int64_t boot_time);
/* HFP_POL_* */
int  hfp_policy_check(const hfp_policy *p, uid_t uid, int64_t now);
const char *hfp_policy_reason(int code);       /* HFP_REASON_* string, or NULL */
void hfp_policy_password_ok(hfp_policy *p, uid_t uid, int64_t now);
void hfp_policy_matched(hfp_policy *p, uid_t uid);
/* Count one unrecognised finger; returns the new HFP_POL_* state. */
int  hfp_policy_failed(hfp_policy *p, uid_t uid, int64_t now);
/* The user logged out: the password is needed again (as Touch ID does). */
void hfp_policy_logout(hfp_policy *p, uid_t uid);

/* Persistence. load: 0 ok (state of this boot), 1 nothing usable (p is
 * initialised empty for boot_time), <0 error. */
int  hfp_policy_load(const char *path, hfp_policy *p, int64_t boot_time);
int  hfp_policy_save(const char *path, const hfp_policy *p);

#endif
