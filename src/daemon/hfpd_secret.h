/* hfpd_secret.h - the user's login password, for the lock screen and admin dialogs
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Ported from RidgeKey's secret.c (MIT, (c) 2026 Konstantinos (labrouss)), without GLib.
 *
 * One generic-password item per user in /Library/Keychains/System.keychain
 * (service HFP_SECRET_SERVICE, account = short user name): encrypted at rest,
 * readable only by root. Checked against the real account before it is stored
 * and again before every use, so a changed password is never typed.
 */
#ifndef HFPD_SECRET_H
#define HFPD_SECRET_H

int   hfp_secret_store(const char *user, const char *password);   /* 0 ok */
int   hfp_secret_clear(const char *user);                         /* 0 ok (also if none) */
int   hfp_secret_exists(const char *user);                        /* 1 / 0 */
/* malloc'd copy, or NULL (*missing = 1 when there is none). Free with hfp_secret_free. */
char *hfp_secret_load(const char *user, int *missing);
void  hfp_secret_free(char *password);

#endif
