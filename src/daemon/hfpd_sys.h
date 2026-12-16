/* hfpd_sys.h - the macOS facts the daemon needs: console session, password
 * check, boot time, sleep/wake
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Console state and the PAM checkpw call follow RidgeKey's console.c and
 * secret.c (MIT, (c) labrouss).
 */
#ifndef HFPD_SYS_H
#define HFPD_SYS_H

#include <stdint.h>
#include <sys/types.h>
#include <dispatch/dispatch.h>

#define HFP_NO_CONSOLE_USER ((uid_t)-1)

typedef struct {
    uid_t uid;        /* HFP_NO_CONSOLE_USER at the login window */
    int   locked;     /* that user's screen is locked */
} hfp_console;

/* From the IORegistry's IOConsoleUsers (maintained by loginwindow; user
 * processes can't fake it). */
hfp_console hfp_console_get(void);

/* The account macOS logs in automatically at startup, or HFP_NO_CONSOLE_USER. */
uid_t   hfp_autologin_uid(void);

/* 1 if password is user's current login password (PAM "checkpw"). */
int     hfp_check_password(const char *user, const char *password);

/* The lock-screen / login-window message (Lock Screen > "Show message when locked"):
 * get: 0 and the text when one is set; set: NULL removes it. */
int     hfp_lw_text_get(char *out, size_t cap);
int     hfp_lw_text_set(const char *text);

/* The reader's USB power state from the IORegistry (IOPowerManagement CurrentPowerState:
 * 2 on, 1 low power, 0 off/suspended), or -1 when it can't be read. */
int     hfp_usb_power_state(void);

/* The reader's IORegistry ID (diagnostics: it changes when the device is re-enumerated, e.g.
 * on every wake), or 0. */
uint64_t hfp_usb_device_id(void);

/* What's attached to the reader, for the log: each interface (#number) and the drivers and
 * user clients on it, e.g. "IOUSBHostInterface#0 > AppleUSBHostInterfaceUserClient; ...". */
int     hfp_usb_clients(char *out, size_t cap);

/* Suspend / resume the reader's USB device by hand. Since 0.14.3 only used once at startup, to
 * wake a reader an older hfpd left suspended (macOS's idle suspend does the rest: hfp_usbidle).
 * 0 ok; < 0 an IOKit error. */
int     hfp_usb_suspend(int suspend);

/* Seconds since the epoch at which this boot started (kern.boottime). */
int64_t hfp_boot_time(void);

/* Sleep/wake notifications, delivered on queue. */
typedef void (*hfp_power_fn)(int waking);   /* 0 = going to sleep, 1 = woke up */
int     hfp_power_watch(dispatch_queue_t queue, hfp_power_fn fn);

#endif
