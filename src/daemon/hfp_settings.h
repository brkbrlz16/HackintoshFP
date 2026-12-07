/* hfp_settings.h - small key=value settings files (system-wide and per user)
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * One "key=value" per line; keys are [a-z0-9-]; values are one line of UTF-8.
 * Written atomically, mode 0600. Used by hfpd for the switches the pane shows:
 *   system (HFP_HOME/settings):        lock-message, lock-message-saved, ...
 *   per user (users/<uid>/settings):   unlock, autofill
 */
#ifndef HFP_SETTINGS_H
#define HFP_SETTINGS_H

#include <stddef.h>

int hfp_settings_get(const char *path, const char *key, char *out, size_t cap);  /* 0 = found */
int hfp_settings_set(const char *path, const char *key, const char *value);      /* NULL removes */
int hfp_settings_bool(const char *path, const char *key, int def);
int hfp_settings_key_ok(const char *key);

#endif
