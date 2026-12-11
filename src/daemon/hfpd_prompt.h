/* hfpd_prompt.h - a small on-screen notice while an admin dialog waits for a finger
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Ported from RidgeKey's prompt.c (MIT, (c) 2026 Konstantinos (labrouss)).
 * CFUserNotification, which a root daemon can show on the console user's screen.
 * One button: pressing it calls on_button (from its own thread), so the waiting
 * operation ends and macOS shows the normal password dialog.
 */
#ifndef HFPD_PROMPT_H
#define HFPD_PROMPT_H

typedef struct hfp_prompt hfp_prompt;

/* NULL if it couldn't be shown (the operation still runs). timeout in seconds. */
hfp_prompt *hfp_prompt_show(const char *header, const char *message, const char *button,
                            int timeout, void (*on_button)(void *ctx), void *ctx);
void        hfp_prompt_update(hfp_prompt *p, const char *message);
/* Removes it; pressing the button afterwards does nothing. Frees p. */
void        hfp_prompt_close(hfp_prompt *p);

/* A one-off notice with an OK button, on the console user's screen. Doesn't wait. */
void        hfp_notice(const char *header, const char *message);

#endif
