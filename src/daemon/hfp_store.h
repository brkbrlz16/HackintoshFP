/* hfp_store.h - each user's enrolled fingers, on disk
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 *   <root>/<uid>/            0700 root
 *   <root>/<uid>/<id>.tmpl   0600 one finger's template (fp_tmpl format)
 *   <root>/<uid>/labels      0600 "id<TAB>label" per line - the names the user gave
 *
 * Ids are small positive integers, never reused while the finger exists. There
 * is no limit on the number of fingers (unlike Touch ID's 3 per user / 5 total).
 */
#ifndef HFP_STORE_H
#define HFP_STORE_H

#include <sys/types.h>
#include "fp_tmpl.h"

#define HFP_LABEL_MAX   64      /* bytes of UTF-8 */
#define HFP_FINGERS_MAX 64      /* per user, a sanity bound only */

typedef struct {
    int  id;
    char label[HFP_LABEL_MAX + 1];
    int  learned;               /* learned areas in its template */
} hfp_finger;

/* Store root; created 0700. Returns 0 ok. */
int hfp_store_init(const char *root);

/* 1 if label is acceptable: 1..64 bytes, no control characters. */
int hfp_label_ok(const char *label);

/* Fingers of uid, sorted by id. Returns count (0 if none), <0 on error. */
int hfp_store_list(uid_t uid, hfp_finger *out, int max);
/* How many fingers a user has, without reading the templates (a template file that exists and
 * isn't empty counts): for the checks that only need "any fingers?" or a count. */
int hfp_store_count(uid_t uid);
int hfp_store_load(uid_t uid, int id, fp_tmpl *t);
int hfp_store_save(uid_t uid, int id, const fp_tmpl *t);        /* existing finger */
int hfp_store_add(uid_t uid, const char *label, const fp_tmpl *t, int *id_out);
int hfp_store_remove(uid_t uid, int id);
int hfp_store_rename(uid_t uid, int id, const char *label);
/* Users that have at least one finger. Returns count. */
int hfp_store_users(uid_t *out, int max);

#endif
