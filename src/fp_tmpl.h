/* fp_tmpl.h - on-disk fingerprint template store
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * A finger's template is several SIGFM feature blobs (one per enrollment
 * capture). Stored as one file per finger under the store directory, each
 * readable by root only. No raw images are stored.
 *
 * File format (little-endian):
 *   magic "HTFP"  u32
 *   version       u32 (1)
 *   count         u32
 *   repeated count times: len u32, bytes[len]
 */
#ifndef FP_TMPL_H
#define FP_TMPL_H

#include <stddef.h>
#include <stdint.h>

#define FP_TMPL_MAX_BLOBS 32

typedef struct {
    int      count;
    uint8_t *blob[FP_TMPL_MAX_BLOBS];
    int      blob_len[FP_TMPL_MAX_BLOBS];
} fp_tmpl;

void fp_tmpl_init(fp_tmpl *t);
void fp_tmpl_free(fp_tmpl *t);
/* Append a copy of one blob. 0 ok, <0 if full or OOM. */
int  fp_tmpl_add(fp_tmpl *t, const uint8_t *blob, int len);

/* Serialize/parse the container (no file I/O). Caller frees *out (malloc). */
int  fp_tmpl_serialize(const fp_tmpl *t, uint8_t **out, size_t *outlen);
int  fp_tmpl_parse(const uint8_t *buf, size_t len, fp_tmpl *t);

/* File store, keyed by finger name. Path: <dir>/<name>.tmpl, mode 0600. */
const char *fp_tmpl_dir(void);
int  fp_tmpl_save(const char *name, const fp_tmpl *t);
int  fp_tmpl_load(const char *name, fp_tmpl *t);
int  fp_tmpl_delete(const char *name);
/* List names into buf lines; returns count. */
int  fp_tmpl_list(char names[][64], int max);

#endif
