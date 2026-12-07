/* fp_tmpl.h - on-disk fingerprint template store
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * A finger's template is several SIGFM feature blobs (one per enrollment
 * capture). Stored as one file per finger under the store directory, each
 * readable by root only. No raw images are stored.
 *
 * File format (little-endian):
 *   magic "HTFP"  u32
 *   version       u32 (2; version 1 files still load)
 *   count         u32
 *   repeated count times:
 *     v1: len u32, bytes[len]
 *     v2: flags u32 (bit 0 = learned), len u32, bytes[len]
 *
 * Blobs come in two kinds. Enrolled blobs are the presses taken during
 * enrollment and are never dropped. Learned blobs are verify captures that
 * matched strongly and covered a new part of the finger (Touch ID does the
 * same); at most FP_TMPL_MAX_LEARNED are kept, the oldest replaced first.
 */
#ifndef FP_TMPL_H
#define FP_TMPL_H

#include <stddef.h>
#include <stdint.h>

#define FP_TMPL_MAX_ENROLLED 32
#define FP_TMPL_MAX_LEARNED  16
#define FP_TMPL_MAX_BLOBS    (FP_TMPL_MAX_ENROLLED + FP_TMPL_MAX_LEARNED)

typedef struct {
    int      count;
    uint8_t *blob[FP_TMPL_MAX_BLOBS];
    int      blob_len[FP_TMPL_MAX_BLOBS];
    uint8_t  learned[FP_TMPL_MAX_BLOBS];
} fp_tmpl;

void fp_tmpl_init(fp_tmpl *t);
void fp_tmpl_free(fp_tmpl *t);
/* Append a copy of one enrolled blob. 0 ok, <0 if full or OOM. */
int  fp_tmpl_add(fp_tmpl *t, const uint8_t *blob, int len);
/* Append a copy of one learned blob, dropping the oldest learned blob first
 * if FP_TMPL_MAX_LEARNED are already kept. 0 ok, <0 on error. */
int  fp_tmpl_add_learned(fp_tmpl *t, const uint8_t *blob, int len);
int  fp_tmpl_count_learned(const fp_tmpl *t);

/* Serialize/parse the container (no file I/O). Caller frees *out (malloc). */
int  fp_tmpl_serialize(const fp_tmpl *t, uint8_t **out, size_t *outlen);
int  fp_tmpl_parse(const uint8_t *buf, size_t len, fp_tmpl *t);

/* Read/write one template file at an explicit path (atomic write, mode 0600). */
int  fp_tmpl_write_path(const char *path, const fp_tmpl *t);
int  fp_tmpl_read_path(const char *path, fp_tmpl *t);

/* File store, keyed by finger name. Path: <dir>/<name>.tmpl, mode 0600. */
const char *fp_tmpl_dir(void);
int  fp_tmpl_save(const char *name, const fp_tmpl *t);
int  fp_tmpl_load(const char *name, fp_tmpl *t);
int  fp_tmpl_delete(const char *name);
/* List names into buf lines; returns count. */
int  fp_tmpl_list(char names[][64], int max);

#endif
