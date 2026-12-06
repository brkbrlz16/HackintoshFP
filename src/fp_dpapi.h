/* fp_dpapi.h - parse the public header of a Windows DPAPI blob
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Only the unencrypted header is read (layout documented publicly, e.g. in
 * mimikatz/dpapick write-ups). Nothing here can decrypt the blob: that needs
 * the Windows master key, which never leaves the Windows install.
 */
#ifndef FP_DPAPI_H
#define FP_DPAPI_H

#include <stdint.h>
#include <stddef.h>

#define FP_DPAPI_LOCAL_MACHINE  0x00000004u   /* CRYPTPROTECT_LOCAL_MACHINE */
#define FP_DPAPI_UI_FORBIDDEN   0x00000001u   /* CRYPTPROTECT_UI_FORBIDDEN */
#define FP_DPAPI_SYSTEM         0x20000000u   /* CRYPTPROTECT_SYSTEM */

typedef struct fp_dpapi_info {
    size_t   offset;            /* where the blob starts in the record */
    size_t   blob_len;          /* total DPAPI blob length */
    size_t   trailing;          /* record bytes after the blob */
    uint32_t mk_version;
    uint8_t  mk_guid[16];       /* master key GUID (raw, Windows byte order) */
    uint32_t flags;
    char     description[128];  /* UTF-16LE description, ASCII-folded */
    uint32_t alg_crypt, alg_crypt_len;
    uint32_t alg_hash, alg_hash_len;
    uint32_t salt_len, data_len, sign_len;
} fp_dpapi_info;

/* 0 ok, <0 not a (complete) DPAPI blob. Looks for the blob at offsets 0..15. */
int  fp_dpapi_parse(const uint8_t *rec, size_t len, fp_dpapi_info *out);
void fp_dpapi_guid_str(const uint8_t g[16], char out[37]);
const char *fp_dpapi_alg_name(uint32_t alg);

#endif
