/* fp_wb.h - Goodix "white-box" PSK envelope (AES-256-GCM + HMAC-SHA256)
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Constants and layout from Rockytkg/goodix-linux-27c6-5125 src/goodix_psk.c
 * (GPL-2.0-or-later), verified there against the GF_ST411SEC_APP_12508 firmware.
 */
#ifndef FP_WB_H
#define FP_WB_H

#include <stdint.h>

#define FP_WB_LEN_PSK32  102   /* 32-byte PSK -> 102-byte blob */

/* Return codes of fp_wb_decrypt */
#define FP_WB_OK          0
#define FP_WB_EBADLEN    -1   /* blob too short / length field out of range */
#define FP_WB_EHMAC      -4   /* outer HMAC mismatch */
#define FP_WB_EGCM       -5   /* GCM tag mismatch */
#define FP_WB_ECRYPTO    -9   /* crypto library failure */

int fp_wb_decrypt(const uint8_t *wb, uint32_t wb_len,
                  uint8_t *plain, uint32_t *plain_len);

/* Only used by the tests (round trip). The probe never writes a key. */
int fp_wb_encrypt(const uint8_t *plain, uint32_t len,
                  uint8_t *out, uint32_t *out_len);

int fp_sha256(const uint8_t *in, uint32_t len, uint8_t out[32]);

#endif
