/* fp_probe.h - read-only identification of a Goodix 27c6:5125 reader
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef FP_PROBE_H
#define FP_PROBE_H

#include <stdio.h>
#include <stdint.h>
#include "fp_proto.h"
#include "fp_dpapi.h"

#define FP_PROBE_VERSION "0.11.0"

enum fp_seal_kind {
    FP_SEAL_UNKNOWN = 0,
    FP_SEAL_NONE,         /* MCU says: no data (never paired) */
    FP_SEAL_DPAPI,        /* Windows DPAPI blob -> paired by the Windows driver */
    FP_SEAL_PLACEHOLDER,  /* 0x5A filler -> paired by a Linux tool (Rockytkg-style) */
    FP_SEAL_OTHER,        /* present but not recognised */
    FP_SEAL_READ_FAILED
};

enum fp_key_check {
    FP_KEYCHK_NOT_RUN = 0,
    FP_KEYCHK_MATCH,
    FP_KEYCHK_MISMATCH,
    FP_KEYCHK_NO_HASH,    /* reader gave no hash to compare against */
    FP_KEYCHK_ERROR
};

typedef struct fp_probe_opts {
    const uint8_t *check_key;      /* 32-byte candidate PSK, or NULL */
} fp_probe_opts;

typedef struct fp_probe_result {
    int  answered;                 /* reader replied to GetEvkVersion */
    char firmware[65];
    int  in_bootloader;            /* "IAP" in the version string */
    int  usb_reset_used;

    int      mcu_state_ok;
    uint8_t  mcu_state[16];

    int      chip_ok;
    uint16_t chipid;
    int      sensor_reset_used;

    int      otp_ok;
    uint16_t otp_len;
    uint8_t  otp[256];

    enum fp_seal_kind seal;
    uint32_t seal_len;
    uint8_t  seal_raw[1024];       /* record payload, for --save-seal */
    int      dpapi_ok;
    fp_dpapi_info dpapi;

    int      wb_status;            /* -100 = read failed, 1 = no data, 0 = present */
    uint32_t wb_len;
    int      wb_decrypt;           /* FP_WB_* result, or 1 if not attempted */
    uint8_t  psk_fpr[8];           /* first 8 bytes of SHA-256(PSK), never the PSK */

    int      hash_status;          /* -100 read failed, 1 no data, 0 present */
    uint8_t  mcu_hash[32];         /* SHA-256 of the encrypted key, from the MCU */
    int      hash_match;           /* MCU hash == SHA-256(WB record) */

    enum fp_key_check key_check;
} fp_probe_result;

/* Optional hook: USB port reset + CDC re-activation (may be NULL). */
typedef int (*fp_reset_fn)(void *ctx);

/* Runs every read-only step and prints a report to out.
 * opts may be NULL. Returns 0 if the reader answered at all, <0 otherwise. */
int fp_probe_run(fp_io *io, fp_reset_fn usb_reset, const fp_probe_opts *opts,
                 FILE *out, fp_probe_result *res);

/* SHA-256 of the white-box envelope of psk, as the MCU would report it. */
int fp_key_hash(const uint8_t psk[32], uint8_t out[32]);

#endif
