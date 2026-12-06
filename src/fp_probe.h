/* fp_probe.h - read-only identification of a Goodix 27c6:5125 reader
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef FP_PROBE_H
#define FP_PROBE_H

#include <stdio.h>
#include <stdint.h>
#include "fp_proto.h"

enum fp_seal_kind {
    FP_SEAL_UNKNOWN = 0,
    FP_SEAL_NONE,         /* MCU says: no data (never paired) */
    FP_SEAL_DPAPI,        /* Windows DPAPI blob -> paired by the Windows driver */
    FP_SEAL_PLACEHOLDER,  /* 0x5A filler -> paired by a Linux tool (Rockytkg-style) */
    FP_SEAL_OTHER,        /* present but not recognised */
    FP_SEAL_READ_FAILED
};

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

    int      wb_status;            /* -100 = read failed, 1 = no data, 0 = present */
    uint32_t wb_len;
    int      wb_decrypt;           /* FP_WB_* result, or 1 if not attempted */
    uint8_t  psk_fpr[8];           /* first 8 bytes of SHA-256(PSK), never the PSK */

    int      hash_status;          /* -100 read failed, 1 no data, 0 present */
    int      hash_match;           /* MCU hash == SHA-256(WB blob) */
} fp_probe_result;

/* Optional hook: USB port reset + CDC re-activation (may be NULL). */
typedef int (*fp_reset_fn)(void *ctx);

/* Runs every read-only step and prints a report to out.
 * Returns 0 if the reader answered at all, <0 otherwise. */
int fp_probe_run(fp_io *io, fp_reset_fn usb_reset, FILE *out, fp_probe_result *res);

#endif
