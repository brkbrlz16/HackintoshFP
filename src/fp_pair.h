/* fp_pair.h - write a new pairing key to the Goodix 27c6:5125 (option 2)
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef FP_PAIR_H
#define FP_PAIR_H

#include <stdint.h>
#include "fp_proto.h"

#define FP_PAIR_TLV_MAX 256

/* Build the production-write TLV for a 32-byte PSK, matching the layout the
 * reader firmware expects (Rockytkg gx_psk_write_to_mcu):
 *   [0xBB010002][len=72][64x0x5A seal placeholder][8B entropy]
 *   [0xBB010003][wb_len][white-box blob]
 * padded to a 4-byte boundary. Returns the TLV length, or <0.
 * The reader ignores the seal record; only the white-box key matters. */
int fp_pair_build_tlv(const uint8_t psk[32], uint8_t *out, uint16_t cap);

/* Compute the MCU's expected key hash for a PSK: SHA-256 of its white-box
 * envelope (fp_key_hash lives in fp_probe.c). Declared there. */

#endif
