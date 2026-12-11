/* fp_base.h - remember the reader's no-finger baseline between runs
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * The reader only notices a finger relative to a no-finger reading (the FDT
 * table) and the matcher subtracts a no-finger image. Taking those fresh at
 * every start means asking "keep your finger off", and a finger resting on
 * the reader at that moment poisons them. The Windows driver and Rockytkg's
 * driver keep them on disk instead; so do we.
 *
 * A baseline is saved only once it has proven clean: the reader reported a
 * real finger against it, or it was re-learned from a finger-lift event.
 * It is tied to this reader by chip ID and a fingerprint of its factory OTP.
 *
 * File: <dir>/baseline.bin, mode 0600 (root: /usr/local/hack-touchid).
 *   magic "HTFB" u32, version u32 (1), chipid u16, pad u16, otp_fpr u64,
 *   down_base[12], img_base[FP_IMG16_BYTES]
 */
#ifndef FP_BASE_H
#define FP_BASE_H

#include <stddef.h>
#include <stdint.h>
#include "fp_capture.h"

#define FP_BASE_FILE_BYTES (4 + 4 + 2 + 2 + 8 + 12 + FP_IMG16_BYTES)

/* (De)serialize without file I/O. serialize returns bytes written or <0.
 * parse fills st->down_base/img_base and sets base_valid/img_base_valid and
 * base_proven; returns 0 ok, -1 malformed, -2 made for a different reader. */
int fp_base_serialize(const fp_sensor_state *st, uint16_t chipid,
                      const uint8_t *otp, uint16_t otp_len,
                      uint8_t *out, size_t cap);
int fp_base_parse(const uint8_t *buf, size_t len, uint16_t chipid,
                  const uint8_t *otp, uint16_t otp_len, fp_sensor_state *st);

const char *fp_base_path(void);
int fp_base_save(const fp_sensor_state *st, uint16_t chipid,
                 const uint8_t *otp, uint16_t otp_len);
int fp_base_load(fp_sensor_state *st, uint16_t chipid,
                 const uint8_t *otp, uint16_t otp_len);
/* Only the finger-detection table of the saved file (no check that it's this reader's): the
 * reader's empty levels, to tell an "empty" measurement taken with a finger on. 0 ok. */
int fp_base_peek_table(uint8_t table[12]);
/* The saved calibration without checking which reader it's for: when the reader's identity
 * can't be read at all (this laptop has one reader). 0 ok. */
int fp_base_load_any(fp_sensor_state *st);
int fp_base_forget(void);

#endif
