/* fp_capture.h - bring up the sensor and capture one frame
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Capture/demux logic from Rockytkg/goodix-linux-27c6-5125 (GPL-2.0-or-later).
 */
#ifndef FP_CAPTURE_H
#define FP_CAPTURE_H

#include <stdint.h>
#include "fp_proto.h"
#include "fp_tls.h"

/* Patch the 224-byte ChicagoHS config table with the reader's factory OTP
 * (exposure DAC, tcode/delta) and download it (0x90). Needed before the sensor
 * will expose a usable image. otp is the 64-byte OTP from fp_probe/ReadOtp.
 * Returns 0 ok. */
int fp_sensor_config(fp_io *io, const uint8_t *otp, uint16_t otp_len, uint16_t chipid);

/* Direct-exposure capture: SetMode Image (0x20) then read one image frame.
 * tls may be NULL for the plaintext path (used by tests); on hardware it is the
 * established session and image frames arrive encrypted. On success writes a
 * row-major 80x64 16-bit frame into img16 (>= FP_IMG16_BYTES) and *size.
 * Returns 0 ok, <0 otherwise. */
int fp_capture_image_direct(fp_tls *tls, fp_io *io, uint8_t *img16,
                            uint16_t *size, int tmo_ms);

/* Parse one device payload (payload = cmd || len16 || data) for an image.
 * Exposed for tests. Returns 0 and fills img16/size on an image frame. */
int fp_parse_image_payload(const uint8_t *p, uint16_t plen,
                           uint8_t *img16, uint16_t cap, uint16_t *size);

#endif
