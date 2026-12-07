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
#include "fp_img.h"

/* Sensor state for finger-detection capture: geometry, OTP-derived thresholds,
 * the learned FDT tables and the no-finger image baseline. */
typedef struct fp_sensor_state {
    uint8_t  sensor_type;             /* 12 = ChicagoHS */
    int      w, h;
    uint8_t  fdt_delta;               /* from OTP (default 21) */
    uint16_t fdt_tcode;               /* from OTP (default 128) */
    uint8_t  down_base[12], up_base[12];
    int      base_valid;              /* FDT threshold table learned */
    uint8_t  img_base[FP_IMG16_BYTES];
    int      img_base_valid;          /* no-finger image captured */
} fp_sensor_state;

/* Patch the 224-byte ChicagoHS config table with the reader's factory OTP
 * (exposure DAC, tcode/delta) and download it (0x90). Needed before the sensor
 * will expose a usable image. otp is the 64-byte OTP from fp_probe/ReadOtp.
 * If st is non-NULL it is initialised (geometry + fdt_delta/fdt_tcode).
 * Returns 0 ok. */
int fp_sensor_config(fp_io *io, const uint8_t *otp, uint16_t otp_len,
                     uint16_t chipid, fp_sensor_state *st);

/* Finger-detection capture: sample the no-finger baseline, capture the
 * no-finger image baseline, arm finger-down, then wait for a real finger and
 * return its image. Classifies frames so a stray/weak touch is rejected.
 * The caller prompts the user (no finger for baseline, then finger). Writes a
 * row-major 80x64 16-bit frame into img16 and *size. 0 ok, <0 otherwise. */
int fp_capture_image_fdt(fp_tls *tls, fp_io *io, fp_sensor_state *st,
                         uint8_t *img16, uint16_t *size, int tmo_ms);

/* After fp_capture_image_fdt succeeds it arms finger-up detection; this waits
 * for the reader's finger-up event (IrqStatus 0x200). 0 = lifted, -2 = timed
 * out (finger still down or event missed), <0 other errors. */
int fp_fdt_wait_finger_up(fp_tls *tls, fp_io *io, fp_sensor_state *st, int tmo_ms);

/* Steps of the FDT flow, exposed so the tool can prompt between them.
 * fp_fdt_sample_base: 0 ok, -2 a finger was on the sensor (ask the user to
 * lift and retry), -1 no usable answer. */
int fp_fdt_sample_base(fp_tls *tls, fp_io *io, fp_sensor_state *st);
int fp_fdt_capture_base_image(fp_tls *tls, fp_io *io, fp_sensor_state *st);

/* Host-side finger classification of a frame against the image baseline.
 * 1 finger, 2 void, 3 bad, 0 temperature-drift, -1 cannot judge. Exposed for
 * tests. */
int fp_fdt_check_finger(const fp_sensor_state *st, const uint8_t *img16);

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
