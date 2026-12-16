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
    int      base_proven;             /* a real finger was detected against it */
    int      base_dirty;              /* changed since loaded/saved: save it */
    /* The table as last measured on the empty reader (or loaded from the file). Only this one
     * is saved: what's re-learned after a lift is used in the session but never written, so a
     * finger edge still on the reader at a lift can't creep into the calibration over days. */
    uint8_t  meas_base[12];
    int      meas_valid;
    int      wake_window;             /* touch-wake window: skip the one-zone stale check */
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

/* fp_capture_image_fdt returns -2 when no finger came within tmo_ms and
 * FP_CAPTURE_REJECTED when the reader kept triggering on frames that were not
 * a finger (a stale baseline). */
#define FP_CAPTURE_REJECTED (-5)

/* Progress notes from the self-healing capture below, for the caller to show. */
enum {
    FP_NOTE_NO_FINGER = 1,   /* nothing felt for a while: recalibrating */
    FP_NOTE_REJECTS,         /* reader kept firing on non-finger frames: recalibrating */
    FP_NOTE_FINGER_ON,       /* a finger is on the reader during calibration */
    FP_NOTE_READY,           /* recalibrated: ask for the press again */
    FP_NOTE_BAD_TABLE        /* the table was taken with a finger on: recalibrating */
};
typedef void (*fp_note_fn)(void *ctx, int note);

/* Take a fresh no-finger baseline (FDT table + image) after a short pause.
 * The result is not trusted (base_proven = 0) until a finger is detected
 * against it. 0 ok, -2 a finger stayed on the reader, -3 I/O, -1 otherwise. */
int fp_fdt_recalibrate(fp_tls *tls, fp_io *io, fp_sensor_state *st,
                       fp_note_fn note, void *ctx);

/* Wait for one press, healing a bad baseline on the way: if no finger is felt
 * within quiet_ms (a finger was resting on the reader when the baseline was
 * taken, so its press can't register) or the reader keeps triggering on
 * non-finger frames, recalibrate and keep waiting, until total_ms. On success
 * the baseline is marked proven (and dirty, if it wasn't before). 0 ok,
 * -2 nothing within total_ms, -3 I/O error, -4 cancelled (io->cancel set).
 * Every capture call returns -4 promptly once io->cancel is set. */
int fp_capture_press(fp_tls *tls, fp_io *io, fp_sensor_state *st,
                     uint8_t *img16, uint16_t *size, int total_ms, int quiet_ms,
                     fp_note_fn note, void *ctx);

/* The same, but with stop_if_still_quiet set it gives up with FP_CAPTURE_STILL_QUIET when the
 * reader stays silent for another quiet_ms right after measuring the empty reader again - so
 * the caller can reset the reader completely (hfpd does that once per operation). */
#define FP_CAPTURE_STILL_QUIET (-6)

/* fp_sensor_config, with send = 0: only sets up *st from the factory data, sending nothing - the
 * sensor keeps its reset state and settings (0.14.9 experiment, after a touch-wake: a reset with
 * a finger resting on the sensor seems to make that finger invisible until it moves). */
int fp_sensor_config_ex(fp_io *io, const uint8_t *otp, uint16_t otp_len,
                        uint16_t chipid, fp_sensor_state *st, int send);
/* The table in use was measured with a finger on the reader (the reader reads far above it, or
 * touch-wake pictures keep coming back brighter than the "empty" one): measure again. */
#define FP_CAPTURE_BAD_TABLE   (-7)
/* The reader sends no pictures (a request went unanswered twice). Also returned by
 * fp_fdt_recalibrate when its empty-reader picture doesn't come. */
#define FP_CAPTURE_NO_PICTURE  (-8)

/* The reader's empty levels known to be right (a proven calibration's table), or NULL: an
 * empty-reader sample far below them is taken as a finger on the reader (-2). */
void fp_fdt_set_reference(const uint8_t table[12]);

/* Per mille of pixels differing from the empty-reader picture by more than 24 (-1: no base).
 * Touch-wake pictures judged "empty" but differing by at least FP_POLL_TRY_PERMILLE are
 * matched anyway (a finger resting lightly). */
int fp_fdt_difference(const fp_sensor_state *st, const uint8_t *img);
#define FP_POLL_TRY_PERMILLE 30
int fp_capture_press_ex(fp_tls *tls, fp_io *io, fp_sensor_state *st,
                        uint8_t *img16, uint16_t *size, int total_ms, int quiet_ms,
                        fp_note_fn note, void *ctx, int stop_if_still_quiet);

/* Diagnostics (hfpd: "sudo hfpctl debug on"): when set, called with what the reader reports -
 * every finger-detection event with its readings, every picture's verdict, each measuring of
 * the empty reader. NULL (the default): nothing is formatted. */
extern void (*fp_trace)(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
/* The six finger-detection readings of a 12-byte table, as text ("a b c d e f"). */
const char *fp_fdt_text(const uint8_t raw[12], int table, char *buf, int cap);

/* After fp_capture_image_fdt succeeds it arms finger-up detection; this waits
 * for the reader's finger-up event (IrqStatus 0x200). 0 = lifted, -2 = timed
 * out (finger still down or event missed), <0 other errors. */
int fp_fdt_wait_finger_up(fp_tls *tls, fp_io *io, fp_sensor_state *st, int tmo_ms);

/* Take pictures (not the reader's finger detection) until one isn't clearly an empty reader,
 * for up to tmo_ms - for the first seconds after a touch woke the Mac. 0 = a picture to try
 * matching (img16), -5 the reader is empty, -2 time's up, -3 I/O, -4 cancelled, -1 no
 * calibration image to compare with. */
int fp_capture_poll_finger(fp_tls *tls, fp_io *io, fp_sensor_state *st,
                           uint8_t *img16, uint16_t *size, int tmo_ms);

/* Frames received from the reader so far (diagnostics: a reader that sends nothing at all). */
extern unsigned fp_capture_frames;

/* Before system sleep: arm = 1 leaves finger detection armed, so a touch makes the reader
 * signal a wake; arm = 0 resets the sensor to idle (it then can't). 0 ok. */
int fp_fdt_prepare_sleep(fp_io *io, fp_sensor_state *st, int arm);

/* Steps of the FDT flow, exposed so the tool can prompt between them.
 * fp_fdt_sample_base: 0 ok, -2 a finger was on the sensor (ask the user to
 * lift and retry), -1 no usable answer. */
int fp_fdt_sample_base(fp_tls *tls, fp_io *io, fp_sensor_state *st);
int fp_fdt_capture_base_image(fp_tls *tls, fp_io *io, fp_sensor_state *st);

/* 1 if a finger-lift event's no-finger reading is close enough to the current
 * table to learn from (a quick tap can report a reading taken with the finger
 * still partly on). Exposed for tests. */
int fp_fdt_lift_reading_ok(const fp_sensor_state *st, const uint8_t raw[12]);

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
