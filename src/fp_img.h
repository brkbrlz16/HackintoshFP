/* fp_img.h - image decode and 8-bit conversion for the ChicagoHS sensor
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Decode logic from Rockytkg/goodix-linux-27c6-5125 (GPL-2.0-or-later).
 */
#ifndef FP_IMG_H_GUARD
#define FP_IMG_H_GUARD

#include <stdint.h>
#include <stddef.h>

#define FP_IMG_W 80
#define FP_IMG_H 64
#define FP_IMG_PX (FP_IMG_W * FP_IMG_H)          /* 5120 */
#define FP_IMG16_BYTES (FP_IMG_PX * 2)           /* 10240 */
#define FP_PACKED_BYTES (FP_IMG_PX / 4 * 6)      /* 7680 */

/* Unpack wire-format 12-bit packed pixels (column-major) into a row-major
 * 80x64 16-bit frame (value in the low 12 bits). in = FP_PACKED_BYTES,
 * out = FP_IMG16_BYTES. */
void fp_unpack12_transpose(const uint8_t *in, unsigned packed_len, uint8_t *out16);

/* 16-bit frame -> 8-bit grayscale via 1%/99% percentile stretch. */
void fp_img16_to8(const uint8_t *img16, int w, int h, uint8_t *out8);

/* Unsharp local-contrast enhancement in place-safe form (out may equal in):
 * out = clamp(in + boost*(in - gaussian(in, sigma))). Improves SIFT keypoint
 * yield on the small, low-contrast 80x64 frames. Ported from Rockytkg imgproc. */
void fp_img_enhance(const uint8_t *in8, uint8_t *out8, int w, int h,
                    float boost, float sigma);

/* The full matcher pipeline (Rockytkg GX_IMGPROC_SIGFM_PARAMS):
 *   1. baseline: v = 2048 + raw - base (when base16 != NULL), clamp 0..4095
 *   2. flatfield: v = v - boxmean(v, r=12) + mean, clamp 0..4095
 *   3. 1%/99% percentile stretch to 0..255
 *   4. unsharp enhance (boost 0.8, sigma 1.5)
 * base16 is the no-finger frame (may be NULL). use_flat 0 skips step 2. */
void fp_img16_to8_sigfm(const uint8_t *img16, const uint8_t *base16,
                        int w, int h, int use_flat, uint8_t *out8);

/* Write a binary PGM (P5). 0 ok, <0 on error. */
int fp_write_pgm(const char *path, const uint8_t *gray8, int w, int h);

#endif
