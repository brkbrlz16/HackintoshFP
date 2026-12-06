/* fp_enroll.h - turn captured images into templates and match against them
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * These bridge the capture pipeline and the SIGFM matcher (src/sigfm). They
 * take an already-prepared 8-bit image (post enhance) and do the SIGFM work.
 * The SIGFM calls go through sigfm.h, so tests link a stand-in matcher.
 */
#ifndef FP_ENROLL_H
#define FP_ENROLL_H

#include <stdint.h>
#include "fp_tmpl.h"

/* Minimum SIFT keypoints for a capture to be worth enrolling. */
#define FP_ENROLL_MIN_KEYPOINTS 8

/* Default geometric-match score to accept a verify. Tunable per hardware via
 * GOODIX_SIGFM_SCORE_THRESHOLD. */
#define FP_SIGFM_DEFAULT_THRESHOLD 8

/* Extract SIGFM features from an 8-bit w*h image and append them to t.
 * Returns the keypoint count (>=0), or <0 on error. If the keypoint count is
 * below FP_ENROLL_MIN_KEYPOINTS the blob is NOT added and the count is
 * returned (caller asks the user to re-press). */
int fp_enroll_add_image(fp_tmpl *t, const uint8_t *gray8, int w, int h);

/* Best SIGFM match score of a probe image against every blob in t.
 * Returns the score (>=0), or <0 on error. */
int fp_verify_image(const fp_tmpl *t, const uint8_t *gray8, int w, int h);

/* The accept threshold (env override applied). */
int fp_sigfm_threshold(void);

#endif
