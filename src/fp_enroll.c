/* fp_enroll.c - enrollment and verification over the SIGFM matcher
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <stdlib.h>
#include "fp_enroll.h"
#include "sigfm/sigfm.h"

int fp_sigfm_threshold(void)
{
    const char *e = getenv("GOODIX_SIGFM_SCORE_THRESHOLD");
    if (e) {
        int v = atoi(e);
        if (v > 0)
            return v;
    }
    return FP_SIGFM_DEFAULT_THRESHOLD;
}

int fp_enroll_dup_threshold(void)
{
    const char *e = getenv("GOODIX_ENROLL_DUP_SCORE");
    if (e) {
        int v = atoi(e);
        if (v > 0)
            return v;
    }
    return FP_ENROLL_DEFAULT_DUP;
}

int fp_learn_min_score(void)
{
    const char *off = getenv("GOODIX_LEARN");
    if (off && atoi(off) == 0)
        return 0;
    const char *e = getenv("GOODIX_LEARN_MIN_SCORE");
    if (e) {
        int v = atoi(e);
        if (v > 0)
            return v < fp_sigfm_threshold() ? fp_sigfm_threshold() : v;
    }
    return FP_LEARN_DEFAULT_MIN;
}

static int best_against(const fp_tmpl *t, SigfmImgInfo *probe)
{
    int best = 0;
    for (int i = 0; i < t->count; i++) {
        SigfmImgInfo *en = sigfm_deserialize_binary(t->blob[i], t->blob_len[i]);
        if (!en)
            continue;
        int s = sigfm_match_score(probe, en);
        sigfm_free_info(en);
        if (s > best)
            best = s;
    }
    return best;
}

int fp_enroll_add_image_ex(fp_tmpl *t, const uint8_t *gray8, int w, int h,
                           int dup_score, int *best_out)
{
    SigfmImgInfo *info = sigfm_extract(gray8, w, h);
    if (best_out)
        *best_out = 0;
    if (!info)
        return -1;
    int kp = sigfm_keypoints_count(info);
    if (kp < FP_ENROLL_MIN_KEYPOINTS) {
        sigfm_free_info(info);
        return kp;                 /* too few features; caller re-prompts */
    }
    if (dup_score > 0 && t->count > 0) {
        int best = best_against(t, info);
        if (best_out)
            *best_out = best;
        if (best >= dup_score) {
            sigfm_free_info(info);
            return FP_ENROLL_DUPLICATE;
        }
    }
    int len = 0;
    unsigned char *blob = sigfm_serialize_binary(info, &len);
    sigfm_free_info(info);
    if (!blob || len <= 0) {
        free(blob);
        return -1;
    }
    int r = fp_tmpl_add(t, blob, len);
    free(blob);
    return r == 0 ? kp : -1;
}

int fp_enroll_add_image(fp_tmpl *t, const uint8_t *gray8, int w, int h)
{
    return fp_enroll_add_image_ex(t, gray8, w, h, 0, NULL);
}

int fp_verify_image(const fp_tmpl *t, const uint8_t *gray8, int w, int h)
{
    SigfmImgInfo *probe = sigfm_extract(gray8, w, h);
    if (!probe)
        return -1;
    int best = best_against(t, probe);
    sigfm_free_info(probe);
    return best;
}

int fp_verify_learn(fp_tmpl *t, const uint8_t *gray8, int w, int h,
                    int learn_min, int dup_score, int *learned)
{
    if (learned)
        *learned = 0;
    SigfmImgInfo *probe = sigfm_extract(gray8, w, h);
    if (!probe)
        return -1;
    int best = best_against(t, probe);
    if (learn_min > 0 && best >= learn_min && (dup_score <= 0 || best < dup_score) &&
        sigfm_keypoints_count(probe) >= FP_ENROLL_MIN_KEYPOINTS) {
        int len = 0;
        unsigned char *blob = sigfm_serialize_binary(probe, &len);
        if (blob && len > 0 && fp_tmpl_add_learned(t, blob, len) == 0 && learned)
            *learned = 1;
        free(blob);
    }
    sigfm_free_info(probe);
    return best;
}
