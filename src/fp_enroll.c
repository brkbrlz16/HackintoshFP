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

int fp_enroll_add_image(fp_tmpl *t, const uint8_t *gray8, int w, int h)
{
    SigfmImgInfo *info = sigfm_extract(gray8, w, h);
    if (!info)
        return -1;
    int kp = sigfm_keypoints_count(info);
    if (kp < FP_ENROLL_MIN_KEYPOINTS) {
        sigfm_free_info(info);
        return kp;                 /* too few features; caller re-prompts */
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

int fp_verify_image(const fp_tmpl *t, const uint8_t *gray8, int w, int h)
{
    SigfmImgInfo *probe = sigfm_extract(gray8, w, h);
    if (!probe)
        return -1;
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
    sigfm_free_info(probe);
    return best;
}
