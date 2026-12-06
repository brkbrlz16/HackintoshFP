/* fake_sigfm.c - stand-in SIGFM matcher for host tests (no OpenCV)
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Deterministic and dependency-free so the enrollment/store/verify logic can be
 * tested without OpenCV. NOT the real matcher: it just lets the orchestration
 * be exercised. The real matcher is src/sigfm/sigfm.cpp (built with OpenCV).
 */
#include <stdlib.h>
#include <string.h>
#include "../src/sigfm/sigfm.h"

struct SigfmImgInfo {
    int kp;
    int len;
    unsigned char *pix;
};

SigfmImgInfo *sigfm_extract(const SigfmPix *pix, int width, int height)
{
    int len = width * height;
    struct SigfmImgInfo *i = calloc(1, sizeof(*i));
    if (!i) return NULL;
    i->len = len;
    i->pix = malloc((size_t)len);
    if (!i->pix) { free(i); return NULL; }
    memcpy(i->pix, pix, (size_t)len);
    /* keypoints ~ distinct-ish structure: a flat image yields none */
    int seen[256] = { 0 }, distinct = 0;
    for (int k = 0; k < len; k++)
        if (!seen[pix[k]]) { seen[pix[k]] = 1; distinct++; }
    i->kp = distinct > 4 ? 20 : 0;
    return i;
}

void sigfm_free_info(SigfmImgInfo *info)
{
    if (info) { free(info->pix); free(info); }
}

int sigfm_keypoints_count(SigfmImgInfo *info) { return info ? info->kp : 0; }

unsigned char *sigfm_serialize_binary(SigfmImgInfo *info, int *outlen)
{
    unsigned char *b = malloc((size_t)info->len);
    if (!b) { *outlen = 0; return NULL; }
    memcpy(b, info->pix, (size_t)info->len);
    *outlen = info->len;
    return b;
}

SigfmImgInfo *sigfm_deserialize_binary(const unsigned char *bytes, int len)
{
    struct SigfmImgInfo *i = calloc(1, sizeof(*i));
    if (!i) return NULL;
    i->len = len;
    i->pix = malloc((size_t)len);
    if (!i->pix) { free(i); return NULL; }
    memcpy(i->pix, bytes, (size_t)len);
    i->kp = 20;
    return i;
}

int sigfm_match_score(SigfmImgInfo *frame, SigfmImgInfo *enrolled)
{
    if (!frame || !enrolled || frame->len != enrolled->len || frame->len == 0)
        return 0;
    int match = 0;
    for (int k = 0; k < frame->len; k++) {
        int d = (int)frame->pix[k] - (int)enrolled->pix[k];
        if (d < 0) d = -d;
        if (d <= 2) match++;
    }
    return match * 20 / frame->len;   /* 0..20, 20 = identical */
}

SigfmImgInfo *sigfm_copy_info(SigfmImgInfo *info)
{
    return info ? sigfm_deserialize_binary(info->pix, info->len) : NULL;
}
