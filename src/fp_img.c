/* fp_img.c - image decode and 8-bit conversion
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <stdio.h>
#include <string.h>
#include "fp_img.h"

void fp_unpack12_transpose(const uint8_t *in, unsigned packed_len, uint8_t *out16)
{
    uint32_t k = 0;
    for (unsigned j = 0; j + 6 <= packed_len; j += 6) {
        uint16_t px[4];
        px[0] = (uint16_t)(in[j + 1] + ((in[j] & 0xF) << 8));
        px[1] = (uint16_t)((in[j] >> 4) + 16 * in[j + 3]);
        px[2] = (uint16_t)(in[j + 2] + ((in[j + 5] & 0xF) << 8));
        px[3] = (uint16_t)((in[j + 5] >> 4) + 16 * in[j + 4]);
        for (int t = 0; t < 4; t++, k++) {
            uint32_t dst = k / 64 + 80 * (k % 64);   /* column-major -> row-major */
            out16[2 * dst] = (uint8_t)px[t];
            out16[2 * dst + 1] = (uint8_t)(px[t] >> 8);
        }
    }
}

void fp_img16_to8(const uint8_t *img16, int w, int h, uint8_t *out8)
{
    int n = w * h;
    uint32_t hist[4096];
    memset(hist, 0, sizeof(hist));
    for (int i = 0; i < n; i++) {
        uint16_t v = (uint16_t)(img16[2 * i] | (img16[2 * i + 1] << 8));
        if (v > 4095)
            v = 4095;
        hist[v]++;
    }
    /* 1% and 99% percentile cut points */
    uint32_t lo_target = (uint32_t)(n * 0.01), hi_target = (uint32_t)(n * 0.99);
    int lo = 0, hi = 4095;
    uint32_t acc = 0;
    for (int v = 0; v < 4096; v++) { acc += hist[v]; if (acc >= lo_target) { lo = v; break; } }
    acc = 0;
    for (int v = 0; v < 4096; v++) { acc += hist[v]; if (acc >= hi_target) { hi = v; break; } }
    if (hi <= lo)
        hi = lo + 1;
    int span = hi - lo;
    for (int i = 0; i < n; i++) {
        int v = (int)(img16[2 * i] | (img16[2 * i + 1] << 8));
        int s = (v - lo) * 255 / span;
        out8[i] = (uint8_t)(s < 0 ? 0 : s > 255 ? 255 : s);
    }
}

int fp_write_pgm(const char *path, const uint8_t *gray8, int w, int h)
{
    FILE *f = fopen(path, "wb");
    if (!f)
        return -1;
    fprintf(f, "P5\n%d %d\n255\n", w, h);
    size_t n = (size_t)w * h;
    int ok = fwrite(gray8, 1, n, f) == n;
    fclose(f);
    return ok ? 0 : -1;
}

/* ---- unsharp local-contrast enhancement (Rockytkg imgproc, GPL-2.0+) ---- */
#include <stdlib.h>
#include <math.h>

static void gaussian_blur_u8(const uint8_t *in, uint8_t *out, int w, int h, float sigma)
{
    int r = (int)ceilf(3.0f * sigma);
    if (r < 1) r = 1;
    int klen = 2 * r + 1;
    float *k = malloc((size_t)klen * sizeof(float));
    uint8_t *tmp = malloc((size_t)w * h);
    if (!k || !tmp) { free(k); free(tmp); memcpy(out, in, (size_t)w * h); return; }
    float ksum = 0.0f;
    for (int i = -r; i <= r; i++) { float t = (float)i; k[i + r] = expf(-(t * t) / (2.0f * sigma * sigma)); ksum += k[i + r]; }
    for (int i = 0; i < klen; i++) k[i] /= ksum;
    for (int y = 0; y < h; y++) {
        const uint8_t *row = &in[y * w];
        for (int x = 0; x < w; x++) {
            float acc = 0.0f;
            for (int j = -r; j <= r; j++) { int sx = x + j; if (sx < 0) sx = 0; else if (sx >= w) sx = w - 1; acc += k[j + r] * row[sx]; }
            tmp[y * w + x] = (uint8_t)(acc + 0.5f);
        }
    }
    for (int x = 0; x < w; x++)
        for (int y = 0; y < h; y++) {
            float acc = 0.0f;
            for (int j = -r; j <= r; j++) { int sy = y + j; if (sy < 0) sy = 0; else if (sy >= h) sy = h - 1; acc += k[j + r] * tmp[sy * w + x]; }
            out[y * w + x] = (uint8_t)(acc + 0.5f);
        }
    free(k); free(tmp);
}

void fp_img_enhance(const uint8_t *in8, uint8_t *out8, int w, int h, float boost, float sigma)
{
    uint8_t *blur = malloc((size_t)w * h);
    if (!blur) { if (out8 != in8) memcpy(out8, in8, (size_t)w * h); return; }
    gaussian_blur_u8(in8, blur, w, h, sigma);
    for (int i = 0; i < w * h; i++) {
        int d = (int)in8[i] - (int)blur[i];
        int v = (int)in8[i] + (int)lroundf(boost * (float)d);
        out8[i] = (uint8_t)(v < 0 ? 0 : v > 255 ? 255 : v);
    }
    free(blur);
}
