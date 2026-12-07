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

/* ---- full SIGFM pipeline (Rockytkg goodix_imgproc.c, GPL-2.0+) ---- */
#define PX_MAX 4095

static int boxmean16(const uint16_t *in, uint16_t *out, int w, int h, int r)
{
    uint32_t *tmp = malloc((size_t)w * h * sizeof(uint32_t));
    uint64_t *ps = malloc((size_t)((w > h ? w : h) + 1) * sizeof(uint64_t));
    if (!tmp || !ps) { free(tmp); free(ps); return -1; }
    for (int y = 0; y < h; y++) {
        ps[0] = 0;
        for (int x = 0; x < w; x++) ps[x + 1] = ps[x] + in[y * w + x];
        for (int x = 0; x < w; x++) {
            int x0 = x > r ? x - r : 0, x1 = x + r < w ? x + r : w - 1;
            tmp[y * w + x] = (uint32_t)((ps[x1 + 1] - ps[x0]) / (uint64_t)(x1 - x0 + 1));
        }
    }
    for (int x = 0; x < w; x++) {
        ps[0] = 0;
        for (int y = 0; y < h; y++) ps[y + 1] = ps[y] + tmp[y * w + x];
        for (int y = 0; y < h; y++) {
            int y0 = y > r ? y - r : 0, y1 = y + r < h ? y + r : h - 1;
            out[y * w + x] = (uint16_t)((ps[y1 + 1] - ps[y0]) / (uint64_t)(y1 - y0 + 1));
        }
    }
    free(tmp); free(ps);
    return 0;
}

void fp_img16_to8_sigfm(const uint8_t *img16, const uint8_t *base16,
                        int w, int h, int use_flat, uint8_t *out8)
{
    int n = w * h;
    uint16_t *buf = malloc((size_t)n * sizeof(uint16_t));
    uint32_t hist[PX_MAX + 1];
    if (!buf) { fp_img16_to8(img16, w, h, out8); return; }

    for (int i = 0; i < n; i++) {                       /* 1. baseline */
        int r = img16[2 * i] | (img16[2 * i + 1] << 8);
        int v = r;
        if (base16) v = 2048 + r - (base16[2 * i] | (base16[2 * i + 1] << 8));
        buf[i] = (uint16_t)(v < 0 ? 0 : v > PX_MAX ? PX_MAX : v);
    }
    memset(hist, 0, sizeof(hist));
    uint16_t *lowf = use_flat ? malloc((size_t)n * sizeof(uint16_t)) : NULL;
    if (lowf && boxmean16(buf, lowf, w, h, 12) == 0) {   /* 2. flatfield */
        uint64_t sum = 0;
        for (int i = 0; i < n; i++) sum += buf[i];
        int mean_all = (int)(sum / (uint64_t)n);
        for (int i = 0; i < n; i++) {
            int v = (int)buf[i] - (int)lowf[i] + mean_all;
            buf[i] = (uint16_t)(v < 0 ? 0 : v > PX_MAX ? PX_MAX : v);
        }
    }
    free(lowf);
    for (int i = 0; i < n; i++) hist[buf[i]]++;

    uint32_t n_lo = (uint32_t)((uint64_t)n * 1 / 100);  /* 3. stretch */
    uint32_t n_hi = (uint32_t)((uint64_t)n * (100 - 99) / 100);
    uint32_t lo = 0, hi = PX_MAX, acc = 0;
    for (int v = 0; v <= PX_MAX; v++) { acc += hist[v]; if (acc > n_lo) { lo = (uint32_t)v; break; } }
    acc = 0;
    for (int v = PX_MAX; v >= 0; v--) { acc += hist[v]; if (acc > n_hi) { hi = (uint32_t)v; break; } }
    if (hi <= lo) { lo = 0; hi = PX_MAX; }
    for (int i = 0; i < n; i++) {
        uint32_t v = buf[i];
        out8[i] = v <= lo ? 0 : v >= hi ? 255 : (uint8_t)((v - lo) * 255 / (hi - lo));
    }
    free(buf);
    fp_img_enhance(out8, out8, w, h, 0.8f, 1.5f);       /* 4. enhance */
}
