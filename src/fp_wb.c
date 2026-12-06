/* fp_wb.c - Goodix "white-box" PSK envelope
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Blob layout (multi-byte fields LE), from Rockytkg src/goodix_psk.c:
 *   [0..31]          HMAC-SHA256(key = K[16..47], msg = blob[32..37] || ct || tag)
 *   [32..33]         02 FF
 *   [34..37]         plaintext length (u32)
 *   [38..53]         GCM IV = v42[0..15]
 *   [54..53+len]     AES-256-GCM ciphertext (key = K[0..31], AAD = WB_GCM_AAD)
 *   [54+len..69+len] GCM tag
 * K = T1 || T2[0..15], T_i = HMAC-SHA256(WB_KDF_KEY, BE32(i) || salt)
 * v42 = SHA256(02 FF || len32 || plain[0 .. len/4) || 16 x LE32(3))
 */
#include <string.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include "fp_wb.h"

static const uint8_t WB_KDF_KEY[32] = {
    0x5C, 0xBA, 0x6E, 0x25, 0x81, 0x95, 0x18, 0xDE,
    0x2D, 0x53, 0xE9, 0x6D, 0xC0, 0x34, 0x7A, 0xB0,
    0xD4, 0x27, 0xD4, 0x08, 0x4B, 0xDA, 0x4F, 0xAE,
    0x1B, 0xFF, 0x2B, 0x09, 0x11, 0x2A, 0x57, 0xE5
};

static const uint8_t WB_GCM_AAD[16] = {
    0x52, 0x2D, 0xC1, 0xF0, 0x99, 0x56, 0x7D, 0x07,
    0xF4, 0x7F, 0x37, 0xA3, 0x2A, 0x84, 0x42, 0x7D
};

static const uint8_t WB_SALT[29] = {
    'k','g','o','o','d','w','i','x','g', 0x00,
    'k','a','e','l','r','g','n','o','e','r','l','i','t','h','m',
    0x00, 0x00, 0x01, 0x80
};

int fp_sha256(const uint8_t *in, uint32_t len, uint8_t out[32])
{
    unsigned int olen = 0;
    return EVP_Digest(in, len, out, &olen, EVP_sha256(), NULL) == 1 && olen == 32 ? 0 : -1;
}

static int kdf(uint8_t out[48])
{
    uint8_t msg[4 + sizeof(WB_SALT)];
    uint8_t mac[32];
    unsigned int mlen = 0;
    for (int i = 1; i <= 2; i++) {
        msg[0] = 0; msg[1] = 0; msg[2] = 0; msg[3] = (uint8_t)i;
        memcpy(msg + 4, WB_SALT, sizeof(WB_SALT));
        if (!HMAC(EVP_sha256(), WB_KDF_KEY, sizeof(WB_KDF_KEY),
                  msg, sizeof(msg), mac, &mlen) || mlen != 32)
            return -1;
        memcpy(out + (i - 1) * 32, mac, i == 1 ? 32 : 16);
    }
    return 0;
}

static int outer_hmac(const uint8_t k48[48], const uint8_t *blob, uint32_t len,
                      uint8_t out[32])
{
    uint8_t msg[6 + 4096 + 16];
    unsigned int hlen = 0;
    memcpy(msg, blob + 32, 6);
    memcpy(msg + 6, blob + 54, (size_t)len + 16);
    if (!HMAC(EVP_sha256(), k48 + 16, 32, msg, 6 + (size_t)len + 16, out, &hlen) ||
        hlen != 32)
        return -1;
    return 0;
}

static int gcm(int enc, const uint8_t key[32], const uint8_t iv[16],
               const uint8_t *in, uint32_t len, uint8_t *out, uint8_t tag[16])
{
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int n = 0, n2 = 0, ok;
    if (!c)
        return FP_WB_ECRYPTO;
    ok = EVP_CipherInit_ex(c, EVP_aes_256_gcm(), NULL, NULL, NULL, enc) == 1 &&
         EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, 16, NULL) == 1 &&
         EVP_CipherInit_ex(c, NULL, NULL, key, iv, enc) == 1 &&
         EVP_CipherUpdate(c, NULL, &n, WB_GCM_AAD, sizeof(WB_GCM_AAD)) == 1 &&
         EVP_CipherUpdate(c, out, &n, in, (int)len) == 1;
    if (ok && !enc)
        ok = EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, tag) == 1;
    if (ok && EVP_CipherFinal_ex(c, out + n, &n2) != 1) {
        EVP_CIPHER_CTX_free(c);
        return enc ? FP_WB_ECRYPTO : FP_WB_EGCM;
    }
    if (ok && enc)
        ok = EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1;
    EVP_CIPHER_CTX_free(c);
    return ok ? FP_WB_OK : FP_WB_ECRYPTO;
}

int fp_wb_decrypt(const uint8_t *wb, uint32_t wb_len,
                  uint8_t *plain, uint32_t *plain_len)
{
    uint8_t k48[48], h[32], tag[16];
    uint32_t len;
    int r;

    if (wb_len < 70)
        return FP_WB_EBADLEN;
    len = (uint32_t)wb[34] | ((uint32_t)wb[35] << 8) |
          ((uint32_t)wb[36] << 16) | ((uint32_t)wb[37] << 24);
    if (len == 0 || len > 4096 || 70u + len > wb_len)
        return FP_WB_EBADLEN;
    if (kdf(k48) != 0 || outer_hmac(k48, wb, len, h) != 0)
        return FP_WB_ECRYPTO;
    if (memcmp(h, wb, 32) != 0)
        return FP_WB_EHMAC;
    memcpy(tag, wb + 54 + len, 16);
    r = gcm(0, k48, wb + 38, wb + 54, len, plain, tag);
    if (r != FP_WB_OK)
        return r;
    *plain_len = len;
    return FP_WB_OK;
}

int fp_wb_encrypt(const uint8_t *plain, uint32_t len,
                  uint8_t *out, uint32_t *out_len)
{
    uint8_t k48[48], v42[32], h[32];
    uint8_t pre[6 + 4096 + 64];
    size_t n = 0;

    if (len == 0 || len > 4096)
        return FP_WB_EBADLEN;
    if (kdf(k48) != 0)
        return FP_WB_ECRYPTO;

    pre[n++] = 0x02; pre[n++] = 0xFF;
    pre[n++] = (uint8_t)len;         pre[n++] = (uint8_t)(len >> 8);
    pre[n++] = (uint8_t)(len >> 16); pre[n++] = (uint8_t)(len >> 24);
    memcpy(pre + n, plain, len >> 2); n += len >> 2;
    for (int i = 0; i < 16; i++) {
        pre[n++] = 3; pre[n++] = 0; pre[n++] = 0; pre[n++] = 0;
    }
    if (fp_sha256(pre, (uint32_t)n, v42) != 0)
        return FP_WB_ECRYPTO;

    memset(out, 0, 70 + (size_t)len);
    out[32] = 0x02; out[33] = 0xFF;
    out[34] = (uint8_t)len;         out[35] = (uint8_t)(len >> 8);
    out[36] = (uint8_t)(len >> 16); out[37] = (uint8_t)(len >> 24);
    memcpy(out + 38, v42, 16);
    if (gcm(1, k48, v42, plain, len, out + 54, out + 54 + len) != FP_WB_OK)
        return FP_WB_ECRYPTO;
    if (outer_hmac(k48, out, len, h) != 0)
        return FP_WB_ECRYPTO;
    memcpy(out, h, 32);
    *out_len = 70 + len;
    return FP_WB_OK;
}
