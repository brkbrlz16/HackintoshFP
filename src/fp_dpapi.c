/* fp_dpapi.c - parse the public header of a Windows DPAPI blob
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Layout (all integers little-endian):
 *   u32 version (1) | GUID provider df9d8cd0-1501-11d1-8c7a-00c04fc297eb
 *   u32 masterkey version | GUID masterkey | u32 flags
 *   u32 description bytes | UTF-16LE description
 *   u32 algCrypt | u32 algCryptLen | u32 saltLen | salt
 *   u32 hmacKeyLen | hmacKey | u32 algHash | u32 algHashLen
 *   u32 hmac2KeyLen | hmac2Key | u32 dataLen | data | u32 signLen | sign
 */
#include <stdio.h>
#include <string.h>
#include "fp_dpapi.h"

static const uint8_t PROVIDER[20] = {
    0x01, 0x00, 0x00, 0x00, 0xD0, 0x8C, 0x9D, 0xDF, 0x01, 0x15,
    0xD1, 0x11, 0x8C, 0x7A, 0x00, 0xC0, 0x4F, 0xC2, 0x97, 0xEB
};

typedef struct { const uint8_t *p; size_t len, pos; int bad; } rd;

static uint32_t u32(rd *r)
{
    if (r->bad || r->pos + 4 > r->len) { r->bad = 1; return 0; }
    const uint8_t *q = r->p + r->pos;
    r->pos += 4;
    return (uint32_t)q[0] | ((uint32_t)q[1] << 8) | ((uint32_t)q[2] << 16) | ((uint32_t)q[3] << 24);
}

static const uint8_t *take(rd *r, uint32_t n)
{
    if (r->bad || n > r->len - r->pos) { r->bad = 1; return NULL; }
    const uint8_t *q = r->p + r->pos;
    r->pos += n;
    return q;
}

int fp_dpapi_parse(const uint8_t *rec, size_t len, fp_dpapi_info *out)
{
    memset(out, 0, sizeof(*out));
    for (size_t off = 0; off < 16 && off + sizeof(PROVIDER) <= len; off++) {
        if (memcmp(rec + off, PROVIDER, sizeof(PROVIDER)) != 0)
            continue;
        rd r = { rec + off, len - off, sizeof(PROVIDER), 0 };
        const uint8_t *p;
        uint32_t n;

        out->offset = off;
        out->mk_version = u32(&r);
        if ((p = take(&r, 16)) != NULL)
            memcpy(out->mk_guid, p, 16);
        out->flags = u32(&r);
        n = u32(&r);
        if ((p = take(&r, n)) != NULL) {
            size_t k = 0;
            for (uint32_t i = 0; i + 1 < n && k + 1 < sizeof(out->description); i += 2) {
                uint16_t ch = (uint16_t)(p[i] | (p[i + 1] << 8));
                if (ch == 0)
                    break;
                out->description[k++] = (ch >= 0x20 && ch < 0x7F) ? (char)ch : '?';
            }
            out->description[k] = 0;
        }
        out->alg_crypt = u32(&r);
        out->alg_crypt_len = u32(&r);
        out->salt_len = u32(&r);
        take(&r, out->salt_len);
        take(&r, u32(&r));                 /* HMAC key */
        out->alg_hash = u32(&r);
        out->alg_hash_len = u32(&r);
        take(&r, u32(&r));                 /* HMAC2 key */
        out->data_len = u32(&r);
        take(&r, out->data_len);
        out->sign_len = u32(&r);
        take(&r, out->sign_len);
        if (r.bad)
            return -2;                     /* truncated */
        out->blob_len = r.pos;
        out->trailing = len - off - r.pos;
        return 0;
    }
    return -1;
}

void fp_dpapi_guid_str(const uint8_t g[16], char out[37])
{
    snprintf(out, 37, "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
             g[3], g[2], g[1], g[0], g[5], g[4], g[7], g[6],
             g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]);
}

const char *fp_dpapi_alg_name(uint32_t alg)
{
    switch (alg) {
    case 0x6610: return "AES-256";
    case 0x660E: return "AES-128";
    case 0x6603: return "3DES";
    case 0x800E: return "SHA-512";
    case 0x800C: return "SHA-256";
    case 0x8004: return "SHA-1";
    default:     return "?";
    }
}
