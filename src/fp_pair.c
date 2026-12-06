/* fp_pair.c - build the pairing-key write TLV
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <string.h>
#include "fp_pair.h"
#include "fp_wb.h"

static void put_le32(uint8_t *o, uint32_t v)
{
    o[0] = (uint8_t)v; o[1] = (uint8_t)(v >> 8);
    o[2] = (uint8_t)(v >> 16); o[3] = (uint8_t)(v >> 24);
}

int fp_pair_build_tlv(const uint8_t psk[32], uint8_t *out, uint16_t cap)
{
    uint8_t wb[FP_WB_LEN_PSK32];
    uint32_t wb_len = 0;
    uint16_t o = 0;

    if (fp_wb_encrypt(psk, 32, wb, &wb_len) != FP_WB_OK || wb_len != FP_WB_LEN_PSK32)
        return -1;
    if (cap < 8 + 72 + 8 + wb_len + 3)
        return -2;

    /* record 1: seal placeholder (the reader ignores it) */
    put_le32(out + o, FP_DT_PSK_SEAL); o += 4;
    put_le32(out + o, 64 + 8);         o += 4;
    memset(out + o, 0x5A, 64);         o += 64;
    for (int i = 0; i < 8; i++)
        out[o++] = (uint8_t)(i * 7 + 1);

    /* record 2: the white-box encrypted PSK - the key the reader actually uses */
    put_le32(out + o, FP_DT_PSK_WB); o += 4;
    put_le32(out + o, wb_len);       o += 4;
    memcpy(out + o, wb, wb_len);     o = (uint16_t)(o + wb_len);

    while (o & 3)
        out[o++] = 0;

    memset(wb, 0, sizeof(wb));
    return o;
}
