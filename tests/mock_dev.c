/* mock_dev.c - simulated Goodix 27c6:5125 MCU for host-side tests
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Parses A0 command frames sent in 64-byte packets and answers like the
 * reader: an ACK frame (0xB0 {cmd,1}) for commands without the "more" bit,
 * then the data response, split into 64-byte packets.
 */
#include <string.h>
#include <openssl/evp.h>
#include "mock_dev.h"

void mock_init(mock_dev *m)
{
    memset(m, 0, sizeof(*m));
    strcpy(m->version, "GF_ST411SEC_APP_12508");
    m->chipid = 0x2504;
    m->mcu_state[0] = 0x01;
    for (int i = 0; i < 64; i++)
        m->otp[i] = (uint8_t)(0x40 + i);
    m->seal.status = m->wb.status = m->hash.status = 1;
}

static void push_frame(mock_dev *m, uint8_t cmd, const uint8_t *data, uint16_t dlen)
{
    static uint8_t f[16384];
    uint16_t paylen = (uint16_t)(dlen + 4);
    uint16_t total = (uint16_t)(paylen + 4);
    f[0] = 0xA0;
    f[1] = (uint8_t)paylen;
    f[2] = (uint8_t)(paylen >> 8);
    f[3] = (uint8_t)(f[0] + f[1] + f[2]);
    f[4] = cmd;
    f[5] = (uint8_t)(dlen + 1);
    f[6] = (uint8_t)((dlen + 1) >> 8);
    memcpy(f + 7, data, dlen);
    f[7 + dlen] = 0x88;
    for (uint16_t off = 0; off < total; off += 64) {
        uint16_t n = (uint16_t)(total - off > 64 ? 64 : total - off);
        memset(m->pkts[m->tail], 0, 64);
        memcpy(m->pkts[m->tail], f + off, n);
        m->pktlen[m->tail] = 64;
        m->tail = (m->tail + 1) % MOCK_MAX_PKTS;
    }
}

static void answer_record(mock_dev *m, uint32_t type, const mock_rec *rec)
{
    uint8_t d[600];
    uint16_t n = 0;
    d[n++] = (uint8_t)rec->status;
    if (rec->status == 0) {
        d[n++] = (uint8_t)type;         d[n++] = (uint8_t)(type >> 8);
        d[n++] = (uint8_t)(type >> 16); d[n++] = (uint8_t)(type >> 24);
        d[n++] = (uint8_t)rec->len;     d[n++] = (uint8_t)(rec->len >> 8);
        d[n++] = 0;                     d[n++] = 0;
        memcpy(d + n, rec->data, rec->len);
        n = (uint16_t)(n + rec->len);
    }
    push_frame(m, 0xE6, d, n);
}

static void handle(mock_dev *m, const uint8_t *f)
{
    uint8_t cmd = f[4];
    uint16_t dlen = (uint16_t)((f[5] | (f[6] << 8)) - 1);
    const uint8_t *data = f + 7;

    if (m->ncmds < MOCK_MAX_LOG)
        m->cmd_log[m->ncmds++] = cmd;
    if (m->silent)
        return;
    if (!(cmd & 1)) {
        uint8_t ack[2] = { cmd, 0x01 };
        push_frame(m, 0xB0, ack, 2);
    }
    switch (cmd) {
    case 0xA8: {
        uint8_t v[64] = { 0 };
        memcpy(v, m->version, strlen(m->version));
        push_frame(m, 0xA8, v, 64);
        break;
    }
    case 0xAF:
        push_frame(m, 0xAE, m->mcu_state, 16);
        break;
    case 0x82:
        if (m->chip_fail_count > 0) {
            m->chip_fail_count--;
            uint8_t z[4] = { 0 };
            push_frame(m, 0x82, z, 4);
        } else {
            uint8_t c[4] = { 0, (uint8_t)m->chipid, (uint8_t)(m->chipid >> 8), 0 };
            push_frame(m, 0x82, c, 4);
        }
        break;
    case 0xA6:
        if (m->otp_fail_count > 0) { m->otp_fail_count--; break; }
        push_frame(m, 0xA6, m->otp, 64);
        break;
    case 0xA2: {
        uint8_t ok = 0;
        if (m->pictures_on_reset) m->no_pictures = 0;
        push_frame(m, 0xA2, &ok, 1);
        break;
    }
    case 0x90: {               /* download config: ack with status 0 */
        uint8_t ok = 0;
        push_frame(m, 0x90, &ok, 1);
        break;
    }
    case 0x20: {               /* SetMode Image: push the test image frame */
        int resting = m->finger_resting;
        if (resting && m->rest_after_pics > 0) { m->rest_after_pics--; resting = 0; }
        if (m->no_pictures) { m->finger_down = 0; break; }
        if (!m->finger_down && !resting && m->base_payload_len)
            push_frame(m, 0x20, m->base_payload, m->base_payload_len);
        else if (m->img_payload_len)
            push_frame(m, 0x20, m->img_payload, m->img_payload_len);
        m->finger_down = 0;
        break;
    }
    case 0x34:                 /* arm finger-up */
        if (m->lift_on_arm)
            mock_push_fdt(m, 0x200);
        break;
    case 0x36:                 /* FDT manual sample */
        if (m->manual_sample && m->sample_finger > 0) {
            m->sample_finger--;
            mock_push_fdt_raw(m, 0x100, 0x00C0);          /* a finger's level */
        } else if (m->manual_sample)
            mock_push_fdt(m, 0x100);
        break;
    case 0x32:                 /* arm finger-down */
        m->arms++;
        if (m->odd_on_arm)
            mock_push_fdt(m, 0x80);
        if (m->down_on_arm && (m->arms == m->down_on_arm ||
                               (m->down_every_arm && m->arms > m->down_on_arm))) {
            mock_push_fdt(m, 0x2);
            m->finger_down = 1;
        }
        break;
    case 0xE4: {
        uint32_t type = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
                        ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
        (void)dlen;
        if (type == FP_DT_PSK_SEAL)
            answer_record(m, type, &m->seal);
        else if (type == FP_DT_PSK_WB)
            answer_record(m, type, &m->wb);
        else if (type == FP_DT_PSK_HASH)
            answer_record(m, type, &m->hash);
        else {
            mock_rec none = { .status = 1 };
            answer_record(m, type, &none);
        }
        break;
    }
    case 0xE0: {
        /* production write: parse TLV, store the 0xBB010003 white-box record,
         * recompute the key hash the way the real MCU would. */
        m->writes++;
        if (m->pictures_on_pair) m->no_pictures = 0;
        uint16_t p = 0;
        while (p + 8 <= dlen) {
            uint32_t t = (uint32_t)data[p] | ((uint32_t)data[p+1]<<8) |
                         ((uint32_t)data[p+2]<<16) | ((uint32_t)data[p+3]<<24);
            uint32_t ln = (uint32_t)data[p+4] | ((uint32_t)data[p+5]<<8) |
                          ((uint32_t)data[p+6]<<16) | ((uint32_t)data[p+7]<<24);
            p += 8;
            if (p + ln > dlen) break;
            if (t == FP_DT_PSK_WB && ln <= sizeof(m->wb.data)) {
                memcpy(m->wb.data, data + p, ln); m->wb.len = (uint16_t)ln; m->wb.status = 0;
                unsigned int hl = 0;
                EVP_Digest(m->wb.data, ln, m->hash.data, &hl, EVP_sha256(), NULL);
                m->hash.len = 32; m->hash.status = 0;
            } else if (t == FP_DT_PSK_SEAL && ln <= sizeof(m->seal.data)) {
                memcpy(m->seal.data, data + p, ln); m->seal.len = (uint16_t)ln; m->seal.status = 0;
            }
            p = (uint16_t)(p + ln);
        }
        uint8_t ok = 0;
        push_frame(m, 0xE2, &ok, 1);
        break;
    }
    default:
        break;   /* NOP, 0x97: no data response */
    }
}

static int m_write(void *ctx, const uint8_t *buf, size_t n)
{
    mock_dev *m = ctx;
    if (m->gone)
        return FP_IO_ERROR;
    if (m->txlen + n > sizeof(m->tx))
        m->txlen = 0;
    memcpy(m->tx + m->txlen, buf, n);
    m->txlen += n;
    if (m->txlen >= 4) {
        size_t total = (size_t)(m->tx[1] | (m->tx[2] << 8)) + 4;
        if (m->txlen >= total) {
            memcpy(m->last_frame, m->tx, total);
            m->last_frame_len = total;
            handle(m, m->tx);
            m->txlen = 0;     /* rest of the packet is padding */
        }
    }
    return (int)n;
}

static int m_read(void *ctx, uint8_t *buf, size_t cap, int tmo)
{
    mock_dev *m = ctx;
    (void)tmo;
    if (m->gone)
        return FP_IO_ERROR;
    if (m->head == m->tail && m->stream_irq)
        mock_push_fdt(m, m->stream_irq);     /* a finger resting on the sensor */
    if (m->head == m->tail)
        return 0;
    int n = m->pktlen[m->head];
    if ((size_t)n > cap)
        n = (int)cap;
    memcpy(buf, m->pkts[m->head], (size_t)n);
    m->head = (m->head + 1) % MOCK_MAX_PKTS;
    return n;
}

void mock_attach(mock_dev *m, fp_io *io)
{
    io->ctx = m;
    io->write = m_write;
    io->read = m_read;
    io->sleep_ms = NULL;
    io->cancel = NULL;
}

int mock_saw_cmd(const mock_dev *m, uint8_t cmd)
{
    for (int i = 0; i < m->ncmds; i++)
        if (m->cmd_log[i] == cmd)
            return 1;
    return 0;
}

void mock_push_fdt_raw(mock_dev *m, uint16_t irq, uint16_t raw)
{
    uint8_t d[16];
    d[0] = (uint8_t)irq; d[1] = (uint8_t)(irq >> 8);   /* IrqStatus */
    d[2] = 0x3F; d[3] = 0;                              /* touchflag */
    for (int i = 4; i < 16; i += 2) { d[i] = (uint8_t)raw; d[i + 1] = (uint8_t)(raw >> 8); }
    push_frame(m, 0x30, d, sizeof(d));                  /* cmd0 = 3: FDT event */
}

void mock_push_fdt(mock_dev *m, uint16_t irq)
{
    mock_push_fdt_raw(m, irq, 0x0140);                  /* a valid no-finger reading */
}
