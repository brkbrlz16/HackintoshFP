/* mock_dev.h - simulated Goodix 27c6:5125 MCU for host-side tests
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef MOCK_DEV_H
#define MOCK_DEV_H

#include <stdint.h>
#include <stddef.h>
#include "fp_proto.h"

#define MOCK_MAX_PKTS 512
#define MOCK_MAX_LOG  256

typedef struct mock_rec {
    int      status;          /* 0 = present, 1 = no data */
    uint8_t  data[512];
    uint16_t len;
} mock_rec;

typedef struct mock_dev {
    /* behaviour */
    int      silent;          /* never answer anything */
    char     version[64];
    uint8_t  mcu_state[16];
    uint16_t chipid;
    int      chip_fail_count; /* chip-ID reads that fail before succeeding */
    uint8_t  otp[64];
    mock_rec seal, wb, hash;

    /* observed traffic */
    uint8_t  last_frame[4096];
    size_t   last_frame_len;
    uint8_t  cmd_log[MOCK_MAX_LOG];
    int      ncmds;
    int      writes;
    uint16_t stream_irq;      /* nonzero: endless FDT events with this IrqStatus */
    uint8_t  img_payload[8192];       /* image while a finger is down */
    uint16_t img_payload_len;
    uint8_t  base_payload[8192];      /* image with no finger (if set) */
    uint16_t base_payload_len;
    int      manual_sample;           /* answer 0x36 with a 0x100 sample event */
    int      down_on_arm;             /* nonzero: the Nth 0x32 arm reports a finger */
    int      arms;                    /* 0x32 finger-down arms seen */
    int      down_every_arm;          /* every arm from down_on_arm on reports a finger */
    int      finger_down;             /* internal: next 0x20 returns img_payload */
    int      lift_on_arm;             /* answer every 0x34 (arm finger-up) with a lift */
    int      gone;                    /* the device vanished: every read/write fails */
    int      finger_resting;          /* a finger stays on: every 0x20 shows it (FDT says nothing) */
    int      rest_after_pics;         /* ...but only after this many empty pictures */
    int      no_pictures;             /* 0x20 goes unanswered (the post-shutdown state) */
    int      pictures_on_pair;        /* ...until a pairing key is written (0xE0) */
    int      pictures_on_reset;       /* ...or until the sensor is reset (0xA2) */
    int      sample_finger;           /* this many 0x36 samples read a finger (raw 0x00C0) */
    int      odd_on_arm;              /* each 0x32 arm also reports event 0x80 (raw 0x0140) */
    int      otp_fail_count;          /* OTP reads that go unanswered */

    /* internals */
    uint8_t  tx[4096];
    size_t   txlen;
    uint8_t  pkts[MOCK_MAX_PKTS][64];
    int      pktlen[MOCK_MAX_PKTS];
    int      head, tail;
} mock_dev;

void mock_init(mock_dev *m);
void mock_attach(mock_dev *m, fp_io *io);
int  mock_saw_cmd(const mock_dev *m, uint8_t cmd);
void mock_push_fdt(mock_dev *m, uint16_t irq);   /* queue an FDT event frame */
void mock_push_fdt_raw(mock_dev *m, uint16_t irq, uint16_t raw);  /* ...with this reading */

#endif
