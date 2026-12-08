/* fp_proto.h - Goodix 27c6:5125 plain-text (A0) command layer
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Protocol knowledge from Rockytkg/goodix-linux-27c6-5125 (docs/protocol.md,
 * src/goodix_frame.c, src/goodix_cmd.c), GPL-2.0-or-later.
 */
#ifndef FP_PROTO_H
#define FP_PROTO_H

#include <stdint.h>
#include <stddef.h>

#define FP_VID          0x27c6
#define FP_PID_5125     0x5125
#define FP_PID_5135     0x5135

#define FP_MAX_FRAME    20480

/* Command bytes = (cmd0 << 4) | (cmd1 << 1) [| 1 = "more", no ACK] */
#define FP_CMD_NOP          0x01
#define FP_CMD_RESET_SENSOR 0xA2   /* {1,20}: reset sensor to idle (not persistent) */
#define FP_CMD_READ_OTP     0xA6   /* {0,0} -> factory OTP (64 B on ChicagoHS) */
#define FP_CMD_EVK_VERSION  0xA8   /* {0,0} -> firmware string (64 B) */
#define FP_CMD_MCU_STATE    0xAF   /* {0x55,ts16,0,0}, more=1 -> 16 B */
#define FP_CMD_CHIPREG_READ 0x82   /* {0,reg16,len16} */
#define FP_CMD_SET_DRV_STATE 0x97  /* {state,2}, more=1: volatile host-driver flag */
#define FP_CMD_MCU_READ     0xE4   /* {type32,0,0,0,0} production read */
#define FP_CMD_MCU_WRITE    0xE0   /* production write (pairing key). Gated. */
#define FP_CMD_TLS_INIT     0xD1   /* {0,0}: MCU starts TLS, sends ClientHello */
#define FP_CMD_TLS_CONFIRM  0xD4   /* {0,0}: host confirms handshake complete */
#define FP_CMD_DOWNLOAD_CONFIG 0x90 /* 224-byte sensor config (runtime) */
#define FP_CMD_SETMODE_IMAGE   0x20 /* {1,0}: expose and push one image frame */

/* Production data types (MCU read) */
#define FP_DT_PSK_SEAL      0xBB010002u  /* host seal + entropy (Windows: DPAPI blob) */
#define FP_DT_PSK_WB        0xBB010003u  /* white-box encrypted PSK (102 B) */
#define FP_DT_PSK_HASH      0xBB020003u  /* SHA-256 of the WB blob, computed by the MCU */

/* Transport error from read()/write(): the device is gone or the transfer failed. Distinct
 * from every code the layers above give their own meaning (-4 is "cancelled" there - and also
 * libusb's LIBUSB_ERROR_NO_DEVICE, which once made a vanished reader look like a cancel). */
#define FP_IO_ERROR (-9)

/* Byte transport. read() returns >0 bytes, 0 on timeout, <0 (FP_IO_ERROR) on error. */
typedef struct fp_io {
    void *ctx;
    int (*write)(void *ctx, const uint8_t *buf, size_t n);
    int (*read)(void *ctx, uint8_t *buf, size_t cap, int tmo_ms);
    void (*sleep_ms)(void *ctx, int ms);   /* may be NULL */
    volatile int *cancel;                  /* may be NULL; nonzero stops captures (-4) */
} fp_io;

extern int fp_verbose;   /* hex-dump frames to stderr (production reads redacted) */

/* Gate for the one write command (0xE0, MCU/pairing write). 0 by default, so
 * every build is read-only until it opts in. fpprobe never sets it; fppair
 * sets it only for the pairing write. Firmware/erase/config commands are
 * refused in fp_cmd_allowed regardless of this flag - they can never be sent. */
extern int fp_write_enabled;

/* 1 if this build is allowed to send cmd, 0 otherwise. Read commands are
 * always allowed; 0xE0 only when fp_write_enabled; ClearApp (0xA4), firmware
 * slice/finish (0xF0/0xF4) and DownloadConfig (0x90) are NEVER allowed. */
int fp_cmd_allowed(uint8_t cmd);

/* Build an A0 command frame into out; returns total length or <0. */
int fp_build_cmd_frame(uint8_t cmd, const uint8_t *data, uint16_t len,
                       uint8_t *out, size_t cap);

int fp_send_nop(fp_io *io);
int fp_send_cmd(fp_io *io, uint8_t cmd, const uint8_t *data, uint16_t len);

/* Send one TLS record wrapped in a B0 frame. Not a command (no allowlist),
 * it is the encrypted-channel transport. Returns 0 ok, <0 on error. */
int fp_send_tls_frame(fp_io *io, const uint8_t *record, uint16_t rlen);

/* Read one reassembled frame (A0/B0/C0). 0 ok, -1 timeout. */
int fp_read_frame(fp_io *io, uint8_t *frame, uint16_t *len, int tmo_ms);

/* Send a command and wait for its data response (ACKs and notices skipped).
 * rsp gets the data without the trailing checksum. 0 ok, -3 timeout,
 * -10 refused by the read-only allowlist, other <0 transport error. */
int fp_cmd_wait(fp_io *io, uint8_t cmd, const uint8_t *data, uint16_t len,
                uint8_t *rsp, uint16_t *rsp_len, int tmo_ms);

/* Production read. On success *mcu_status = MCU status byte (0 ok, 1 no data)
 * and out = [type32][len32][payload] (status byte stripped). */
int fp_mcu_read(fp_io *io, uint32_t type, uint8_t *out, uint16_t *len,
                int *mcu_status);

/* Production write (0xE0). Refused unless fp_write_enabled is set.
 * Returns 0 if the MCU accepted (status 0), -5 if it rejected,
 * -10 if the write gate is off, other <0 on transport error. */
int fp_mcu_write(fp_io *io, const uint8_t *tlv, uint16_t len);

/* CRC-32/MPEG-2 (poly 0x04C11DB7, init 0xFFFFFFFF, no final xor), as used by
 * the reader for image data and the baseline file. */
uint32_t fp_crc32_mpeg2(const uint8_t *data, size_t len, uint32_t crc);

#endif
