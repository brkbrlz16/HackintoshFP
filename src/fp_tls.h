/* fp_tls.h - TLS 1.2 PSK channel to the Goodix 27c6:5125
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * The reader is the TLS *client*; the Mac is the TLS *server*. Cipher is
 * TLS-PSK-WITH-AES-128-GCM-SHA256 (OpenSSL "PSK-AES128-GCM-SHA256"), version
 * locked to TLS 1.2, PSK identity "Client_identity". Records travel in B0
 * frames (fp_send_tls_frame / fp_read_frame).
 */
#ifndef FP_TLS_H
#define FP_TLS_H

#include <stdint.h>
#include <stddef.h>
#include "fp_proto.h"

typedef struct fp_tls fp_tls;

/* Create a PSK server bound to this 32-byte key. NULL on failure. */
fp_tls *fp_tls_server_new(const uint8_t psk[32]);
void    fp_tls_free(fp_tls *t);

/* Drive the handshake to completion over io. The caller must already have
 * sent FP_CMD_TLS_INIT (0xD1) so the reader starts its ClientHello.
 * Returns 0 on success; on failure returns <0 and fills err. */
int fp_tls_pump_handshake(fp_tls *t, fp_io *io, char *err, size_t errlen);

/* Negotiated details after a successful handshake (for reporting). */
const char *fp_tls_cipher(fp_tls *t);
const char *fp_tls_version(fp_tls *t);

/* After the handshake: feed one decrypted-channel record (the payload of a B0
 * frame) in, and pull decrypted application bytes out. fp_tls_recv returns the
 * byte count (>0), 0 when nothing is ready yet, or <0 on a channel error. */
int fp_tls_feed(fp_tls *t, const uint8_t *rec, size_t n);
int fp_tls_recv(fp_tls *t, uint8_t *out, size_t cap);

/* In-process loopback self-test: our server vs an OpenSSL PSK client over a
 * memory BIO pair, no hardware. With matching keys it must complete and report
 * cipher/version; with mismatched keys it must fail. Returns 0 on the expected
 * outcome. Used by the test suite to validate the PSK/cipher/version config. */
int fp_tls_selftest(const uint8_t psk[32], int mismatch_key,
                    char *cipher, size_t clen, char *version, size_t vlen);

#endif
