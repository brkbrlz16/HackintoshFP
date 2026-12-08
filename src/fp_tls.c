/* fp_tls.c - TLS 1.2 PSK channel (Mac as server) to the Goodix 27c6:5125
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <stdio.h>
#include <string.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include "fp_tls.h"

#define PSK_IDENTITY "Client_identity"
#define PSK_CIPHER   "PSK-AES128-GCM-SHA256"

struct fp_tls {
    SSL_CTX *ctx;
    SSL     *ssl;
    BIO     *rbio;   /* bytes from the reader go in here */
    BIO     *wbio;   /* bytes to send to the reader come out here */
    uint8_t  psk[32];
    char     cipher[64];
    char     version[16];
};

/* Single-reader CLI: the active key for the PSK callbacks. */
static const uint8_t *g_server_psk;
static const uint8_t *g_client_psk;

static unsigned int psk_server_cb(SSL *ssl, const char *identity,
                                  unsigned char *psk, unsigned int max_len)
{
    (void)ssl; (void)identity;           /* reader always uses "Client_identity" */
    if (!g_server_psk || max_len < 32)
        return 0;
    memcpy(psk, g_server_psk, 32);
    return 32;
}

static unsigned int psk_client_cb(SSL *ssl, const char *hint, char *identity,
                                  unsigned int max_id, unsigned char *psk,
                                  unsigned int max_len)
{
    (void)ssl; (void)hint;
    if (!g_client_psk || max_len < 32 || max_id <= strlen(PSK_IDENTITY))
        return 0;
    strcpy(identity, PSK_IDENTITY);
    memcpy(psk, g_client_psk, 32);
    return 32;
}

static SSL_CTX *make_ctx(int server)
{
    SSL_CTX *c = SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
    if (!c)
        return NULL;
    SSL_CTX_set_min_proto_version(c, TLS1_2_VERSION);
    SSL_CTX_set_max_proto_version(c, TLS1_2_VERSION);
    SSL_CTX_set_security_level(c, 0);              /* plain PSK has no FS/cert */
    if (SSL_CTX_set_cipher_list(c, PSK_CIPHER) != 1) {
        SSL_CTX_free(c);
        return NULL;
    }
    if (server)
        SSL_CTX_set_psk_server_callback(c, psk_server_cb);
    else
        SSL_CTX_set_psk_client_callback(c, psk_client_cb);
    return c;
}

fp_tls *fp_tls_server_new(const uint8_t psk[32])
{
    fp_tls *t = calloc(1, sizeof(*t));
    if (!t)
        return NULL;
    memcpy(t->psk, psk, 32);
    t->ctx = make_ctx(1);
    if (!t->ctx) { fp_tls_free(t); return NULL; }
    t->ssl = SSL_new(t->ctx);
    if (!t->ssl) { fp_tls_free(t); return NULL; }
    t->rbio = BIO_new(BIO_s_mem());
    t->wbio = BIO_new(BIO_s_mem());
    if (!t->rbio || !t->wbio) { fp_tls_free(t); return NULL; }
    SSL_set_bio(t->ssl, t->rbio, t->wbio);   /* SSL now owns the BIOs */
    SSL_set_accept_state(t->ssl);
    return t;
}

void fp_tls_free(fp_tls *t)
{
    if (!t)
        return;
    if (t->ssl)
        SSL_free(t->ssl);                    /* frees rbio/wbio too */
    else {
        if (t->rbio) BIO_free(t->rbio);
        if (t->wbio) BIO_free(t->wbio);
    }
    if (t->ctx)
        SSL_CTX_free(t->ctx);
    free(t);
}

const char *fp_tls_cipher(fp_tls *t)  { return t->cipher[0] ? t->cipher : "?"; }
const char *fp_tls_version(fp_tls *t) { return t->version[0] ? t->version : "?"; }

static int is_tls_record(uint8_t b)   /* CCS/alert/handshake/appdata */
{
    return b == 20 || b == 21 || b == 22 || b == 23;
}

/* Flush whatever the server wants to send, as B0 frames. */
static int flush_out(fp_tls *t, fp_io *io)
{
    uint8_t rec[FP_MAX_FRAME];
    int pending;
    while ((pending = (int)BIO_pending(t->wbio)) > 0) {
        int n = BIO_read(t->wbio, rec, pending > (int)sizeof(rec) ? (int)sizeof(rec) : pending);
        if (n <= 0)
            break;
        if (fp_send_tls_frame(io, rec, (uint16_t)n) < 0)
            return -1;
        if (io->sleep_ms)
            io->sleep_ms(io->ctx, 10);        /* reader wants a short gap per frame */
    }
    return 0;
}

int fp_tls_pump_handshake(fp_tls *t, fp_io *io, char *err, size_t errlen)
{
    static uint8_t frame[FP_MAX_FRAME];
    int misses = 0;

    g_server_psk = t->psk;
    for (int loop = 0; loop < 400; loop++) {
        int ret = SSL_do_handshake(t->ssl);
        if (flush_out(t, io) < 0) {
            snprintf(err, errlen, "could not send a TLS record to the reader");
            return -1;
        }
        if (ret == 1) {
            const char *c = SSL_get_cipher(t->ssl);
            const char *v = SSL_get_version(t->ssl);
            snprintf(t->cipher, sizeof(t->cipher), "%s", c ? c : "?");
            snprintf(t->version, sizeof(t->version), "%s", v ? v : "?");
            return 0;
        }
        int e = SSL_get_error(t->ssl, ret);
        if (e == SSL_ERROR_WANT_WRITE)
            continue;
        if (e != SSL_ERROR_WANT_READ) {
            unsigned long ec = ERR_peek_last_error();
            char eb[160] = "";
            if (ec)
                ERR_error_string_n(ec, eb, sizeof(eb));
            snprintf(err, errlen, "TLS handshake rejected (%s)%s%s",
                     eb[0] ? eb : "no detail",
                     eb[0] ? "" : " - likely a wrong pairing key",
                     "");
            return -2;
        }
        /* need more bytes from the reader */
        uint16_t flen = 0;
        int r = fp_read_frame(io, frame, &flen, 2000);
        if (r == FP_IO_ERROR) {
            snprintf(err, errlen, "the reader stopped responding (USB)");
            return -3;
        }
        if (r < 0) {
            if (++misses >= 3) {
                snprintf(err, errlen, "no TLS reply from the reader "
                         "(it never sent a ClientHello, or the key is wrong)");
                return -3;
            }
            continue;
        }
        misses = 0;
        if (flen < 5)
            continue;
        if ((frame[0] >> 4) == 0xB) {
            uint16_t rl = (uint16_t)(frame[1] | (frame[2] << 8));
            if (rl >= 1 && (4 + rl) <= flen && is_tls_record(frame[4]))
                BIO_write(t->rbio, frame + 4, rl);
            /* else: a post-TLS notice frame or junk - ignore */
        }
        /* A0/C0 plaintext frames during the handshake are ignored. */
    }
    snprintf(err, errlen, "TLS handshake did not finish in time");
    return -4;
}

int fp_tls_feed(fp_tls *t, const uint8_t *rec, size_t n)
{
    g_server_psk = t->psk;
    return BIO_write(t->rbio, rec, (int)n) > 0 ? 0 : -1;
}

int fp_tls_recv(fp_tls *t, uint8_t *out, size_t cap)
{
    int n;
    g_server_psk = t->psk;
    n = SSL_read(t->ssl, out, (int)cap);
    if (n > 0)
        return n;
    int e = SSL_get_error(t->ssl, n);
    if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE)
        return 0;
    return -1;
}

int fp_tls_selftest(const uint8_t psk[32], int mismatch_key,
                    char *cipher, size_t clen, char *version, size_t vlen)
{
    uint8_t ckey[32];
    SSL_CTX *sc = NULL, *cc = NULL;
    SSL *s = NULL, *cl = NULL;
    BIO *sb = NULL, *cb = NULL;   /* two ends of one connected pair */
    int rc = -1, ok;

    memcpy(ckey, psk, 32);
    if (mismatch_key)
        ckey[0] ^= 0xFF;

    sc = make_ctx(1);
    cc = make_ctx(0);
    if (!sc || !cc)
        goto done;
    s = SSL_new(sc);
    cl = SSL_new(cc);
    if (!s || !cl)
        goto done;
    if (BIO_new_bio_pair(&sb, 32768, &cb, 32768) != 1)   /* sb <-> cb */
        goto done;
    SSL_set_bio(s, sb, sb);        /* OpenSSL 3 up-refs when rbio==wbio */
    SSL_set_bio(cl, cb, cb);

    g_server_psk = psk;
    g_client_psk = ckey;
    SSL_set_accept_state(s);
    SSL_set_connect_state(cl);

    for (int i = 0; i < 100; i++) {
        SSL_do_handshake(cl);      /* the pair carries bytes both ways directly */
        SSL_do_handshake(s);
        if (SSL_is_init_finished(s) && SSL_is_init_finished(cl))
            break;
    }
    ok = SSL_is_init_finished(s) && SSL_is_init_finished(cl);
    if (mismatch_key) {
        rc = ok ? -1 : 0;          /* a wrong key must NOT complete */
    } else if (ok) {
        if (cipher)  snprintf(cipher, clen, "%s", SSL_get_cipher(s));
        if (version) snprintf(version, vlen, "%s", SSL_get_version(s));
        rc = 0;
    }
done:
    g_server_psk = g_client_psk = NULL;
    if (s) SSL_free(s);
    if (cl) SSL_free(cl);
    if (sc) SSL_CTX_free(sc);
    if (cc) SSL_CTX_free(cc);
    return rc;
}
