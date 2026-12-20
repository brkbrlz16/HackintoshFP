/* test_main.c - host-side tests for fpprobe (no reader needed)
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "fp_proto.h"
#include "fp_wb.h"
#include "fp_probe.h"
#include "fp_dpapi.h"
#include "fp_pair.h"
#include "fp_tls.h"
#include "fp_img.h"
#include "fp_capture.h"
#include "fp_base.h"
#include "fp_tmpl.h"
#include "fp_enroll.h"
#include "mock_dev.h"
#include "hfp_store.h"
#include "hfp_policy.h"
#include "hfp_engine.h"
#include "hfp_settings.h"
#include "hfp-protocol.h"
#include <unistd.h>
#include <sys/stat.h>

static int fails = 0, checks = 0;
#define CHECK(c) do { checks++; if (!(c)) { fails++; \
    fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

/* Vector from an independent Python implementation of the envelope
 * (cryptography.AESGCM + hmac), PSK[i] = 0x10 + 7*i. */
static const char *WB_VECTOR =
    "19cae7759431d6cfef0eaf82b8bab0be15251704beab7dc9e338d29b041a3e42"
    "02ff200000006456a56ebd4b991939935c480fdeb570a21efd5f658f81bc3991"
    "56a73096daa71c219cb2767131ddabc2eb3bb03e89a5a61fe8997ddd732a9fae"
    "cacb1c27e6e8";
static const uint8_t PSK_FPR[8] = { 0xf3, 0x77, 0x30, 0xa1, 0xee, 0x25, 0x78, 0xa6 };

static void unhex(const char *s, uint8_t *out, size_t *n)
{
    size_t i = 0;
    for (; s[2 * i] && s[2 * i + 1]; i++) {
        unsigned v;
        sscanf(s + 2 * i, "%2x", &v);
        out[i] = (uint8_t)v;
    }
    *n = i;
}

static void test_frames(void)
{
    uint8_t f[64];
    static const uint8_t ds[2] = { 1, 2 };
    static const uint8_t want_ds[10] = { 0xA0, 0x06, 0x00, 0xA6, 0x97, 0x03, 0x00, 0x01, 0x02, 0x0E };
    int n = fp_build_cmd_frame(0x97, ds, 2, f, sizeof(f));
    CHECK(n == 10 && memcmp(f, want_ds, 10) == 0);

    /* NOP goes out exactly as in the Rockytkg pcap */
    mock_dev m; fp_io io;
    static const uint8_t want_nop[12] = { 0xA0, 0x08, 0x00, 0xA8, 0x01, 0x05,
                                          0x00, 0x00, 0x00, 0x00, 0x00, 0x88 };
    mock_init(&m); mock_attach(&m, &io);
    CHECK(fp_send_nop(&io) == 0);
    CHECK(m.ncmds == 1 && m.cmd_log[0] == 0x01);
    CHECK(m.last_frame_len == 12 && memcmp(m.last_frame, want_nop, 12) == 0);
}

static void test_allowlist(void)
{
    /* 0xD1/0xD4 (TLS setup) are allowed now; everything here stays forbidden.
     * 0xE0 is refused because the write gate is off in this test. */
    /* firmware erase/flash always forbidden; FDT/POV not enabled in this build;
     * 0xE0 refused because the write gate is off here. 0x90/0x20 are allowed
     * now (sensor setup/capture). */
    /* firmware erase/flash always forbidden; 0xD2 (POV) not enabled; 0xE0
     * refused with the gate off. 0x90/0x20/0x32/0x34/0x36 are sensor/FDT and
     * are allowed. */
    static const uint8_t forbidden[] = { 0xE0, 0xA4, 0xF0, 0xF4, 0xD2 };
    mock_dev m; fp_io io;
    mock_init(&m); mock_attach(&m, &io);
    for (size_t i = 0; i < sizeof(forbidden); i++) {
        uint8_t z[8] = { 0 };
        CHECK(fp_cmd_allowed(forbidden[i]) == 0);
        CHECK(fp_send_cmd(&io, forbidden[i], z, 2) == -10);   /* prints REFUSED */
    }
    CHECK(m.ncmds == 0);   /* nothing reached the "USB" side */
}

static void test_wb(void)
{
    uint8_t wb[256], psk[64], psk_ref[32], enc[256];
    size_t n;
    uint32_t plen = 0, elen = 0;
    for (int i = 0; i < 32; i++)
        psk_ref[i] = (uint8_t)(0x10 + i * 7);
    unhex(WB_VECTOR, wb, &n);
    CHECK(n == 102);
    CHECK(fp_wb_decrypt(wb, (uint32_t)n, psk, &plen) == FP_WB_OK);
    CHECK(plen == 32 && memcmp(psk, psk_ref, 32) == 0);

    CHECK(fp_wb_encrypt(psk_ref, 32, enc, &elen) == FP_WB_OK);
    CHECK(elen == 102 && memcmp(enc, wb, 102) == 0);   /* deterministic, bit-exact */

    wb[60] ^= 0x01;
    CHECK(fp_wb_decrypt(wb, 102, psk, &plen) == FP_WB_EHMAC);
    wb[60] ^= 0x01;
    CHECK(fp_wb_decrypt(wb, 60, psk, &plen) == FP_WB_EBADLEN);
}

static void put32(uint8_t *o, size_t *n, uint32_t v)
{
    o[(*n)++] = (uint8_t)v; o[(*n)++] = (uint8_t)(v >> 8);
    o[(*n)++] = (uint8_t)(v >> 16); o[(*n)++] = (uint8_t)(v >> 24);
}

/* Synthetic DPAPI blob with the documented header layout. */
static size_t build_dpapi(uint8_t *o, uint32_t flags, const char *desc, uint32_t datalen)
{
    static const uint8_t prov[20] = { 0x01, 0x00, 0x00, 0x00, 0xD0, 0x8C, 0x9D, 0xDF, 0x01, 0x15,
                                      0xD1, 0x11, 0x8C, 0x7A, 0x00, 0xC0, 0x4F, 0xC2, 0x97, 0xEB };
    size_t n = 0;
    memcpy(o, prov, 20); n = 20;
    put32(o, &n, 1);                                     /* master key version */
    for (int i = 0; i < 16; i++) o[n++] = (uint8_t)(0x10 + i);
    put32(o, &n, flags);
    put32(o, &n, (uint32_t)(strlen(desc) + 1) * 2);
    for (size_t i = 0; i <= strlen(desc); i++) { o[n++] = (uint8_t)desc[i]; o[n++] = 0; }
    put32(o, &n, 0x6610); put32(o, &n, 256);             /* AES-256 */
    put32(o, &n, 32); memset(o + n, 0xA1, 32); n += 32;  /* salt */
    put32(o, &n, 0);                                     /* HMAC key */
    put32(o, &n, 0x800E); put32(o, &n, 512);             /* SHA-512 */
    put32(o, &n, 32); memset(o + n, 0xB2, 32); n += 32;  /* HMAC2 key */
    put32(o, &n, datalen); memset(o + n, 0xC3, datalen); n += datalen;
    put32(o, &n, 64); memset(o + n, 0xD4, 64); n += 64; /* signature */
    return n;
}

static void psk_ref(uint8_t k[32])
{
    for (int i = 0; i < 32; i++)
        k[i] = (uint8_t)(0x10 + i * 7);
}

/* Shaped like the real MateBook report: DPAPI seal + 8 trailing bytes,
 * no readable key record, MCU hash present. */
static void setup_windows_real(mock_dev *m)
{
    uint8_t k[32];
    mock_init(m);
    m->seal.status = 0;
    size_t n = build_dpapi(m->seal.data, 0x1, "", 48);
    memcpy(m->seal.data + n, "\x01\x02\x03\x04\x05\x06\x07\x08", 8);
    m->seal.len = (uint16_t)(n + 8);
    m->wb.status = 1;
    m->hash.status = 0;
    psk_ref(k);
    fp_key_hash(k, m->hash.data);
    m->hash.len = 32;
}

/* Reader that also returns its key record (Rockytkg-style). */
static void setup_windows_paired(mock_dev *m)
{
    size_t n;
    setup_windows_real(m);
    m->seal.len = (uint16_t)(build_dpapi(m->seal.data, 0x1, "Goodix seal", 150) + 8);
    m->wb.status = 0;
    unhex(WB_VECTOR, m->wb.data, &n);
    m->wb.len = (uint16_t)n;
    fp_sha256(m->wb.data, m->wb.len, m->hash.data);
}

static int only_allowed(const mock_dev *m)
{
    for (int i = 0; i < m->ncmds; i++)
        if (!fp_cmd_allowed(m->cmd_log[i]))
            return 0;
    return 1;
}

static int run_opts(mock_dev *m, const fp_probe_opts *o, fp_probe_result *res, char **text)
{
    fp_io io; size_t sz = 0; FILE *out = open_memstream(text, &sz);
    mock_attach(m, &io);
    int r = fp_probe_run(&io, NULL, o, out, res);
    fclose(out);
    return r;
}

static int run(mock_dev *m, fp_probe_result *res, char **text)
{
    fp_io io; size_t sz = 0; FILE *out = open_memstream(text, &sz);
    mock_attach(m, &io);
    int r = fp_probe_run(&io, NULL, NULL, out, res);
    fclose(out);
    return r;
}

static void test_probe_windows_paired(void)
{
    mock_dev m; fp_probe_result res; char *txt = NULL;
    setup_windows_paired(&m);
    CHECK(run(&m, &res, &txt) == 0);
    CHECK(res.answered && !res.in_bootloader);
    CHECK(strcmp(res.firmware, "GF_ST411SEC_APP_12508") == 0);
    CHECK(res.mcu_state_ok);
    CHECK(res.chip_ok && res.chipid == 0x2504 && !res.sensor_reset_used);
    CHECK(res.otp_ok && res.otp_len == 64 && res.otp[0] == 0x40);
    CHECK(res.seal == FP_SEAL_DPAPI && res.dpapi_ok && strcmp(res.dpapi.description, "Goodix seal") == 0);
    CHECK(res.wb_status == 0 && res.wb_len == 102 && res.wb_decrypt == FP_WB_OK);
    CHECK(memcmp(res.psk_fpr, PSK_FPR, 8) == 0);
    CHECK(res.hash_status == 0 && res.hash_match);
    CHECK(only_allowed(&m));
    CHECK(strstr(txt, "recovered WITHOUT writing") != NULL);
    CHECK(strstr(txt, "Nothing was written") != NULL);
    if (getenv("SHOW_REPORT"))
        fputs(txt, stdout);
    free(txt);
}

static void test_probe_tampered_key(void)
{
    mock_dev m; fp_probe_result res; char *txt = NULL;
    setup_windows_paired(&m);
    m.wb.data[70] ^= 0x80;   /* MCU hash then no longer matches either */
    CHECK(run(&m, &res, &txt) == 0);
    CHECK(res.wb_decrypt == FP_WB_EHMAC);
    CHECK(!res.hash_match);
    CHECK(strstr(txt, "could not be recovered read-only") != NULL);
    free(txt);
}

static void test_probe_never_paired(void)
{
    mock_dev m; fp_probe_result res; char *txt = NULL;
    mock_init(&m);
    CHECK(run(&m, &res, &txt) == 0);
    CHECK(res.seal == FP_SEAL_NONE && res.wb_status == 1 && res.hash_status == 1);
    CHECK(res.wb_decrypt == 1);
    free(txt);
}

static void test_probe_linux_paired(void)
{
    mock_dev m; fp_probe_result res; char *txt = NULL;
    setup_windows_paired(&m);
    memset(m.seal.data, 0x5A, 64);
    for (int i = 0; i < 8; i++)
        m.seal.data[64 + i] = (uint8_t)(i * 7 + 1);
    m.seal.len = 72;
    CHECK(run(&m, &res, &txt) == 0);
    CHECK(res.seal == FP_SEAL_PLACEHOLDER);
    free(txt);
}

static void test_probe_bootloader(void)
{
    mock_dev m; fp_probe_result res; char *txt = NULL;
    mock_init(&m);
    strcpy(m.version, "MILAN_ST411SEC_IAP_12501");
    CHECK(run(&m, &res, &txt) == 0);
    CHECK(res.in_bootloader);
    CHECK(!mock_saw_cmd(&m, 0x82) && !mock_saw_cmd(&m, 0xE4));   /* stops early */
    free(txt);
}

static void test_probe_chip_retry(void)
{
    mock_dev m; fp_probe_result res; char *txt = NULL;
    mock_init(&m);
    m.chip_fail_count = 1;
    CHECK(run(&m, &res, &txt) == 0);
    CHECK(res.chip_ok && res.chipid == 0x2504 && res.sensor_reset_used);
    CHECK(mock_saw_cmd(&m, 0xA2));
    CHECK(only_allowed(&m));
    free(txt);
}

static void test_probe_silent(void)
{
    mock_dev m; fp_probe_result res; char *txt = NULL;
    mock_init(&m);
    m.silent = 1;
    CHECK(run(&m, &res, &txt) < 0);
    CHECK(!res.answered);
    CHECK(!mock_saw_cmd(&m, 0xE4));
    free(txt);
}

static void test_dpapi_parse(void)
{
    uint8_t b[600];
    fp_dpapi_info d;
    char g[37];
    size_t n = build_dpapi(b + 3, 0x5, "Goodix", 48);
    memset(b, 0xEE, 3);
    CHECK(fp_dpapi_parse(b, n + 3 + 8, &d) == 0);
    CHECK(d.offset == 3 && d.blob_len == n && d.trailing == 8);
    CHECK(d.flags == 0x5 && (d.flags & FP_DPAPI_LOCAL_MACHINE));
    CHECK(strcmp(d.description, "Goodix") == 0);
    CHECK(d.alg_crypt == 0x6610 && d.alg_hash == 0x800E && d.data_len == 48 && d.sign_len == 64);
    fp_dpapi_guid_str(d.mk_guid, g);
    CHECK(strcmp(g, "13121110-1514-1716-1819-1a1b1c1d1e1f") == 0);
    CHECK(fp_dpapi_parse(b, n + 3 - 10, &d) == -2);   /* truncated */
    memset(b, 0, sizeof(b));
    CHECK(fp_dpapi_parse(b, 300, &d) == -1);          /* not DPAPI */
}

static void test_probe_real_shape(void)
{
    mock_dev m; fp_probe_result res; char *txt = NULL;
    setup_windows_real(&m);
    CHECK(run(&m, &res, &txt) == 0);
    CHECK(res.seal == FP_SEAL_DPAPI && res.dpapi_ok && res.dpapi.trailing == 8);
    CHECK(res.seal_len == m.seal.len && memcmp(res.seal_raw, m.seal.data, m.seal.len) == 0);
    CHECK(res.wb_status == 1 && res.hash_status == 0 && !res.hash_match);
    CHECK(res.key_check == FP_KEYCHK_NOT_RUN);
    CHECK(strstr(txt, "does NOT match") == NULL);       /* the 0.1 wording bug */
    CHECK(strstr(txt, "one Windows account") != NULL);
    CHECK(strstr(txt, "likely the DPAPI entropy") != NULL);
    CHECK(strstr(txt, "Only Windows can unseal it") != NULL);
    CHECK(only_allowed(&m));
    if (getenv("SHOW_REPORT"))
        fputs(txt, stdout);
    free(txt);
}

static void test_probe_check_key(void)
{
    mock_dev m; fp_probe_result res; char *txt = NULL;
    uint8_t k[32];
    fp_probe_opts o = { k };
    int before;

    setup_windows_real(&m);
    psk_ref(k);
    CHECK(run_opts(&m, &o, &res, &txt) == 0);
    CHECK(res.key_check == FP_KEYCHK_MATCH);
    CHECK(strstr(txt, "MATCH - this is the key the reader uses") != NULL);
    CHECK(only_allowed(&m));
    free(txt);

    setup_windows_real(&m);
    k[5] ^= 1;
    CHECK(run_opts(&m, &o, &res, &txt) == 0);
    CHECK(res.key_check == FP_KEYCHK_MISMATCH);
    free(txt);

    setup_windows_real(&m);
    m.hash.status = 1;
    CHECK(run_opts(&m, &o, &res, &txt) == 0);
    CHECK(res.key_check == FP_KEYCHK_NO_HASH);
    free(txt);

    /* the check adds no USB traffic */
    setup_windows_real(&m);
    CHECK(run(&m, &res, &txt) == 0);
    before = m.ncmds;
    free(txt);
    setup_windows_real(&m);
    CHECK(run_opts(&m, &o, &res, &txt) == 0);
    CHECK(m.ncmds == before);
    free(txt);
}


static void test_write_gate(void)
{
    mock_dev m; fp_io io;
    uint8_t tlv[FP_PAIR_TLV_MAX];
    mock_init(&m); mock_attach(&m, &io);
    /* gate closed: fp_mcu_write refuses and nothing reaches the device */
    fp_write_enabled = 0;
    CHECK(fp_cmd_allowed(FP_CMD_MCU_WRITE) == 0);
    CHECK(fp_mcu_write(&io, tlv, 16) == -10);
    CHECK(m.writes == 0);
    /* firmware/erase/config can never be sent, gate open or not */
    fp_write_enabled = 1;
    CHECK(fp_cmd_allowed(0xA4) == 0);   /* ClearApp - firmware erase */
    CHECK(fp_cmd_allowed(0xF0) == 0);   /* fw slice */
    CHECK(fp_cmd_allowed(0xF4) == 0);   /* fw finish */
    CHECK(fp_cmd_allowed(FP_CMD_MCU_WRITE) == 1);
    fp_write_enabled = 0;
}

static void test_pair_build_and_verify(void)
{
    mock_dev m; fp_io io;
    uint8_t psk[32], tlv[FP_PAIR_TLV_MAX], want[32], got[32];
    for (int i = 0; i < 32; i++) psk[i] = (uint8_t)(0x11 * i + 3);

    int n = fp_pair_build_tlv(psk, tlv, sizeof(tlv));
    CHECK(n > 0 && (n % 4) == 0);
    /* TLV carries both records and the 102-byte white-box blob */
    CHECK((uint32_t)(tlv[0]|(tlv[1]<<8)|(tlv[2]<<16)|((uint32_t)tlv[3]<<24)) == FP_DT_PSK_SEAL);

    mock_init(&m); mock_attach(&m, &io);
    CHECK(m.wb.status == 1 && m.hash.status == 1);   /* fresh reader: no key */

    fp_write_enabled = 1;
    CHECK(fp_mcu_write(&io, tlv, (uint16_t)n) == 0);
    fp_write_enabled = 0;
    CHECK(m.writes == 1);
    CHECK(m.wb.status == 0 && m.hash.status == 0);    /* reader now holds a key */

    /* the reader's hash must equal SHA-256 of our white-box envelope */
    CHECK(fp_key_hash(psk, want) == 0);
    int present = 0;
    uint8_t buf[256]; uint16_t bl = sizeof(buf); int st = -1;
    CHECK(fp_mcu_read(&io, FP_DT_PSK_HASH, buf, &bl, &st) == 0 && st == 0 && bl >= 40);
    memcpy(got, buf + 8, 32);
    CHECK(memcmp(want, got, 32) == 0);
    (void)present;

    /* a different key must NOT verify */
    uint8_t other[32]; memcpy(other, psk, 32); other[0] ^= 0xFF;
    CHECK(fp_key_hash(other, want) == 0);
    CHECK(memcmp(want, got, 32) != 0);
}


static void test_tls_b0_frame(void)
{
    mock_dev m; fp_io io;
    uint8_t rec[20];
    mock_init(&m); mock_attach(&m, &io);
    for (int i = 0; i < 20; i++) rec[i] = (uint8_t)(0x16 + i);
    rec[0] = 22;                                   /* TLS handshake content type */
    CHECK(fp_send_tls_frame(&io, rec, 20) == 0);
    CHECK(m.last_frame_len == 24);
    CHECK(m.last_frame[0] == 0xB0);
    CHECK((m.last_frame[1] | (m.last_frame[2] << 8)) == 20);
    CHECK(m.last_frame[3] == (uint8_t)(m.last_frame[0] + m.last_frame[1] + m.last_frame[2]));
    CHECK(memcmp(m.last_frame + 4, rec, 20) == 0);
}

static void test_tls_config(void)
{
    uint8_t psk[32];
    char cipher[64] = "", ver[16] = "";
    for (int i = 0; i < 32; i++) psk[i] = (uint8_t)(0x20 + i);
    /* our PSK server completes against an OpenSSL PSK client with this key */
    CHECK(fp_tls_selftest(psk, 0, cipher, sizeof(cipher), ver, sizeof(ver)) == 0);
    CHECK(strcmp(cipher, "PSK-AES128-GCM-SHA256") == 0);
    CHECK(strncmp(ver, "TLSv1.2", 7) == 0);
    /* a wrong key must fail to complete (selftest returns 0 = expected failure) */
    CHECK(fp_tls_selftest(psk, 1, NULL, 0, NULL, 0) == 0);
}


static void test_crc32(void)
{
    uint8_t v[16];
    for (int i = 0; i < 16; i++) v[i] = (uint8_t)i;
    CHECK(fp_crc32_mpeg2(v, 16, 0xFFFFFFFFu) == 0xa97aff4dU);
}

static void test_unpack12(void)
{
    uint8_t in[6] = { 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC };
    uint8_t out[FP_IMG16_BYTES];
    memset(out, 0, sizeof(out));
    fp_unpack12_transpose(in, 6, out);
    /* k=0..3 map to dst = k/64 + 80*(k%64): 0,80,160,240 */
    CHECK((out[2*0]   | (out[2*0+1]  <<8)) == 0x234);
    CHECK((out[2*80]  | (out[2*80+1] <<8)) == 0x781);
    CHECK((out[2*160] | (out[2*160+1]<<8)) == 0xc56);
    CHECK((out[2*240] | (out[2*240+1]<<8)) == 0x9ab);
}

static void test_imgproc_stretch(void)
{
    uint8_t img16[FP_IMG16_BYTES];
    uint8_t g8[FP_IMG_PX];
    for (int i = 0; i < FP_IMG_PX; i++) {       /* ramp 0..4095 across pixels */
        uint16_t v = (uint16_t)((uint32_t)i * 4095 / (FP_IMG_PX - 1));
        img16[2*i] = (uint8_t)v; img16[2*i+1] = (uint8_t)(v >> 8);
    }
    fp_img16_to8(img16, FP_IMG_W, FP_IMG_H, g8);
    CHECK(g8[0] == 0);                          /* low end -> black */
    CHECK(g8[FP_IMG_PX - 1] == 255);            /* high end -> white */
    CHECK(g8[FP_IMG_PX / 2] > 100 && g8[FP_IMG_PX / 2] < 160);  /* mid-ish */
}

/* Build a wire image payload: [cmd][v19][5 hdr][7680 packed][4 crc] (+0x88 by mock). */
static uint16_t build_image_data(uint8_t *data /* >=7689 */, uint8_t *expect16)
{
    uint8_t packed[FP_PACKED_BYTES];
    for (unsigned i = 0; i < FP_PACKED_BYTES; i++)
        packed[i] = (uint8_t)(i * 31 + 7);
    memset(data, 0, 5);                          /* 5-byte header, data[0]!=0xAA */
    memcpy(data + 5, packed, FP_PACKED_BYTES);
    uint32_t c = fp_crc32_mpeg2(packed, FP_PACKED_BYTES, 0xFFFFFFFFu);
    uint8_t *crc = data + 5 + FP_PACKED_BYTES;   /* half-word big-endian store */
    crc[0] = (uint8_t)(c >> 8); crc[1] = (uint8_t)c;
    crc[2] = (uint8_t)(c >> 24); crc[3] = (uint8_t)(c >> 16);
    if (expect16)
        fp_unpack12_transpose(packed, FP_PACKED_BYTES, expect16);
    return (uint16_t)(5 + FP_PACKED_BYTES + 4);  /* 7689 */
}

static void test_parse_image(void)
{
    uint8_t data[7689], p[7700], exp[FP_IMG16_BYTES], got[FP_IMG16_BYTES];
    uint16_t dlen = build_image_data(data, exp);
    uint16_t v19 = (uint16_t)(dlen + 1);         /* +1 trailing byte (0x88) */
    p[0] = 0x20;                                  /* cmd0 == 2 */
    p[1] = (uint8_t)v19; p[2] = (uint8_t)(v19 >> 8);
    memcpy(p + 3, data, dlen);
    p[3 + dlen] = 0x88;
    uint16_t size = 0;
    CHECK(fp_parse_image_payload(p, (uint16_t)(3 + v19), got, FP_IMG16_BYTES, &size) == 0);
    CHECK(size == FP_IMG16_BYTES);
    CHECK(memcmp(got, exp, FP_IMG16_BYTES) == 0);
}

static void test_capture_plaintext(void)
{
    mock_dev m; fp_io io;
    uint8_t exp[FP_IMG16_BYTES], got[FP_IMG16_BYTES];
    mock_init(&m); mock_attach(&m, &io);
    /* stage the image the mock returns on SetMode Image (0x20), plaintext path */
    uint8_t data[7689];
    uint16_t dlen = build_image_data(data, exp);
    m.img_payload_len = dlen;
    memcpy(m.img_payload, data, dlen);
    uint16_t size = 0;
    CHECK(fp_capture_image_direct(NULL, &io, got, &size, 3000) == 0);
    CHECK(size == FP_IMG16_BYTES);
    CHECK(memcmp(got, exp, FP_IMG16_BYTES) == 0);
    CHECK(mock_saw_cmd(&m, 0x20));
}


static void test_fdt_classify(void)
{
    fp_sensor_state st;
    static uint8_t base[FP_IMG16_BYTES], frame[FP_IMG16_BYTES];
    memset(&st, 0, sizeof(st));
    st.sensor_type = 12; st.w = FP_IMG_W; st.h = FP_IMG_H;
    st.fdt_delta = 21; st.fdt_tcode = 128;

    /* flat baseline ~1500 */
    for (int i = 0; i < FP_IMG_PX; i++) { base[2*i] = (uint8_t)(1500 & 0xff); base[2*i+1] = (uint8_t)(1500 >> 8); }
    memcpy(st.img_base, base, sizeof(base));

    /* no baseline marked -> cannot judge */
    CHECK(fp_fdt_check_finger(&st, base) == -1);
    st.img_base_valid = 1;

    /* identical frame -> void (no structured difference) */
    memcpy(frame, base, sizeof(frame));
    CHECK(fp_fdt_check_finger(&st, frame) == 2);

    /* ridge-like structured frame: strong alternating contrast -> finger */
    for (int r = 0; r < FP_IMG_H; r++)
        for (int c = 0; c < FP_IMG_W; c++) {
            int i = r * FP_IMG_W + c;
            uint16_t v = (uint16_t)((c & 1) ? 400 : 2600);   /* big swings vs 1500 base */
            frame[2*i] = (uint8_t)v; frame[2*i+1] = (uint8_t)(v >> 8);
        }
    int res = fp_fdt_check_finger(&st, frame);
    CHECK(res == 1 || res == 3);   /* detected as a real touch (finger or bad), not void/temp */
    CHECK(res != 2 && res != 0);
}


static void fill_img(uint8_t *g, int seed)
{
    for (int i = 0; i < FP_IMG_PX; i++)
        g[i] = (uint8_t)((i * 7 + seed * 101) & 0xff);
}

static void test_tmpl_store(void)
{
    fp_tmpl t, u;
    uint8_t *buf; size_t len;
    fp_tmpl_init(&t);
    uint8_t a[50], b[80];
    memset(a, 0xAB, sizeof(a)); memset(b, 0xCD, sizeof(b));
    CHECK(fp_tmpl_add(&t, a, sizeof(a)) == 0);
    CHECK(fp_tmpl_add(&t, b, sizeof(b)) == 0);
    CHECK(t.count == 2);
    CHECK(fp_tmpl_serialize(&t, &buf, &len) == 0);
    CHECK(fp_tmpl_parse(buf, len, &u) == 0);
    CHECK(u.count == 2 && u.blob_len[0] == 50 && u.blob_len[1] == 80);
    CHECK(memcmp(u.blob[0], a, 50) == 0 && memcmp(u.blob[1], b, 80) == 0);
    /* truncated buffer rejected */
    fp_tmpl v;
    CHECK(fp_tmpl_parse(buf, len - 1, &v) != 0);
    free(buf); fp_tmpl_free(&t); fp_tmpl_free(&u);
}

static void test_enroll_verify(void)
{
    fp_tmpl t;
    uint8_t finger[FP_IMG_PX], same[FP_IMG_PX], other[FP_IMG_PX], flat[FP_IMG_PX];
    fill_img(finger, 1); memcpy(same, finger, sizeof(same)); fill_img(other, 99);
    memset(flat, 128, sizeof(flat));

    fp_tmpl_init(&t);
    /* a flat image has too few features and must be rejected */
    int kp = fp_enroll_add_image(&t, flat, FP_IMG_W, FP_IMG_H);
    CHECK(kp < FP_ENROLL_MIN_KEYPOINTS && t.count == 0);
    /* a structured image enrolls */
    kp = fp_enroll_add_image(&t, finger, FP_IMG_W, FP_IMG_H);
    CHECK(kp >= FP_ENROLL_MIN_KEYPOINTS && t.count == 1);

    int sg = fp_verify_image(&t, same, FP_IMG_W, FP_IMG_H);
    int so = fp_verify_image(&t, other, FP_IMG_W, FP_IMG_H);
    CHECK(sg >= fp_sigfm_threshold());   /* same finger matches */
    CHECK(so <  fp_sigfm_threshold());   /* a different image does not */
    fp_tmpl_free(&t);
}

static void test_img_enhance(void)
{
    uint8_t in[FP_IMG_PX], out[FP_IMG_PX];
    for (int i = 0; i < FP_IMG_PX; i++) in[i] = (uint8_t)(i % 80 < 40 ? 100 : 160);
    fp_img_enhance(in, out, FP_IMG_W, FP_IMG_H, 0.8f, 1.5f);
    int changed = 0;
    for (int i = 0; i < FP_IMG_PX; i++) if (out[i] != in[i]) changed = 1;
    CHECK(changed);                      /* sharpening alters the edge region */
    for (int i = 0; i < FP_IMG_PX; i++) CHECK(out[i] <= 255);   /* stays in range */
}


static void test_enroll_duplicate(void)
{
    fp_tmpl t;
    uint8_t a[FP_IMG_PX], b[FP_IMG_PX];
    int best = -1;
    fill_img(a, 1); fill_img(b, 50);
    fp_tmpl_init(&t);
    CHECK(fp_enroll_add_image_ex(&t, a, FP_IMG_W, FP_IMG_H, 15, &best) >= FP_ENROLL_MIN_KEYPOINTS);
    CHECK(t.count == 1);
    /* same placement again: rejected as a duplicate, not stored */
    CHECK(fp_enroll_add_image_ex(&t, a, FP_IMG_W, FP_IMG_H, 15, &best) == FP_ENROLL_DUPLICATE);
    CHECK(best >= 15 && t.count == 1);
    /* a different placement is accepted */
    CHECK(fp_enroll_add_image_ex(&t, b, FP_IMG_W, FP_IMG_H, 15, &best) >= FP_ENROLL_MIN_KEYPOINTS);
    CHECK(best < 15 && t.count == 2);
    /* dup check off (0): same image is stored */
    CHECK(fp_enroll_add_image_ex(&t, a, FP_IMG_W, FP_IMG_H, 0, NULL) >= FP_ENROLL_MIN_KEYPOINTS);
    CHECK(t.count == 3);
    fp_tmpl_free(&t);
}

static void test_wait_finger_up(void)
{
    mock_dev m; fp_io io; fp_sensor_state st;
    memset(&st, 0, sizeof(st)); st.fdt_delta = 21;
    mock_init(&m); mock_attach(&m, &io);
    CHECK(fp_fdt_wait_finger_up(NULL, &io, &st, 1000) == -2);   /* nothing: times out */
    mock_push_fdt(&m, 0x2);                                     /* a down event is not a lift */
    mock_push_fdt(&m, 0x200);                                   /* the lift */
    CHECK(fp_fdt_wait_finger_up(NULL, &io, &st, 1000) == 0);
}


static long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

static void test_no_hang_with_finger_on(void)
{
    mock_dev m; fp_io io; fp_sensor_state st;
    static uint8_t img[FP_IMG16_BYTES];
    uint16_t size = 0;
    memset(&st, 0, sizeof(st)); st.fdt_delta = 21; st.w = FP_IMG_W; st.h = FP_IMG_H;
    mock_init(&m); mock_attach(&m, &io);
    m.stream_irq = 0x2;                       /* finger resting: endless "down" events */

    long t0 = now_ms();
    CHECK(fp_capture_image_direct(NULL, &io, img, &size, 400) == -2);
    CHECK(now_ms() - t0 < 2000);              /* returned on time, no hang */

    t0 = now_ms();
    CHECK(fp_fdt_sample_base(NULL, &io, &st) == -2);   /* reports "finger on sensor" */
    CHECK(now_ms() - t0 < 8000);
    CHECK(!st.base_valid);

    t0 = now_ms();
    CHECK(fp_fdt_wait_finger_up(NULL, &io, &st, 400) == -2);
    CHECK(now_ms() - t0 < 2000);
}

static void test_sigfm_pipeline(void)
{
    static uint8_t base[FP_IMG16_BYTES], frame[FP_IMG16_BYTES];
    uint8_t out[FP_IMG_PX], noflat[FP_IMG_PX];
    /* strong fixed background step (500 vs 3500) + ridges of +-100 */
    for (int r = 0; r < FP_IMG_H; r++)
        for (int c = 0; c < FP_IMG_W; c++) {
            int i = r * FP_IMG_W + c;
            int b = c < FP_IMG_W / 2 ? 500 : 3500;
            int f = b + ((c / 3) & 1 ? 100 : -100);
            base[2*i] = (uint8_t)b; base[2*i+1] = (uint8_t)(b >> 8);
            frame[2*i] = (uint8_t)f; frame[2*i+1] = (uint8_t)(f >> 8);
        }
    fp_img16_to8_sigfm(frame, base, FP_IMG_W, FP_IMG_H, 1, out);
    /* with the baseline removed, both halves keep full ridge contrast */
    int lmin = 255, lmax = 0, rmin = 255, rmax = 0;
    for (int r = 8; r < FP_IMG_H - 8; r++)
        for (int c = 8; c < FP_IMG_W - 8; c++) {
            int v = out[r * FP_IMG_W + c];
            if (c < FP_IMG_W / 2) { if (v < lmin) lmin = v; if (v > lmax) lmax = v; }
            else                  { if (v < rmin) rmin = v; if (v > rmax) rmax = v; }
        }
    CHECK(lmax - lmin > 150 && rmax - rmin > 150);

    /* without baseline/flatfield the background step swamps one half */
    fp_img16_to8_sigfm(frame, NULL, FP_IMG_W, FP_IMG_H, 0, noflat);
    int lmin2 = 255, lmax2 = 0;
    for (int r = 8; r < FP_IMG_H - 8; r++)
        for (int c = 8; c < FP_IMG_W / 2 - 8; c++) {
            int v = noflat[r * FP_IMG_W + c];
            if (v < lmin2) lmin2 = v;
            if (v > lmax2) lmax2 = v;
        }
    CHECK(lmax2 - lmin2 < lmax - lmin);

    /* frame identical to the baseline -> uniform (nothing but the offset) */
    fp_img16_to8_sigfm(base, base, FP_IMG_W, FP_IMG_H, 1, out);
    int umin = 255, umax = 0;
    for (int i = 0; i < FP_IMG_PX; i++) { if (out[i] < umin) umin = out[i]; if (out[i] > umax) umax = out[i]; }
    CHECK(umax - umin <= 2);
}


/* ---- 0.10: learned template areas, saved baseline, self-healing capture ---- */

static void test_tmpl_learned(void)
{
    fp_tmpl t, u;
    uint8_t blob[16];
    fp_tmpl_init(&t);
    for (int i = 0; i < 3; i++) { memset(blob, 0x10 + i, sizeof(blob)); CHECK(fp_tmpl_add(&t, blob, 16) == 0); }
    /* fill the learned slots, then one more: the oldest learned one goes */
    for (int i = 0; i < FP_TMPL_MAX_LEARNED + 1; i++) {
        memset(blob, 0x80 + i, sizeof(blob));
        CHECK(fp_tmpl_add_learned(&t, blob, 16) == 0);
    }
    CHECK(fp_tmpl_count_learned(&t) == FP_TMPL_MAX_LEARNED);
    CHECK(t.count == 3 + FP_TMPL_MAX_LEARNED);
    for (int i = 0; i < 3; i++) CHECK(!t.learned[i] && t.blob[i][0] == 0x10 + i);   /* enrolled kept */
    CHECK(t.learned[3] && t.blob[3][0] == 0x81);                                    /* 0x80 dropped */
    CHECK(t.blob[t.count - 1][0] == 0x80 + FP_TMPL_MAX_LEARNED);

    /* v2 round trip keeps the kinds */
    uint8_t *buf; size_t len;
    CHECK(fp_tmpl_serialize(&t, &buf, &len) == 0);
    CHECK(fp_tmpl_parse(buf, len, &u) == 0);
    CHECK(u.count == t.count && fp_tmpl_count_learned(&u) == FP_TMPL_MAX_LEARNED);
    CHECK(!u.learned[0] && u.learned[3]);
    fp_tmpl_free(&u);
    CHECK(fp_tmpl_parse(buf, len - 1, &u) != 0);
    free(buf);

    /* a version-1 file (no flags) still loads, as all enrolled */
    uint8_t v1[12 + 4 + 5] = { 'H','T','F','P', 1,0,0,0, 1,0,0,0, 5,0,0,0, 1,2,3,4,5 };
    CHECK(fp_tmpl_parse(v1, sizeof(v1), &u) == 0);
    CHECK(u.count == 1 && u.blob_len[0] == 5 && !u.learned[0]);
    fp_tmpl_free(&u);
    /* absurd count rejected before allocating */
    uint8_t big[12] = { 'H','T','F','P', 2,0,0,0, 0xFF,0xFF,0,0 };
    CHECK(fp_tmpl_parse(big, sizeof(big), &u) != 0);

    /* enrolled slots are capped separately from learned ones */
    fp_tmpl_free(&t); fp_tmpl_init(&t);
    for (int i = 0; i < FP_TMPL_MAX_ENROLLED; i++) CHECK(fp_tmpl_add(&t, blob, 16) == 0);
    CHECK(fp_tmpl_add(&t, blob, 16) != 0);
    CHECK(fp_tmpl_add_learned(&t, blob, 16) == 0);
    fp_tmpl_free(&t);
}

static void test_verify_learn(void)
{
    fp_tmpl t;
    uint8_t a[FP_IMG_PX], b[FP_IMG_PX];
    int learned = -1;
    fill_img(a, 1); fill_img(b, 77);
    fp_tmpl_init(&t);
    CHECK(fp_enroll_add_image(&t, a, FP_IMG_W, FP_IMG_H) >= FP_ENROLL_MIN_KEYPOINTS);
    /* strong match, below the duplicate cut-off: learned */
    CHECK(fp_verify_learn(&t, a, FP_IMG_W, FP_IMG_H, 10, 25, &learned) == 20);
    CHECK(learned == 1 && t.count == 2 && fp_tmpl_count_learned(&t) == 1);
    /* a near-copy of what's stored adds nothing */
    CHECK(fp_verify_learn(&t, a, FP_IMG_W, FP_IMG_H, 10, 20, &learned) == 20);
    CHECK(learned == 0 && t.count == 2);
    /* learning off */
    CHECK(fp_verify_learn(&t, a, FP_IMG_W, FP_IMG_H, 0, 25, &learned) == 20);
    CHECK(learned == 0 && t.count == 2);
    /* a non-match is never learned */
    CHECK(fp_verify_learn(&t, b, FP_IMG_W, FP_IMG_H, 10, 25, &learned) < 10);
    CHECK(learned == 0 && t.count == 2);
    fp_tmpl_free(&t);
    /* env: learning off, and a learn floor below the accept threshold is raised */
    setenv("GOODIX_LEARN", "0", 1);
    CHECK(fp_learn_min_score() == 0);
    unsetenv("GOODIX_LEARN");
    setenv("GOODIX_LEARN_MIN_SCORE", "1", 1);
    CHECK(fp_learn_min_score() == fp_sigfm_threshold());
    unsetenv("GOODIX_LEARN_MIN_SCORE");
    CHECK(fp_learn_min_score() == FP_LEARN_DEFAULT_MIN);
    CHECK(fp_sigfm_threshold() == 20);
}

static void test_base_store(void)
{
    static fp_sensor_state st, back;
    static uint8_t buf[FP_BASE_FILE_BYTES + 8];
    uint8_t otp[64], otp2[64];
    for (int i = 0; i < 64; i++) { otp[i] = (uint8_t)(i * 3); otp2[i] = otp[i]; }
    otp2[17] ^= 1;
    memset(&st, 0, sizeof(st));
    CHECK(fp_base_serialize(&st, 0x2504, otp, 64, buf, sizeof(buf)) < 0);   /* nothing to save */
    for (int i = 0; i < 12; i++) st.down_base[i] = (uint8_t)(0x40 + i);
    for (int i = 0; i < FP_IMG16_BYTES; i++) st.img_base[i] = (uint8_t)(i * 13);
    st.base_valid = st.img_base_valid = 1;
    int n = fp_base_serialize(&st, 0x2504, otp, 64, buf, sizeof(buf));
    CHECK(n == FP_BASE_FILE_BYTES);
    memset(&back, 0, sizeof(back));
    CHECK(fp_base_parse(buf, (size_t)n, 0x2504, otp, 64, &back) == 0);
    CHECK(back.base_valid && back.img_base_valid && back.base_proven && !back.base_dirty);
    CHECK(memcmp(back.down_base, st.down_base, 12) == 0);
    CHECK(memcmp(back.img_base, st.img_base, FP_IMG16_BYTES) == 0);
    memset(&back, 0, sizeof(back));
    CHECK(fp_base_parse(buf, (size_t)n, 0x2505, otp, 64, &back) == -2);    /* other chip */
    CHECK(fp_base_parse(buf, (size_t)n, 0x2504, otp2, 64, &back) == -2);   /* other reader */
    CHECK(!back.base_valid);
    CHECK(fp_base_parse(buf, (size_t)n - 1, 0x2504, otp, 64, &back) == -1);
    buf[0] ^= 0xFF;
    CHECK(fp_base_parse(buf, (size_t)n, 0x2504, otp, 64, &back) == -1);
}

/* Pack a row-major 80x64 12-bit image into the reader's wire format. */
static uint16_t pack_image(const uint16_t *px16, uint8_t *data /* >= 7689 */)
{
    uint8_t *p = data + 5;
    memset(data, 0, 5);
    for (unsigned g = 0; g < FP_IMG_PX / 4; g++) {
        uint16_t v[4];
        for (int t = 0; t < 4; t++) {
            unsigned k = g * 4 + (unsigned)t;
            v[t] = px16[k / 64 + 80 * (k % 64)] & 0xFFF;
        }
        uint8_t *o = p + g * 6;
        o[1] = (uint8_t)v[0];
        o[0] = (uint8_t)((v[0] >> 8) | ((v[1] & 0xF) << 4));
        o[3] = (uint8_t)(v[1] >> 4);
        o[2] = (uint8_t)v[2];
        o[5] = (uint8_t)((v[2] >> 8) | ((v[3] & 0xF) << 4));
        o[4] = (uint8_t)(v[3] >> 4);
    }
    uint32_t c = fp_crc32_mpeg2(p, FP_PACKED_BYTES, 0xFFFFFFFFu);
    uint8_t *crc = p + FP_PACKED_BYTES;
    crc[0] = (uint8_t)(c >> 8); crc[1] = (uint8_t)c;
    crc[2] = (uint8_t)(c >> 24); crc[3] = (uint8_t)(c >> 16);
    return (uint16_t)(5 + FP_PACKED_BYTES + 4);
}

static int notes[16], nnotes;
static void rec_note(void *ctx, int n) { (void)ctx; if (nnotes < 16) notes[nnotes++] = n; }

static void stage_images(mock_dev *m)
{
    static uint16_t flat[FP_IMG_PX], ridges[FP_IMG_PX];
    static uint8_t data[7689];
    for (int r = 0; r < FP_IMG_H; r++)
        for (int c = 0; c < FP_IMG_W; c++) {
            flat[r * FP_IMG_W + c] = 1500;
            ridges[r * FP_IMG_W + c] = (uint16_t)(450 + (c % 4) * 700 + (r * 13 + c * 7) % 300);
        }
    uint8_t exp[FP_IMG16_BYTES];
    uint16_t n = pack_image(ridges, data);
    /* the packer is the exact inverse of the unpacker */
    fp_unpack12_transpose(data + 5, FP_PACKED_BYTES, exp);
    CHECK((exp[0] | (exp[1] << 8)) == 450 && (exp[2] | (exp[3] << 8)) == 1157);
    memcpy(m->img_payload, data, n); m->img_payload_len = n;
    n = pack_image(flat, data);
    memcpy(m->base_payload, data, n); m->base_payload_len = n;
}

static void test_capture_press_recovers(void)
{
    static mock_dev m; fp_io io; static fp_sensor_state st;
    static uint8_t img[FP_IMG16_BYTES];
    uint16_t size = 0;
    mock_init(&m); mock_attach(&m, &io);
    stage_images(&m);
    m.manual_sample = 1;
    /* Start from a "poisoned" baseline: the first arm never reports the press
     * (as when a finger rested on the reader at start-up); after the capture
     * recalibrates, the next arm does. */
    memset(&st, 0, sizeof(st));
    st.sensor_type = 12; st.w = FP_IMG_W; st.h = FP_IMG_H; st.fdt_delta = 21; st.fdt_tcode = 128;
    CHECK(fp_fdt_recalibrate(NULL, &io, &st, NULL, NULL) == 0);
    CHECK(st.base_valid && st.img_base_valid && !st.base_proven);
    m.down_on_arm = 2;
    nnotes = 0;
    long t0 = now_ms();
    int r = fp_capture_press(NULL, &io, &st, img, &size, 8000, 400, rec_note, NULL);
    CHECK(r == 0 && size == FP_IMG16_BYTES);
    CHECK(now_ms() - t0 < 4000);
    CHECK(nnotes >= 2 && notes[0] == FP_NOTE_NO_FINGER && notes[nnotes - 1] == FP_NOTE_READY);
    CHECK(m.arms == 2 && mock_saw_cmd(&m, 0x36));
    CHECK(st.base_proven && st.base_dirty);            /* proven clean: worth saving */
    CHECK((img[0] | (img[1] << 8)) == 450);

    /* A trusted, saved baseline captures on the first arm with no notes. */
    mock_init(&m); mock_attach(&m, &io); stage_images(&m);
    m.manual_sample = 1; m.down_on_arm = 1;
    st.base_dirty = 0; nnotes = 0;
    CHECK(fp_capture_press(NULL, &io, &st, img, &size, 8000, 400, rec_note, NULL) == 0);
    CHECK(nnotes == 0 && m.arms == 1 && !st.base_dirty);
}

static void test_capture_press_gives_up(void)
{
    static mock_dev m; fp_io io; static fp_sensor_state st;
    static uint8_t img[FP_IMG16_BYTES];
    uint16_t size = 0;

    /* nobody ever presses: returns on time, never hangs */
    mock_init(&m); mock_attach(&m, &io); stage_images(&m);
    m.manual_sample = 1;
    memset(&st, 0, sizeof(st));
    st.w = FP_IMG_W; st.h = FP_IMG_H; st.fdt_delta = 21; st.fdt_tcode = 128;
    CHECK(fp_fdt_recalibrate(NULL, &io, &st, NULL, NULL) == 0);
    long t0 = now_ms();
    nnotes = 0;
    CHECK(fp_capture_press(NULL, &io, &st, img, &size, 4500, 600, rec_note, NULL) == -2);
    CHECK(now_ms() - t0 < 6000);
    CHECK(nnotes >= 1 && notes[0] == FP_NOTE_NO_FINGER);
    CHECK(!st.base_proven);

    /* the reader keeps firing on empty frames (stale baseline): rejects are
     * reported and the baseline retaken, not looped on forever */
    mock_init(&m); mock_attach(&m, &io); stage_images(&m);
    m.manual_sample = 1; m.down_on_arm = 1; m.down_every_arm = 1;
    memcpy(m.img_payload, m.base_payload, m.base_payload_len);   /* "finger" frame is empty */
    m.img_payload_len = m.base_payload_len;
    nnotes = 0; t0 = now_ms();
    CHECK(fp_capture_press(NULL, &io, &st, img, &size, 4500, 600, rec_note, NULL) == -2);
    CHECK(now_ms() - t0 < 6000);
    CHECK(nnotes >= 1 && notes[0] == FP_NOTE_REJECTS);

    /* a finger stays on the reader through a recalibration: reported, not hung */
    mock_init(&m); mock_attach(&m, &io);
    m.stream_irq = 0x2;
    nnotes = 0; t0 = now_ms();
    CHECK(fp_fdt_recalibrate(NULL, &io, &st, rec_note, NULL) == -2);
    CHECK(now_ms() - t0 < 30000);
    CHECK(nnotes == 4 && notes[0] == FP_NOTE_FINGER_ON);
}


/* ---- 0.11: daemon pieces (store, Touch ID rules, engine on the simulated reader) ---- */

static char g_tmp[256];
static void make_tmp(void)
{
    if (g_tmp[0]) return;
    /* a new, empty folder every run (a reused pid once found an old run's fingers here) */
    snprintf(g_tmp, sizeof(g_tmp), "/tmp/hfp-test-XXXXXX");
    if (!mkdtemp(g_tmp)) { perror("mkdtemp"); exit(1); }
}

static void test_store(void)
{
    char root[300];
    fp_tmpl t, u;
    hfp_finger f[8];
    uint8_t blob[32];
    int id1 = 0, id2 = 0, id3 = 0;
    make_tmp();
    snprintf(root, sizeof(root), "%s/users", g_tmp);
    CHECK(hfp_store_init(root) == 0);
    CHECK(hfp_label_ok("Right index") && hfp_label_ok("Sağ işaret parmağı"));
    CHECK(!hfp_label_ok("") && !hfp_label_ok("a\tb") && !hfp_label_ok("line\n"));
    char longl[80]; memset(longl, 'x', 70); longl[70] = 0;
    CHECK(!hfp_label_ok(longl));

    CHECK(hfp_store_list(501, f, 8) == 0 && hfp_store_count(501) == 0);
    fp_tmpl_init(&t);
    memset(blob, 7, sizeof(blob));
    CHECK(fp_tmpl_add(&t, blob, sizeof(blob)) == 0);
    CHECK(hfp_store_add(501, "Index", &t, &id1) == 0 && id1 == 1);
    CHECK(hfp_store_add(501, "Thumb", &t, &id2) == 0 && id2 == 2);
    CHECK(hfp_store_add(502, "Other user", &t, &id3) == 0 && id3 == 1);
    CHECK(hfp_store_add(501, "bad\tlabel", &t, NULL) != 0);
    CHECK(hfp_store_list(501, f, 8) == 2 && f[0].id == 1 && !strcmp(f[1].label, "Thumb"));
    CHECK(hfp_store_count(501) == 2 && hfp_store_count(502) == 1 && hfp_store_count(503) == 0);
    /* learned areas are reported; save only overwrites existing fingers */
    CHECK(fp_tmpl_add_learned(&t, blob, sizeof(blob)) == 0);
    CHECK(hfp_store_save(501, 2, &t) == 0);
    CHECK(hfp_store_save(501, 9, &t) != 0);
    CHECK(hfp_store_list(501, f, 8) == 2 && f[1].learned == 1 && f[0].learned == 0);
    CHECK(hfp_store_load(501, 2, &u) == 0 && u.count == 2);
    fp_tmpl_free(&u);
    CHECK(hfp_store_rename(501, 1, "Left index") == 0);
    CHECK(hfp_store_rename(501, 7, "nope") == -2);
    CHECK(hfp_store_list(501, f, 8) == 2 && !strcmp(f[0].label, "Left index"));
    /* remove: the id is not reused while... and the next one continues */
    CHECK(hfp_store_remove(501, 1) == 0);
    CHECK(hfp_store_remove(501, 1) == -2);
    CHECK(hfp_store_list(501, f, 8) == 1 && f[0].id == 2 && hfp_store_count(501) == 1);
    CHECK(hfp_store_add(501, "Middle", &t, &id1) == 0 && id1 == 3);
    CHECK(hfp_store_count(501) == hfp_store_list(501, f, 8));
    uid_t users[8];
    CHECK(hfp_store_users(users, 8) == 2);
    /* files are private */
    struct stat sb; char p[400];
    snprintf(p, sizeof(p), "%s/501/3.tmpl", root);
    CHECK(stat(p, &sb) == 0 && (sb.st_mode & 0777) == 0600);
    snprintf(p, sizeof(p), "%s/501", root);
    CHECK(stat(p, &sb) == 0 && (sb.st_mode & 0777) == 0700);
    fp_tmpl_free(&t);
}

static void test_policy(void)
{
    hfp_policy p, q;
    char path[300];
    int64_t boot = 1000, t0 = 5000;
    hfp_policy_init(&p, boot);
    CHECK(hfp_policy_check(&p, 501, t0) == HFP_POL_RESTART);        /* after startup */
    CHECK(!strcmp(hfp_policy_reason(HFP_POL_RESTART), HFP_REASON_RESTART));
    hfp_policy_password_ok(&p, 501, t0);
    CHECK(hfp_policy_check(&p, 501, t0 + 10) == HFP_POL_OK);
    CHECK(hfp_policy_check(&p, 502, t0 + 10) == HFP_POL_RESTART);   /* per user */
    /* 48 hours */
    CHECK(hfp_policy_check(&p, 501, t0 + 48 * 3600) == HFP_POL_OK);
    CHECK(hfp_policy_check(&p, 501, t0 + 48 * 3600 + 1) == HFP_POL_48H);
    /* 5 unrecognised fingers in a row; a match in between resets the count */
    for (int i = 0; i < 4; i++) CHECK(hfp_policy_failed(&p, 501, t0) == HFP_POL_OK);
    hfp_policy_matched(&p, 501);
    for (int i = 0; i < 4; i++) CHECK(hfp_policy_failed(&p, 501, t0) == HFP_POL_OK);
    CHECK(hfp_policy_failed(&p, 501, t0) == HFP_POL_ATTEMPTS);
    hfp_policy_matched(&p, 501);    /* (a match can't happen while locked out; just the API) */
    for (int i = 0; i < 5; i++) hfp_policy_failed(&p, 501, t0);
    CHECK(hfp_policy_check(&p, 501, t0) == HFP_POL_ATTEMPTS);
    hfp_policy_password_ok(&p, 501, t0 + 20);                       /* password clears it */
    CHECK(hfp_policy_check(&p, 501, t0 + 30) == HFP_POL_OK);
    /* logging out: the password again (0.14.1); the password clears it */
    hfp_policy_logout(&p, 501);
    CHECK(hfp_policy_check(&p, 501, t0 + 30) == HFP_POL_LOGOUT);
    CHECK(!strcmp(hfp_policy_reason(HFP_POL_LOGOUT), HFP_REASON_LOGOUT));
    hfp_policy_logout(&p, 777);                                    /* unknown user: no entry */
    CHECK(hfp_policy_check(&p, 777, t0 + 30) == HFP_POL_RESTART);
    hfp_policy_password_ok(&p, 501, t0 + 20);
    CHECK(hfp_policy_check(&p, 501, t0 + 30) == HFP_POL_OK);
    /* clock jumping far back is treated as "too long" */
    CHECK(hfp_policy_check(&p, 501, t0 - 10000) == HFP_POL_48H);

    /* persistence: same boot keeps it, a new boot forgets it */
    make_tmp();
    snprintf(path, sizeof(path), "%s/policy.bin", g_tmp);
    CHECK(hfp_policy_save(path, &p) == 0);
    CHECK(hfp_policy_load(path, &q, boot) == 0);
    CHECK(hfp_policy_check(&q, 501, t0 + 30) == HFP_POL_OK);
    CHECK(hfp_policy_load(path, &q, boot + 1) == 1);
    CHECK(hfp_policy_check(&q, 501, t0 + 30) == HFP_POL_RESTART);
    unlink(path);
    CHECK(hfp_policy_load(path, &q, boot) == 1);
    /* many users: the table never overflows */
    hfp_policy_init(&p, boot);
    for (int i = 0; i < HFP_POLICY_USERS + 10; i++) hfp_policy_password_ok(&p, (uid_t)(600 + i), t0 + i);
    CHECK(p.n == HFP_POLICY_USERS);
    CHECK(hfp_policy_check(&p, (uid_t)(600 + HFP_POLICY_USERS + 9), t0 + 100) == HFP_POL_OK);
}

/* engine on the simulated reader */
static mock_dev g_em;
static int mock_open(void *ctx, fp_io *io) { (void)ctx; mock_attach(&g_em, io); return 0; }
static int mock_open_missing(void *ctx, fp_io *io) { (void)ctx; (void)io; return -2; }
static void mock_close(void *ctx, fp_io *io) { (void)ctx; (void)io; }

static int n_events, n_progress, n_retry, n_fail_calls, stop_after;
static void ev_count(void *ctx, const hfp_event *e)
{
    (void)ctx; n_events++;
    if (!strcmp(e->ev, HFP_EV_PROGRESS)) n_progress++;
    if (!strcmp(e->ev, HFP_EV_RETRY)) n_retry++;
}
static int n_trace;
static void trace_count(const char *fmt, ...) { (void)fmt; n_trace++; }
static int fail_cb(void *ctx) { (void)ctx; n_fail_calls++; return stop_after && n_fail_calls >= stop_after; }

static void engine_mock_reset(void)
{
    mock_init(&g_em);
    stage_images(&g_em);
    g_em.manual_sample = 1;
    g_em.down_on_arm = 1; g_em.down_every_arm = 1;
    g_em.lift_on_arm = 1;
}

static int n_pauses, pause_answer;
static int pause_count(void *ctx) { (void)ctx; n_pauses++; return pause_answer; }

static void test_engine(void)
{
    hfp_engine e;
    hfp_transport tr = { mock_open, mock_close, NULL };
    char key[300], basep[300];
    make_tmp();
    snprintf(key, sizeof(key), "%s/psk.bin", g_tmp);
    snprintf(basep, sizeof(basep), "%s/baseline.bin", g_tmp);
    setenv("FP_BASE_PATH", basep, 1);
    unlink(key); unlink(basep);

    /* no reader */
    hfp_transport none = { mock_open_missing, mock_close, NULL };
    hfp_engine_init(&e, &none, key);
    CHECK(hfp_engine_begin(&e) == HFP_E_NO_DEVICE);

    /* a reader in its bootloader is never written to */
    engine_mock_reset();
    strcpy(g_em.version, "MILAN_ST411SEC_IAP_12501");
    hfp_engine_init(&e, &tr, key); e.use_tls = 0;
    CHECK(hfp_engine_begin(&e) == HFP_E_PAIRING && g_em.writes == 0 && !e.open);

    /* first session: the reader isn't ours -> paired once, key saved */
    engine_mock_reset();
    hfp_engine_init(&e, &tr, key); e.use_tls = 0;
    CHECK(hfp_engine_begin(&e) == 0 && e.open && e.repaired && g_em.writes == 1);
    struct stat sb;
    CHECK(stat(key, &sb) == 0 && (sb.st_mode & 0777) == 0600 && sb.st_size == 32);
    hfp_engine_end(&e);
    CHECK(!e.open);
    /* next session on the same reader: already ours, nothing written */
    CHECK(hfp_engine_begin(&e) == 0 && !e.repaired && g_em.writes == 1);
    hfp_engine_end(&e);
    int rep = -1;
    CHECK(hfp_engine_repair(&e, &rep) == 0 && rep == 0 && g_em.writes == 1);
    /* Windows took it back: the next session re-pairs */
    g_em.hash.data[0] ^= 0xFF;
    CHECK(hfp_engine_repair(&e, &rep) == 0 && rep == 1 && g_em.writes == 2);

    /* enroll 3 presses (no duplicate check: the simulated finger never moves) */
    fp_tmpl t;
    e.dup_score = 0;
    n_events = n_progress = n_retry = 0;
    CHECK(hfp_engine_enroll(&e, 3, &t, ev_count, NULL) == 0);
    CHECK(t.count == 3 && n_progress == 3 && n_retry == 0);
    fp_tmpl_free(&t);
    /* with a pause between the rounds: called once; stopping there ends the enrollment */
    n_pauses = 0; pause_answer = 0;
    e.pause = pause_count;
    CHECK(hfp_engine_enroll(&e, 3, &t, ev_count, NULL) == 0 && n_pauses == 1 && t.count == 3);
    fp_tmpl_free(&t);
    n_pauses = 0; pause_answer = HFP_E_TIMEOUT;
    CHECK(hfp_engine_enroll(&e, 3, &t, ev_count, NULL) == HFP_E_TIMEOUT && n_pauses == 1 && t.count == 0);
    e.pause = NULL;
    CHECK(hfp_engine_enroll(&e, 3, &t, ev_count, NULL) == 0);
    CHECK(access(basep, F_OK) == 0);          /* baseline proven by a real press: saved */
    fp_tmpl_free(&t);
    /* with the duplicate check, an unmoving finger never completes enrollment */
    e.dup_score = 15;
    n_progress = n_retry = 0;
    CHECK(hfp_engine_enroll(&e, 3, &t, ev_count, NULL) == HFP_E_TIMEOUT);
    CHECK(n_progress == 1 && n_retry == 11 && t.count == 0);
    e.dup_score = 50000;

    /* verify: build a candidate from the finger the reader shows */
    static uint8_t img16[FP_IMG16_BYTES];
    uint8_t gray[FP_IMG_PX], other[FP_IMG_PX];
    fp_unpack12_transpose(g_em.img_payload + 5, FP_PACKED_BYTES, img16);
    fp_img16_to8_sigfm(img16, e.st.img_base, FP_IMG_W, FP_IMG_H, 1, gray);
    fill_img(other, 42);
    hfp_cand c[2];
    memset(c, 0, sizeof(c));
    c[0].uid = 501; c[0].id = 1; fp_tmpl_init(&c[0].t);
    c[1].uid = 502; c[1].id = 4; fp_tmpl_init(&c[1].t);
    CHECK(fp_enroll_add_image(&c[0].t, other, FP_IMG_W, FP_IMG_H) > 0);
    CHECK(fp_enroll_add_image(&c[1].t, gray, FP_IMG_W, FP_IMG_H) > 0);
    int match = -2, score = -1;
    e.learn_min = 10;                       /* fake matcher scores 0..20 */
    e.dup_score = 50000;
    CHECK(hfp_engine_verify(&e, c, 2, 10, 3, ev_count, fail_cb, NULL, &match, &score) == 0);
    CHECK(match == 1 && score == 20 && c[1].dirty && fp_tmpl_count_learned(&c[1].t) == 1);
    /* only the wrong finger enrolled: every try counted as a failure */
    n_fail_calls = 0; stop_after = 0;
    CHECK(hfp_engine_verify(&e, c, 1, 10, 3, ev_count, fail_cb, NULL, &match, &score) == HFP_E_NO_MATCH);
    CHECK(n_fail_calls == 3 && match == -1);
    /* the rules say "password now" after the 2nd failure: stop there */
    n_fail_calls = 0; stop_after = 2;
    CHECK(hfp_engine_verify(&e, c, 1, 10, 3, ev_count, fail_cb, NULL, &match, &score) == HFP_E_STOPPED);
    CHECK(n_fail_calls == 2);
    stop_after = 0;
    /* cancel stops it promptly */
    e.cancel = 1;
    long t0 = now_ms();
    CHECK(hfp_engine_verify(&e, c, 2, 10, 3, ev_count, fail_cb, NULL, &match, &score) == HFP_E_CANCELLED);
    CHECK(now_ms() - t0 < 1500);
    e.cancel = 0;
    /* nobody presses: times out */
    g_em.down_on_arm = 0; g_em.down_every_arm = 0;
    e.press_quiet_ms = 500;
    t0 = now_ms();
    { int vr = hfp_engine_verify(&e, c, 2, 3, 3, ev_count, fail_cb, NULL, &match, &score); if (vr != HFP_E_TIMEOUT) fprintf(stderr, "verify -> %d\n", vr); CHECK(vr == HFP_E_TIMEOUT); }
    CHECK(now_ms() - t0 < 6000);

    /* after a touch woke the Mac (0.14.1/0.14.2): the reader's finger detection says nothing,
     * but a picture shows the finger resting on it - it unlocks without lifting */
    g_em.down_on_arm = 0; g_em.down_every_arm = 0;
    g_em.finger_resting = 1;
    e.press_quiet_ms = 500;
    e.poll_until_ms = hfp_engine_now_ms() + 3000;
    t0 = now_ms();
    { int vr = hfp_engine_verify(&e, c, 2, 5, 1, ev_count, fail_cb, NULL, &match, &score);
      if (vr != 0) fprintf(stderr, "poll verify -> %d\n", vr);
      CHECK(vr == 0 && match == 1 && e.polled); }
    CHECK(now_ms() - t0 < 1500);
    /* still resting, window still open: it matches again (no lifting needed) */
    { int vr = hfp_engine_verify(&e, c, 2, 3, 1, ev_count, fail_cb, NULL, &match, &score);
      CHECK(vr == 0 && e.polled); }
    /* 0.14.3: the finger arrives a moment after the wake (the first pictures are empty): the
     * window keeps looking and finds it by picture */
    g_em.finger_resting = 1;
    g_em.rest_after_pics = 4;
    e.poll_until_ms = hfp_engine_now_ms() + 3000;
    { int vr = hfp_engine_verify(&e, c, 2, 5, 1, ev_count, fail_cb, NULL, &match, &score);
      if (vr != 0) fprintf(stderr, "late finger poll verify -> %d\n", vr);
      CHECK(vr == 0 && match == 1 && e.polled && g_em.rest_after_pics == 0); }
    /* 0.14.10: a quick tap during the window is caught by the reader's own finger detection,
     * which watches between the pictures - at once, not at the window's end */
    g_em.finger_resting = 0;
    g_em.rest_after_pics = 0;
    g_em.arms = 0;
    g_em.down_on_arm = 1; g_em.down_every_arm = 1;
    e.poll_until_ms = hfp_engine_now_ms() + 3000;
    e.recal_after_wake = 0;
    t0 = now_ms();
    { int vr = hfp_engine_verify(&e, c, 2, 8, 1, ev_count, fail_cb, NULL, &match, &score);
      if (vr != 0) fprintf(stderr, "tap-in-window verify -> %d\n", vr);
      CHECK(vr == 0 && match == 1 && e.polled && e.recal_after_wake == 0 && now_ms() - t0 < 2000); }
    /* the reader stays empty: the window runs its full length (no early end on an empty
     * picture), then the empty reader is measured again and finger detection takes over */
    g_em.arms = 0;
    g_em.down_on_arm = 0; g_em.down_every_arm = 0;     /* nothing felt at all */
    e.poll_until_ms = hfp_engine_now_ms() + 3000;
    e.recal_after_wake = 0;
    t0 = now_ms();
    { int vr = hfp_engine_verify(&e, c, 2, 6, 1, ev_count, fail_cb, NULL, &match, &score);
      CHECK(vr == HFP_E_TIMEOUT && !e.polled && e.poll_until_ms == 0 && e.recal_after_wake == 1); }
    CHECK(now_ms() - t0 >= 2800);
    g_em.down_on_arm = 1; g_em.down_every_arm = 1;

    /* 0.14.9 experiment: after a touch-wake the session starts without resetting the sensor or
     * sending it settings; the resting finger is found by picture */
    hfp_engine_end(&e);
    g_em.finger_resting = 1; g_em.rest_after_pics = 0;
    g_em.ncmds = 0;
    e.keep_sensor_once = 1;
    e.poll_until_ms = hfp_engine_now_ms() + 3000;
    { int vr = hfp_engine_verify(&e, c, 2, 5, 1, ev_count, fail_cb, NULL, &match, &score);
      CHECK(vr == 0 && match == 1 && e.polled && e.kept_sensor && !e.keep_sensor_once);
      int resets = 0, cfgs = 0;
      for (int i = 0; i < g_em.ncmds; i++) { resets += g_em.cmd_log[i] == 0xA2; cfgs += g_em.cmd_log[i] == 0x90; }
      CHECK(resets == 0 && cfgs == 0); }
    /* ...and if the unreset sensor sends no pictures, it starts over the usual way and goes on */
    hfp_engine_end(&e);
    g_em.no_pictures = 1; g_em.pictures_on_pair = 0;
    g_em.ncmds = 0;
    e.keep_sensor_once = 1;
    e.poll_until_ms = hfp_engine_now_ms() + 6000;
    e.pic_repair_ms = 0;
    { long tq = now_ms();
      /* the pictures come back once the sensor is reset: the mock answers again after 0xA2 */
      g_em.pictures_on_reset = 1;
      int vr = hfp_engine_verify(&e, c, 2, 10, 1, ev_count, fail_cb, NULL, &match, &score);
      if (vr != 0) fprintf(stderr, "keep-sensor fallback verify -> %d (%s)\n", vr, e.err);
      CHECK(vr == 0 && match == 1 && !e.kept_sensor && e.pic_repair_ms == 0 && now_ms() - tq < 8000); }
    g_em.no_pictures = 0; g_em.pictures_on_reset = 0;
    g_em.finger_resting = 0;
    /* after the window: the reader's own finger detection */
    e.poll_until_ms = 0;
    { int vr = hfp_engine_verify(&e, c, 2, 5, 1, ev_count, fail_cb, NULL, &match, &score);
      CHECK(vr == 0 && !e.polled); }
    /* nothing felt for long: the operation counts the re-measuring (hfpd reconnects then) */
    g_em.down_on_arm = 0; g_em.down_every_arm = 0;
    e.quiet_recals = 0;
    e.press_quiet_ms = 500;
    { int vr = hfp_engine_verify(&e, c, 2, 4, 1, ev_count, fail_cb, NULL, &match, &score);
      CHECK(vr == HFP_E_TIMEOUT && e.quiet_recals >= 1); }
    /* 0.14.3: silent even after measuring the empty reader again -> one complete reset (new
     * session, the empty reader measured from scratch); no second one while full_resets is set
     * (hfpd clears it at most every 10 minutes). The finger is felt only after the reset: it works within the same operation */
    g_em.arms = 0;
    g_em.down_on_arm = 3; g_em.down_every_arm = 1;   /* 1st arm, 2nd after measuring, 3rd after reset */
    e.quiet_recals = 0; e.full_resets = 0;
    { int vr = hfp_engine_verify(&e, c, 2, 8, 1, ev_count, fail_cb, NULL, &match, &score);
      if (vr != 0) fprintf(stderr, "after-reset verify -> %d (arms %d)\n", vr, g_em.arms);
      CHECK(vr == 0 && match == 1 && e.full_resets == 1 && e.quiet_recals >= 1); }
    CHECK(access(basep, F_OK) == 0);           /* the new calibration, proven, saved */
    /* still marked: the next silent wait only re-measures, no second reset */
    g_em.arms = 0;
    g_em.down_on_arm = 3; g_em.down_every_arm = 1;
    e.quiet_recals = 0;
    { int vr = hfp_engine_verify(&e, c, 2, 8, 1, ev_count, fail_cb, NULL, &match, &score);
      CHECK(vr == 0 && e.full_resets == 1 && e.quiet_recals >= 2); }
    /* the trace hook sees what the reader reports */
    fp_trace = trace_count;
    n_trace = 0;
    { int vr = hfp_engine_verify(&e, c, 2, 5, 1, ev_count, fail_cb, NULL, &match, &score);
      CHECK(vr == 0); }
    fp_trace = NULL;
    CHECK(n_trace >= 2);

    /* 0.14.4: the reader stops sending pictures (seen after a shutdown): one fresh pairing key,
     * and the same request goes on; a second time within the hour it says so instead */
    hfp_engine_end(&e);
    g_em.no_pictures = 1; g_em.pictures_on_pair = 1;
    g_em.down_on_arm = 1; g_em.down_every_arm = 1; g_em.arms = 0;
    e.pic_repair_ms = 0;
    { int w0 = g_em.writes;
      int vr = hfp_engine_verify(&e, c, 2, 12, 1, ev_count, fail_cb, NULL, &match, &score);
      if (vr != 0) fprintf(stderr, "no-picture verify -> %d (%s)\n", vr, e.err);
      CHECK(vr == 0 && match == 1 && g_em.writes == w0 + 1 && e.pic_repair_ms != 0); }
    g_em.no_pictures = 1; g_em.pictures_on_pair = 1;
    { int w0 = g_em.writes;
      int vr = hfp_engine_verify(&e, c, 2, 8, 1, ev_count, fail_cb, NULL, &match, &score);
      CHECK(vr == HFP_E_IO && g_em.writes == w0); }
    g_em.no_pictures = 0; g_em.pictures_on_pair = 0;
    hfp_engine_end(&e);
    /* the factory data read fails at a session start: the values from earlier stand in */
    g_em.otp_fail_count = 3;
    CHECK(hfp_engine_begin(&e) == 0 && e.otp_ok && e.otp_len == 64 && e.have_good);
    /* 0.14.5: the startup check can write a fresh key even when the reader is already ours */
    { int rep = 0, w0 = g_em.writes;
      CHECK(hfp_engine_repair(&e, &rep) == 0 && rep == 0 && g_em.writes == w0);
      e.force_pair = 1;
      CHECK(hfp_engine_repair(&e, &rep) == 0 && rep == 1 && g_em.writes == w0 + 1);
      e.force_pair = 0;
      CHECK(hfp_engine_repair(&e, &rep) == 0 && rep == 0 && g_em.writes == w0 + 1); }
    CHECK(hfp_engine_begin(&e) == 0);

    /* 0.14.6: the identity is remembered on disk; a fresh hfpd (a new engine) whose chip ID read
     * fails uses it - and the saved calibration loads */
    { char idp[320]; snprintf(idp, sizeof(idp), "%s/reader-id", g_tmp);
      CHECK(access(idp, F_OK) == 0);
      hfp_engine e2;
      hfp_engine_init(&e2, &tr, key); e2.use_tls = 0;
      g_em.chip_fail_count = 3;
      CHECK(hfp_engine_begin(&e2) == 0 && e2.otp_ok && e2.chipid == g_em.chipid &&
            e2.st.base_valid && e2.st.img_base_valid && e2.st.base_proven);
      hfp_engine_end(&e2);
      /* nothing remembered and the chip ID unreadable: the saved calibration is used anyway */
      unlink(idp);
      hfp_engine e3;
      hfp_engine_init(&e3, &tr, key); e3.use_tls = 0;
      g_em.chip_fail_count = 3;
      CHECK(hfp_engine_begin(&e3) == 0 && !e3.otp_ok && e3.st.base_valid && e3.st.img_base_valid);
      hfp_engine_end(&e3);
      g_em.chip_fail_count = 0; }

    /* the reader vanishes mid-wait (USB reset, wake): an I/O error, never "cancelled" */
    g_em.down_on_arm = 1; g_em.down_every_arm = 1;
    e.press_quiet_ms = 5000;
    g_em.gone = 1;
    { int vr = hfp_engine_verify(&e, c, 2, 5, 3, ev_count, fail_cb, NULL, &match, &score);
      if (vr != HFP_E_IO) fprintf(stderr, "vanished reader -> %d\n", vr);
      CHECK(vr == HFP_E_IO); }
    g_em.gone = 0;
    hfp_engine_end(&e);

    /* recalibrate: the saved calibration is replaced, and kept only after a confirming touch */
    g_em.down_on_arm = 1; g_em.down_every_arm = 1;
    e.press_quiet_ms = 5000;
    e.calib_wait_ms = 0;
    CHECK(access(basep, F_OK) == 0);
    n_events = 0;
    { int cr0 = hfp_engine_calibrate(&e, ev_count, NULL); if (cr0) fprintf(stderr, "calibrate -> %d (%s)\n", cr0, e.err); CHECK(cr0 == 0); }
    CHECK(e.open && access(basep, F_OK) == 0 && n_events >= 2);
    /* nobody touches to confirm: not saved */
    g_em.down_on_arm = 0; g_em.down_every_arm = 0;
    e.press_quiet_ms = 500;
    { struct stat b0, b1; CHECK(stat(basep, &b0) == 0);
      int cr = hfp_engine_calibrate(&e, ev_count, NULL); CHECK(cr == HFP_E_TIMEOUT);
      /* 0.14.6: the previous calibration is kept (it used to be deleted first) */
      CHECK(stat(basep, &b1) == 0 && b1.st_mtime == b0.st_mtime && b1.st_size == b0.st_size); }
    hfp_engine_end(&e);
    fp_tmpl_free(&c[0].t); fp_tmpl_free(&c[1].t);
    unsetenv("FP_BASE_PATH");
    unlink(key); unlink(basep);
}


/* 0.11.1: a quick tap's lift reading (finger still partly on) must not become the baseline */
static void test_lift_reading(void)
{
    mock_dev m; fp_io io; fp_sensor_state st;
    memset(&st, 0, sizeof(st)); st.fdt_delta = 21; st.w = FP_IMG_W; st.h = FP_IMG_H;
    mock_init(&m); mock_attach(&m, &io);
    m.manual_sample = 1;
    CHECK(fp_fdt_sample_base(NULL, &io, &st) == 0);        /* table from raw 0x0140 */
    uint8_t before[12]; memcpy(before, st.down_base, 12);
    uint8_t raw[12];
    for (int i = 0; i < 12; i += 2) { raw[i] = 0x50; raw[i + 1] = 0x01; }   /* 0x150: +8 */
    CHECK(fp_fdt_lift_reading_ok(&st, raw));               /* small drift: follow it */
    for (int i = 0; i < 12; i += 2) { raw[i] = 0xC0; raw[i + 1] = 0x01; }   /* 0x1C0: +64 */
    CHECK(!fp_fdt_lift_reading_ok(&st, raw));              /* finger still partly on */
    raw[4] = 0x40; raw[5] = 0x01;
    CHECK(!fp_fdt_lift_reading_ok(&st, raw));              /* one bad channel is enough */

    /* through the lift wait: the suspicious reading is ignored, the good one learned */
    st.base_dirty = 0;
    mock_push_fdt_raw(&m, 0x200, 0x01C0);
    CHECK(fp_fdt_wait_finger_up(NULL, &io, &st, 1000) == 0);   /* still a lift */
    CHECK(memcmp(st.down_base, before, 12) == 0 && !st.base_dirty);
    mock_push_fdt_raw(&m, 0x200, 0x0148);
    CHECK(fp_fdt_wait_finger_up(NULL, &io, &st, 1000) == 0);
    CHECK(memcmp(st.down_base, before, 12) != 0);              /* followed in the session */
    /* 0.14.14: ...but never saved - the file keeps the measured table */
    CHECK(!st.base_dirty && st.meas_valid && memcmp(st.meas_base, before, 12) == 0);
    {
        static uint8_t out[FP_BASE_FILE_BYTES];
        st.img_base_valid = 1;
        uint8_t otp[4] = { 1, 2, 3, 4 };
        CHECK(fp_base_serialize(&st, 0x2504, otp, 4, out, sizeof(out)) == FP_BASE_FILE_BYTES);
        CHECK(memcmp(out + 20, before, 12) == 0);
        fp_sensor_state back; memset(&back, 0, sizeof(back));
        CHECK(fp_base_parse(out, sizeof(out), 0x2504, otp, 4, &back) == 0);
        CHECK(back.meas_valid && memcmp(back.meas_base, before, 12) == 0);
    }
    /* no table yet: nothing to compare with, nothing learned from a lift */
    fp_sensor_state empty; memset(&empty, 0, sizeof(empty));
    CHECK(!fp_fdt_lift_reading_ok(&empty, raw));
}

/* 0.14.4: an "empty" measurement with a finger on is refused (known empty levels), a table taken
 * with a finger on is spotted (the reader reads far above it), pictures that never come say so */
static void test_tables(void)
{
    mock_dev m; fp_io io; fp_sensor_state st;
    memset(&st, 0, sizeof(st)); st.fdt_delta = 21; st.w = FP_IMG_W; st.h = FP_IMG_H;
    mock_init(&m); mock_attach(&m, &io);
    m.manual_sample = 1;
    fp_fdt_set_reference(NULL);
    CHECK(fp_fdt_sample_base(NULL, &io, &st) == 0);         /* raw 0x0140: the empty level */
    uint8_t good[12]; memcpy(good, st.down_base, 12);
    fp_fdt_set_reference(good);
    m.sample_finger = 1;
    CHECK(fp_fdt_sample_base(NULL, &io, &st) == -2);        /* far below it: a finger */
    CHECK(memcmp(st.down_base, good, 12) == 0);             /* the table is untouched */
    CHECK(fp_fdt_sample_base(NULL, &io, &st) == 0);         /* lifted: measured */
    /* without known levels the finger's reading is taken... */
    fp_fdt_set_reference(NULL);
    m.sample_finger = 1;
    CHECK(fp_fdt_sample_base(NULL, &io, &st) == 0 && memcmp(st.down_base, good, 12) != 0);
    /* ...and the reader then reads far above that table: spotted while waiting */
    uint8_t img16[FP_IMG16_BYTES]; uint16_t sz = 0;
    m.odd_on_arm = 1;
    CHECK(fp_capture_image_fdt(NULL, &io, &st, img16, &sz, 1500) == FP_CAPTURE_BAD_TABLE);
    /* 0.14.14: one zone alone far below the empty reader (seen: 126 vs 174) is spotted too... */
    memcpy(st.down_base, good, 12);
    st.down_base[2 * 4 + 1] = 120;                            /* empty reads 160 there */
    CHECK(fp_capture_image_fdt(NULL, &io, &st, img16, &sz, 1500) == FP_CAPTURE_BAD_TABLE);
    /* ...but not in the touch-wake window */
    st.wake_window = 1;
    CHECK(fp_capture_image_fdt(NULL, &io, &st, img16, &sz, 1500) != FP_CAPTURE_BAD_TABLE);
    st.wake_window = 0;
    /* ordinary noise in one zone is no reason */
    st.down_base[2 * 4 + 1] = 150;
    CHECK(fp_capture_image_fdt(NULL, &io, &st, img16, &sz, 1500) != FP_CAPTURE_BAD_TABLE);
    memcpy(st.down_base, good, 12);
    m.odd_on_arm = 0;
    /* a finger is felt but the picture never comes: asked again, then "no pictures" */
    st.img_base_valid = 0;
    m.no_pictures = 1; m.down_on_arm = 1; m.down_every_arm = 1; m.arms = 0;
    int before = m.ncmds;
    long t0 = now_ms();
    int r = fp_capture_image_fdt(NULL, &io, &st, img16, &sz, 6000);
    CHECK(r == FP_CAPTURE_NO_PICTURE && now_ms() - t0 < 4000);
    int asks = 0;
    for (int i = before; i < m.ncmds && i < MOCK_MAX_LOG; i++) asks += m.cmd_log[i] == 0x20;
    CHECK(asks == 2);
    /* a finger stays on through every sample: the known empty levels are used, not zeros */
    m.no_pictures = 0;
    fp_fdt_set_reference(good);
    memset(st.down_base, 0, 12); st.base_valid = 0;
    m.sample_finger = 99;
    CHECK(fp_fdt_recalibrate(NULL, &io, &st, NULL, NULL) == -2);
    CHECK(st.base_valid && memcmp(st.down_base, good, 12) == 0);
    m.sample_finger = 0;
    m.no_pictures = 1;
    /* the empty-reader picture never comes: the recalibration says so */
    m.down_on_arm = 0; m.down_every_arm = 0;
    CHECK(fp_fdt_recalibrate(NULL, &io, &st, NULL, NULL) == FP_CAPTURE_NO_PICTURE);
    fp_fdt_set_reference(NULL);
}


static void test_settings(void)
{
    char p[300], v[64];
    make_tmp();
    snprintf(p, sizeof(p), "%s/settings", g_tmp);
    unlink(p);
    CHECK(hfp_settings_get(p, "unlock", v, sizeof(v)) != 0);
    CHECK(hfp_settings_bool(p, "unlock", 1) == 1 && hfp_settings_bool(p, "autofill", 0) == 0);
    CHECK(hfp_settings_set(p, "autofill", "1") == 0);
    CHECK(hfp_settings_set(p, "lock-message-saved", "Hello = world, ü 🫆") == 0);
    CHECK(hfp_settings_bool(p, "autofill", 0) == 1);
    CHECK(hfp_settings_get(p, "lock-message-saved", v, sizeof(v)) == 0 && !strcmp(v, "Hello = world, ü 🫆"));
    CHECK(hfp_settings_set(p, "autofill", "0") == 0 && hfp_settings_bool(p, "autofill", 1) == 0);
    CHECK(hfp_settings_set(p, "autofill", NULL) == 0 && hfp_settings_get(p, "autofill", v, sizeof(v)) != 0);
    CHECK(hfp_settings_get(p, "lock-message-saved", v, sizeof(v)) == 0);       /* others kept */
    CHECK(hfp_settings_set(p, "Bad Key", "1") != 0 && hfp_settings_set(p, "a", "two\nlines") != 0);
    struct stat sb;
    CHECK(stat(p, &sb) == 0 && (sb.st_mode & 0777) == 0600);
    unlink(p);
}

int main(void)
{
    test_no_hang_with_finger_on();
    test_lift_reading();
    test_tables();
    test_store();
    test_settings();
    test_policy();
    test_engine();
    test_tmpl_learned();
    test_verify_learn();
    test_base_store();
    test_capture_press_recovers();
    test_capture_press_gives_up();
    test_sigfm_pipeline();
    test_enroll_duplicate();
    test_wait_finger_up();
    test_tmpl_store();
    test_enroll_verify();
    test_img_enhance();
    test_fdt_classify();
    test_crc32();
    test_unpack12();
    test_imgproc_stretch();
    test_parse_image();
    test_capture_plaintext();
    test_tls_b0_frame();
    test_tls_config();
    test_write_gate();
    test_pair_build_and_verify();
    test_dpapi_parse();
    test_probe_real_shape();
    test_probe_check_key();
    test_frames();
    test_allowlist();
    test_wb();
    test_probe_windows_paired();
    test_probe_tampered_key();
    test_probe_never_paired();
    test_probe_linux_paired();
    test_probe_bootloader();
    test_probe_chip_retry();
    test_probe_silent();
    printf("%d checks, %d failed\n", checks, fails);
    return fails ? 1 : 0;
}
