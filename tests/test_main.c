/* test_main.c - host-side tests for fpprobe (no reader needed)
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "fp_proto.h"
#include "fp_wb.h"
#include "fp_probe.h"
#include "mock_dev.h"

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
    static const uint8_t forbidden[] = { 0xE0, 0xA4, 0xF0, 0xF4, 0x90, 0xD1, 0xD4,
                                         0x20, 0x32, 0x34, 0x36, 0xD2 };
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

static void setup_windows_paired(mock_dev *m)
{
    static const uint8_t magic[20] = { 0x01, 0x00, 0x00, 0x00, 0xD0, 0x8C, 0x9D, 0xDF, 0x01, 0x15,
                                       0xD1, 0x11, 0x8C, 0x7A, 0x00, 0xC0, 0x4F, 0xC2, 0x97, 0xEB };
    size_t n;
    mock_init(m);
    m->seal.status = 0;
    memcpy(m->seal.data, magic, sizeof(magic));
    for (int i = 20; i < 230; i++)
        m->seal.data[i] = (uint8_t)(i * 13);
    m->seal.len = 230;                          /* spans several USB packets */
    m->wb.status = 0;
    unhex(WB_VECTOR, m->wb.data, &n);
    m->wb.len = (uint16_t)n;
    m->hash.status = 0;
    fp_sha256(m->wb.data, m->wb.len, m->hash.data);
    m->hash.len = 32;
}

static int only_allowed(const mock_dev *m)
{
    for (int i = 0; i < m->ncmds; i++)
        if (!fp_cmd_allowed(m->cmd_log[i]))
            return 0;
    return 1;
}

static int run(mock_dev *m, fp_probe_result *res, char **text)
{
    fp_io io; size_t sz = 0; FILE *out = open_memstream(text, &sz);
    mock_attach(m, &io);
    int r = fp_probe_run(&io, NULL, out, res);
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
    CHECK(res.seal == FP_SEAL_DPAPI && res.seal_len == 230);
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

int main(void)
{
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
