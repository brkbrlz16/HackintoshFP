/* fp_probe.c - read-only identification of a Goodix 27c6:5125 reader
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Commands used (all on the allowlist in fp_proto.c):
 *   NOP, GetEvkVersion (0xA8), SetDriverState (0x97, volatile host flag),
 *   GetMcuState (0xAF), ChipRegRead (0x82), ResetSensor (0xA2, only if the
 *   chip ID read fails; same as every Windows driver start), ReadOtp (0xA6),
 *   production READ (0xE4) of 0xBB010002 / 0xBB010003 / 0xBB020003.
 * Nothing here erases, flashes, writes keys, downloads config or starts TLS.
 */
#include <string.h>
#include <time.h>
#include <sys/time.h>
#include "fp_probe.h"
#include "fp_wb.h"
#include "fp_dpapi.h"


static void sleep_ms(fp_io *io, int ms)
{
    if (io->sleep_ms)
        io->sleep_ms(io->ctx, ms);
}

static void hexline(FILE *out, const char *indent, const uint8_t *b, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (i % 16 == 0)
            fprintf(out, "%s%s", i ? "\n" : "", indent);
        fprintf(out, "%02X ", b[i]);
    }
    fprintf(out, "\n");
}

static const char *sensor_name(uint16_t id, int *w, int *h)
{
    *w = *h = 0;
    if (id == 0x2503 || id == 0x2504) { *w = 80;  *h = 64;  return "ChicagoHS (type 12)"; }
    if ((id >= 0x2505 && id <= 0x2508) || id == 0x2510) { *w = 36; *h = 160; return "ChicagoT (type 14)"; }
    if (id == 0x2208) { *w = 176; *h = 54;  return "MilanG (type 2)"; }
    if (id == 0x2205) { *w = 112; *h = 132; return "MilanL (type 3)"; }
    return "unknown";
}

static int get_version(fp_io *io, uint8_t out[64])
{
    static const uint8_t z[2] = { 0, 0 };
    uint16_t rl = 64;
    memset(out, 0, 64);
    if (fp_send_nop(io) < 0)
        return -1;
    sleep_ms(io, 10);
    return fp_cmd_wait(io, FP_CMD_EVK_VERSION, z, 2, out, &rl, 500);
}

static uint16_t now_ts16(void)
{
    struct timeval tv;
    struct tm tmv;
    time_t s;
    if (gettimeofday(&tv, NULL) != 0)
        return 0;
    s = tv.tv_sec;
    if (!localtime_r(&s, &tmv))
        return 0;
    return (uint16_t)(tmv.tm_sec * 1000 + tv.tv_usec / 1000);
}

static void classify_seal(fp_io *io, fp_probe_result *res)
{
    uint8_t buf[1024];
    uint16_t bl = sizeof(buf);
    int st = -1;
    int r = fp_mcu_read(io, FP_DT_PSK_SEAL, buf, &bl, &st);
    if (r < 0) {
        res->seal = FP_SEAL_READ_FAILED;
        return;
    }
    if (st != 0) {
        res->seal = st == 1 ? FP_SEAL_NONE : FP_SEAL_UNKNOWN;
        return;
    }
    if (bl < 8) {
        res->seal = FP_SEAL_OTHER;
        res->seal_len = bl;
        return;
    }
    uint32_t len = (uint32_t)buf[4] | ((uint32_t)buf[5] << 8) |
                   ((uint32_t)buf[6] << 16) | ((uint32_t)buf[7] << 24);
    const uint8_t *p = buf + 8;
    uint32_t avail = (uint32_t)(bl - 8);
    if (avail > sizeof(buf) - 8)
        avail = sizeof(buf) - 8;
    if (len > avail)
        len = avail;
    res->seal_len = len;
    memcpy(res->seal_raw, p, len);       /* len <= 1016 < sizeof(seal_raw) */

    res->seal = FP_SEAL_OTHER;
    if (fp_dpapi_parse(p, len, &res->dpapi) == 0) {
        res->dpapi_ok = 1;
        res->seal = FP_SEAL_DPAPI;
        return;
    }
    if (len >= 64) {
        int filler = 1;
        for (int i = 0; i < 64; i++)
            if (p[i] != 0x5A) { filler = 0; break; }
        if (filler)
            res->seal = FP_SEAL_PLACEHOLDER;
    }
}

static void read_key(fp_io *io, fp_probe_result *res, uint8_t wb_out[FP_WB_LEN_PSK32 + 64],
                     uint32_t *wb_out_len)
{
    uint8_t buf[1024];
    uint16_t bl = sizeof(buf);
    int st = -1;
    int r = fp_mcu_read(io, FP_DT_PSK_WB, buf, &bl, &st);
    *wb_out_len = 0;
    res->wb_decrypt = 1;
    if (r < 0) {
        res->wb_status = -100;
        return;
    }
    if (st != 0) {
        res->wb_status = st == 1 ? 1 : -st;
        return;
    }
    res->wb_status = 0;
    if (bl < 8) {
        res->wb_decrypt = FP_WB_EBADLEN;
        return;
    }
    uint32_t len = (uint32_t)buf[4] | ((uint32_t)buf[5] << 8) |
                   ((uint32_t)buf[6] << 16) | ((uint32_t)buf[7] << 24);
    uint32_t avail = (uint32_t)(bl - 8);
    if (len > avail)
        len = avail;
    if (len > FP_WB_LEN_PSK32 + 64)
        len = FP_WB_LEN_PSK32 + 64;
    res->wb_len = len;
    memcpy(wb_out, buf + 8, len);
    *wb_out_len = len;

    uint8_t psk[4096];
    uint32_t plen = 0;
    res->wb_decrypt = fp_wb_decrypt(wb_out, len, psk, &plen);
    if (res->wb_decrypt == FP_WB_OK) {
        uint8_t h[32];
        if (plen != 32)
            res->wb_decrypt = FP_WB_EBADLEN;
        else if (fp_sha256(psk, plen, h) == 0)
            memcpy(res->psk_fpr, h, sizeof(res->psk_fpr));
    }
    memset(psk, 0, sizeof(psk));
}

static void read_hash(fp_io *io, fp_probe_result *res, const uint8_t *wb, uint32_t wb_len)
{
    uint8_t buf[256];
    uint16_t bl = sizeof(buf);
    int st = -1;
    int r = fp_mcu_read(io, FP_DT_PSK_HASH, buf, &bl, &st);
    if (r < 0) {
        res->hash_status = -100;
        return;
    }
    if (st != 0) {
        res->hash_status = st == 1 ? 1 : -st;
        return;
    }
    if (bl < 40) {
        res->hash_status = -101;            /* too short */
        return;
    }
    res->hash_status = 0;
    memcpy(res->mcu_hash, buf + 8, 32);
    if (wb_len) {
        uint8_t h[32];
        if (fp_sha256(wb, wb_len, h) == 0 && memcmp(h, res->mcu_hash, 32) == 0)
            res->hash_match = 1;
    }
}

int fp_key_hash(const uint8_t psk[32], uint8_t out[32])
{
    uint8_t wb[FP_WB_LEN_PSK32];
    uint32_t wl = 0;
    int r = fp_wb_encrypt(psk, 32, wb, &wl);
    if (r == FP_WB_OK)
        r = fp_sha256(wb, wl, out);
    memset(wb, 0, sizeof(wb));
    return r;
}

static void print_dpapi(FILE *out, const fp_dpapi_info *d)
{
    char g[37];
    fp_dpapi_guid_str(d->mk_guid, g);
    fprintf(out, "    scope       : %s\n", (d->flags & FP_DPAPI_LOCAL_MACHINE)
            ? "the whole Windows install (LOCAL_MACHINE)"
            : "one Windows account (most likely the driver's service account)");
    fprintf(out, "    flags       : 0x%08X%s%s%s\n", d->flags,
            (d->flags & FP_DPAPI_LOCAL_MACHINE) ? " LOCAL_MACHINE" : "",
            (d->flags & FP_DPAPI_UI_FORBIDDEN) ? " UI_FORBIDDEN" : "",
            (d->flags & FP_DPAPI_SYSTEM) ? " SYSTEM" : "");
    fprintf(out, "    description : \"%s\"\n", d->description);
    fprintf(out, "    master key  : {%s} (version %u)\n", g, d->mk_version);
    fprintf(out, "    algorithms  : %s / %s, salt %u B, data %u B, signature %u B\n",
            fp_dpapi_alg_name(d->alg_crypt), fp_dpapi_alg_name(d->alg_hash),
            d->salt_len, d->data_len, d->sign_len);
    fprintf(out, "    layout      : blob %zu B at offset %zu, %zu B after it%s\n",
            d->blob_len, d->offset, d->trailing,
            d->trailing == 8 ? " (likely the DPAPI entropy)" : "");
}

static const char *seal_text(enum fp_seal_kind k)
{
    switch (k) {
    case FP_SEAL_NONE:        return "none (reader has never been paired)";
    case FP_SEAL_DPAPI:       return "Windows DPAPI blob -> last paired by the Windows driver";
    case FP_SEAL_PLACEHOLDER: return "0x5A filler -> last paired by a Linux tool (Rockytkg-style)";
    case FP_SEAL_OTHER:       return "present, not recognised (another tool, or a newer Windows driver)";
    case FP_SEAL_READ_FAILED: return "read failed";
    default:                  return "unknown status";
    }
}

static const char *wb_text(int r)
{
    switch (r) {
    case FP_WB_OK:      return "OK (outer HMAC and GCM tag both verified)";
    case FP_WB_EBADLEN: return "FAILED: unexpected length";
    case FP_WB_EHMAC:   return "FAILED: outer HMAC mismatch (different white-box keys)";
    case FP_WB_EGCM:    return "FAILED: GCM tag mismatch (different AAD/keys)";
    case 1:             return "not attempted";
    default:            return "FAILED: crypto library error";
    }
}

int fp_probe_run(fp_io *io, fp_reset_fn usb_reset, const fp_probe_opts *opts,
                 FILE *out, fp_probe_result *res)
{
    uint8_t ver[64];
    int r = -1;

    memset(res, 0, sizeof(*res));
    res->wb_decrypt = 1;
    res->key_check = FP_KEYCHK_NOT_RUN;

    /* 1. Firmware version (NOP + 0xA8), with one USB port reset as fallback */
    for (int pass = 0; pass < 2 && r != 0; pass++) {
        if (pass == 1) {
            if (!usb_reset)
                break;
            fprintf(out, "No answer yet - resetting the USB port once (same as re-plugging)...\n");
            res->usb_reset_used = 1;
            usb_reset(io->ctx);
            sleep_ms(io, 300);
        }
        for (int i = 0; i < 3 && r != 0; i++) {
            r = get_version(io, ver);
            if (r != 0)
                sleep_ms(io, 100);
        }
    }
    if (r != 0) {
        fprintf(out, "\nRESULT: the reader did not answer GetEvkVersion.\n"
                     "  - Boot Windows once (Windows Hello sign-in), shut down fully, then retry.\n"
                     "  - Re-run with -v and send the output.\n");
        return -1;
    }
    res->answered = 1;
    for (int i = 0; i < 64 && ver[i]; i++)
        res->firmware[i] = (ver[i] >= 0x20 && ver[i] < 0x7F) ? (char)ver[i] : '?';
    res->in_bootloader = strstr(res->firmware, "IAP") != NULL;

    fprintf(out, "== Reader\n");
    fprintf(out, "  firmware      : %s\n", res->firmware);
    if (res->in_bootloader) {
        fprintf(out, "  mode          : BOOTLOADER (IAP) - application firmware missing!\n\n"
                     "RESULT: stopped here on purpose. Boot Windows: its Goodix driver\n"
                     "re-flashes GF_ST411SEC_APP_12508 automatically. Then run this again.\n");
        return 0;
    }
    fprintf(out, "  mode          : application\n");

    /* 2. Driver state (volatile host flag) + MCU state */
    {
        static const uint8_t ds[2] = { 1, 2 };
        fp_send_nop(io);
        sleep_ms(io, 10);
        (void)fp_cmd_wait(io, FP_CMD_SET_DRV_STATE, ds, 2, NULL, NULL, 200);
    }
    {
        uint8_t d[5] = { 0x55, 0, 0, 0, 0 };
        uint16_t ts = now_ts16(), rl = 16;
        d[1] = (uint8_t)ts;
        d[2] = (uint8_t)(ts >> 8);
        if (fp_cmd_wait(io, FP_CMD_MCU_STATE, d, 5, res->mcu_state, &rl, 500) == 0) {
            res->mcu_state_ok = 1;
            uint8_t s1 = res->mcu_state[1];
            fprintf(out, "  MCU state     : ");
            hexline(out, "", res->mcu_state, rl);
            fprintf(out, "                  cached image %s, TLS %s, locked %s\n",
                    (s1 & 1) ? "yes" : "no", (s1 & 2) ? "connected" : "not connected",
                    (s1 & 8) ? "YES" : "no");
        } else {
            fprintf(out, "  MCU state     : no answer\n");
        }
    }

    /* 3. Chip ID (register 0x0000, 4 bytes); sensor reset only if needed */
    {
        static const uint8_t q[5] = { 0, 0, 0, 4, 0 };
        static const uint8_t rst[2] = { 1, 20 };
        for (int i = 0; i < 3 && !res->chip_ok; i++) {
            uint8_t rsp[16];
            uint16_t rl = sizeof(rsp);
            if (fp_cmd_wait(io, FP_CMD_CHIPREG_READ, q, 5, rsp, &rl, 500) == 0 && rl >= 3) {
                res->chipid = (uint16_t)(rsp[1] | (rsp[2] << 8));
                res->chip_ok = res->chipid != 0;
            }
            if (!res->chip_ok) {
                uint8_t rr[8];
                uint16_t rrl = sizeof(rr);
                res->sensor_reset_used = 1;
                (void)fp_cmd_wait(io, FP_CMD_RESET_SENSOR, rst, 2, rr, &rrl, 1000);
                sleep_ms(io, 100);
            }
        }
        fprintf(out, "\n== Sensor\n");
        if (res->chip_ok) {
            int w, h;
            const char *nm = sensor_name(res->chipid, &w, &h);
            fprintf(out, "  chip ID       : 0x%04X -> %s", res->chipid, nm);
            if (w)
                fprintf(out, ", %dx%d pixels", w, h);
            fprintf(out, "\n");
        } else {
            fprintf(out, "  chip ID       : no answer\n");
        }
        if (res->sensor_reset_used)
            fprintf(out, "  note          : sensor reset (0xA2) was needed\n");
    }

    /* 4. OTP (factory calibration) */
    {
        static const uint8_t z[2] = { 0, 0 };
        uint16_t rl = sizeof(res->otp);
        if (fp_cmd_wait(io, FP_CMD_READ_OTP, z, 2, res->otp, &rl, 500) == 0 && rl > 0) {
            res->otp_ok = 1;
            res->otp_len = rl;
            fprintf(out, "  OTP (%u B)    :\n", rl);
            hexline(out, "    ", res->otp, rl);
        } else {
            fprintf(out, "  OTP           : no answer\n");
        }
    }

    /* 5. Pairing records (read only) */
    {
        uint8_t wb[FP_WB_LEN_PSK32 + 64];
        uint32_t wb_len = 0;
        classify_seal(io, res);
        read_key(io, res, wb, &wb_len);
        read_hash(io, res, wb, wb_len);
        memset(wb, 0, sizeof(wb));

        fprintf(out, "\n== Pairing (read only)\n");
        fprintf(out, "  seal record   : %s", seal_text(res->seal));
        if (res->seal_len)
            fprintf(out, " [%u B]", res->seal_len);
        fprintf(out, "\n");
        if (res->dpapi_ok)
            print_dpapi(out, &res->dpapi);
        if (res->wb_status == 0) {
            fprintf(out, "  key record    : present [%u B]\n", res->wb_len);
            fprintf(out, "  key decrypt   : %s\n", wb_text(res->wb_decrypt));
            if (res->wb_decrypt == FP_WB_OK) {
                fprintf(out, "  key fingerprint: ");
                for (int i = 0; i < 8; i++)
                    fprintf(out, "%02x", res->psk_fpr[i]);
                fprintf(out, " (SHA-256 prefix; the key itself is not shown)\n");
            }
        } else if (res->wb_status == 1) {
            fprintf(out, "  key record    : none (the reader does not hand back the encrypted key)\n");
        } else {
            fprintf(out, "  key record    : read failed (%d)\n", res->wb_status);
        }
        if (res->hash_status == 0) {
            fprintf(out, "  MCU key hash  : ");
            for (int i = 0; i < 8; i++)
                fprintf(out, "%02x", res->mcu_hash[i]);
            fprintf(out, "... (identifies the key the reader uses)\n");
            if (res->wb_status == 0)
                fprintf(out, "                  %s the key record\n",
                        res->hash_match ? "matches" : "does NOT match");
        } else if (res->hash_status == 1) {
            fprintf(out, "  MCU key hash  : none\n");
        } else {
            fprintf(out, "  MCU key hash  : read failed (%d)\n", res->hash_status);
        }

        /* Optional: check a recovered key against the reader, computation only */
        if (opts && opts->check_key) {
            uint8_t h[32];
            if (res->hash_status != 0)
                res->key_check = FP_KEYCHK_NO_HASH;
            else if (fp_key_hash(opts->check_key, h) != 0)
                res->key_check = FP_KEYCHK_ERROR;
            else
                res->key_check = memcmp(h, res->mcu_hash, 32) == 0
                                 ? FP_KEYCHK_MATCH : FP_KEYCHK_MISMATCH;
            fprintf(out, "  key check     : %s\n",
                    res->key_check == FP_KEYCHK_MATCH ?
                        "MATCH - this is the key the reader uses" :
                    res->key_check == FP_KEYCHK_MISMATCH ?
                        "NO MATCH - wrong key, or Windows builds the envelope differently\n"
                        "                  (then a TLS test, also read-only, decides)" :
                    res->key_check == FP_KEYCHK_NO_HASH ?
                        "not possible: the reader gave no key hash" :
                        "error while computing the envelope");
        }
    }

    /* 6. Summary */
    fprintf(out, "\n== Summary\n");
    if (strncmp(res->firmware, "GF_ST411SEC_APP_12508", 21) == 0)
        fprintf(out, "  - Firmware is APP_12508: same as the Windows driver and Rockytkg's driver.\n");
    else if (strncmp(res->firmware, "GF_ST411SEC_APP_12509", 21) == 0)
        fprintf(out, "  - Firmware is APP_12509: same as sorguido's test reader.\n");
    else
        fprintf(out, "  - Firmware is not one the Linux drivers were tested with.\n");
    if (res->chip_ok && (res->chipid == 0x2503 || res->chipid == 0x2504))
        fprintf(out, "  - Sensor is ChicagoHS 80x64, as both Linux drivers expect.\n");
    if (res->key_check == FP_KEYCHK_MATCH)
        fprintf(out, "  - The recovered key is the one the reader uses: macOS can share\n"
                     "    the Windows pairing without writing anything.\n");
    else if (res->wb_decrypt == FP_WB_OK && res->hash_match)
        fprintf(out, "  - The pairing key can be recovered WITHOUT writing anything.\n"
                     "    macOS can share the Windows pairing; Windows Hello stays untouched.\n");
    else if (res->wb_status == 0)
        fprintf(out, "  - The pairing key could not be recovered read-only;\n"
                     "    macOS will need its own pairing later (to be discussed first).\n");
    else if (res->seal == FP_SEAL_DPAPI && res->hash_status == 0)
        fprintf(out, "  - The reader holds the Windows pairing key. Only Windows can unseal it\n"
                     "    (DPAPI); a recovered key can be checked here with --check-key.\n");
    fprintf(out, "  - Nothing was written to the reader.\n");
    return 0;
}
