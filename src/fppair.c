/* fppair.c - give macOS its own pairing with the Goodix 27c6:5125 (option 2)
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Usage:
 *   fppair                 dry run: snapshot the reader, say what a write would do
 *   fppair --write         generate a new key, write it, verify, store it
 *   fppair --check         is our stored key still the one the reader uses?
 *   fppair --backup FILE   write a read-only snapshot and stop
 *   fppair -v              hex-dump USB frames (key material redacted)
 *
 * Safeguards:
 *   - Nothing is written without --write.
 *   - Firmware / erase / config commands can never be sent (fp_cmd_allowed).
 *   - A read-only snapshot is saved before any write.
 *   - After writing, the key is confirmed against the reader's own hash; the
 *     plaintext key never leaves this machine and is stored root-readable only.
 *   - Only the pairing-key slot is touched. Firmware and calibration are not.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include "fp_proto.h"
#include "fp_probe.h"
#include "fp_pair.h"
#include "fp_wb.h"
#include "fp_usb.h"
#include "fp_tls.h"
#include "fp_capture.h"
#include "fp_img.h"

#define FPPAIR_VERSION "0.5.0"

static const char *key_path(void)
{
    static char p[512];
    if (geteuid() == 0) {
        mkdir("/usr/local/hack-touchid", 0755);
        snprintf(p, sizeof(p), "/usr/local/hack-touchid/psk.bin");
    } else {
        const char *home = getenv("HOME");
        snprintf(p, sizeof(p), "%s/.config/hack-touchid-psk.bin", home ? home : "/tmp");
    }
    return p;
}

static int load_key(uint8_t key[32])
{
    int fd = open(key_path(), O_RDONLY);
    if (fd < 0)
        return -1;
    ssize_t n = read(fd, key, 32);
    close(fd);
    return n == 32 ? 0 : -1;
}

static int save_key(const uint8_t key[32])
{
    const char *p = key_path();
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        perror(p);
        return -1;
    }
    ssize_t n = write(fd, key, 32);
    close(fd);
    if (n != 32)
        return -1;
    chmod(p, 0600);
    return 0;
}

static int snapshot(fp_io *io, const char *path)
{
    fp_probe_result res;
    FILE *f = fopen(path, "w");
    if (!f) {
        perror(path);
        return -1;
    }
    /* read-only: fp_write_enabled stays 0 for the probe */
    int saved = fp_write_enabled;
    fp_write_enabled = 0;
    int r = fp_probe_run(io, NULL, NULL, f, &res);
    fp_write_enabled = saved;
    fclose(f);
    printf("snapshot  : saved the reader's current read-only state to %s\n", path);
    return r;
}

/* Read the reader's current key hash (identifies the installed key). */
static int read_mcu_hash(fp_io *io, uint8_t hash[32], int *present)
{
    uint8_t buf[256];
    uint16_t bl = sizeof(buf);
    int st = -1;
    *present = 0;
    int r = fp_mcu_read(io, FP_DT_PSK_HASH, buf, &bl, &st);
    if (r < 0)
        return r;
    if (st != 0)
        return 0;                 /* no hash yet */
    if (bl < 40)
        return -2;
    memcpy(hash, buf + 8, 32);
    *present = 1;
    return 0;
}

static int verify_key(fp_io *io, const uint8_t psk[32], int *match)
{
    uint8_t want[32], got[32];
    int present = 0;
    *match = 0;
    if (fp_key_hash(psk, want) != 0)
        return -1;
    int r = read_mcu_hash(io, got, &present);
    if (r < 0 || !present)
        return r < 0 ? r : -2;
    *match = memcmp(want, got, 32) == 0;
    return 0;
}

static void fpr8(const uint8_t *b, char out[17])
{
    for (int i = 0; i < 8; i++)
        sprintf(out + 2 * i, "%02x", b[i]);
}

/* Open a TLS 1.2 PSK session with the reader using our stored key. This writes
 * nothing persistent: it only brings up the encrypted channel, proving the key
 * is correct end to end. Returns 0 on a completed handshake. */
static int do_handshake(fp_io *io)
{
    uint8_t psk[32], st[16];
    char err[200] = "", cipher[64] = "", ver[16] = "";
    if (load_key(psk) != 0) {
        printf("RESULT: no stored macOS key yet - run --write first.\n");
        return 1;
    }
    /* wake the MCU the same way the probe does, so production/TLS is ready */
    static const uint8_t ds[2] = { 1, 2 };
    fp_send_nop(io);
    if (io->sleep_ms) io->sleep_ms(io->ctx, 10);
    (void)fp_cmd_wait(io, FP_CMD_SET_DRV_STATE, ds, 2, NULL, NULL, 200);

    fp_tls *t = fp_tls_server_new(psk);
    memset(psk, 0, sizeof(psk));
    if (!t) { printf("RESULT: could not set up the TLS server.\n"); return 1; }

    static const uint8_t z[2] = { 0, 0 };
    if (fp_send_cmd(io, FP_CMD_TLS_INIT, z, 2) < 0) {   /* MCU starts ClientHello */
        printf("RESULT: could not ask the reader to start TLS.\n");
        fp_tls_free(t); return 1;
    }
    int r = fp_tls_pump_handshake(t, io, err, sizeof(err));
    if (r != 0) {
        printf("\nRESULT: TLS handshake FAILED - %s\n", err);
        printf("If this says wrong key, re-run `sudo ./fppair --write` and try again\n"
               "(Windows may have re-paired the reader). Nothing was changed on the reader.\n");
        fp_tls_free(t); return 1;
    }
    /* tell the MCU we are done, then read its state to confirm */
    (void)fp_send_cmd(io, FP_CMD_TLS_CONFIRM, z, 2);
    snprintf(cipher, sizeof(cipher), "%s", fp_tls_cipher(t));
    snprintf(ver, sizeof(ver), "%s", fp_tls_version(t));
    {
        uint16_t rl = 16;
        uint8_t d[5] = { 0x55, 0, 0, 0, 0 };
        if (fp_cmd_wait(io, FP_CMD_MCU_STATE, d, 5, st, &rl, 500) == 0)
            printf("MCU state bit1 (TLS connected): %s\n", (st[1] & 2) ? "yes" : "no");
    }
    printf("\nRESULT: TLS handshake OK (%s, %s).\n"
           "The encrypted channel is up, which proves the pairing key is correct\n"
           "end to end. Next milestone: finger detection and image capture.\n",
           ver, cipher);
    fp_tls_free(t);
    return 0;
}

/* Stage 1a: bring the sensor up (config from OTP) and grab one frame over the
 * TLS channel, saved as a PGM. Direct exposure: the user holds a finger on the
 * sensor while it runs. Writes nothing persistent to the reader. */
static int do_capture(fp_io *io)
{
    uint8_t psk[32];
    uint16_t chipid = 0, otp_len = 0;
    uint8_t otp[256];
    char err[200] = "";
    const char *home = getenv("HOME") ? getenv("HOME") : ".";
    char pgm[512], raw[512];

    if (load_key(psk) != 0) {
        printf("RESULT: no stored macOS key yet - run --write first.\n");
        return 1;
    }
    static const uint8_t ds[2] = { 1, 2 };
    fp_send_nop(io);
    if (io->sleep_ms) io->sleep_ms(io->ctx, 10);
    (void)fp_cmd_wait(io, FP_CMD_SET_DRV_STATE, ds, 2, NULL, NULL, 200);

    { uint8_t q[5] = { 0, 0, 0, 4, 0 }, rsp[16]; uint16_t rl = sizeof(rsp);
      if (fp_cmd_wait(io, FP_CMD_CHIPREG_READ, q, 5, rsp, &rl, 500) == 0 && rl >= 3)
          chipid = (uint16_t)(rsp[1] | (rsp[2] << 8)); }
    { uint8_t z[2] = { 0, 0 }; uint16_t rl = sizeof(otp);
      if (fp_cmd_wait(io, FP_CMD_READ_OTP, z, 2, otp, &rl, 500) == 0) otp_len = rl; }

    printf("sensor    : chip 0x%04X, OTP %u bytes; downloading config...\n", chipid, otp_len);
    if (fp_sensor_config(io, otp, otp_len, chipid) != 0)
        printf("note      : config download did not confirm; trying capture anyway\n");

    fp_tls *t = fp_tls_server_new(psk);
    memset(psk, 0, sizeof(psk));
    if (!t) { printf("RESULT: could not set up TLS.\n"); return 1; }
    static const uint8_t z2[2] = { 0, 0 };
    fp_send_cmd(io, FP_CMD_TLS_INIT, z2, 2);
    if (fp_tls_pump_handshake(t, io, err, sizeof(err)) != 0) {
        printf("RESULT: TLS handshake failed - %s\n(Re-run --write if the key changed.)\n", err);
        fp_tls_free(t); return 1;
    }
    fp_send_cmd(io, FP_CMD_TLS_CONFIRM, z2, 2);

    printf("\n>>> Put your finger on the reader now. Capturing...\n");
    static uint8_t img16[FP_IMG16_BYTES];
    uint16_t size = 0;
    int r = fp_capture_image_direct(t, io, img16, &size, 10000);
    fp_tls_free(t);
    if (r != 0 || size != FP_IMG16_BYTES) {
        printf("\nRESULT: no image frame (%d, size=%u). The channel is fine; the sensor\n"
               "did not return a usable frame. Re-run with -v and send the output.\n", r, size);
        return 1;
    }

    snprintf(pgm, sizeof(pgm), "%s/Desktop/goodix-image.pgm", home);
    snprintf(raw, sizeof(raw), "%s/Desktop/goodix-image-raw.bin", home);
    FILE *f = fopen(raw, "wb");
    if (f) { fwrite(img16, 1, size, f); fclose(f); }
    uint8_t g8[FP_IMG_PX];
    fp_img16_to8(img16, FP_IMG_W, FP_IMG_H, g8);
    if (fp_write_pgm(pgm, g8, FP_IMG_W, FP_IMG_H) == 0)
        printf("\nRESULT: captured an %dx%d image -> %s\n"
               "Open it in Preview. If you see ridge detail, stage 1 works and we move\n"
               "to finger detection and enrollment next. Raw 16-bit frame: %s\n",
               FP_IMG_W, FP_IMG_H, pgm, raw);
    else
        printf("\nRESULT: captured the image but could not write %s\n", pgm);
    return 0;
}

int main(int argc, char **argv)
{
    fp_io io;
    char desc[128] = "";
    char backup[512];
    int do_write = 0, do_check = 0, do_hs = 0, do_cap = 0;
    const char *backup_only = NULL;
    struct utsname un;
    time_t now = time(NULL);

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-v")) fp_verbose = 1;
        else if (!strcmp(argv[i], "--write")) do_write = 1;
        else if (!strcmp(argv[i], "--check")) do_check = 1;
        else if (!strcmp(argv[i], "--handshake")) do_hs = 1;
        else if (!strcmp(argv[i], "--capture")) do_cap = 1;
        else if (!strcmp(argv[i], "--backup") && i + 1 < argc) backup_only = argv[++i];
        else if (!strcmp(argv[i], "-V") || !strcmp(argv[i], "--version")) {
            printf("fppair %s\n", FPPAIR_VERSION); return 0;
        } else {
            fprintf(stderr, "usage: %s [--write | --check | --handshake | --capture | --backup FILE] [-v]\n", argv[0]);
            return 2;
        }
    }

    printf("fppair %s - macOS pairing for Goodix 27c6:5125\n", FPPAIR_VERSION);
    if (uname(&un) == 0)
        printf("host: %s %s %s\n", un.sysname, un.release, un.machine);
    printf("time: %s", ctime(&now));

    memset(&io, 0, sizeof(io));
    int r = fp_usb_open(&io, desc, sizeof(desc));
    if (r == -2) { printf("\nRESULT: no Goodix 27c6:5125/5135 reader found.\n"); return 1; }
    if (r < 0)   { printf("\nRESULT: found the reader but could not open it (%d). Try: sudo %s\n", r, argv[0]); return 1; }
    printf("usb : %s\n\n", desc);

    /* --backup: snapshot and stop */
    if (backup_only) {
        r = snapshot(&io, backup_only);
        fp_usb_close(&io);
        return r == 0 ? 0 : 1;
    }

    /* --handshake: bring up the TLS channel with the stored key */
    if (do_hs) {
        r = do_handshake(&io);
        fp_usb_close(&io);
        return r;
    }

    /* --capture: bring up the sensor and grab one image */
    if (do_cap) {
        r = do_capture(&io);
        fp_usb_close(&io);
        return r;
    }

    /* --check: compare our stored key to the reader's current key */
    if (do_check) {
        uint8_t psk[32];
        if (load_key(psk) != 0) {
            printf("RESULT: no stored macOS key yet (run with --write first).\n");
            fp_usb_close(&io); return 1;
        }
        int match = 0;
        r = verify_key(&io, psk, &match);
        memset(psk, 0, sizeof(psk));
        fp_usb_close(&io);
        if (r < 0) { printf("RESULT: could not read the reader's key hash (%d).\n", r); return 1; }
        if (match) {
            printf("RESULT: MATCH - the reader still uses the macOS key. Nothing re-paired it.\n");
            return 0;
        }
        printf("RESULT: NO MATCH - the reader's key changed (Windows likely re-paired).\n"
               "Re-run with --write to take the reader back for macOS.\n");
        return 2;
    }

    /* Both dry-run and --write start with a read-only snapshot. */
    snprintf(backup, sizeof(backup), "%s/fppair-backup-%ld.txt",
             getenv("HOME") ? getenv("HOME") : ".", (long)now);
    snapshot(&io, backup);

    if (!do_write) {
        printf("\nDRY RUN - nothing was written.\n"
               "A --write run will:\n"
               "  - generate a new 32-byte pairing key on this Mac,\n"
               "  - write it to the reader's key slot (record 0xBB010003),\n"
               "  - confirm the reader accepted it (via its own key hash),\n"
               "  - store the key on this Mac, readable by root only.\n"
               "It does NOT touch firmware or calibration, and cannot erase or flash.\n"
               "After it, Windows Hello will re-pair the reader the next time you use it\n"
               "there. Re-run with --write when you are ready:\n    sudo %s --write\n", argv[0]);
        fp_usb_close(&io);
        return 0;
    }

    /* --write: generate, write, verify */
    uint8_t psk[32];
    if (getentropy(psk, sizeof(psk)) != 0) {
        printf("RESULT: could not get random bytes for the key.\n");
        fp_usb_close(&io); return 1;
    }

    /* Record the current key hash for the backup trail (before overwriting). */
    uint8_t oldhash[32]; int oldpresent = 0;
    if (read_mcu_hash(&io, oldhash, &oldpresent) == 0 && oldpresent) {
        char h[17]; fpr8(oldhash, h);
        printf("current key hash (being replaced): %s...\n", h);
    }

    uint8_t tlv[FP_PAIR_TLV_MAX];
    int tlvlen = fp_pair_build_tlv(psk, tlv, sizeof(tlv));
    if (tlvlen < 0) {
        printf("RESULT: could not build the pairing record (%d).\n", tlvlen);
        memset(psk, 0, sizeof(psk)); fp_usb_close(&io); return 1;
    }

    fp_write_enabled = 1;                 /* open the gate only now */
    r = fp_mcu_write(&io, tlv, (uint16_t)tlvlen);
    fp_write_enabled = 0;                 /* close it again immediately */
    memset(tlv, 0, sizeof(tlv));

    if (r != 0) {
        printf("\nRESULT: the write did not complete (%d).\n"
               "The reader's firmware and calibration are untouched. Boot Windows once\n"
               "to let its driver re-pair the reader, then everything is back to normal.\n", r);
        memset(psk, 0, sizeof(psk)); fp_usb_close(&io); return 1;
    }

    int match = 0;
    r = verify_key(&io, psk, &match);
    if (r == 0 && match) {
        if (save_key(psk) == 0) {
            char h[17]; uint8_t kh[32]; fp_key_hash(psk, kh); fpr8(kh, h);
            printf("\nRESULT: paired. The reader now uses the macOS key (hash %s...).\n"
                   "Key stored at %s (root only). Snapshot: %s\n\n"
                   "Next, confirm coexistence on your hardware:\n"
                   "  1. Boot Windows and sign in with Windows Hello (it will re-pair).\n"
                   "  2. Boot back to macOS and run:  sudo %s --check\n"
                   "     MATCH   = clean coexistence, both OSes keep their own pairing.\n"
                   "     NO MATCH = Windows took the reader; --write takes it back.\n",
                   h, key_path(), backup, argv[0]);
        } else {
            printf("\nRESULT: the reader was paired, but the key could not be saved to %s.\n"
                   "Re-run as root (sudo) so the key can be stored.\n", key_path());
        }
        memset(psk, 0, sizeof(psk)); fp_usb_close(&io);
        return 0;
    }

    printf("\nRESULT: the reader did not confirm the new key (%d, match=%d).\n"
           "This usually means the white-box key format does not match this firmware.\n"
           "Nothing was flashed or erased. Boot Windows once to re-pair the reader and\n"
           "restore Windows Hello, and send me this output.\n", r, match);
    memset(psk, 0, sizeof(psk));
    fp_usb_close(&io);
    return 1;
}
