/* fpmatch.c - enroll fingers and verify them (stage 2, SIGFM/OpenCV)
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Usage:
 *   fpmatch --enroll NAME [-n N]   capture N presses into a template
 *   fpmatch --verify [NAME]        capture one press, match (all fingers if no NAME)
 *   fpmatch --list                 list enrolled fingers
 *   fpmatch --delete NAME          remove a finger
 *   -v                             verbose USB frames
 *
 * Reads the macOS pairing key from the same store as fppair. Writes templates
 * (SIGFM features, never raw images) under the prints dir, root-only. Writes
 * nothing persistent to the reader.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <time.h>
#include "fp_proto.h"
#include "fp_usb.h"
#include "fp_tls.h"
#include "fp_capture.h"
#include "fp_img.h"
#include "fp_tmpl.h"
#include "fp_enroll.h"

#define FPMATCH_VERSION "0.9.0"

static int load_key(uint8_t key[32])
{
    const char *p = geteuid() == 0 ? "/usr/local/hack-touchid/psk.bin" : NULL;
    char up[512];
    if (!p) {
        const char *home = getenv("HOME") ? getenv("HOME") : "/tmp";
        snprintf(up, sizeof(up), "%s/.config/hack-touchid-psk.bin", home);
        p = up;
    }
    int fd = open(p, O_RDONLY);
    if (fd < 0)
        return -1;
    ssize_t n = read(fd, key, 32);
    close(fd);
    return n == 32 ? 0 : -1;
}

/* Bring the sensor up on the encrypted channel; optionally sample baselines. */
static fp_tls *bring_up(fp_io *io, fp_sensor_state *st, const uint8_t psk[32], int baseline)
{
    uint8_t otp[256];
    uint16_t chipid = 0, otp_len = 0;
    char err[200] = "";
    static const uint8_t ds[2] = { 1, 2 }, z2[2] = { 0, 0 };

    fp_send_nop(io);
    if (io->sleep_ms) io->sleep_ms(io->ctx, 10);
    (void)fp_cmd_wait(io, FP_CMD_SET_DRV_STATE, ds, 2, NULL, NULL, 200);
    { uint8_t q[5] = { 0, 0, 0, 4, 0 }, rsp[16]; uint16_t rl = sizeof(rsp);
      if (fp_cmd_wait(io, FP_CMD_CHIPREG_READ, q, 5, rsp, &rl, 500) == 0 && rl >= 3)
          chipid = (uint16_t)(rsp[1] | (rsp[2] << 8)); }
    { uint8_t z[2] = { 0, 0 }; uint16_t rl = sizeof(otp);
      if (fp_cmd_wait(io, FP_CMD_READ_OTP, z, 2, otp, &rl, 500) == 0) otp_len = rl; }
    fp_sensor_config(io, otp, otp_len, chipid, st);

    fp_tls *t = fp_tls_server_new(psk);
    if (!t)
        return NULL;
    fp_send_cmd(io, FP_CMD_TLS_INIT, z2, 2);
    if (fp_tls_pump_handshake(t, io, err, sizeof(err)) != 0) {
        printf("TLS handshake failed: %s\n(Run `sudo fppair --ensure` and retry.)\n", err);
        fp_tls_free(t);
        return NULL;
    }
    fp_send_cmd(io, FP_CMD_TLS_CONFIRM, z2, 2);
    if (baseline) {
        int r = -1;
        printf("Keep your finger OFF the reader for a moment...\n");
        if (io->sleep_ms) io->sleep_ms(io->ctx, 1500);
        for (int tries = 0; tries < 8; tries++) {
            r = fp_fdt_sample_base(t, io, st);
            if (r != -2)
                break;
            printf("  a finger is on the reader - lift it off...\n");
            if (io->sleep_ms) io->sleep_ms(io->ctx, 1500);
        }
        if (r == -2) {
            printf("Couldn't take a clean reading with the finger still on the reader.\n");
            fp_tls_free(t);
            return NULL;
        }
        /* only capture the no-finger image right after a clean sample */
        if (fp_fdt_capture_base_image(t, io, st) != 0)
            printf("  (no-finger reference image failed; matching may be weaker)\n");
    }
    return t;
}

static int env_flag(const char *name, int def)
{
    const char *e = getenv(name);
    return e ? atoi(e) != 0 : def;
}

/* FPMATCH_DUMP=1 saves every processed capture as a PGM, for diagnosis. */
static void dump_pgm(const char *tag, const uint8_t *gray)
{
    static int seq = 0;
    char dir[512], path[600];
    const char *home = getenv("HOME") ? getenv("HOME") : ".";
    if (!env_flag("FPMATCH_DUMP", 0))
        return;
    snprintf(dir, sizeof(dir), "%s/Desktop/fpmatch-dump", home);
    mkdir(dir, 0755);
    snprintf(path, sizeof(path), "%s/%s-%03d.pgm", dir, tag, ++seq);
    fp_write_pgm(path, gray, FP_IMG_W, FP_IMG_H);
}

/* Capture one finger press and produce the 8-bit image SIGFM wants:
 * baseline subtraction + flat-field + stretch + unsharp (Rockytkg's pipeline). */
static int capture_enhanced(fp_tls *t, fp_io *io, fp_sensor_state *st, uint8_t *gray8,
                            const char *tag)
{
    static uint8_t img16[FP_IMG16_BYTES];
    uint16_t size = 0;
    if (fp_capture_image_fdt(t, io, st, img16, &size, 20000) != 0 || size != FP_IMG16_BYTES)
        return -1;
    const uint8_t *base = (st->img_base_valid && env_flag("GOODIX_IMGPROC_BASELINE", 1))
                          ? st->img_base : NULL;
    fp_img16_to8_sigfm(img16, base, FP_IMG_W, FP_IMG_H,
                       env_flag("GOODIX_IMGPROC_FLATFIELD", 1), gray8);
    dump_pgm(tag, gray8);
    return 0;
}

static int do_enroll(fp_io *io, const char *name, int n)
{
    uint8_t psk[32];
    fp_sensor_state st;
    fp_tmpl t;
    if (load_key(psk) != 0) { printf("No macOS key - run `sudo fppair --write` first.\n"); return 1; }
    fp_tls *tls = bring_up(io, &st, psk, 1);
    memset(psk, 0, sizeof(psk));
    if (!tls) return 1;

    fp_tmpl_init(&t);
    int got = 0, tries = 0;
    int dup = fp_enroll_dup_threshold();
    printf("\nEnrolling '%s': %d presses. Lift completely between presses and shift\n"
           "the finger a little each time (left/right/up/down, tip, sides).\n", name, n);
    while (got < n && tries < n * 4) {
        uint8_t gray[FP_IMG_PX];
        int best = 0;
        printf("  press %d/%d: place your finger...\n", got + 1, n);
        if (capture_enhanced(tls, io, &st, gray, "enroll") != 0) {
            printf("    (no capture; try again)\n"); tries++; continue;
        }
        tries++;
        int kp = fp_enroll_add_image_ex(&t, gray, FP_IMG_W, FP_IMG_H, dup, &best);
        if (kp == FP_ENROLL_DUPLICATE)
            printf("    same spot as before (score %d) - move your finger a bit\n", best);
        else if (kp < 0)
            printf("    (feature extraction failed; try again)\n");
        else if (kp < FP_ENROLL_MIN_KEYPOINTS)
            printf("    weak capture (%d features) - press more firmly/centered\n", kp);
        else {
            got++;
            printf("    captured (%d features%s", kp, got > 1 ? ", " : ")\n");
            if (got > 1) printf("closest earlier press scored %d)\n", best);
        }
        if (got < n) {
            printf("    lift your finger...\n");
            if (fp_fdt_wait_finger_up(tls, io, &st, 10000) != 0)
                printf("    (didn't see the lift - make sure the finger is off)\n");
            if (io->sleep_ms) io->sleep_ms(io->ctx, 300);
        }
    }
    fp_tls_free(tls);
    if (got < n) {
        printf("\nEnrolled only %d of %d good captures. Saving what we have.\n", got, n);
        if (got == 0) { fp_tmpl_free(&t); return 1; }
    }
    int r = fp_tmpl_save(name, &t);
    fp_tmpl_free(&t);
    if (r != 0) { printf("Could not save template (run with sudo?).\n"); return 1; }
    printf("\nEnrolled '%s' (%d captures) -> %s/%s.tmpl\n", name, got, fp_tmpl_dir(), name);
    return 0;
}

static int verify_one(fp_io *io, fp_tls *tls, fp_sensor_state *st, const uint8_t *gray,
                      const char *name, int *best_score, char *best_name, size_t bncap)
{
    fp_tmpl t;
    if (fp_tmpl_load(name, &t) != 0)
        return -1;
    int s = fp_verify_image(&t, gray, FP_IMG_W, FP_IMG_H);
    fp_tmpl_free(&t);
    (void)io; (void)tls; (void)st;
    if (s > *best_score) { *best_score = s; snprintf(best_name, bncap, "%s", name); }
    return s;
}

static int do_verify(fp_io *io, const char *name)
{
    uint8_t psk[32];
    fp_sensor_state st;
    char names[64][64];
    int cnt = 0;
    if (name) {
        snprintf(names[0], sizeof(names[0]), "%s", name);
        cnt = 1;
    } else {
        cnt = fp_tmpl_list(names, 64);
        if (cnt == 0) { printf("No enrolled fingers. Use --enroll first.\n"); return 1; }
    }
    if (load_key(psk) != 0) { printf("No macOS key - run `sudo fppair --write` first.\n"); return 1; }
    fp_tls *tls = bring_up(io, &st, psk, 1);
    memset(psk, 0, sizeof(psk));
    if (!tls) return 1;

    int thr = fp_sigfm_threshold();
    int attempts = 3, best = 0;
    char bn[64] = "";
    printf("\nPress the reader to verify...\n");
    for (int a = 1; a <= attempts; a++) {
        uint8_t gray[FP_IMG_PX];
        if (capture_enhanced(tls, io, &st, gray, "verify") != 0) {
            printf("  attempt %d: no finger captured\n", a);
            continue;
        }
        best = 0; bn[0] = 0;
        for (int i = 0; i < cnt; i++)
            verify_one(io, NULL, &st, gray, names[i], &best, bn, sizeof(bn));
        printf("  attempt %d: best score %d\n", a, best);
        if (best >= thr)
            break;
        if (a < attempts) {
            printf("  not recognized - lift and try again...\n");
            fp_fdt_wait_finger_up(tls, io, &st, 10000);
        }
    }
    fp_tls_free(tls);
    if (best >= thr)
        printf("\nRESULT: MATCH '%s' (score %d, threshold %d)\n", bn, best, thr);
    else
        printf("\nRESULT: no match after %d attempts (best score %d < threshold %d)\n",
               attempts, best, thr);
    return best >= thr ? 0 : 2;
}

int main(int argc, char **argv)
{
    const char *name = NULL;
    int mode = 0, n = 12;   /* 1 enroll, 2 verify, 3 list, 4 delete */
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-v")) fp_verbose = 1;
        else if (!strcmp(argv[i], "-V") || !strcmp(argv[i], "--version")) { printf("fpmatch %s\n", FPMATCH_VERSION); return 0; }
        else if (!strcmp(argv[i], "--enroll") && i + 1 < argc) { mode = 1; name = argv[++i]; }
        else if (!strcmp(argv[i], "--verify")) { mode = 2; if (i + 1 < argc && argv[i+1][0] != '-') name = argv[++i]; }
        else if (!strcmp(argv[i], "--list")) mode = 3;
        else if (!strcmp(argv[i], "--delete") && i + 1 < argc) { mode = 4; name = argv[++i]; }
        else if (!strcmp(argv[i], "-n") && i + 1 < argc) { n = atoi(argv[++i]); if (n < 1) n = 1; if (n > FP_TMPL_MAX_BLOBS) n = FP_TMPL_MAX_BLOBS; }
        else { fprintf(stderr, "usage: %s --enroll NAME [-n N] | --verify [NAME] | --list | --delete NAME\n", argv[0]); return 2; }
    }
    if (mode == 0) { fprintf(stderr, "usage: %s --enroll NAME [-n N] | --verify [NAME] | --list | --delete NAME\n", argv[0]); return 2; }

    printf("fpmatch %s - Goodix 27c6:5125 enroll/verify\n", FPMATCH_VERSION);

    if (mode == 3) {
        char names[64][64];
        int cnt = fp_tmpl_list(names, 64);
        printf("enrolled fingers (%d):\n", cnt);
        for (int i = 0; i < cnt; i++) printf("  %s\n", names[i]);
        return 0;
    }
    if (mode == 4)
        return fp_tmpl_delete(name) == 0 ? (printf("deleted '%s'\n", name), 0) : (printf("no such finger '%s'\n", name), 1);

    fp_io io;
    memset(&io, 0, sizeof(io));
    int r = fp_usb_open(&io, NULL, 0);
    if (r == -2) { printf("No Goodix reader found.\n"); return 1; }
    if (r < 0) { printf("Could not open the reader (%d). Try sudo.\n", r); return 1; }

    r = (mode == 1) ? do_enroll(&io, name, n) : do_verify(&io, name);
    fp_usb_close(&io);
    return r;
}
