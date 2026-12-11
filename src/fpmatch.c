/* fpmatch.c - enroll fingers and verify them (stage 2, SIGFM/OpenCV)
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Usage:
 *   fpmatch --enroll NAME [-n N]   enroll a finger in two rounds (default 20 presses)
 *   fpmatch --verify [NAME]        match one press (all fingers if no NAME); learns
 *   fpmatch --list                 list enrolled fingers
 *   fpmatch --delete NAME          remove a finger
 *   fpmatch --recalibrate          take a fresh no-finger baseline
 *   -v                             verbose USB frames
 *
 * Reads the macOS pairing key from the same store as fppair. Writes templates
 * (SIGFM features, never raw images) and the reader's no-finger baseline under
 * the store dir, root-only. Writes nothing persistent to the reader.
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
#include "fp_base.h"
#include "fp_img.h"
#include "fp_tmpl.h"
#include "fp_enroll.h"

#define FPMATCH_VERSION "0.11.1"

/* How long to wait for a press, and how long without feeling one before the
 * baseline is retaken (a finger resting on the reader at start-up). */
#define PRESS_TOTAL_MS 30000
#define PRESS_QUIET_MS 5000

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

typedef struct {
    fp_tls        *tls;
    fp_sensor_state st;
    uint16_t       chipid;
    uint8_t        otp[256];
    uint16_t       otp_len;
} session;

static void note_cb(void *ctx, int n)
{
    (void)ctx;
    switch (n) {
    case FP_NOTE_NO_FINGER:
        printf("    (not feeling a finger - if one is resting on the reader, lift it off;"
               " recalibrating...)\n");
        break;
    case FP_NOTE_REJECTS:
        printf("    (the reader keeps triggering without a finger - recalibrating...)\n");
        break;
    case FP_NOTE_FINGER_ON:
        printf("    a finger is on the reader - lift it off...\n");
        break;
    case FP_NOTE_READY:
        printf("    ready - place your finger...\n");
        break;
    case FP_NOTE_BAD_TABLE:
        printf("    (the calibration was taken with a finger on - recalibrating...)\n");
        break;
    }
    fflush(stdout);
}

/* Bring the sensor up on the encrypted channel. Uses the saved no-finger
 * baseline when there is one (no "keep your finger off" step, like Touch ID);
 * otherwise, or with force_cal, takes a new one. */
static int bring_up(fp_io *io, session *ss, const uint8_t psk[32], int force_cal)
{
    char err[200] = "";
    static const uint8_t ds[2] = { 1, 2 }, z2[2] = { 0, 0 };

    memset(ss, 0, sizeof(*ss));
    fp_send_nop(io);
    if (io->sleep_ms) io->sleep_ms(io->ctx, 10);
    (void)fp_cmd_wait(io, FP_CMD_SET_DRV_STATE, ds, 2, NULL, NULL, 200);
    { uint8_t q[5] = { 0, 0, 0, 4, 0 }, rsp[16]; uint16_t rl = sizeof(rsp);
      if (fp_cmd_wait(io, FP_CMD_CHIPREG_READ, q, 5, rsp, &rl, 500) == 0 && rl >= 3)
          ss->chipid = (uint16_t)(rsp[1] | (rsp[2] << 8)); }
    { uint8_t z[2] = { 0, 0 }; uint16_t rl = sizeof(ss->otp);
      if (fp_cmd_wait(io, FP_CMD_READ_OTP, z, 2, ss->otp, &rl, 500) == 0) ss->otp_len = rl; }
    fp_sensor_config(io, ss->otp, ss->otp_len, ss->chipid, &ss->st);

    fp_tls *t = fp_tls_server_new(psk);
    if (!t)
        return -1;
    fp_send_cmd(io, FP_CMD_TLS_INIT, z2, 2);
    if (fp_tls_pump_handshake(t, io, err, sizeof(err)) != 0) {
        printf("TLS handshake failed: %s\n(Run `sudo fppair --ensure` and retry.)\n", err);
        fp_tls_free(t);
        return -1;
    }
    fp_send_cmd(io, FP_CMD_TLS_CONFIRM, z2, 2);
    ss->tls = t;

    if (!force_cal && fp_base_load(&ss->st, ss->chipid, ss->otp, ss->otp_len) == 0)
        return 0;

    printf("Calibrating - keep your finger OFF the reader for a moment...\n");
    fflush(stdout);
    int r = fp_fdt_recalibrate(t, io, &ss->st, note_cb, NULL);
    if (r == -2) {
        printf("Couldn't calibrate with a finger on the reader. Lift it off and run again.\n");
        fp_tls_free(t); ss->tls = NULL;
        return -1;
    }
    if (r != 0)
        printf("  (calibration incomplete; finger detection may be weaker)\n");
    return 0;
}

/* Save the baseline once it has proven clean and whenever it changes, so an
 * interrupted run (Ctrl-C) still keeps a good one. */
static void maybe_save_base(session *ss)
{
    if (ss->st.base_proven && ss->st.base_dirty &&
        fp_base_save(&ss->st, ss->chipid, ss->otp, ss->otp_len) == 0)
        ss->st.base_dirty = 0;
}

static void end_session(session *ss)
{
    maybe_save_base(ss);
    if (ss->tls)
        fp_tls_free(ss->tls);
    ss->tls = NULL;
}

static int env_flag(const char *name, int def)
{
    const char *e = getenv(name);
    return e ? atoi(e) != 0 : def;
}

/* FPMATCH_DUMP=1 saves every capture for diagnosis, named per run so later
 * runs don't overwrite earlier ones: <tag>-<run>-NN.pgm is what the matcher
 * sees, ...-raw.pgm the untouched 16-bit frame (12-bit values). */
static const char *dump_dir(void)
{
    static char dir[512];
    const char *home = getenv("HOME") ? getenv("HOME") : ".";
    snprintf(dir, sizeof(dir), "%s/Desktop/fpmatch-dump", home);
    mkdir(dir, 0755);
    return dir;
}

static const char *run_stamp(void)
{
    static char st[32];
    if (!st[0]) {
        time_t now = time(NULL);
        struct tm tmv;
        localtime_r(&now, &tmv);
        strftime(st, sizeof(st), "%Y%m%d-%H%M%S", &tmv);
    }
    return st;
}

static void write_pgm16(const char *path, const uint8_t *img16)
{
    FILE *f = fopen(path, "wb");
    if (!f) return;
    fprintf(f, "P5\n%d %d\n4095\n", FP_IMG_W, FP_IMG_H);
    for (int i = 0; i < FP_IMG_PX; i++) {
        uint16_t v = (uint16_t)(img16[2 * i] | (img16[2 * i + 1] << 8));
        if (v > 4095) v = 4095;
        fputc(v >> 8, f); fputc(v & 0xFF, f);       /* PGM 16-bit is big-endian */
    }
    fclose(f);
}

static void dump_capture(const char *tag, const uint8_t *gray, const uint8_t *img16,
                         const fp_sensor_state *st)
{
    static int seq = 0, base_done = 0;
    char path[700];
    if (!env_flag("FPMATCH_DUMP", 0))
        return;
    const char *dir = dump_dir();
    ++seq;
    snprintf(path, sizeof(path), "%s/%s-%s-%02d.pgm", dir, tag, run_stamp(), seq);
    fp_write_pgm(path, gray, FP_IMG_W, FP_IMG_H);
    snprintf(path, sizeof(path), "%s/%s-%s-%02d-raw.pgm", dir, tag, run_stamp(), seq);
    write_pgm16(path, img16);
    if (!base_done && st->img_base_valid) {
        snprintf(path, sizeof(path), "%s/base-%s-raw.pgm", dir, run_stamp());
        write_pgm16(path, st->img_base);
        base_done = 1;
    }
}

/* Capture one finger press and produce the 8-bit image SIGFM wants:
 * baseline subtraction + flat-field + stretch + unsharp (Rockytkg's pipeline). */
static int capture_enhanced(fp_io *io, session *ss, uint8_t *gray8, const char *tag)
{
    static uint8_t img16[FP_IMG16_BYTES];
    uint16_t size = 0;
    int r = fp_capture_press(ss->tls, io, &ss->st, img16, &size,
                             PRESS_TOTAL_MS, PRESS_QUIET_MS, note_cb, NULL);
    if (r != 0 || size != FP_IMG16_BYTES)
        return -1;
    maybe_save_base(ss);
    const uint8_t *base = (ss->st.img_base_valid && env_flag("GOODIX_IMGPROC_BASELINE", 1))
                          ? ss->st.img_base : NULL;
    fp_img16_to8_sigfm(img16, base, FP_IMG_W, FP_IMG_H,
                       env_flag("GOODIX_IMGPROC_FLATFIELD", 1), gray8);
    dump_capture(tag, gray8, img16, &ss->st);
    return 0;
}

static void wait_lift(fp_io *io, session *ss, int quiet)
{
    if (!quiet)
        printf("    lift your finger...\n");
    fflush(stdout);
    if (fp_fdt_wait_finger_up(ss->tls, io, &ss->st, 10000) != 0 && !quiet)
        printf("    (didn't see the lift - make sure the finger is off)\n");
    if (io->sleep_ms) io->sleep_ms(io->ctx, 300);
}

/* One enrollment press: capture, reject near-duplicates and weak frames.
 * Returns 1 if a press was added, 0 if the user should press again. */
static int enroll_press(fp_io *io, session *ss, fp_tmpl *t, int dup, int got, int n)
{
    uint8_t gray[FP_IMG_PX];
    int best = 0;
    printf("  press %d/%d: place your finger...\n", got + 1, n);
    fflush(stdout);
    if (capture_enhanced(io, ss, gray, "enroll") != 0) {
        printf("    (no capture; try again)\n");
        return 0;
    }
    int kp = fp_enroll_add_image_ex(t, gray, FP_IMG_W, FP_IMG_H, dup, &best);
    if (kp == FP_ENROLL_DUPLICATE) {
        printf("    same spot as before (score %d) - move your finger a bit\n", best);
        return 0;
    }
    if (kp < 0) {
        printf("    (feature extraction failed; try again)\n");
        return 0;
    }
    if (kp < FP_ENROLL_MIN_KEYPOINTS) {
        printf("    weak capture (%d features) - press more firmly/centered\n", kp);
        return 0;
    }
    if (got > 0)
        printf("    captured (%d features, closest earlier press scored %d)\n", kp, best);
    else
        printf("    captured (%d features)\n", kp);
    return 1;
}

/* Enroll in two rounds, like Touch ID: first the middle of the pad, then
 * ("adjust your grip") the edges and tip. Spread-out presses are what let a
 * small sensor recognise the finger wherever it lands. */
static int do_enroll(fp_io *io, const char *name, int n)
{
    uint8_t psk[32];
    session ss;
    fp_tmpl t;
    if (load_key(psk) != 0) { printf("No macOS key - run `sudo fppair --write` first.\n"); return 1; }
    int br = bring_up(io, &ss, psk, 0);
    memset(psk, 0, sizeof(psk));
    if (br != 0) return 1;

    fp_tmpl_init(&t);
    int dup = fp_enroll_dup_threshold();
    int n1 = (n * 3 + 4) / 5;                 /* ~60% middle, ~40% edges */
    if (n1 < 1) n1 = 1;
    int got = 0, tries = 0;

    printf("\nEnrolling '%s' (%d presses in two rounds).\n", name, n);
    printf("Round 1 - the middle of your fingertip. Rest it on the reader, lift\n"
           "completely, and move it a little each time.\n");
    int round2 = 0;
    while (got < n && tries < n * 4) {
        if (got >= n1 && !round2) {
            round2 = 1;
            printf("\nRound 2 - adjust your grip. Now use the edges: tilt the finger to\n"
                   "rest its left side, right side and tip on the reader.\n");
        }
        tries++;
        got += enroll_press(io, &ss, &t, dup, got, n);
        if (got < n)
            wait_lift(io, &ss, 0);
    }
    end_session(&ss);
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

static int do_verify(fp_io *io, const char *name)
{
    uint8_t psk[32];
    session ss;
    static char names[64][64];
    int cnt = 0;
    if (name) {
        snprintf(names[0], sizeof(names[0]), "%s", name);
        cnt = 1;
    } else {
        cnt = fp_tmpl_list(names, 64);
        if (cnt == 0) { printf("No enrolled fingers. Use --enroll first.\n"); return 1; }
    }
    if (load_key(psk) != 0) { printf("No macOS key - run `sudo fppair --write` first.\n"); return 1; }
    int br = bring_up(io, &ss, psk, 0);
    memset(psk, 0, sizeof(psk));
    if (br != 0) return 1;

    int thr = fp_sigfm_threshold();
    int learn = fp_learn_min_score();
    int dup = fp_enroll_dup_threshold();
    int attempts = 3, best = 0, best_i = -1;
    printf("\nPress the reader to verify...\n");
    fflush(stdout);
    for (int a = 1; a <= attempts; a++) {
        uint8_t gray[FP_IMG_PX];
        if (capture_enhanced(io, &ss, gray, "verify") != 0) {
            printf("  attempt %d: no finger captured\n", a);
            continue;
        }
        best = 0; best_i = -1;
        for (int i = 0; i < cnt; i++) {
            fp_tmpl t;
            if (fp_tmpl_load(names[i], &t) != 0)
                continue;
            int sc = fp_verify_image(&t, gray, FP_IMG_W, FP_IMG_H);
            fp_tmpl_free(&t);
            if (sc > best) { best = sc; best_i = i; }
        }
        printf("  attempt %d: best score %d\n", a, best);
        if (best >= thr && best_i >= 0) {
            /* Learn: a confident match that shows a new part of the finger
             * joins that finger's template, so coverage grows with use. */
            fp_tmpl t;
            int learned = 0;
            if (learn > 0 && best >= learn && best < dup && fp_tmpl_load(names[best_i], &t) == 0) {
                fp_verify_learn(&t, gray, FP_IMG_W, FP_IMG_H, learn, dup, &learned);
                if (learned && fp_tmpl_save(names[best_i], &t) == 0)
                    printf("  learned a new part of '%s' (%d learned areas kept)\n",
                           names[best_i], fp_tmpl_count_learned(&t));
                fp_tmpl_free(&t);
            }
            break;
        }
        if (a < attempts) {
            printf("  not recognized - lift and try again...\n");
            wait_lift(io, &ss, 1);
        }
    }
    end_session(&ss);
    if (best >= thr)
        printf("\nRESULT: MATCH '%s' (score %d, threshold %d)\n", names[best_i], best, thr);
    else
        printf("\nRESULT: no match after %d attempts (best score %d < threshold %d)\n",
               attempts, best, thr);
    return best >= thr ? 0 : 2;
}

/* Throw away the saved baseline and take a new one; a touch confirms it. */
static int do_recalibrate(fp_io *io)
{
    uint8_t psk[32];
    session ss;
    if (load_key(psk) != 0) { printf("No macOS key - run `sudo fppair --write` first.\n"); return 1; }
    fp_base_forget();
    int br = bring_up(io, &ss, psk, 1);
    memset(psk, 0, sizeof(psk));
    if (br != 0) return 1;
    printf("\nNow touch the reader once to confirm...\n");
    fflush(stdout);
    uint8_t gray[FP_IMG_PX];
    int ok = capture_enhanced(io, &ss, gray, "recal") == 0;
    end_session(&ss);
    if (ok && access(fp_base_path(), F_OK) == 0) {
        printf("\nRESULT: calibrated and saved (%s).\n", fp_base_path());
        return 0;
    }
    printf("\nRESULT: no touch felt - nothing saved. Run --recalibrate again.\n");
    return 1;
}

static void usage(const char *a0)
{
    fprintf(stderr, "usage: %s --enroll NAME [-n N] | --verify [NAME] | --list |"
                    " --delete NAME | --recalibrate  [-v]\n", a0);
}

int main(int argc, char **argv)
{
    const char *name = NULL;
    int mode = 0, n = 20;   /* 1 enroll, 2 verify, 3 list, 4 delete, 5 recalibrate */
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-v")) fp_verbose = 1;
        else if (!strcmp(argv[i], "-V") || !strcmp(argv[i], "--version")) { printf("fpmatch %s\n", FPMATCH_VERSION); return 0; }
        else if (!strcmp(argv[i], "--enroll") && i + 1 < argc) { mode = 1; name = argv[++i]; }
        else if (!strcmp(argv[i], "--verify")) { mode = 2; if (i + 1 < argc && argv[i+1][0] != '-') name = argv[++i]; }
        else if (!strcmp(argv[i], "--list")) mode = 3;
        else if (!strcmp(argv[i], "--delete") && i + 1 < argc) { mode = 4; name = argv[++i]; }
        else if (!strcmp(argv[i], "--recalibrate")) mode = 5;
        else if (!strcmp(argv[i], "-n") && i + 1 < argc) { n = atoi(argv[++i]); if (n < 1) n = 1; if (n > FP_TMPL_MAX_ENROLLED) n = FP_TMPL_MAX_ENROLLED; }
        else { usage(argv[0]); return 2; }
    }
    if (mode == 0) { usage(argv[0]); return 2; }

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

    r = (mode == 1) ? do_enroll(&io, name, n) :
        (mode == 5) ? do_recalibrate(&io) : do_verify(&io, name);
    fp_usb_close(&io);
    return r;
}
