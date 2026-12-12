/* hfp_engine.h - the daemon's use of the reader: session, pairing, enroll, verify
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Everything here blocks; the daemon runs it on its own serial queue. Plain C
 * over fp_* so it runs against the simulated reader in the tests.
 *
 * A session = USB open + pairing checked (re-paired if Windows took the reader)
 * + sensor configured + TLS + baseline. The daemon keeps one open for a short
 * while after an operation and closes it on sleep.
 */
#ifndef HFP_ENGINE_H
#define HFP_ENGINE_H

#include <stdint.h>
#include <sys/types.h>
#include "fp_proto.h"
#include "fp_tls.h"
#include "fp_capture.h"
#include "fp_tmpl.h"

/* results */
#define HFP_E_OK          0
#define HFP_E_TIMEOUT    (-2)     /* no finger in time */
#define HFP_E_IO         (-3)
#define HFP_E_CANCELLED  (-4)
#define HFP_E_NO_DEVICE  (-10)    /* reader not found / can't be opened */
#define HFP_E_PAIRING    (-11)    /* not paired and couldn't (re)pair */
#define HFP_E_TLS        (-12)    /* handshake failed */
#define HFP_E_NO_MATCH   (-13)    /* verify: every try unrecognised */
#define HFP_E_STOPPED    (-14)    /* verify: the fail callback asked to stop */

typedef struct hfp_transport {
    int  (*open)(void *ctx, fp_io *io);    /* 0 ok, -2 not found, other <0 error */
    void (*close)(void *ctx, fp_io *io);
    void *ctx;
} hfp_transport;

typedef struct hfp_event {
    const char *ev;          /* HFP_EV_* */
    int stage, stages, round;
    const char *message;
} hfp_event;
typedef void (*hfp_event_fn)(void *ctx, const hfp_event *e);
/* Called after each unrecognised press; nonzero = stop now (password required). */
typedef int  (*hfp_fail_fn)(void *ctx);

typedef struct hfp_engine {
    hfp_transport tr;
    char       key_path[256];
    int        use_tls;       /* 0 only in tests (the simulated reader speaks plaintext) */
    int        dup_score, learn_min, threshold;
    int        press_quiet_ms;

    int        open;
    fp_io      io;
    fp_tls    *tls;
    fp_sensor_state st;
    uint16_t   chipid;
    uint8_t    otp[256];
    uint16_t   otp_len;
    int        repaired;      /* the last session start re-paired the reader */
    int        otp_ok;        /* chip ID and factory data read (or known from earlier) */
    int        have_good;     /* good_* hold this reader's values from earlier in this run */
    uint16_t   good_chipid;
    uint8_t    good_otp[256];
    uint16_t   good_otp_len;
    int        force_pair;    /* the next session start writes a fresh pairing key */
    int        skip_base_load; /* the next session start measures anew (recalibrate) */
    int        keep_sensor_once; /* the next session start doesn't reset the sensor (touch-wake) */
    int        kept_sensor;    /* this session started without resetting the sensor */
    int        no_picture;    /* the last session start got no empty-reader picture */
    long       pic_repair_ms; /* CLOCK_MONOTONIC ms of the last re-pair for missing pictures */
    volatile int cancel;
    char       err[200];
    int        calib_wait_ms;  /* hfp_engine_calibrate: time to lift a finger first (tests: 0) */
    /* enroll: called once between the two rounds (after an "adjust" event); returns 0 to go
     * on, or HFP_E_* to stop. NULL: no pause. */
    int      (*pause)(void *ctx);
    int        last_score;     /* verify: the best score of the last press (for logging misses) */
    char       dump_dir[200];  /* non-empty: save every captured image there (PGM) for debugging */
    unsigned   dump_seq;
    /* After a touch woke the Mac: until this time (CLOCK_MONOTONIC ms), presses are looked for
     * by taking pictures, so the finger that woke it counts and a reader whose finger detection
     * didn't come back can't keep the lock screen from noticing a finger. 0 = off. */
    long       poll_until_ms;
    int        quiet_recals;   /* this operation: re-measured because nothing was felt for long */
    long       finger_ms;      /* CLOCK_MONOTONIC ms the last press was read (timing log) */
    int        polled;         /* the last press was found by a picture */
    int        recal_after_wake; /* the touch-wake window ended by measuring the reader again */
    int        full_resets;    /* reset completely (silent even after measuring the empty reader
                                * again); no more while nonzero - hfpd clears it at most every
                                * 10 minutes, as nobody touching looks the same as a stuck reader */
    long       full_reset_ms;  /* CLOCK_MONOTONIC ms of the last full reset */
} hfp_engine;

typedef struct hfp_cand {
    uid_t   uid;
    int     id;
    fp_tmpl t;
    int     dirty;            /* learned a new area: save it */
} hfp_cand;

void hfp_engine_init(hfp_engine *e, const hfp_transport *tr, const char *key_path);

/* Optional (hfpd sets it): things worth a line in the normal log - re-pairing because the reader
 * sent no pictures, and what came of it. */
extern void (*hfp_engine_log)(const char *msg);

/* Open a session if none is open. HFP_E_* */
int  hfp_engine_begin(hfp_engine *e);
/* Close the session (releases the reader). Saves a proven baseline. */
void hfp_engine_end(hfp_engine *e);
/* Check the pairing now (opening the reader briefly if no session is open). */
int  hfp_engine_repair(hfp_engine *e, int *repaired);

/* Two-round enrollment into *out (initialised by the callee). HFP_E_* */
int  hfp_engine_enroll(hfp_engine *e, int presses, fp_tmpl *out,
                       hfp_event_fn ev, void *ctx);

/* Up to `tries` presses within timeout_s, matched against the candidates.
 * On a match: *match = index, *score, learning applied (cand.dirty). HFP_E_* */
int  hfp_engine_verify(hfp_engine *e, hfp_cand *c, int n, int timeout_s, int tries,
                       hfp_event_fn ev, hfp_fail_fn fail, void *ctx,
                       int *match, int *score);

/* Recalibrate: forget the saved calibration, wait calib_wait_ms for the finger to be off,
 * measure the empty reader, then one touch confirms it (and saves it). HFP_E_* */
int  hfp_engine_calibrate(hfp_engine *e, hfp_event_fn ev, void *ctx);

/* Before system sleep: open the reader if needed, leave finger detection armed (arm = 1: a
 * touch wakes the Mac) or reset it to idle (arm = 0), then close. HFP_E_* */
int  hfp_engine_prepare_sleep(hfp_engine *e, int arm);

/* Wait for any touch (no matching): to wake a dark display. HFP_E_* */
int  hfp_engine_wait_touch(hfp_engine *e, int timeout_s, hfp_event_fn ev, void *ctx);

/* Put the sensor to idle (not watching for a finger: it can't wake its USB port then) and let
 * go of the reader. */
void hfp_engine_idle(hfp_engine *e);

/* CLOCK_MONOTONIC in ms (the clock of poll_until_ms and finger_ms). */
long hfp_engine_now_ms(void);

/* Key file helpers (atomic, 0600). 0 ok. */
int  hfp_key_load(const char *path, uint8_t key[32]);
int  hfp_key_save(const char *path, const uint8_t key[32]);

#endif
