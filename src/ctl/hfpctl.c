/* hfpctl - command-line client for hfpd
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Modelled on RidgeKey's ridgekeyctl (MIT, (c) labrouss).
 *
 *   hfpctl status
 *   hfpctl list
 *   hfpctl enroll [NAME] [-n PRESSES]   asks for your password
 *   hfpctl verify [-t SECONDS]
 *   hfpctl rename ID NAME
 *   hfpctl delete ID                    asks for your password
 *   hfpctl password                     type your password to turn fingerprint back on
 *   hfpctl password set|check|clear     the stored login password the lock screen and
 *                                       admin dialogs use (System keychain, root-only)
 *   sudo hfpctl repair                  re-pair the reader now if Windows took it
 *   sudo hfpctl pause                   switch everything off for now (remembers the switches)
 *   sudo hfpctl resume                  switch it all back on - also repairs a service or helper
 *                                       that was left switched off in launchd
 *   -u USER (root only)  act for another user
 *
 * Exit codes: 0 ok / match, 1 failed / no match, 2 usage, 3 daemon not reachable.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <readpassphrase.h>
#include <sys/stat.h>
#include <xpc/xpc.h>
#include <dispatch/dispatch.h>
#include "hfp-protocol.h"

static xpc_connection_t g_conn;
static dispatch_queue_t g_q;
static int g_last_stage = -1;
static int g_enrolling, g_stage, g_stages;

static void on_event(xpc_object_t ev)
{
    const char *e = xpc_dictionary_get_string(ev, HFP_KEY_EVENT);
    const char *msg = xpc_dictionary_get_string(ev, HFP_KEY_MESSAGE);
    int64_t stage = xpc_dictionary_get_int64(ev, HFP_KEY_STAGE);
    int64_t stages = xpc_dictionary_get_int64(ev, HFP_KEY_STAGES);
    int64_t round = xpc_dictionary_get_int64(ev, HFP_KEY_ROUND);
    if (!e)
        return;
    if (stages) { g_stage = (int)stage; g_stages = (int)stages; }
    if (!strcmp(e, HFP_EV_PLACE)) {
        if (!stages && g_enrolling && g_stages) {      /* after a recalibration */
            stage = g_stage; stages = g_stages;
        }
        if (stages && round == 2 && g_last_stage < 0) {
            printf("\nAdjust your grip: now rest the edges of your fingertip on the reader\n"
                   "(left side, right side, tip).\n");
            g_last_stage = 0;
        }
        if (stages)
            printf("  place your finger (%lld/%lld)...\n", (long long)stage + 1, (long long)stages);
        else
            printf("Touch the fingerprint reader...\n");
    } else if (!strcmp(e, HFP_EV_LIFT)) {
        printf("  %s\n", msg ? msg : "lift your finger");
    } else if (!strcmp(e, HFP_EV_PROGRESS)) {
        printf("    ok (%lld of %lld)\n", (long long)stage, (long long)stages);
    } else if (!strcmp(e, HFP_EV_RETRY)) {
        printf("    %s\n", msg ? msg : "try again");
    } else if (!strcmp(e, HFP_EV_CALIBRATING)) {
        if (msg && *msg)
            printf("Calibrating the reader - %s...\n", msg);
        else
            printf("    (not feeling a finger - lift it completely for a second; recalibrating)\n");
    }
    fflush(stdout);
}

static int connect_daemon(void)
{
    g_q = dispatch_queue_create("org.hackintoshfp.hfpctl", DISPATCH_QUEUE_SERIAL);
    g_conn = xpc_connection_create_mach_service(HFP_SERVICE_NAME, g_q,
                                                XPC_CONNECTION_MACH_SERVICE_PRIVILEGED);
    xpc_connection_set_event_handler(g_conn, ^(xpc_object_t ev) {
        if (xpc_get_type(ev) == XPC_TYPE_DICTIONARY)
            on_event(ev);
    });
    xpc_connection_resume(g_conn);
    return 0;
}

static void send_cancel(void)
{
    xpc_object_t m = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_string(m, HFP_KEY_OP, HFP_OP_CANCEL);
    xpc_connection_send_message(g_conn, m);
    xpc_release(m);
}

/* Send and wait. Returns the reply (retained) or NULL if the daemon is unreachable. */
static xpc_object_t call(xpc_object_t msg)
{
    xpc_object_t r = xpc_connection_send_message_with_reply_sync(g_conn, msg);
    if (xpc_get_type(r) != XPC_TYPE_DICTIONARY) {
        xpc_release(r);
        return NULL;
    }
    return r;
}

static int report_error(xpc_object_t r)
{
    const char *err = xpc_dictionary_get_string(r, HFP_KEY_ERROR);
    const char *msg = xpc_dictionary_get_string(r, HFP_KEY_MESSAGE);
    fprintf(stderr, "%s (%s)\n", msg && *msg ? msg : "failed", err ? err : "?");
    if (err && !strcmp(err, HFP_ERR_PASSWORD_REQUIRED))
        fprintf(stderr, "Run `hfpctl password` (or use sudo once with your password) to turn it back on.\n");
    return 1;
}

static void ask_password(char *buf, size_t cap, const char *prompt)
{
    if (!readpassphrase(prompt, buf, cap, RPP_ECHO_OFF | RPP_REQUIRE_TTY))
        buf[0] = 0;
}

static void usage(void)
{
    fprintf(stderr,
        "usage: hfpctl [-u USER] status | list | enroll [NAME] [-n PRESSES] | verify [-t SEC]\n"
        "              | rename ID NAME | delete ID | password [set|check|clear] | repair\n"
        "              | settings | set unlock|autofill|lock-message|sudo|admin-dialogs|wake-touch|usb-suspend|wake-keep-sensor on|off\n"
        "              | calibrate | doctor | debug [on|off] | pause | resume\n");
}

/* The service doesn't answer: say why, from launchd's point of view, and what fixes it. */
static void explain_no_service(void)
{
    static const char *plist = "/Library/LaunchDaemons/" HFP_SERVICE_NAME ".plist";
    struct stat sb;
    if (stat(plist, &sb) != 0 || stat(HFP_HOME "/bin/hfpd", &sb) != 0) {
        fprintf(stderr, "The fingerprint service (hfpd) isn't installed. Install the HackintoshFP package.\n");
        return;
    }
    int disabled = 0;
    char line[512];
    FILE *f = popen("/bin/launchctl print-disabled system 2>/dev/null", "r");
    if (f) {
        while (fgets(line, sizeof(line), f))
            if (strstr(line, "\"" HFP_SERVICE_NAME "\"") &&
                (strstr(line, "=> disabled") || strstr(line, "=> true")))
                disabled = 1;
        pclose(f);
    }
    int paused = stat(HFP_HOME "/paused", &sb) == 0;
    if (paused)
        fprintf(stderr, "The fingerprint service is paused (sudo hfpctl pause).\n");
    else if (disabled)
        fprintf(stderr, "The fingerprint service is switched off in launchd, so it stays stopped - "
                        "even after a restart.\n");
    else
        fprintf(stderr, "The fingerprint service (hfpd) isn't running: not loaded, or it stopped "
                        "(see /Library/Logs/HackintoshFP/hfpd.log).\n");
    fprintf(stderr, "To turn it back on: sudo hfpctl resume\n");
}

int main(int argc, char **argv)
{
    const char *user = NULL;
    int argi = 1;
    if (argi + 1 < argc && !strcmp(argv[argi], "-u")) { user = argv[argi + 1]; argi += 2; }
    /* `sudo hfpctl ...` means the user who ran sudo, not root */
    if (!user && geteuid() == 0 && getenv("SUDO_USER") && *getenv("SUDO_USER"))
        user = getenv("SUDO_USER");
    if (argi >= argc) { usage(); return 2; }
    const char *cmd = argv[argi++];
    if (!strcmp(cmd, "--version")) { printf("hfpctl %s\n", HFP_VERSION); return 0; }
    if (!strcmp(cmd, "pause") || !strcmp(cmd, "resume")) {
        /* launchd and the system files: done by a script, as root, with or without the service */
        if (geteuid() != 0) { fprintf(stderr, "run with sudo: sudo hfpctl %s\n", cmd); return 2; }
        char *const args[] = { (char *)"hfp-service", (char *)cmd, NULL };
        execv(HFP_HOME "/bin/hfp-service", args);
        perror(HFP_HOME "/bin/hfp-service");
        return 1;
    }

    connect_daemon();
    xpc_object_t m = xpc_dictionary_create(NULL, NULL, 0);
    if (user)
        xpc_dictionary_set_string(m, HFP_KEY_USER, user);
    char pw[256] = "";
    int needs_pw = 0;

    if (!strcmp(cmd, "status")) {
        xpc_dictionary_set_string(m, HFP_KEY_OP, HFP_OP_STATUS);
    } else if (!strcmp(cmd, "list")) {
        xpc_dictionary_set_string(m, HFP_KEY_OP, HFP_OP_LIST);
    } else if (!strcmp(cmd, "enroll")) {
        xpc_dictionary_set_string(m, HFP_KEY_OP, HFP_OP_ENROLL);
        g_enrolling = 1;
        for (; argi < argc; argi++) {
            if (!strcmp(argv[argi], "-n") && argi + 1 < argc)
                xpc_dictionary_set_int64(m, HFP_KEY_PRESSES, atoi(argv[++argi]));
            else
                xpc_dictionary_set_string(m, HFP_KEY_LABEL, argv[argi]);
        }
        needs_pw = geteuid() != 0;
    } else if (!strcmp(cmd, "verify")) {
        xpc_dictionary_set_string(m, HFP_KEY_OP, HFP_OP_VERIFY);
        if (argi + 1 < argc && !strcmp(argv[argi], "-t"))
            xpc_dictionary_set_int64(m, HFP_KEY_TIMEOUT, atoi(argv[argi + 1]));
    } else if (!strcmp(cmd, "rename") && argi + 1 < argc) {
        xpc_dictionary_set_string(m, HFP_KEY_OP, HFP_OP_RENAME);
        xpc_dictionary_set_int64(m, HFP_KEY_ID, atoi(argv[argi]));
        xpc_dictionary_set_string(m, HFP_KEY_LABEL, argv[argi + 1]);
    } else if (!strcmp(cmd, "delete") && argi < argc) {
        xpc_dictionary_set_string(m, HFP_KEY_OP, HFP_OP_DELETE);
        xpc_dictionary_set_int64(m, HFP_KEY_ID, atoi(argv[argi]));
        needs_pw = geteuid() != 0;
    } else if (!strcmp(cmd, "password")) {
        const char *sub = argi < argc ? argv[argi] : "";
        if (!strcmp(sub, "set")) {
            xpc_dictionary_set_string(m, HFP_KEY_OP, HFP_OP_PW_SET);
            needs_pw = 1;
        } else if (!strcmp(sub, "check")) {
            xpc_dictionary_set_string(m, HFP_KEY_OP, HFP_OP_PW_CHECK);
        } else if (!strcmp(sub, "clear")) {
            xpc_dictionary_set_string(m, HFP_KEY_OP, HFP_OP_PW_CLEAR);
        } else if (!*sub) {
            xpc_dictionary_set_string(m, HFP_KEY_OP, HFP_OP_PASSWORD);
            needs_pw = 1;
        } else {
            usage();
            return 2;
        }
    } else if (!strcmp(cmd, "repair")) {
        xpc_dictionary_set_string(m, HFP_KEY_OP, HFP_OP_REPAIR);
    } else if (!strcmp(cmd, "settings")) {
        xpc_dictionary_set_string(m, HFP_KEY_OP, HFP_OP_SETTINGS_GET);
    } else if (!strcmp(cmd, "calibrate")) {
        xpc_dictionary_set_string(m, HFP_KEY_OP, HFP_OP_CALIBRATE);
    } else if (!strcmp(cmd, "doctor")) {
        xpc_dictionary_set_string(m, HFP_KEY_OP, HFP_OP_DOCTOR);
    } else if (!strcmp(cmd, "debug")) {
        xpc_dictionary_set_string(m, HFP_KEY_OP, HFP_OP_DEBUG);
        if (argi < argc && (!strcmp(argv[argi], "on") || !strcmp(argv[argi], "off")))
            xpc_dictionary_set_bool(m, HFP_KEY_VALUE, !strcmp(argv[argi], "on"));
        else if (argi < argc && strcmp(argv[argi], "status")) { usage(); return 2; }
    } else if (!strcmp(cmd, "set") && argi + 1 < argc &&
               (!strcmp(argv[argi + 1], "on") || !strcmp(argv[argi + 1], "off"))) {
        const char *name = argv[argi];
        int sys = !strcmp(name, HFP_SET_LOCK_MESSAGE) || !strcmp(name, HFP_SET_SUDO) ||
                  !strcmp(name, HFP_SET_ADMIN) || !strcmp(name, HFP_SET_WAKE) ||
                  !strcmp(name, HFP_SET_USB_SUSPEND) || !strcmp(name, HFP_SET_WAKE_KEEP);
        if (!sys && strcmp(name, HFP_SET_UNLOCK) && strcmp(name, HFP_SET_AUTOFILL)) {
            usage();
            return 2;
        }
        xpc_dictionary_set_string(m, HFP_KEY_OP, HFP_OP_SETTINGS_SET);
        xpc_dictionary_set_string(m, HFP_KEY_SETTING, name);
        xpc_dictionary_set_bool(m, HFP_KEY_VALUE, !strcmp(argv[argi + 1], "on"));
        needs_pw = sys && geteuid() != 0;     /* system-wide: an administrator's password */
    } else {
        usage();
        return 2;
    }

    if (needs_pw) {
        ask_password(pw, sizeof(pw), "Password: ");
        if (!pw[0]) { fprintf(stderr, "No password given.\n"); return 1; }
        xpc_dictionary_set_string(m, HFP_KEY_PASSWORD, pw);
        memset(pw, 0, sizeof(pw));
    }

    /* Ctrl-C while waiting for a finger: cancel the operation */
    signal(SIGINT, SIG_IGN);
    dispatch_source_t sig = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, SIGINT, 0, g_q);
    dispatch_source_set_event_handler(sig, ^{ send_cancel(); });
    dispatch_resume(sig);

    if (!strcmp(cmd, "calibrate"))
        printf("Recalibrating the reader. Keep your finger OFF the reader until it asks for a touch.\n");
    if (!strcmp(cmd, "enroll"))
        printf("Enrolling - rest your finger on the reader, lift, and move it a little each time.\n");
    xpc_object_t r = call(m);
    xpc_release(m);
    if (!r) {
        explain_no_service();
        return 3;
    }
    if (!xpc_dictionary_get_bool(r, HFP_KEY_OK))
        return report_error(r);

    int rc = 0;
    if (!strcmp(cmd, "status")) {
        printf("hfpd %s\n", xpc_dictionary_get_string(r, HFP_KEY_VERSION));
        printf("reader        : %s\n", xpc_dictionary_get_bool(r, HFP_KEY_DEVICE) ? "found" : "not found (yet)");
        printf("paired        : %s\n", xpc_dictionary_get_bool(r, HFP_KEY_PAIRED) ? "yes (macOS key)" : "not confirmed");
        printf("busy          : %s\n", xpc_dictionary_get_bool(r, HFP_KEY_BUSY) ? "yes" : "no");
        const char *cu = xpc_dictionary_get_string(r, HFP_KEY_CONSOLE_USER);
        printf("console user  : %s%s\n", cu && *cu ? cu : "(login window)",
               xpc_dictionary_get_bool(r, HFP_KEY_SCREEN_LOCKED) ? " (locked)" : "");
        if (xpc_dictionary_get_bool(r, HFP_KEY_PW_REQUIRED))
            printf("fingerprint   : off until you use your password (%s)\n",
                   xpc_dictionary_get_string(r, HFP_KEY_REASON));
        else
            printf("fingerprint   : on\n");
        printf("stored password: %s\n", xpc_dictionary_get_bool(r, HFP_KEY_PW_STORED)
               ? "yes (lock screen / admin dialogs)" : "no (hfpctl password set)");
    } else if (!strcmp(cmd, "list")) {
        xpc_object_t arr = xpc_dictionary_get_value(r, HFP_KEY_FINGERS);
        size_t n = arr ? xpc_array_get_count(arr) : 0;
        printf("%s: %zu finger%s\n", xpc_dictionary_get_string(r, HFP_KEY_USER), n, n == 1 ? "" : "s");
        for (size_t i = 0; i < n; i++) {
            xpc_object_t d = xpc_array_get_value(arr, i);
            printf("  %3lld  %s", (long long)xpc_dictionary_get_int64(d, HFP_KEY_ID),
                   xpc_dictionary_get_string(d, HFP_KEY_LABEL));
            int64_t l = xpc_dictionary_get_int64(d, HFP_KEY_LEARNED);
            if (l) printf("   (+%lld learned area%s)", (long long)l, l == 1 ? "" : "s");
            printf("\n");
        }
        if (xpc_dictionary_get_bool(r, HFP_KEY_PW_REQUIRED))
            printf("Fingerprint is off until you use your password (%s): hfpctl password\n",
                   xpc_dictionary_get_string(r, HFP_KEY_REASON));
    } else if (!strcmp(cmd, "enroll")) {
        printf("\nEnrolled '%s' (id %lld).\n", xpc_dictionary_get_string(r, HFP_KEY_LABEL),
               (long long)xpc_dictionary_get_int64(r, HFP_KEY_ID));
        printf("Choose what it's used for in System Settings > Fingerprint & Password, or e.g.:\n"
               "  hfpctl set unlock on      (every switch starts off)\n");
    } else if (!strcmp(cmd, "verify")) {
        if (xpc_dictionary_get_bool(r, HFP_KEY_MATCHED)) {
            printf("MATCH: '%s' (score %lld)\n", xpc_dictionary_get_string(r, HFP_KEY_LABEL),
                   (long long)xpc_dictionary_get_int64(r, HFP_KEY_SCORE));
        } else {
            printf("No match.\n");
            rc = 1;
        }
    } else if (!strcmp(cmd, "settings")) {
        static const struct { const char *key, *label; } rows[] = {
            { HFP_SET_UNLOCK,       "unlock (lock screen)       " },
            { HFP_SET_AUTOFILL,     "macOS password prompts     " },
            { HFP_SET_ADMIN,        "administrator requests     " },
            { HFP_SET_SUDO,         "sudo in Terminal           " },
            { HFP_SET_LOCK_MESSAGE, "lock-screen message        " },
            { HFP_SET_WAKE,         "wake from sleep by touch   " },
            { HFP_SET_USB_SUSPEND,  "USB suspend while unused   " },
            { HFP_SET_WAKE_KEEP,    "keep sensor on touch-wake  " },
        };
        for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++)
            printf("%s: %s\n", rows[i].label, xpc_dictionary_get_bool(r, rows[i].key) ? "on" : "off");
        printf("fingers enrolled           : %lld\n", (long long)xpc_dictionary_get_int64(r, HFP_KEY_FINGER_COUNT));
        printf("stored password            : %s\n", xpc_dictionary_get_bool(r, HFP_KEY_PW_STORED) ? "yes" : "no");
        printf("administrator              : %s\n", xpc_dictionary_get_bool(r, HFP_KEY_IS_ADMIN) ? "yes" : "no");
    } else if (!strcmp(cmd, "set")) {
        printf("%s is %s.\n", argv[argc - 2], argv[argc - 1]);
    } else if (!strcmp(cmd, "calibrate")) {
        printf("Done: the new calibration is saved.\n");
    } else if (!strcmp(cmd, "debug")) {
        printf("debug images: %s, %lld saved in %s (each is deleted after 24 hours)\n",
               xpc_dictionary_get_bool(r, HFP_KEY_DEBUG) ? "on" : "off",
               (long long)xpc_dictionary_get_int64(r, HFP_KEY_IMAGES), xpc_dictionary_get_string(r, HFP_KEY_PATH));
        printf("detailed reader log: %s%s\n", xpc_dictionary_get_bool(r, HFP_KEY_DEBUG) ? "on" : "off",
               xpc_dictionary_get_bool(r, HFP_KEY_DEBUG) ?
               " (lines starting with \"debug:\" in /Library/Logs/HackintoshFP/hfpd.log)" : "");
        if (xpc_dictionary_get_bool(r, HFP_KEY_DEBUG))
            printf("The images are your fingerprints: share them only to debug, and delete them after.\n");
    } else if (!strcmp(cmd, "doctor")) {
        xpc_object_t arr = xpc_dictionary_get_value(r, HFP_KEY_CHECKS);
        size_t n = arr ? xpc_array_get_count(arr) : 0;
        int problems = 0;
        for (size_t i = 0; i < n; i++) {
            xpc_object_t d = xpc_array_get_value(arr, i);
            const char *state = xpc_dictionary_get_string(d, HFP_KEY_STATE);
            const char *fix = xpc_dictionary_get_string(d, HFP_KEY_FIX);
            const char *mark = !strcmp(state, "ok") ? "ok  " : !strcmp(state, "fail") ? "FAIL" :
                               !strcmp(state, "warn") ? "WARN" : "    ";
            problems += !strcmp(state, "fail") || !strcmp(state, "warn");
            printf("[%s] %-22s %s\n", mark, xpc_dictionary_get_string(d, HFP_KEY_NAME),
                   xpc_dictionary_get_string(d, HFP_KEY_MESSAGE));
            if (fix && (!strcmp(state, "fail") || !strcmp(state, "warn")))
                printf("       %-22s fix: %s\n", "", fix);
        }
        printf(problems ? "\n%d thing(s) to look at.\n" : "\nAll good.\n", problems);
        rc = problems ? 1 : 0;
    } else if (!strcmp(cmd, "repair")) {
        printf(xpc_dictionary_get_bool(r, HFP_KEY_REPAIRED) ? "Re-paired the reader to macOS.\n"
                                                             : "The reader was already paired to macOS.\n");
    } else if (!strcmp(cmd, "password")) {
        const char *sub = argc > 2 ? argv[argc - 1] : "";
        if (!strcmp(sub, "set"))
            printf("Stored. The lock screen and admin dialogs can use your fingerprint.\n");
        else if (!strcmp(sub, "check")) {
            int st = xpc_dictionary_get_bool(r, HFP_KEY_PW_STORED), ok = xpc_dictionary_get_bool(r, HFP_KEY_PW_VALID);
            printf("stored password: %s\n", !st ? "none (hfpctl password set)" :
                   ok ? "stored and valid" : "OUTDATED - run: hfpctl password set");
            rc = st && ok ? 0 : 1;
        } else if (!strcmp(sub, "clear"))
            printf("Removed the stored password. The lock screen and admin dialogs will ask for it.\n");
        else
            printf("Fingerprint is on.\n");
    } else {
        printf("Done.\n");
    }
    xpc_release(r);
    return rc;
}
