/* hfp-protocol.h - the daemon's XPC protocol and install locations
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Modelled on RidgeKey's ridgekey-protocol.h (MIT, (c) labrouss).
 *
 * Every name the product will eventually be called by lives in this one file
 * ("hfp" is a working name), so renaming later is a single edit.
 *
 * Transport: XPC dictionaries over the Mach service HFP_SERVICE_NAME.
 *
 * Request (client -> daemon, with reply):
 *   "op"       string  HFP_OP_*
 *   "user"     string  short user name (default: the caller). Only root may name another user.
 *   "id"       int64   finger id (delete, rename)
 *   "label"    string  finger name shown to the user (enroll, rename)
 *   "password" string  the user's login password (enroll/delete by a non-root caller,
 *                      and "password"); checked with PAM checkpw, never stored or logged
 *   "timeout"  int64   seconds to wait for a finger (verify/identify; default 30, max 120)
 *   "tries"    int64   presses allowed (verify/identify; default 3, max 5)
 *   "presses"  int64   enrollment presses (default 20, max 32)
 *
 * Events (daemon -> client, plain messages while an operation runs):
 *   "event" = "place"      put a finger on the reader       ("round" int64 for enroll)
 *             "lift"       lift the finger
 *             "progress"   "stage", "stages", "round"       (enroll)
 *             "retry"      "message"                        (not recognised / same spot / weak)
 *             "calibrating"                                 (baseline being retaken)
 *
 * Reply: "ok" bool; when false "error" (HFP_ERR_*) and "message"; for HFP_ERR_PASSWORD_REQUIRED
 * also "reason" (HFP_REASON_*). Op specific:
 *   status:  "version", "device" bool, "paired" bool, "busy" bool, "console-user" string,
 *            "screen-locked" bool, and for the caller: "password-required" bool, "reason"
 *   list:    "user", "fingers" array of { "id" int64, "label" string, "learned" int64 },
 *            "password-required" bool, "reason"
 *   enroll:  "id", "label"
 *   verify / identify: "matched" bool; when matched "user", "id", "label", "score" int64
 *   repair:  "repaired" bool
 *   password-check: "password-stored", "password-valid"
 *   unlock:  "matched" bool, and when matched "password" (agent only)
 *   authorize: "user", "password", "reused" bool (plugin only)
 */
#ifndef HFP_PROTOCOL_H
#define HFP_PROTOCOL_H

#define HFP_VERSION        "0.12.0"

#define HFP_SERVICE_NAME   "org.hackintoshfp.hfpd"
#define HFP_HOME           "/usr/local/hack-touchid"
#define HFP_KEY_FILE       HFP_HOME "/psk.bin"
#define HFP_USERS_DIR      HFP_HOME "/users"
#define HFP_POLICY_FILE    HFP_HOME "/policy.bin"
#define HFP_LOG_DIR        "/Library/Logs/HackintoshFP"
#define HFP_SUPPORT_DIR    "/Library/Application Support/HackintoshFP"

/* Lock screen: the per-user agent, a background-only app (Accessibility lists it by name).
 * The daemon gives the stored password to this program only. */
#define HFP_AGENT_BUNDLE   HFP_HOME "/HFPAgent.app"
#define HFP_AGENT_PATH     HFP_AGENT_BUNDLE "/Contents/MacOS/hfp-agent"
#define HFP_AGENT_ID       "org.hackintoshfp.agent"

/* The login password for the lock screen / admin dialogs: one System keychain item per user. */
#define HFP_SECRET_SERVICE  "org.hackintoshfp.password"
#define HFP_SECRET_KEYCHAIN "/Library/Keychains/System.keychain"

#define HFP_TIMEOUT_DEFAULT 30
#define HFP_TIMEOUT_MAX     120
#define HFP_TRIES_DEFAULT   3
#define HFP_TRIES_MAX       5
#define HFP_PRESSES_DEFAULT 20

/* keys */
#define HFP_KEY_OP        "op"
#define HFP_KEY_USER      "user"
#define HFP_KEY_ID        "id"
#define HFP_KEY_LABEL     "label"
#define HFP_KEY_PASSWORD  "password"
#define HFP_KEY_TIMEOUT   "timeout"
#define HFP_KEY_TRIES     "tries"
#define HFP_KEY_PRESSES   "presses"
#define HFP_KEY_EVENT     "event"
#define HFP_KEY_OK        "ok"
#define HFP_KEY_ERROR     "error"
#define HFP_KEY_MESSAGE   "message"
#define HFP_KEY_REASON    "reason"
#define HFP_KEY_MATCHED   "matched"
#define HFP_KEY_SCORE     "score"
#define HFP_KEY_STAGE     "stage"
#define HFP_KEY_STAGES    "stages"
#define HFP_KEY_ROUND     "round"
#define HFP_KEY_FINGERS   "fingers"
#define HFP_KEY_LEARNED   "learned"
#define HFP_KEY_VERSION   "version"
#define HFP_KEY_DEVICE    "device"
#define HFP_KEY_PAIRED    "paired"
#define HFP_KEY_BUSY      "busy"
#define HFP_KEY_CONSOLE_USER  "console-user"
#define HFP_KEY_SCREEN_LOCKED "screen-locked"
#define HFP_KEY_PW_REQUIRED   "password-required"
#define HFP_KEY_REPAIRED  "repaired"
#define HFP_KEY_PW_STORED "password-stored"
#define HFP_KEY_PW_VALID  "password-valid"
#define HFP_KEY_RIGHT     "right"        /* authorize: the right being requested */
#define HFP_KEY_CLIENT    "client"       /* authorize: path of the app asking */
#define HFP_KEY_CLIENT_PID "client-pid"  /* authorize: that app's pid (0 = unknown) */
#define HFP_KEY_CALLER_PID "caller-pid"  /* authorize: process that submitted it (log only) */
#define HFP_KEY_REUSED    "reused"       /* authorize: approved from the touch moments ago */

/* operations */
#define HFP_OP_STATUS    "status"     /* anyone */
#define HFP_OP_LIST      "list"       /* own user, root: any */
#define HFP_OP_ENROLL    "enroll"     /* own user + password, root: any */
#define HFP_OP_VERIFY    "verify"     /* own user, root: any - that user's fingers only */
#define HFP_OP_IDENTIFY  "identify"   /* root only - every user's fingers */
#define HFP_OP_DELETE    "delete"     /* own user + password, root: any */
#define HFP_OP_RENAME    "rename"     /* own user, root: any */
#define HFP_OP_PASSWORD  "password"   /* own user, root: any - re-enables fingerprint */
#define HFP_OP_CANCEL    "cancel"     /* the client running the operation, or root */
#define HFP_OP_REPAIR    "repair"     /* root - re-pair the reader now if it isn't ours */
#define HFP_OP_PW_SET    "password-set"    /* own user, root: any - check it, store it */
#define HFP_OP_PW_CHECK  "password-check"  /* own user, root: any - stored? still right? */
#define HFP_OP_PW_CLEAR  "password-clear"  /* own user, root: any */
#define HFP_OP_AGENT_HELLO "agent-hello"   /* the agent at login: the daemon checks it, logs it */
#define HFP_OP_UNLOCK    "unlock"     /* the agent only, for the locked console user: wait for a
                                       * matching finger, reply with "password" to type */
#define HFP_OP_AUTHORIZE "authorize"  /* root only (the authorization plugin): prompt on screen,
                                       * match an administrator's finger, reply "user" + "password"
                                       * for macOS to verify (builtin:authenticate) */

/* events */
#define HFP_EV_PLACE       "place"
#define HFP_EV_LIFT        "lift"
#define HFP_EV_PROGRESS    "progress"
#define HFP_EV_RETRY       "retry"
#define HFP_EV_CALIBRATING "calibrating"

/* errors */
#define HFP_ERR_BAD_REQUEST       "bad-request"
#define HFP_ERR_PERMISSION        "permission"
#define HFP_ERR_BUSY              "busy"
#define HFP_ERR_NO_DEVICE         "no-device"
#define HFP_ERR_NOT_FOUND         "not-found"
#define HFP_ERR_NO_PRINTS         "no-prints"
#define HFP_ERR_TIMEOUT           "timeout"
#define HFP_ERR_CANCELLED         "cancelled"
#define HFP_ERR_STORAGE           "storage"
#define HFP_ERR_FAILED            "failed"
#define HFP_ERR_BAD_PASSWORD      "bad-password"
#define HFP_ERR_LOCKED_OUT        "locked-out"        /* too many wrong passwords: wait */
#define HFP_ERR_PASSWORD_REQUIRED "password-required" /* Apple's rules: see "reason" */
#define HFP_ERR_NO_PASSWORD       "no-password"       /* nothing stored for lock screen / admin */
#define HFP_ERR_PASSWORD_OUTDATED "password-outdated" /* stored one no longer works */
#define HFP_ERR_NOT_LOCKED        "not-locked"        /* unlock: not the locked console user */
#define HFP_ERR_NOT_ADMIN         "not-admin"
#define HFP_ERR_NO_CONSOLE        "no-console"        /* authorize: nobody at an unlocked console */

/* why the password is required (Touch ID's rules) */
#define HFP_REASON_RESTART  "restart"    /* not since this startup */
#define HFP_REASON_48H      "48-hours"   /* not in the last 48 hours */
#define HFP_REASON_ATTEMPTS "attempts"   /* 5 unrecognised fingers in a row */

#endif
