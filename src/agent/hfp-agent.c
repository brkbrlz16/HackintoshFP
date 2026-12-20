/* hfp-agent - unlocks the lock screen with a fingerprint (per-user LaunchAgent)
 * SPDX-License-Identifier: MIT
 *
 * From RidgeKey's ridgekey-agent.c (MIT, (c) 2026 Konstantinos (labrouss)): the typing code,
 * the lock tracking and the safety checks are theirs. HackintoshFP changes: names, no finger
 * actions, and it keeps waiting after the daemon was interrupted (sleep) while still locked.
 *
 * When the screen locks, the agent asks hfpd to wait for a finger ("unlock"). hfpd
 * only answers this program (checked by path, signature and hardened runtime), only for the
 * locked console user, and only after a match. The agent then types the password into
 * Apple's own lock screen, presses Return, and wipes its copy.
 *
 * 0.13 additions (HackintoshFP):
 *  - a touch on a dark display wakes it while the screen is not locked ("wake"); when it is
 *    locked, the unlock request already wakes it and types the password;
 *  - the alert sound when a finger is not recognised;
 *  - autofill: when the person's switch is on and macOS shows its own password prompt for
 *    AutoFill (a secure text field owned by an allow-listed process under /System), a matching
 *    finger types the login password into that field. Every keystroke first checks that the
 *    same field still has focus.
 *
 * Needs Accessibility permission (System Settings -> Privacy & Security -> Accessibility).
 * Log: ~/Library/Logs/HackintoshFP-agent.log (never contains the password).
 */
#define __STDC_WANT_LIB_EXT1__ 1   /* memset_s */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pwd.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>
#include <libproc.h>

#include <ApplicationServices/ApplicationServices.h>
#include <Carbon/Carbon.h>          /* Text Input Sources + UCKeyTranslate: real key codes */
#include <CoreFoundation/CoreFoundation.h>
#include <dispatch/dispatch.h>
#include <xpc/xpc.h>
#include <IOKit/pwr_mgt/IOPMLib.h>
#include <AudioToolbox/AudioToolbox.h>

#include "hfp-protocol.h"
#include "hfp_logrotate.h"

#define MAX_NO_MATCH   5      /* wrong fingers per lock before giving up (password still works) */
#define MAX_TYPED_FAIL 2      /* typed but still locked: stop, to avoid repeated wrong-password attempts */
#define WAIT_SECONDS   60     /* one unlock request; renewed while the screen stays locked */
#define AUTOFILL_WAIT  30     /* one autofill request: seconds for the finger */
#define AUTOFILL_TRIES 3
#define ALLOW_FILE     HFP_HOME "/autofill-allow"   /* root-owned: more prompt processes, one name per line */

/* How type_password knows the keystrokes still go where they should. */
enum { TARGET_LOCK, TARGET_FIELD, TARGET_TEST };

#define KEY_RETURN    36
#define KEY_SHIFT     56
#define KEY_BACKSPACE 51

/* NEVER send Command: macOS 0.4.0 kept Command "held" after a Cmd-A, so the password went in
 * as Cmd shortcuts (Cmd-Shift-3/4 = screenshots). Every event now carries explicit flags and
 * comes from a private event source that cannot change or inherit the system modifier state. */

/* All state below is only touched on `q`. */
static dispatch_queue_t q;
static xpc_connection_t conn;
static int locked;
static int in_flight;
static int gave_up;           /* stop for this lock (no prints, no password, too many misses) */
static int no_match;
static unsigned lock_gen;     /* increments on every lock / unlock */
static int typed_fail;        /* typed the password but the screen stayed locked */
static int transient;         /* errors in a row that are worth retrying (hiccup, after wake) */
static int said_sleeping;     /* "Mac asleep" logged for this lock */
static int test_mode;         /* --type-test: type a sample into the focused app, no Return */

/* wake + autofill (also only on q) */
static int wake_in_flight;
static int autofill_on;       /* the person's switch, refreshed from hfpd */
static int af_in_flight;
static AXUIElementRef af_field;   /* the prompt field we asked about (retained) */
static pid_t af_pid;
static AXUIElementRef af_done;    /* field already handled (matched, missed or refused): skip */
static time_t af_backoff_until;
static int restart_pending;   /* exit soon so launchd starts us fresh (re-reads Accessibility) */
static long typed_ms;         /* when Return went to the lock screen (timing log) */
static char log_path[1024];

static void start_unlock (void);
static int screen_locked_now (void);
static void schedule_restart (void);
static void wake_display (void);
static void send_cancel (void);
#define send_cancel_now send_cancel
static int field_still_focused (AXUIElementRef field, pid_t pid);

static long
mono_ms (void)
{
  struct timespec ts;

  clock_gettime (CLOCK_MONOTONIC, &ts);
  return (long) ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

static void __attribute__ ((format (printf, 1, 2)))
logf_ (const char *fmt, ...)
{
  char ts[32];
  time_t t = time (NULL);
  va_list ap;

  strftime (ts, sizeof ts, "%Y-%m-%d %H:%M:%S", localtime (&t));
  fprintf (stderr, "%s ", ts);
  va_start (ap, fmt);
  vfprintf (stderr, fmt, ap);
  va_end (ap);
  fputc ('\n', stderr);
  fflush (stderr);
}

/* ------------------------------------------------------------------------------------------ */
/* typing                                                                                      */

static void
post_key_us (CGEventSourceRef src, CGKeyCode code, CGEventFlags flags, useconds_t gap)
{
  int down;

  for (down = 1; down >= 0; down--)
    {
      CGEventRef ev = CGEventCreateKeyboardEvent (src, code, down ? true : false);

      if (!ev)
        continue;
      CGEventSetFlags (ev, flags);
      CGEventPost (kCGHIDEventTap, ev);
      CFRelease (ev);
      usleep (gap);
    }
}

static void
post_key (CGEventSourceRef src, CGKeyCode code, CGEventFlags flags)
{
  post_key_us (src, code, flags, 12000);
}

/* Wake the display the way a person's key press would. */
static void
declare_user_activity (void)
{
  IOPMAssertionID id = 0;

  if (IOPMAssertionDeclareUserActivity (CFSTR ("HackintoshFP fingerprint"), kIOPMUserActiveLocal, &id)
      == kIOReturnSuccess && id)
    IOPMAssertionRelease (id);
}

static void
alert_sound (void)
{
  AudioServicesPlayAlertSound (kSystemSoundID_UserPreferredAlert);
}

/* Any touch on a dark display wakes it, matched or not (as Touch ID does). */
static void
wake_display (void)
{
  CGEventSourceRef src;
  int waited;

  if (!CGDisplayIsAsleep (CGMainDisplayID ()))
    return;
  declare_user_activity ();
  for (waited = 0; CGDisplayIsAsleep (CGMainDisplayID ()) && waited < 600; waited += 100)
    usleep (100000);
  if (!CGDisplayIsAsleep (CGMainDisplayID ()))
    return;
  src = CGEventSourceCreate (kCGEventSourceStatePrivate);
  if (src)
    {
      post_key (src, KEY_SHIFT, 0);      /* a lone Shift types nothing */
      CFRelease (src);
    }
}

/* Exit a few seconds from now (on q); launchd's KeepAlive starts a fresh agent. */
static void
schedule_restart (void)
{
  if (restart_pending)
    return;
  restart_pending = 1;
  dispatch_after (dispatch_time (DISPATCH_TIME_NOW, 6 * (int64_t) NSEC_PER_SEC), q, ^{
    if (in_flight || af_in_flight)
      send_cancel_now ();
    logf_ ("restarting the helper (fresh Accessibility check)");
    exit (0);
  });
}

/* ---- key map: character -> (virtual key code, Shift/Option) for a keyboard layout ---- */

typedef struct {
  UniChar      ch;
  CGKeyCode    code;
  CGEventFlags flags;
} RkKeyEntry;

typedef struct {
  RkKeyEntry e[1024];
  int      n;
} RkKeyMap;

static int
keymap_find (const RkKeyMap *m, UniChar ch)
{
  int i;

  for (i = 0; i < m->n; i++)
    if (m->e[i].ch == ch)
      return i;
  return -1;
}

/* Main thread only (Text Input Source calls assert that on recent macOS). */
static int
keymap_build (TISInputSourceRef src, RkKeyMap *m)
{
  /* fewest modifiers first, so 'a' maps to plain a, not Option-something */
  static const struct { UInt32 carbon; CGEventFlags cg; } mods[] = {
    { 0, 0 },
    { shiftKey, kCGEventFlagMaskShift },
    { optionKey, kCGEventFlagMaskAlternate },
    { shiftKey | optionKey, kCGEventFlagMaskShift | kCGEventFlagMaskAlternate },
  };
  CFDataRef data;
  const UCKeyboardLayout *layout;
  unsigned mi;
  UInt16 kc;

  m->n = 0;
  if (!src)
    return 0;
  data = TISGetInputSourceProperty (src, kTISPropertyUnicodeKeyLayoutData);
  if (!data)
    return 0;
  layout = (const UCKeyboardLayout *) CFDataGetBytePtr (data);
  for (mi = 0; mi < sizeof mods / sizeof mods[0]; mi++)
    for (kc = 0; kc < 128; kc++)
      {
        UInt32 dead = 0;
        UniCharCount len = 0;
        UniChar out[4];

        if (UCKeyTranslate (layout, kc, kUCKeyActionDown, (mods[mi].carbon >> 8) & 0xFF,
                            LMGetKbdType (), kUCKeyTranslateNoDeadKeysMask, &dead,
                            4, &len, out) != noErr || len != 1)
          continue;
        if (keymap_find (m, out[0]) < 0 && m->n < (int) (sizeof m->e / sizeof m->e[0]))
          {
            m->e[m->n].ch = out[0];
            m->e[m->n].code = kc;
            m->e[m->n].flags = mods[mi].cg;
            m->n++;
          }
      }
  return m->n;
}

static int
keymap_covers (const RkKeyMap *m, const UniChar *u, CFIndex len)
{
  CFIndex i;

  for (i = 0; i < len; i++)
    if (keymap_find (m, u[i]) < 0)
      return 0;
  return 1;
}

/* One character: the real key (with modifiers) when the layout has it, and the character
 * attached as well; Unicode-only as a last resort. */
static void
post_char (CGEventSourceRef src, const RkKeyMap *m, const UniChar *u, unsigned long n, int *unmapped)
{
  int idx = n == 1 ? keymap_find (m, u[0]) : -1;
  int down;

  if (idx < 0)
    (*unmapped)++;
  for (down = 1; down >= 0; down--)
    {
      CGEventRef ev = CGEventCreateKeyboardEvent (src, idx >= 0 ? m->e[idx].code : 0, down ? true : false);

      if (!ev)
        continue;
      CGEventSetFlags (ev, idx >= 0 ? m->e[idx].flags : 0);
      CGEventKeyboardSetUnicodeString (ev, n, u);
      CGEventPost (kCGHIDEventTap, ev);
      CFRelease (ev);
      usleep (15000);
    }
}

/* Type pw (UTF-8) into the lock screen field (or the autofill prompt's field) and press Return.
 * Runs on q. Returns 1 when Return was sent. */
static int
type_password (const char *pw, int target, AXUIElementRef field, pid_t field_pid)
{
  CFStringRef s;
  CFIndex len, i;
  UniChar *units;
  CGEventSourceRef src;
  RkKeyMap *map = calloc (1, sizeof *map);
  __block TISInputSourceRef restore = NULL;
  __block int switched = 0;
  int waited, was_asleep, unmapped = 0, aborted = 0;
  long t_start = mono_ms (), t_typing = 0;

  if (!map)
    return 0;
  /* macOS answers this once per process: a permission granted after the agent started still
   * reads "no" here, while the keystrokes would in fact be delivered. So: type anyway (macOS
   * drops them if the permission really is missing), and restart afterwards for a fresh answer. */
  if (!AXIsProcessTrusted () && target != TARGET_TEST)
    {
      logf_ ("Accessibility reads as off for this process - typing anyway, then restarting the "
             "helper to re-read it (if it stays off: Privacy & Security > Accessibility > HFP Agent)");
      schedule_restart ();
    }
  s = CFStringCreateWithCString (NULL, pw, kCFStringEncodingUTF8);
  if (!s)
    {
      free (map);
      return 0;
    }
  len = CFStringGetLength (s);
  units = calloc ((size_t) len + 1, sizeof *units);
  if (!units)
    {
      CFRelease (s);
      free (map);
      return 0;
    }
  CFStringGetCharacters (s, CFRangeMake (0, len), units);
  CFRelease (s);

  /* Key map of the active layout; if it cannot produce every character (e.g. Greek active,
   * Latin password), switch to the user's Latin layout while typing. */
  dispatch_sync (dispatch_get_main_queue (), ^{
    TISInputSourceRef cur = TISCopyCurrentKeyboardLayoutInputSource ();

    keymap_build (cur, map);
    if (!keymap_covers (map, units, len))
      {
        TISInputSourceRef ascii = TISCopyCurrentASCIICapableKeyboardLayoutInputSource ();
        RkKeyMap *alt = calloc (1, sizeof *alt);

        if (ascii && alt && keymap_build (ascii, alt) && keymap_covers (alt, units, len))
          {
            TISInputSourceRef prev = TISCopyCurrentKeyboardInputSource ();   /* may be an IME */

            if (TISSelectInputSource (ascii) == noErr)
              {
                memcpy (map, alt, sizeof *map);
                restore = prev;          /* released after restoring */
                switched = 1;
              }
            else if (prev)
              CFRelease (prev);
          }
        free (alt);
        if (ascii)
          CFRelease (ascii);
      }
    if (cur)
      CFRelease (cur);
  });
  if (switched)
    logf_ ("switched to the Latin keyboard layout for typing");

  src = CGEventSourceCreate (kCGEventSourceStatePrivate);

  if (target == TARGET_LOCK)
    {
      /* Wake the display (even when it went fully dark) and let the password field appear
       * (it fades in on Tahoe). */
      was_asleep = CGDisplayIsAsleep (CGMainDisplayID ()) ? 1 : 0;
      declare_user_activity ();
      post_key (src, KEY_SHIFT, 0);
      for (waited = 0; CGDisplayIsAsleep (CGMainDisplayID ()) && waited < 4000; waited += 100)
        usleep (100000);
      if (was_asleep)
        logf_ ("display was dark - woke it (%s after %d ms)",
               CGDisplayIsAsleep (CGMainDisplayID ()) ? "STILL DARK" : "on", waited);
      usleep (was_asleep ? 1500000 : 500000);
    }
  else
    {
      (void) was_asleep;
      (void) waited;
    }

  /* From here on, every step first checks that the keystrokes still go where they should:
   * the lock screen still locked, or the same autofill field still focused. Otherwise the
   * password (and Return) would go into whatever app has focus. Test mode types into a normal
   * app on purpose and skips the check. */
#define STILL_LOCKED() (target == TARGET_TEST || \
                        (target == TARGET_LOCK ? screen_locked_now () \
                                               : field_still_focused (field, field_pid)))
  if (!STILL_LOCKED ())
    {
      aborted = 1;
      goto done;
    }

  t_typing = mono_ms ();
  /* Clear anything already in the field (not in test mode): select all and delete, then a few
   * quick backspaces in case select-all isn't supported there. (0.14.1 sent 32 slow
   * backspaces: most of a second.) */
  if (target != TARGET_TEST)
    {
      /* the key that gives "a" on this layout (Command shortcuts follow the layout) */
      int ka = keymap_find (map, 'a');

      if (ka >= 0 && map->e[ka].flags == 0)
        {
          post_key_us (src, map->e[ka].code, kCGEventFlagMaskCommand, 6000);
          post_key_us (src, KEY_BACKSPACE, 0, 6000);
          for (i = 0; i < 8; i++)
            post_key_us (src, KEY_BACKSPACE, 0, 4000);
        }
      else
        for (i = 0; i < 32; i++)
          post_key_us (src, KEY_BACKSPACE, 0, 4000);
    }
  usleep (60000);

  for (i = 0; i < len; i++)
    {
      if (!STILL_LOCKED ())
        {
          aborted = 1;
          goto done;
        }
      /* keep surrogate pairs (emoji etc.) in one event */
      if (units[i] >= 0xD800 && units[i] <= 0xDBFF && i + 1 < len)
        {
          post_char (src, map, &units[i], 2, &unmapped);
          i++;
        }
      else
        post_char (src, map, &units[i], 1, &unmapped);
    }
  usleep (60000);
  if (!STILL_LOCKED ())
    aborted = 1;
  else if (target != TARGET_TEST)
    post_key (src, KEY_RETURN, 0);
#undef STILL_LOCKED

done:
  memset_s (units, ((size_t) len + 1) * sizeof *units, 0, ((size_t) len + 1) * sizeof *units);
  free (units);
  memset_s (map, sizeof *map, 0, sizeof *map);
  free (map);
  if (src)
    CFRelease (src);

  if (switched)
    {
      usleep (300000);
      dispatch_sync (dispatch_get_main_queue (), ^{
        if (restore)
          {
            TISSelectInputSource (restore);
            CFRelease (restore);
          }
      });
    }
  if (aborted)
    logf_ (target == TARGET_LOCK ? "screen was unlocked while typing - stopped (no Return sent)"
                                 : "the prompt lost focus while typing - stopped (no Return sent)");
  else
    logf_ ("typed the password into %s (%ld characters, %d without a key on this layout; "
           "%ld ms getting the field ready, %ld ms typing)",
           target == TARGET_LOCK ? "the lock screen" : target == TARGET_FIELD ? "the autofill prompt"
                                 : "the test app", (long) len, unmapped,
           t_typing ? t_typing - t_start : 0, t_typing ? mono_ms () - t_typing : 0);
  if (!aborted && target == TARGET_LOCK)
    typed_ms = mono_ms ();
  return !aborted && target != TARGET_TEST;
}

/* ------------------------------------------------------------------------------------------ */
/* unlock requests                                                                             */

static void
send_cancel (void)
{
  xpc_object_t msg = xpc_dictionary_create (NULL, NULL, 0);

  xpc_dictionary_set_string (msg, HFP_KEY_OP, HFP_OP_CANCEL);
  xpc_connection_send_message (conn, msg);
  xpc_release (msg);
}

static void
retry_later (unsigned gen, int seconds)
{
  dispatch_after (dispatch_time (DISPATCH_TIME_NOW, (int64_t) seconds * (int64_t) NSEC_PER_SEC), q, ^{
    if (gen == lock_gen)
      start_unlock ();
  });
}

static void
handle_reply (xpc_object_t reply, unsigned gen)
{
  const char *err;

  in_flight = 0;
  if (gen != lock_gen || !locked)
    return;   /* the lock state changed while we waited */

  if (xpc_get_type (reply) != XPC_TYPE_DICTIONARY)
    {
      logf_ ("hfpd not reachable - retrying");
      retry_later (gen, 5);
      return;
    }

  if (xpc_dictionary_get_bool (reply, HFP_KEY_OK))
    {
      const char *pw = xpc_dictionary_get_string (reply, HFP_KEY_PASSWORD);

      if (xpc_dictionary_get_bool (reply, HFP_KEY_MATCHED) && pw)
        {
          char *copy = strdup (pw);

          if (copy)
            {
              type_password (copy, TARGET_LOCK, NULL, 0);
              memset_s (copy, strlen (copy), 0, strlen (copy));
              free (copy);
            }
          /* Normally the unlock notification arrives now. If the screen is still locked,
           * the password was not accepted: allow one more touch, then stop for this lock so
           * we never pile up wrong-password attempts. */
          dispatch_after (dispatch_time (DISPATCH_TIME_NOW, 4 * (int64_t) NSEC_PER_SEC), q, ^{
            if (gen != lock_gen || !locked)
              return;
            if (++typed_fail >= MAX_TYPED_FAIL)
              {
                logf_ ("typed the password %d times but the screen stayed locked - giving up "
                       "for this lock (please report this)", typed_fail);
                gave_up = 1;
                return;
              }
            logf_ ("typed but the screen is still locked - touch the sensor again");
            start_unlock ();
          });
          return;
        }
      alert_sound ();
      wake_display ();
      if (++no_match >= MAX_NO_MATCH)
        {
          logf_ ("%d fingers did not match - waiting for the password this time", no_match);
          gave_up = 1;
          return;
        }
      logf_ ("finger not recognised (%d/%d)", no_match, MAX_NO_MATCH);
      start_unlock ();
      return;
    }

  err = xpc_dictionary_get_string (reply, HFP_KEY_ERROR);
  if (!err)
    err = "?";
  /* every reply is logged (not a timeout - the usual quiet minute - nor "asleep" after the
   * first time per lock) */
  if (!strcmp (err, HFP_ERR_SLEEPING))
    {
      /* the Mac is going to sleep or waking up: hfpd says "reader-ready" when it's back. Ask
       * again only in a minute, in case that message is missed. */
      if (!said_sleeping)
        logf_ ("Mac asleep - waiting for the reader to come back");
      said_sleeping = 1;
      transient = 0;
      retry_later (gen, 60);
      return;
    }
  if (strcmp (err, HFP_ERR_TIMEOUT))
    logf_ ("unlock request: %s (%s)", xpc_dictionary_get_string (reply, HFP_KEY_MESSAGE) ?: "", err);
  if (!strcmp (err, HFP_ERR_TIMEOUT))
    {
      transient = 0;
      start_unlock ();                     /* nobody touched it yet: keep waiting */
    }
  else if (!strcmp (err, HFP_ERR_FAILED) || !strcmp (err, HFP_ERR_NO_DEVICE) ||
           !strcmp (err, HFP_ERR_BUSY))
    {
      /* a hiccup, the reader not back yet after wake, or busy: try again, a little slower
       * each time (1 s .. 10 s). hfpd also says "reader-ready" when it's back. */
      transient++;
      retry_later (gen, transient < 5 ? 1 + transient / 2 : 10);
    }
  else if (!strcmp (err, HFP_ERR_CANCELLED))
    {
      /* we cancelled because the screen was unlocked - or hfpd let go of the reader for
       * sleep while the screen stayed locked: then keep waiting */
      if (screen_locked_now ())
        retry_later (gen, 3);
    }
  else if (!strcmp (err, HFP_ERR_PASSWORD_REQUIRED))
    {
      logf_ ("fingerprint needs the password first (%s) - waiting for it this time",
             xpc_dictionary_get_string (reply, HFP_KEY_REASON) ?: "?");
      gave_up = 1;
    }
  else
    {
      /* no-prints, no-password, password-outdated, permission, no-device, not-locked */
      logf_ ("not unlocking by fingerprint this time: %s (%s)",
             xpc_dictionary_get_string (reply, HFP_KEY_MESSAGE), err);
      gave_up = 1;
    }
}

static void
start_unlock (void)
{
  xpc_object_t msg;
  unsigned gen = lock_gen;

  if (!locked || in_flight || gave_up)
    return;
  in_flight = 1;
  msg = xpc_dictionary_create (NULL, NULL, 0);
  xpc_dictionary_set_string (msg, HFP_KEY_OP, HFP_OP_UNLOCK);
  xpc_dictionary_set_int64 (msg, HFP_KEY_TIMEOUT, WAIT_SECONDS);
  xpc_dictionary_set_int64 (msg, HFP_KEY_TRIES, 1);
  xpc_connection_send_message_with_reply (conn, msg, q, ^(xpc_object_t reply) {
    handle_reply (reply, gen);
  });
  xpc_release (msg);
}

static void
set_locked (int now_locked)
{
  if (now_locked == locked)
    return;
  locked = now_locked;
  lock_gen++;
  gave_up = 0;
  transient = 0;
  no_match = 0;
  said_sleeping = 0;
  typed_fail = 0;
  if (!locked && typed_ms && mono_ms () - typed_ms < 30000)
    logf_ ("screen unlocked, %.1f s after the password was typed", (mono_ms () - typed_ms) / 1000.0);
  else
    logf_ ("screen %s", locked ? "locked - waiting for a finger" : "unlocked");
  typed_ms = 0;
  if (locked)
    start_unlock ();
  else if (in_flight)
    send_cancel ();
  if (locked && af_in_flight)
    send_cancel ();
}

static void
on_notification (CFNotificationCenterRef center, void *observer, CFNotificationName name,
                 const void *object, CFDictionaryRef info)
{
  int now_locked = CFStringCompare (name, CFSTR ("com.apple.screenIsLocked"), 0) == kCFCompareEqualTo;

  dispatch_async (q, ^{ set_locked (now_locked); });
}

static int
screen_locked_now (void)
{
  CFDictionaryRef d = CGSessionCopyCurrentDictionary ();
  int is_locked = 0;

  if (d)
    {
      CFBooleanRef v = CFDictionaryGetValue (d, CFSTR ("CGSSessionScreenIsLocked"));

      is_locked = v && CFBooleanGetValue (v);
      CFRelease (d);
    }
  return is_locked;
}


/* ------------------------------------------------------------------------------------------ */
/* wake: a touch on a dark display (screen not locked)                                         */

static int
display_asleep (void)
{
  return CGDisplayIsAsleep (CGMainDisplayID ()) ? 1 : 0;
}

static void
start_wake (void)
{
  xpc_object_t msg;

  if (wake_in_flight || af_in_flight || locked || in_flight)
    return;
  wake_in_flight = 1;
  msg = xpc_dictionary_create (NULL, NULL, 0);
  xpc_dictionary_set_string (msg, HFP_KEY_OP, HFP_OP_WAKE);
  xpc_dictionary_set_int64 (msg, HFP_KEY_TIMEOUT, WAIT_SECONDS);
  xpc_connection_send_message_with_reply (conn, msg, q, ^(xpc_object_t reply) {
    wake_in_flight = 0;
    if (xpc_get_type (reply) == XPC_TYPE_DICTIONARY && xpc_dictionary_get_bool (reply, HFP_KEY_OK)
        && !locked && display_asleep ())
      {
        CGEventSourceRef src = CGEventSourceCreate (kCGEventSourceStatePrivate);
        int waited;

        logf_ ("touch on a dark display - waking it");
        declare_user_activity ();
        for (waited = 0; display_asleep () && waited < 600; waited += 100)
          usleep (100000);
        if (display_asleep () && src)
          post_key (src, KEY_SHIFT, 0);      /* a lone Shift does nothing in any app */
        if (src)
          CFRelease (src);
      }
  });
  xpc_release (msg);
}

/* ------------------------------------------------------------------------------------------ */
/* autofill: macOS's own password prompt                                                       */

static CFStringRef
ax_string (AXUIElementRef el, CFStringRef attr)
{
  CFTypeRef v = NULL;

  if (AXUIElementCopyAttributeValue (el, attr, &v) != kAXErrorSuccess || !v)
    return NULL;
  if (CFGetTypeID (v) != CFStringGetTypeID ())
    {
      CFRelease (v);
      return NULL;
    }
  return (CFStringRef) v;
}

static AXUIElementRef
focused_element (pid_t *pid)
{
  static AXUIElementRef sys;
  CFTypeRef v = NULL;

  if (!sys)
    {
      sys = AXUIElementCreateSystemWide ();
      if (!sys)
        return NULL;
      AXUIElementSetMessagingTimeout (sys, 0.3f);
    }
  if (AXUIElementCopyAttributeValue (sys, kAXFocusedUIElementAttribute, &v) != kAXErrorSuccess || !v)
    return NULL;
  if (CFGetTypeID (v) != AXUIElementGetTypeID ())
    {
      CFRelease (v);
      return NULL;
    }
  if (AXUIElementGetPid ((AXUIElementRef) v, pid) != kAXErrorSuccess)
    {
      CFRelease (v);
      return NULL;
    }
  return (AXUIElementRef) v;
}

static int
is_secure_field (AXUIElementRef el)
{
  CFStringRef sub = ax_string (el, kAXSubroleAttribute);
  int yes = sub && CFStringCompare (sub, kAXSecureTextFieldSubrole, 0) == kCFCompareEqualTo;

  if (sub)
    CFRelease (sub);
  return yes;
}

static int
field_still_focused (AXUIElementRef field, pid_t pid)
{
  pid_t now = 0;
  AXUIElementRef el = focused_element (&now);
  int same = el && field && now == pid && CFEqual (el, field);

  if (el)
    CFRelease (el);
  return same && !screen_locked_now ();
}

/* Which processes may get the password: built in, plus names in the root-owned ALLOW_FILE. */
static int
allowed_prompt_process (const char *name)
{
  /* coreautha: macOS's password prompts (Safari's "Other Passwords...", Passwords, Settings);
   * Passwords: the Passwords app's own "locked" screen */
  static const char *builtin[] = { "coreautha", "Passwords", NULL };
  static const char *never[] = { "SecurityAgent", "loginwindow", NULL };
  char line[128];
  FILE *f;
  int i, ok = 0;

  for (i = 0; never[i]; i++)
    if (!strcmp (name, never[i]))
      return 0;       /* admin dialogs and the lock screen have their own, stricter paths */
  for (i = 0; builtin[i]; i++)
    if (!strcmp (name, builtin[i]))
      return 1;
  f = fopen (ALLOW_FILE, "r");
  if (!f)
    return 0;
  while (!ok && fgets (line, sizeof line, f))
    {
      line[strcspn (line, "\r\n")] = 0;
      ok = line[0] && line[0] != '#' && !strcmp (line, name);
    }
  fclose (f);
  return ok;
}

static void
af_clear (void)
{
  if (af_field)
    CFRelease (af_field);
  af_field = NULL;
  af_pid = 0;
}

static void
af_mark_done (AXUIElementRef field)
{
  if (af_done)
    CFRelease (af_done);
  af_done = field ? (AXUIElementRef) CFRetain (field) : NULL;
}

static void
start_autofill (AXUIElementRef field, pid_t pid, const char *pname)
{
  xpc_object_t msg;

  if (af_in_flight)
    return;
  if (wake_in_flight)
    send_cancel ();   /* hfpd hands the reader to this request anyway */
  af_in_flight = 1;
  af_field = (AXUIElementRef) CFRetain (field);
  af_pid = pid;
  logf_ ("autofill: password prompt of %s (pid %d) - waiting for a finger", pname, (int) pid);
  msg = xpc_dictionary_create (NULL, NULL, 0);
  xpc_dictionary_set_string (msg, HFP_KEY_OP, HFP_OP_AUTOFILL);
  xpc_dictionary_set_int64 (msg, HFP_KEY_TIMEOUT, AUTOFILL_WAIT);
  xpc_dictionary_set_int64 (msg, HFP_KEY_TRIES, AUTOFILL_TRIES);
  xpc_dictionary_set_int64 (msg, HFP_KEY_CLIENT_PID, pid);
  xpc_connection_send_message_with_reply (conn, msg, q, ^(xpc_object_t reply) {
    AXUIElementRef f = af_field;
    pid_t fp = af_pid;
    const char *err;

    af_in_flight = 0;
    af_field = NULL;
    af_pid = 0;
    if (xpc_get_type (reply) != XPC_TYPE_DICTIONARY)
      {
        if (f) CFRelease (f);
        return;
      }
    if (xpc_dictionary_get_bool (reply, HFP_KEY_OK))
      {
        const char *pw = xpc_dictionary_get_string (reply, HFP_KEY_PASSWORD);

        af_mark_done (f);
        if (xpc_dictionary_get_bool (reply, HFP_KEY_MATCHED) && pw)
          {
            char *copy = strdup (pw);

            if (copy)
              {
                /* the panel just closed: give the field up to a second to report focus again */
                int ok = 0;
                for (int i = 0; i < 10 && !(ok = field_still_focused (f, fp)); i++)
                  usleep (100000);
                if (ok)
                  type_password (copy, TARGET_FIELD, f, fp);
                else
                  logf_ ("autofill: the prompt closed before the finger matched - nothing typed");
                memset_s (copy, strlen (copy), 0, strlen (copy));
                free (copy);
              }
          }
        else
          {
            alert_sound ();
            logf_ ("autofill: finger not recognised - use the password this time");
          }
      }
    else
      {
        err = xpc_dictionary_get_string (reply, HFP_KEY_ERROR);
        if (!err)
          err = "?";
        if (!strcmp (err, HFP_ERR_DISABLED))
          autofill_on = 0;
        else if (!strcmp (err, HFP_ERR_BUSY))
          af_backoff_until = time (NULL) + 2;        /* try again shortly, same field */
        else if (!strcmp (err, HFP_ERR_TIMEOUT) || !strcmp (err, HFP_ERR_CANCELLED))
          af_mark_done (f);                           /* the person did not touch: leave it */
        else
          {
            af_mark_done (f);
            logf_ ("autofill: not by fingerprint this time: %s (%s)",
                   xpc_dictionary_get_string (reply, HFP_KEY_MESSAGE) ?: "", err);
          }
      }
    if (f)
      CFRelease (f);
  });
  xpc_release (msg);
}

static void
refresh_settings (void)
{
  xpc_object_t msg = xpc_dictionary_create (NULL, NULL, 0);

  xpc_dictionary_set_string (msg, HFP_KEY_OP, HFP_OP_SETTINGS_GET);
  xpc_connection_send_message_with_reply (conn, msg, q, ^(xpc_object_t reply) {
    if (xpc_get_type (reply) == XPC_TYPE_DICTIONARY && xpc_dictionary_get_bool (reply, HFP_KEY_OK))
      {
        int on = xpc_dictionary_get_bool (reply, HFP_SET_AUTOFILL) ? 1 : 0;

        if (on != autofill_on)
          logf_ ("fingerprint for autofill is %s", on ? "on" : "off");
        autofill_on = on;
      }
  });
  xpc_release (msg);
}

static int ax_reported = -1;            /* what the last hello told hfpd about Accessibility */
static void say_hello (void);

/* Every 0.4 s on q, while the screen is not locked. */
static void
tick (void)
{
  static unsigned n;
  static AXUIElementRef last_seen;   /* only to log a new candidate once */
  pid_t pid = 0;
  AXUIElementRef el;
  char path[PROC_PIDPATHINFO_MAXSIZE], *name;

  if (++n % 40 == 1)
    refresh_settings ();                /* every ~16 s: the pane may have flipped the switch */
  /* 0.14.7: Accessibility switched on (or off) while running - macOS can report the change to
   * a running process, and then nothing restarted us, so hfpd (and the pane, and doctor)
   * kept saying it was off. Tell hfpd whenever it differs from what we last said. */
  if (n % 25 == 0 && ax_reported >= 0 && (AXIsProcessTrusted () ? 1 : 0) != ax_reported)
    {
      logf_ ("Accessibility now reads as %s - telling hfpd", ax_reported ? "off" : "allowed");
      say_hello ();
    }
  if (n % 9000 == 0 && log_path[0])     /* hourly: keep the log a sensible size */
    hfp_log_rotate (log_path, 1024 * 1024, 2, 0);
  /* Accessibility off: macOS answers that once per process, so start afresh every minute to
   * notice when it's switched on (not while a request is running) */
  if (n % 150 == 0 && !AXIsProcessTrusted () && !in_flight && !af_in_flight && !wake_in_flight)
    {
      logf_ ("Accessibility still reads as off - restarting to check again");
      exit (0);
    }
  if (locked)
    return;

  /* dark display: wait for a touch (unless a prompt is being handled) - for the first 10
   * minutes only, so the reader isn't kept busy all night when the Mac doesn't sleep */
  if (n % 3 == 0)
    {
      static time_t dark_since;
      if (display_asleep ())
        {
          if (!dark_since)
            dark_since = time (NULL);
          if (time (NULL) - dark_since < 600)
            start_wake ();
          else if (wake_in_flight && !af_in_flight && !in_flight)
            send_cancel ();
        }
      else
        {
          dark_since = 0;
          if (wake_in_flight && !af_in_flight && !in_flight)
            send_cancel ();             /* woke by itself: free the reader */
        }
    }

  if (!autofill_on)
    return;
  el = focused_element (&pid);
  if (af_in_flight)
    {
      /* the prompt went away (or focus moved): stop waiting for the finger. Only once it has
       * been gone for ~2 s: SwiftUI apps (Passwords) can briefly report another element for the
       * same field, which used to cancel the request a second after it started. */
      static int lost;
      if (!el || !af_field || pid != af_pid || !CFEqual (el, af_field))
        {
          if (++lost >= 5)
            {
              lost = 0;
              send_cancel ();
            }
        }
      else
        lost = 0;
      if (el)
        CFRelease (el);
      return;
    }
  if (!el)
    return;
  if (!is_secure_field (el) || (af_done && CFEqual (el, af_done)) || time (NULL) < af_backoff_until ||
      proc_pidpath (pid, path, sizeof path) <= 0)
    {
      CFRelease (el);
      return;
    }
  name = strrchr (path, '/');
  name = name ? name + 1 : path;
  if (strncmp (path, "/System/", 8) != 0 || !allowed_prompt_process (name))
    {
      if (!strncmp (path, "/System/", 8) && (!last_seen || !CFEqual (el, last_seen)))
        {
          /* discovery: a password field of macOS itself we do not fill (yet) */
          logf_ ("autofill: password field of %s (not on the allow list - not filled)", path);
          if (last_seen)
            CFRelease (last_seen);
          last_seen = (AXUIElementRef) CFRetain (el);
        }
      CFRelease (el);
      return;
    }
  start_autofill (el, pid, name);
  CFRelease (el);
}

static void
say_hello (void)
{
  xpc_object_t hello = xpc_dictionary_create (NULL, NULL, 0);

  xpc_dictionary_set_string (hello, HFP_KEY_OP, HFP_OP_AGENT_HELLO);
  ax_reported = AXIsProcessTrusted () ? 1 : 0;
  xpc_dictionary_set_bool (hello, HFP_KEY_ACCESSIBILITY, ax_reported ? true : false);
  xpc_connection_send_message_with_reply (conn, hello, q, ^(xpc_object_t reply) {
    if (xpc_get_type (reply) != XPC_TYPE_DICTIONARY)
      logf_ ("hfpd not reachable yet");
    else if (xpc_dictionary_get_bool (reply, HFP_KEY_OK))
      logf_ ("hfpd accepted this agent");
    else
      logf_ ("hfpd REFUSED this agent: %s", xpc_dictionary_get_string (reply, HFP_KEY_MESSAGE));
  });
  xpc_release (hello);
}

int
main (int argc, char **argv)
{
  struct passwd *me = getpwuid (getuid ());
  const char *home = me && me->pw_dir ? me->pw_dir : getenv ("HOME");
  const void *keys[] = { kAXTrustedCheckOptionPrompt };
  const void *vals[] = { kCFBooleanTrue };   /* may become false: see the daily limit */
  CFDictionaryRef ax_opts;
  CFNotificationCenterRef dc;

  if (argc > 1 && strcmp (argv[1], "--version") == 0)
    {
      printf ("hfp-agent %s\n", HFP_VERSION);
      return 0;
    }
  if (argc > 1 && strcmp (argv[1], "--type-test") == 0)
    {
      /* Same typing code as the lock screen, with a sample instead of the password and no
       * Return. Run it from Terminal, click into an empty TextEdit document within 5 s, and
       * compare what appears with the sample. */
      static const char sample[] = "HFP-3#Ab$9 xyz \xc3\xa9";   /* ends in e-acute */

      test_mode = 1;
      if (!AXIsProcessTrusted ())
        {
          fprintf (stderr, "Grant Accessibility to the app you run this from (Terminal), then retry.\n");
          return 1;
        }
      printf ("Click into an empty TextEdit document. Typing in 5 s:\n  expected: %s\n", sample);
      fflush (stdout);
      q = dispatch_queue_create ("org.hackintoshfp.agent.test", DISPATCH_QUEUE_SERIAL);
      dispatch_async (q, ^{
        sleep (5);
        type_password (sample, TARGET_TEST, NULL, 0);
        printf ("done - does TextEdit show exactly the expected text?\n");
        exit (0);
      });
      CFRunLoopRun ();
      return 0;
    }

  if (home && *home)
    {
      char path[1024];

      snprintf (path, sizeof path, "%s/Library/Logs/HackintoshFP-agent.log", home);
      snprintf (log_path, sizeof log_path, "%s", path);
      hfp_log_rotate (path, 1024 * 1024, 2, 0);
      if (!freopen (path, "a", stderr))
        perror ("hfp-agent: log");
    }
  logf_ ("hfp-agent %s started (uid %u)", HFP_VERSION, (unsigned) getuid ());

  /* macOS's "allow HFP Agent?" prompt: at most once a day (the agent restarts itself while the
   * permission is off, see below) */
  {
    char mark[1024];
    struct stat st;
    snprintf (mark, sizeof mark, "%s/Library/Caches/org.hackintoshfp.agent.prompted", home ? home : "/tmp");
    if (stat (mark, &st) == 0 && time (NULL) - st.st_mtime < 86400)
      vals[0] = kCFBooleanFalse;
    else
      {
        FILE *f = fopen (mark, "w");
        if (f)
          fclose (f);
      }
  }
  ax_opts = CFDictionaryCreate (NULL, keys, vals, 1, &kCFTypeDictionaryKeyCallBacks,
                                &kCFTypeDictionaryValueCallBacks);
  if (AXIsProcessTrustedWithOptions (ax_opts))
    logf_ ("Accessibility: allowed");
  else
    logf_ ("Accessibility permission needed: System Settings -> Privacy & Security -> "
           "Accessibility -> enable HFP Agent (%s)", HFP_AGENT_PATH);
  CFRelease (ax_opts);

  q = dispatch_queue_create ("org.hackintoshfp.agent", DISPATCH_QUEUE_SERIAL);
  conn = xpc_connection_create_mach_service (HFP_SERVICE_NAME, q, XPC_CONNECTION_MACH_SERVICE_PRIVILEGED);
  xpc_connection_set_event_handler (conn, ^(xpc_object_t ev) {
    if (xpc_get_type (ev) == XPC_TYPE_DICTIONARY)
      {
        const char *e = xpc_dictionary_get_string (ev, HFP_KEY_EVENT);
        if (e && !strcmp (e, HFP_EV_READY))
          {
            /* back from sleep with the reader ready: wait for a finger right away */
            logf_ ("reader ready after wake%s", locked ? " - waiting for a finger" : "");
            transient = 0;
            said_sleeping = 0;
            if (locked && !in_flight && !gave_up)
              start_unlock ();
          }
        return;
      }
    if (ev == XPC_ERROR_CONNECTION_INTERRUPTED)
      {
        /* hfpd restarted: introduce ourselves again; if the screen is locked, wait again */
        logf_ ("hfpd restarted");
        dispatch_after (dispatch_time (DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC), q, ^{
          say_hello ();
          in_flight = 0;
          wake_in_flight = 0;
          af_in_flight = 0;
          af_clear ();
          if (locked && !gave_up)
            start_unlock ();
        });
      }
  });
  xpc_connection_resume (conn);

  /* Ask hfpd to check us now, so a signature/permission problem shows up in both logs
   * at login instead of at the first lock. */
  say_hello ();

  dc = CFNotificationCenterGetDistributedCenter ();
  CFNotificationCenterAddObserver (dc, NULL, on_notification, CFSTR ("com.apple.screenIsLocked"),
                                   NULL, CFNotificationSuspensionBehaviorDeliverImmediately);
  CFNotificationCenterAddObserver (dc, NULL, on_notification, CFSTR ("com.apple.screenIsUnlocked"),
                                   NULL, CFNotificationSuspensionBehaviorDeliverImmediately);

  {
    int initially = screen_locked_now ();

    dispatch_async (q, ^{ set_locked (initially); });
  }
  {
    dispatch_source_t t = dispatch_source_create (DISPATCH_SOURCE_TYPE_TIMER, 0, 0, q);

    dispatch_source_set_timer (t, dispatch_time (DISPATCH_TIME_NOW, NSEC_PER_SEC),
                               400 * NSEC_PER_MSEC, 100 * NSEC_PER_MSEC);
    dispatch_source_set_event_handler (t, ^{ tick (); });
    dispatch_resume (t);
  }
  CFRunLoopRun ();
  return 0;
}
