/* hfp_usbidle.h - let macOS suspend the reader's USB device when it's idle
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * macOS's own idle suspend (as IntelBTIdle 1.7.0's Goodix driver did it, from user space): hfpd
 * keeps interface 0 of the reader open through IOUSBHost.framework with an idle timeout. Once
 * nothing uses the reader for that long, macOS suspends it - and the whole XHC1 controller, the
 * reader being its only device - and resumes it by itself when I/O starts. hfpd never suspends
 * or resumes it by hand.
 *
 * Interface 0 (CDC control, interrupt IN 0x82) carries no fingerprint data: libusb uses
 * interface 1 for all of that. While hfpd has a session open, the timeout is 0 ("never idle").
 *
 * Thread-safe: every call runs on the module's own serial queue.
 */
#ifndef HFP_USBIDLE_H
#define HFP_USBIDLE_H

#include <stddef.h>

#define HFP_USBIDLE_TIMEOUT_S 2.0     /* idle this long -> macOS suspends the reader */

/* The usb-suspend switch: 1 holds interface 0 whenever the reader is there, 0 lets go. */
void hfp_usbidle_set(int on);

/* hfpd is about to use the reader (1: idle timeout 0, macOS resumes it) or is done (0: idle
 * timeout 2 s; takes the hold again if it isn't held). */
void hfp_usbidle_busy(int busy);

/* Take the hold now if the switch is on and it isn't held (e.g. after a wake: the reader came
 * back as a new device). 1 = held. */
int  hfp_usbidle_take(void);

/* Let go of interface 0 for the session being opened (libusb needs it after all). It's taken
 * again by hfp_usbidle_busy(0). 0 = free now. */
int  hfp_usbidle_yield(void);

/* 2 held, 1 on but not held (err: why), 0 off. */
int  hfp_usbidle_state(char *err, size_t cap);

#endif
