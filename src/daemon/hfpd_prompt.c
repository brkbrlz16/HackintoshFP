/* hfpd_prompt.c - on-screen notice (see hfpd_prompt.h)
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Ported from RidgeKey's prompt.c (MIT, (c) 2026 Konstantinos (labrouss)).
 */
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <CoreFoundation/CoreFoundation.h>
#include "hfpd_prompt.h"

struct hfp_prompt {
    CFUserNotificationRef note;
    CFStringRef header, button;
    int timeout;
};

typedef struct {
    CFUserNotificationRef note;          /* own reference */
    void (*on_button)(void *ctx);
    void *ctx;
} watch;

static CFStringRef cfstr(const char *s)
{
    return CFStringCreateWithCString(kCFAllocatorDefault, s ? s : "", kCFStringEncodingUTF8);
}

static CFDictionaryRef make_dict(CFStringRef header, const char *message, CFStringRef button)
{
    CFMutableDictionaryRef d = CFDictionaryCreateMutable(kCFAllocatorDefault, 0,
                                   &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFStringRef msg = cfstr(message);
    CFDictionarySetValue(d, kCFUserNotificationAlertHeaderKey, header);
    CFDictionarySetValue(d, kCFUserNotificationAlertMessageKey, msg);
    CFDictionarySetValue(d, kCFUserNotificationDefaultButtonTitleKey, button);
    CFRelease(msg);
    return d;
}

/* own thread: wait for the button (or for close, which answers "cancel") */
static void *watch_thread(void *arg)
{
    watch *w = arg;
    CFOptionFlags flags = 0;
    if (CFUserNotificationReceiveResponse(w->note, 0, &flags) == 0 &&
        (flags & 0x3) == kCFUserNotificationDefaultResponse && w->on_button)
        w->on_button(w->ctx);
    CFRelease(w->note);
    free(w);
    return NULL;
}

hfp_prompt *hfp_prompt_show(const char *header, const char *message, const char *button,
                            int timeout, void (*on_button)(void *ctx), void *ctx)
{
    hfp_prompt *p = calloc(1, sizeof(*p));
    if (!p)
        return NULL;
    SInt32 err = 0;
    p->header = cfstr(header);
    p->button = cfstr(button);
    p->timeout = timeout;
    CFDictionaryRef d = make_dict(p->header, message, p->button);
    p->note = CFUserNotificationCreate(kCFAllocatorDefault, (CFTimeInterval)timeout,
                                       kCFUserNotificationNoteAlertLevel, &err, d);
    CFRelease(d);
    if (!p->note) {
        CFRelease(p->header); CFRelease(p->button); free(p);
        return NULL;
    }
    watch *w = calloc(1, sizeof(*w));
    pthread_t th;
    if (w) {
        w->note = (CFUserNotificationRef)CFRetain(p->note);
        w->on_button = on_button;
        w->ctx = ctx;
        if (pthread_create(&th, NULL, watch_thread, w) == 0)
            pthread_detach(th);
        else { CFRelease(w->note); free(w); }
    }
    return p;
}

void hfp_prompt_update(hfp_prompt *p, const char *message)
{
    if (!p)
        return;
    CFDictionaryRef d = make_dict(p->header, message, p->button);
    CFUserNotificationUpdate(p->note, (CFTimeInterval)p->timeout, kCFUserNotificationNoteAlertLevel, d);
    CFRelease(d);
}

void hfp_prompt_close(hfp_prompt *p)
{
    if (!p)
        return;
    CFUserNotificationCancel(p->note);     /* the watch thread then sees "cancel" and exits */
    CFRelease(p->note);
    CFRelease(p->header);
    CFRelease(p->button);
    free(p);
}

void hfp_notice(const char *header, const char *message)
{
    CFStringRef h = cfstr(header), m = cfstr(message), ok = cfstr("OK");
    CFUserNotificationDisplayNotice(0, kCFUserNotificationNoteAlertLevel, NULL, NULL, NULL, h, m, ok);
    CFRelease(h);
    CFRelease(m);
    CFRelease(ok);
}
