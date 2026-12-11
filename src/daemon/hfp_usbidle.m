/* hfp_usbidle.m - let macOS suspend the reader's USB device when it's idle (see hfp_usbidle.h)
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Built with ARC. The only Objective-C in hfpd: IOUSBHost.framework has no C API.
 */
#import <Foundation/Foundation.h>
#import <IOUSBHost/IOUSBHost.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/IOMessage.h>
#include <stdio.h>
#include "hfp_usbidle.h"

static dispatch_queue_t g_q;
static IOUSBHostInterface *g_if;   /* the hold (nil: none) */
static io_service_t g_svc;         /* its service, kept until the hold goes */
static int g_on, g_busy, g_yielded;
static char g_err[160] = "the reader isn't there";

static dispatch_queue_t queue(void)
{
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        g_q = dispatch_queue_create("org.hackintoshfp.usbidle", DISPATCH_QUEUE_SERIAL);
    });
    return g_q;
}

static void set_err(const char *what, NSError *e)
{
    snprintf(g_err, sizeof(g_err), "%s%s%s", what, e ? ": " : "",
             e ? e.localizedDescription.UTF8String : "");
}

/* Interface 0 of the Goodix 27c6:5125, or IO_OBJECT_NULL. */
static io_service_t find_iface0(void)
{
    CFMutableDictionaryRef m = IOServiceMatching("IOUSBHostDevice");
    if (!m)
        return IO_OBJECT_NULL;
    int vid = 0x27c6, pid = 0x5125;
    CFNumberRef v = CFNumberCreate(NULL, kCFNumberIntType, &vid);
    CFNumberRef p = CFNumberCreate(NULL, kCFNumberIntType, &pid);
    CFDictionarySetValue(m, CFSTR("idVendor"), v);
    CFDictionarySetValue(m, CFSTR("idProduct"), p);
    CFRelease(v);
    CFRelease(p);
    io_service_t dev = IOServiceGetMatchingService(kIOMainPortDefault, m);   /* consumes m */
    if (!dev)
        return IO_OBJECT_NULL;
    io_iterator_t it = IO_OBJECT_NULL;
    io_service_t found = IO_OBJECT_NULL, child;
    if (IORegistryEntryGetChildIterator(dev, kIOServicePlane, &it) == KERN_SUCCESS) {
        while (!found && (child = IOIteratorNext(it))) {
            int num = -1;
            if (IOObjectConformsTo(child, "IOUSBHostInterface")) {
                CFTypeRef n = IORegistryEntryCreateCFProperty(child, CFSTR("bInterfaceNumber"), NULL, 0);
                if (n && CFGetTypeID(n) == CFNumberGetTypeID())
                    CFNumberGetValue((CFNumberRef)n, kCFNumberIntType, &num);
                if (n) CFRelease(n);
            }
            if (num == 0)
                found = child;
            else
                IOObjectRelease(child);
        }
        IOObjectRelease(it);
    }
    IOObjectRelease(dev);
    return found;
}

static void drop(void)                      /* on the queue */
{
    if (g_if) {
        IOUSBHostInterface *i = g_if;
        g_if = nil;                         /* first: a termination message for it is ignored */
        [i destroy];
    }
    if (g_svc) {
        IOObjectRelease(g_svc);
        g_svc = IO_OBJECT_NULL;
    }
}

static void apply_timeout(void)             /* on the queue, with a hold */
{
    NSError *e = nil;
    NSTimeInterval t = g_busy ? 0 : HFP_USBIDLE_TIMEOUT_S;
    if (![g_if setIdleTimeout:t error:&e])
        set_err("setting the idle timeout failed", e);
}

static int take(void)                       /* on the queue */
{
    if (g_if)
        return 1;
    if (!g_on || g_yielded)
        return 0;
    io_service_t svc = find_iface0();
    if (!svc) {
        set_err("the reader isn't there", nil);
        return 0;
    }
    NSError *e = nil;
    IOUSBHostInterface *i =
        [[IOUSBHostInterface alloc] initWithIOService:svc
                                              options:IOUSBHostObjectInitOptionsNone
                                                queue:g_q
                                                error:&e
                                      interestHandler:^(IOUSBHostObject *obj, uint32_t type, void *arg) {
            (void)arg;
            /* the reader went away (sleep/wake re-enumerates it): let go of the old one; the
             * new one is taken when hfpd is done with it */
            if (type == kIOMessageServiceIsTerminated && obj == g_if) {
                drop();
                set_err("the reader went away (taken again when it's back)", nil);
            }
        }];
    if (!i) {
        IOObjectRelease(svc);
        set_err("opening interface 0 failed", e);
        return 0;
    }
    g_if = i;
    g_svc = svc;
    g_err[0] = 0;
    apply_timeout();
    if (g_err[0]) {                         /* no idle timeout: holding it would do nothing */
        drop();
        return 0;
    }
    return 1;
}

void hfp_usbidle_set(int on)
{
    dispatch_sync(queue(), ^{ @autoreleasepool {
        g_on = on != 0;
        g_yielded = 0;
        if (g_on)
            take();
        else {
            drop();
            set_err("off", nil);
        }
    }});
}

void hfp_usbidle_busy(int busy)
{
    dispatch_sync(queue(), ^{ @autoreleasepool {
        g_busy = busy != 0;
        if (!g_busy)
            g_yielded = 0;                  /* the session that borrowed interface 0 is over */
        if (g_if)
            apply_timeout();
        else
            take();
    }});
}

int hfp_usbidle_take(void)
{
    __block int r = 0;
    dispatch_sync(queue(), ^{ @autoreleasepool { r = take(); }});
    return r;
}

int hfp_usbidle_yield(void)
{
    __block int r = -1;
    dispatch_sync(queue(), ^{ @autoreleasepool {
        if (g_if) {
            drop();
            g_yielded = 1;
            set_err("lent to the open session", nil);
            r = 0;
        }
    }});
    return r;
}

int hfp_usbidle_state(char *err, size_t cap)
{
    __block int r = 0;
    dispatch_sync(queue(), ^{
        r = g_if ? 2 : g_on ? 1 : 0;
        if (err && cap)
            snprintf(err, cap, "%s", g_err);
    });
    return r;
}
