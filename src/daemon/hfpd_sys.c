/* hfpd_sys.c - the macOS facts the daemon needs
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pwd.h>
#include <sys/types.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/pwr_mgt/IOPMLib.h>
#include <IOKit/IOMessage.h>
#include <IOKit/IOCFPlugIn.h>
#include <IOKit/usb/IOUSBLib.h>
#include <security/pam_appl.h>
#include "hfpd_sys.h"

static int dict_bool(CFDictionaryRef d, CFStringRef key)
{
    CFTypeRef v = CFDictionaryGetValue(d, key);
    return v && CFGetTypeID(v) == CFBooleanGetTypeID() && CFBooleanGetValue((CFBooleanRef)v);
}

hfp_console hfp_console_get(void)
{
    hfp_console s = { HFP_NO_CONSOLE_USER, 0 };
    io_registry_entry_t root = IORegistryGetRootEntry(kIOMainPortDefault);
    if (!root)
        return s;
    CFTypeRef users = IORegistryEntryCreateCFProperty(root, CFSTR("IOConsoleUsers"),
                                                      kCFAllocatorDefault, 0);
    IOObjectRelease(root);
    if (!users)
        return s;
    if (CFGetTypeID(users) == CFArrayGetTypeID()) {
        CFArrayRef arr = (CFArrayRef)users;
        for (CFIndex i = 0; i < CFArrayGetCount(arr); i++) {
            CFDictionaryRef d = CFArrayGetValueAtIndex(arr, i);
            if (CFGetTypeID(d) != CFDictionaryGetTypeID() ||
                !dict_bool(d, CFSTR("kCGSSessionOnConsoleKey")))
                continue;
            CFTypeRef uidv = CFDictionaryGetValue(d, CFSTR("kCGSSessionUserIDKey"));
            int uid = -1;
            /* uid < 500: system accounts (the login window itself) */
            if (uidv && CFGetTypeID(uidv) == CFNumberGetTypeID() &&
                CFNumberGetValue((CFNumberRef)uidv, kCFNumberIntType, &uid) && uid >= 500) {
                s.uid = (uid_t)uid;
                s.locked = dict_bool(d, CFSTR("CGSSessionScreenIsLocked"));
            }
            break;
        }
    }
    CFRelease(users);
    return s;
}

uid_t hfp_autologin_uid(void)
{
    uid_t r = HFP_NO_CONSOLE_USER;
    CFPropertyListRef v = CFPreferencesCopyAppValue(CFSTR("autoLoginUser"),
                              CFSTR("/Library/Preferences/com.apple.loginwindow"));
    if (!v)
        return r;
    if (CFGetTypeID(v) == CFStringGetTypeID()) {
        char name[256];
        if (CFStringGetCString((CFStringRef)v, name, sizeof(name), kCFStringEncodingUTF8)) {
            struct passwd *pw = getpwnam(name);
            if (pw)
                r = pw->pw_uid;
        }
    }
    CFRelease(v);
    return r;
}

/* The lock-screen / login-window message lives in /Library/Preferences/com.apple.loginwindow.plist:
 * the "any user, any host" domain of com.apple.loginwindow. (0.13.0-0.13.4 used the path as an
 * app name, which as root lands in a different file that macOS never reads.) */
#define LW_APP CFSTR("com.apple.loginwindow")
#define LW_KEY CFSTR("LoginwindowText")

int hfp_lw_text_get(char *out, size_t cap)
{
    int r = -1;
    CFPreferencesSynchronize(LW_APP, kCFPreferencesAnyUser, kCFPreferencesAnyHost);
    CFPropertyListRef v = CFPreferencesCopyValue(LW_KEY, LW_APP, kCFPreferencesAnyUser, kCFPreferencesAnyHost);
    if (!v)
        return -1;
    if (CFGetTypeID(v) == CFStringGetTypeID() &&
        CFStringGetCString((CFStringRef)v, out, (CFIndex)cap, kCFStringEncodingUTF8))
        r = 0;
    CFRelease(v);
    return r;
}

int hfp_lw_text_set(const char *text)
{
    CFStringRef s = NULL;
    if (text) {
        s = CFStringCreateWithCString(kCFAllocatorDefault, text, kCFStringEncodingUTF8);
        if (!s)
            return -1;
    }
    CFPreferencesSetValue(LW_KEY, s, LW_APP, kCFPreferencesAnyUser, kCFPreferencesAnyHost);
    int ok = CFPreferencesSynchronize(LW_APP, kCFPreferencesAnyUser, kCFPreferencesAnyHost);
    if (s)
        CFRelease(s);
    return ok ? 0 : -1;
}

static int checkpw_conv(int n, const struct pam_message **msg, struct pam_response **resp,
                        void *data)
{
    struct pam_response *r = calloc((size_t)n, sizeof(*r));
    if (!r)
        return PAM_BUF_ERR;
    for (int i = 0; i < n; i++)
        if (msg[i]->msg_style == PAM_PROMPT_ECHO_OFF || msg[i]->msg_style == PAM_PROMPT_ECHO_ON)
            r[i].resp = strdup((const char *)data);
    *resp = r;
    return PAM_SUCCESS;
}

int hfp_check_password(const char *user, const char *password)
{
    struct pam_conv conv = { checkpw_conv, (void *)password };
    pam_handle_t *pamh = NULL;
    if (!user || !*user || !password || !*password)
        return 0;
    int rc = pam_start("checkpw", user, &conv, &pamh);
    if (rc != PAM_SUCCESS)
        return 0;
    pam_set_item(pamh, PAM_AUTHTOK, password);
    rc = pam_authenticate(pamh, PAM_SILENT | PAM_DISALLOW_NULL_AUTHTOK);
    pam_end(pamh, rc);
    return rc == PAM_SUCCESS;
}

int64_t hfp_boot_time(void)
{
    struct timeval tv;
    size_t len = sizeof(tv);
    int mib[2] = { CTL_KERN, KERN_BOOTTIME };
    if (sysctl(mib, 2, &tv, &len, NULL, 0) != 0)
        return 0;
    return (int64_t)tv.tv_sec;
}

/* ---- sleep / wake ---- */

static io_connect_t   g_root_port;
static hfp_power_fn   g_power_fn;

static void power_cb(void *refcon, io_service_t service, natural_t type, void *arg)
{
    (void)refcon; (void)service;
    switch (type) {
    case kIOMessageCanSystemSleep:
        IOAllowPowerChange(g_root_port, (long)arg);
        break;
    case kIOMessageSystemWillSleep:
        if (g_power_fn) g_power_fn(0);
        IOAllowPowerChange(g_root_port, (long)arg);
        break;
    case kIOMessageSystemHasPoweredOn:
        if (g_power_fn) g_power_fn(1);
        break;
    default:
        break;
    }
}

int hfp_power_watch(dispatch_queue_t queue, hfp_power_fn fn)
{
    IONotificationPortRef port = NULL;
    io_object_t notifier = 0;
    g_power_fn = fn;
    g_root_port = IORegisterForSystemPower(NULL, &port, power_cb, &notifier);
    if (!g_root_port)
        return -1;
    IONotificationPortSetDispatchQueue(port, queue);
    return 0;
}


/* ---------------------------------------------------------------- the reader's USB power */

static io_service_t find_reader(void)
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
    return IOServiceGetMatchingService(kIOMainPortDefault, m);   /* consumes m */
}

int hfp_usb_power_state(void)
{
    io_service_t dev = find_reader();
    int state = -1;
    if (!dev)
        return -1;
    CFTypeRef pm = IORegistryEntryCreateCFProperty(dev, CFSTR("IOPowerManagement"), NULL, 0);
    if (pm && CFGetTypeID(pm) == CFDictionaryGetTypeID()) {
        CFTypeRef cur = CFDictionaryGetValue((CFDictionaryRef)pm, CFSTR("CurrentPowerState"));
        if (cur && CFGetTypeID(cur) == CFNumberGetTypeID())
            CFNumberGetValue((CFNumberRef)cur, kCFNumberIntType, &state);
    }
    if (pm)
        CFRelease(pm);
    IOObjectRelease(dev);
    return state;
}

static void put(char *out, size_t cap, size_t *n, const char *fmt, const char *a, int num)
{
    if (*n >= cap - 1)
        return;
    int w = num >= 0 ? snprintf(out + *n, cap - *n, fmt, a, num) : snprintf(out + *n, cap - *n, fmt, a);
    if (w > 0)
        *n = *n + (size_t)w < cap ? *n + (size_t)w : cap - 1;
}

int hfp_usb_clients(char *out, size_t cap)
{
    if (!out || cap < 2)
        return -1;
    out[0] = 0;
    io_service_t dev = find_reader();
    if (!dev) {
        snprintf(out, cap, "the reader isn't there");
        return -1;
    }
    size_t n = 0;
    io_iterator_t it = IO_OBJECT_NULL;
    if (IORegistryEntryGetChildIterator(dev, kIOServicePlane, &it) == KERN_SUCCESS) {
        io_object_t c;
        while ((c = IOIteratorNext(it))) {
            io_name_t cls = "";
            IOObjectGetClass(c, cls);
            int num = -1;
            CFTypeRef v = IORegistryEntryCreateCFProperty(c, CFSTR("bInterfaceNumber"), NULL, 0);
            if (v && CFGetTypeID(v) == CFNumberGetTypeID())
                CFNumberGetValue((CFNumberRef)v, kCFNumberIntType, &num);
            if (v)
                CFRelease(v);
            put(out, cap, &n, n ? "; %s" : "%s", cls, -1);
            if (num >= 0)
                put(out, cap, &n, "%s#%d", "", num);
            io_iterator_t it2 = IO_OBJECT_NULL;
            if (IORegistryEntryGetChildIterator(c, kIOServicePlane, &it2) == KERN_SUCCESS) {
                io_object_t g;
                int first = 1;
                while ((g = IOIteratorNext(it2))) {
                    io_name_t gc = "";
                    IOObjectGetClass(g, gc);
                    put(out, cap, &n, first ? " > %s" : ", %s", gc, -1);
                    first = 0;
                    IOObjectRelease(g);
                }
                IOObjectRelease(it2);
            }
            IOObjectRelease(c);
        }
        IOObjectRelease(it);
    }
    IOObjectRelease(dev);
    if (!n)
        snprintf(out, cap, "nothing");
    return 0;
}

uint64_t hfp_usb_device_id(void)
{
    io_service_t dev = find_reader();
    uint64_t id = 0;
    if (!dev)
        return 0;
    if (IORegistryEntryGetRegistryEntryID(dev, &id) != KERN_SUCCESS)
        id = 0;
    IOObjectRelease(dev);
    return id;
}

int hfp_usb_suspend(int suspend)
{
    io_service_t dev = find_reader();
    IOCFPlugInInterface **plug = NULL;
    IOUSBDeviceInterface182 **usb = NULL;
    SInt32 score = 0;
    int r;
    if (!dev)
        return -1;
    kern_return_t kr = IOCreatePlugInInterfaceForService(dev, kIOUSBDeviceUserClientTypeID,
                                                         kIOCFPlugInInterfaceID, &plug, &score);
    IOObjectRelease(dev);
    if (kr != KERN_SUCCESS || !plug)
        return -2;
    HRESULT hr = (*plug)->QueryInterface(plug, CFUUIDGetUUIDBytes(kIOUSBDeviceInterfaceID182),
                                         (LPVOID *)&usb);
    (*plug)->Release(plug);
    if (hr || !usb)
        return -3;
    r = (*usb)->USBDeviceOpen(usb);
    if (r == kIOReturnSuccess) {
        r = (*usb)->USBDeviceSuspend(usb, suspend ? true : false);
        (*usb)->USBDeviceClose(usb);
    }
    (*usb)->Release(usb);
    return r == kIOReturnSuccess ? 0 : -4;
}
