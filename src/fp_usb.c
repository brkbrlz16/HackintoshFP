/* fp_usb.c - libusb transport for the Goodix 27c6:5125 on macOS
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * The reader is a USB CDC-ACM device:
 *   interface 0: CDC comm  (EP 0x82 interrupt IN)
 *   interface 1: CDC data  (EP 0x01 bulk OUT, EP 0x81 bulk IN)
 * It ignores every command until the host sends SET_LINE_CODING and
 * SET_CONTROL_LINE_STATE (DTR+RTS) - Rockytkg docs/protocol.md 1.2.
 * On macOS, AppleUSBCDCCompositeDevice sits on the device but no driver
 * attaches to the interfaces, so they can be claimed from user space.
 *
 * Interface 0 isn't needed for commands. It's only claimed when nothing else has it: taking it
 * from a macOS driver ("detach") re-enumerates the whole device on macOS, which costs time and
 * power. Only if the reader then refuses the CDC set-up is that done after all.
 */
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <libusb.h>
#include "fp_usb.h"

struct fp_usb {
    libusb_context *ctx;
    libusb_device_handle *h;
    uint16_t pid;
    uint8_t ep_in, ep_out;
    int claimed0, claimed1;
};

static struct fp_usb g_usb;

int (*fp_usb_free_iface0)(void);

static int cdc_activate(libusb_device_handle *h)
{
    uint8_t coding[7] = { 0x00, 0xC2, 0x01, 0x00, 0, 0, 8 };   /* 115200 8N1 */
    int r1 = libusb_control_transfer(h, 0x21, 0x20, 0, 0, coding, sizeof(coding), 1000);
    int r2 = libusb_control_transfer(h, 0x21, 0x22, 0x03, 0, NULL, 0, 1000);
    if (r1 < 0)
        fprintf(stderr, "[usb] SET_LINE_CODING: %s\n", libusb_error_name(r1));
    if (r2 < 0)
        fprintf(stderr, "[usb] SET_CONTROL_LINE_STATE: %s\n", libusb_error_name(r2));
    return (r1 < 0 || r2 < 0) ? -1 : 0;
}

static int claim(libusb_device_handle *h, int iface, int required)
{
    int r = libusb_kernel_driver_active(h, iface);
    if (r == 1 && !required) {
        static int said;
        if (!said++)
            fprintf(stderr, "[usb] a macOS driver holds interface %d - leaving it (not needed)\n", iface);
        return LIBUSB_ERROR_BUSY;
    }
    if (r == 1) {
        fprintf(stderr, "[usb] a macOS driver holds interface %d, trying to detach\n", iface);
        r = libusb_detach_kernel_driver(h, iface);
        if (r < 0)
            fprintf(stderr, "[usb] detach failed: %s%s\n", libusb_error_name(r),
                    geteuid() ? " (try again with sudo)" : "");
    }
    r = libusb_claim_interface(h, iface);
    if (r < 0 && required)
        fprintf(stderr, "[usb] claim interface %d failed: %s%s\n", iface,
                libusb_error_name(r), geteuid() ? " (try again with sudo)" : "");
    return r;
}

static void find_endpoints(struct fp_usb *u)
{
    struct libusb_config_descriptor *cfg = NULL;
    u->ep_in = 0x81;
    u->ep_out = 0x01;
    if (libusb_get_active_config_descriptor(libusb_get_device(u->h), &cfg) < 0)
        return;
    for (int i = 0; i < cfg->bNumInterfaces; i++) {
        const struct libusb_interface *it = &cfg->interface[i];
        for (int a = 0; a < it->num_altsetting; a++) {
            const struct libusb_interface_descriptor *alt = &it->altsetting[a];
            if (alt->bInterfaceNumber != 1)
                continue;
            for (int e = 0; e < alt->bNumEndpoints; e++) {
                const struct libusb_endpoint_descriptor *ep = &alt->endpoint[e];
                if ((ep->bmAttributes & 3) != LIBUSB_TRANSFER_TYPE_BULK)
                    continue;
                if (ep->bEndpointAddress & 0x80)
                    u->ep_in = ep->bEndpointAddress;
                else
                    u->ep_out = ep->bEndpointAddress;
            }
        }
    }
    libusb_free_config_descriptor(cfg);
}

/* One line per error, with the time, and not 100 identical lines in a row. */
static void usb_log(const char *what, int r)
{
    static int last_r, repeats;
    static char last_what[8];
    char ts[32];
    time_t t = time(NULL);
    if (r == last_r && !strcmp(what, last_what) && ++repeats > 3) {
        if (repeats == 4) fprintf(stderr, "[usb] (repeating - further identical errors not shown)\n");
        return;
    }
    if (r != last_r || strcmp(what, last_what)) repeats = 0;
    last_r = r;
    snprintf(last_what, sizeof(last_what), "%s", what);
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", localtime(&t));
    fprintf(stderr, "%s [usb] %s: %s\n", ts, what, libusb_error_name(r));
}

static int usb_write(void *ctx, const uint8_t *buf, size_t n)
{
    struct fp_usb *u = ctx;
    int done = 0;
    int r = libusb_bulk_transfer(u->h, u->ep_out, (unsigned char *)buf, (int)n, &done, 1000);
    if (r < 0) {
        usb_log("write", r);
        return FP_IO_ERROR;           /* never a libusb code: -4 (NO_DEVICE) means "cancelled" above */
    }
    return done;
}

static int usb_read(void *ctx, uint8_t *buf, size_t cap, int tmo_ms)
{
    struct fp_usb *u = ctx;
    int done = 0;
    int r = libusb_bulk_transfer(u->h, u->ep_in, buf, (int)cap, &done, (unsigned)tmo_ms);
    if (r == LIBUSB_ERROR_TIMEOUT)
        return done > 0 ? done : 0;
    if (r < 0) {
        usb_log("read", r);
        return FP_IO_ERROR;
    }
    return done;
}

static void usb_sleep(void *ctx, int ms)
{
    (void)ctx;
    usleep((useconds_t)ms * 1000);
}

int fp_usb_reset(void *ctx)
{
    struct fp_usb *u = ctx;
    int r = libusb_reset_device(u->h);
    if (r < 0) {
        fprintf(stderr, "[usb] port reset: %s\n", libusb_error_name(r));
        return r;
    }
    usleep(200000);
    return cdc_activate(u->h);
}

int fp_usb_open(fp_io *io, char *desc, size_t desc_len)
{
    struct fp_usb *u = &g_usb;
    libusb_device **list = NULL;
    ssize_t n;
    int r = -1;

    memset(u, 0, sizeof(*u));
    if (libusb_init(&u->ctx) < 0) {
        fprintf(stderr, "[usb] libusb_init failed\n");
        return -1;
    }
    n = libusb_get_device_list(u->ctx, &list);
    for (ssize_t i = 0; i < n && !u->h; i++) {
        struct libusb_device_descriptor dd;
        if (libusb_get_device_descriptor(list[i], &dd) != 0)
            continue;
        if (dd.idVendor != FP_VID || (dd.idProduct != FP_PID_5125 && dd.idProduct != FP_PID_5135))
            continue;
        r = libusb_open(list[i], &u->h);
        if (r < 0) {
            fprintf(stderr, "[usb] open %04x:%04x failed: %s%s\n", dd.idVendor, dd.idProduct,
                    libusb_error_name(r), geteuid() ? " (try again with sudo)" : "");
            u->h = NULL;
            continue;
        }
        u->pid = dd.idProduct;
        if (desc)
            snprintf(desc, desc_len, "%04x:%04x rev %x.%02x, bus %u port %u",
                     dd.idVendor, dd.idProduct, dd.bcdDevice >> 8, dd.bcdDevice & 0xFF,
                     libusb_get_bus_number(list[i]), libusb_get_port_number(list[i]));
    }
    if (list)
        libusb_free_device_list(list, 1);
    if (!u->h) {
        libusb_exit(u->ctx);
        u->ctx = NULL;
        return r < 0 ? r : -2;      /* -2: not found */
    }

    u->claimed0 = claim(u->h, 0, 0) == 0;
    if (claim(u->h, 1, 1) != 0) {
        libusb_close(u->h);
        libusb_exit(u->ctx);
        memset(u, 0, sizeof(*u));
        return -3;
    }
    u->claimed1 = 1;
    find_endpoints(u);
    if (cdc_activate(u->h) != 0 && !u->claimed0) {
        /* hfpd's own idle hold has interface 0: it lets go of it for this session (no
         * re-enumeration), and takes it back when the session ends */
        if (fp_usb_free_iface0 && fp_usb_free_iface0() == 0) {
            fprintf(stderr, "[usb] CDC set-up refused - hfpd lent interface 0 to this session\n");
            u->claimed0 = claim(u->h, 0, 0) == 0;
        }
        if (!u->claimed0) {
            /* the set-up went to interface 0: take it after all (re-enumerates on macOS) */
            fprintf(stderr, "[usb] CDC set-up failed without interface 0 - taking it from its driver\n");
            u->claimed0 = claim(u->h, 0, 1) == 0;
        }
        cdc_activate(u->h);
    }

    io->ctx = u;
    io->write = usb_write;
    io->read = usb_read;
    io->sleep_ms = usb_sleep;
    io->cancel = NULL;
    return 0;
}

void fp_usb_close(fp_io *io)
{
    struct fp_usb *u = io->ctx;
    if (!u || !u->h)
        return;
    if (u->claimed1)
        libusb_release_interface(u->h, 1);
    if (u->claimed0)
        libusb_release_interface(u->h, 0);
    libusb_close(u->h);
    libusb_exit(u->ctx);
    memset(u, 0, sizeof(*u));
    io->ctx = NULL;
}
