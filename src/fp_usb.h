/* fp_usb.h - libusb transport for the Goodix 27c6:5125 on macOS
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef FP_USB_H
#define FP_USB_H

#include <stddef.h>
#include "fp_proto.h"

/* 0 ok, -2 reader not found, -3 interface busy, other <0 libusb error */
int  fp_usb_open(fp_io *io, char *desc, size_t desc_len);
void fp_usb_close(fp_io *io);
int  fp_usb_reset(void *ctx);   /* port reset + CDC re-activation */

/* Set by hfpd (NULL elsewhere): when the reader refuses the CDC set-up without interface 0,
 * asks hfpd to let go of its idle hold on interface 0 for this session. 0 = it's free now. */
extern int (*fp_usb_free_iface0)(void);

#endif
