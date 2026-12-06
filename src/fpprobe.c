/* fpprobe.c - read-only probe for the Goodix 27c6:5125 fingerprint reader
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Usage: fpprobe [-v]
 *   -v   hex-dump USB frames to stderr (key reads are redacted)
 */
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <sys/utsname.h>
#include "fp_proto.h"
#include "fp_probe.h"
#include "fp_usb.h"

#define FPPROBE_VERSION "0.1.0"

int main(int argc, char **argv)
{
    fp_io io;
    fp_probe_result res;
    char desc[128] = "";
    struct utsname un;
    time_t now = time(NULL);

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-v")) {
            fp_verbose = 1;
        } else if (!strcmp(argv[i], "-V") || !strcmp(argv[i], "--version")) {
            printf("fpprobe %s\n", FPPROBE_VERSION);
            return 0;
        } else {
            fprintf(stderr, "usage: %s [-v]\n", argv[0]);
            return 2;
        }
    }

    printf("fpprobe %s - read-only probe for Goodix 27c6:5125\n", FPPROBE_VERSION);
    if (uname(&un) == 0)
        printf("host: %s %s %s\n", un.sysname, un.release, un.machine);
    printf("time: %s", ctime(&now));

    memset(&io, 0, sizeof(io));
    int r = fp_usb_open(&io, desc, sizeof(desc));
    if (r == -2) {
        printf("\nRESULT: no Goodix 27c6:5125/5135 reader found on USB.\n");
        return 1;
    }
    if (r < 0) {
        printf("\nRESULT: found the reader but could not open it (error %d).\n"
               "Try: sudo ./fpprobe\n", r);
        return 1;
    }
    printf("usb : %s\n\n", desc);

    r = fp_probe_run(&io, fp_usb_reset, stdout, &res);
    fp_usb_close(&io);
    return r == 0 ? 0 : 1;
}
