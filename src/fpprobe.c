/* fpprobe.c - read-only probe for the Goodix 27c6:5125 fingerprint reader
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Usage: fpprobe [-v] [--save-seal FILE] [--check-key FILE]
 *   -v                hex-dump USB frames to stderr (key reads are redacted)
 *   --save-seal FILE  save the reader's sealed pairing record (Windows DPAPI
 *                     blob) to FILE, for the Windows unsealing step
 *   --check-key FILE  FILE holds a candidate pairing key (32 raw bytes or
 *                     64 hex digits); report whether the reader uses it.
 *                     Pure computation: nothing is sent to the reader.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <time.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/utsname.h>
#include "fp_proto.h"
#include "fp_probe.h"
#include "fp_usb.h"

static int load_key(const char *path, uint8_t key[32])
{
    uint8_t buf[512];
    size_t n, k = 0;
    FILE *f = fopen(path, "rb");
    if (!f) {
        perror(path);
        return -1;
    }
    n = fread(buf, 1, sizeof(buf), f);
    fclose(f);
    if (n == 32) {                       /* raw */
        memcpy(key, buf, 32);
        memset(buf, 0, sizeof(buf));
        return 0;
    }
    for (size_t i = 0; i < n; i++) {     /* hex, any separators */
        if (!isxdigit(buf[i]))
            continue;
        if (i + 1 >= n || !isxdigit(buf[i + 1]) || k >= 32)
            break;
        char hx[3] = { (char)buf[i], (char)buf[i + 1], 0 };
        key[k++] = (uint8_t)strtoul(hx, NULL, 16);
        i++;
    }
    memset(buf, 0, sizeof(buf));
    if (k != 32) {
        fprintf(stderr, "%s: expected 32 raw bytes or 64 hex digits\n", path);
        return -1;
    }
    return 0;
}

static int save_file(const char *path, const uint8_t *data, size_t len)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        perror(path);
        return -1;
    }
    ssize_t w = write(fd, data, len);
    close(fd);
    return w == (ssize_t)len ? 0 : -1;
}

static void usage(const char *argv0)
{
    fprintf(stderr, "usage: %s [-v] [--save-seal FILE] [--check-key FILE]\n", argv0);
}

int main(int argc, char **argv)
{
    fp_io io;
    fp_probe_result res;
    fp_probe_opts opts = { 0 };
    uint8_t key[32];
    const char *save_seal = NULL;
    char desc[128] = "";
    struct utsname un;
    time_t now = time(NULL);

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-v")) {
            fp_verbose = 1;
        } else if (!strcmp(argv[i], "-V") || !strcmp(argv[i], "--version")) {
            printf("fpprobe %s\n", FP_PROBE_VERSION);
            return 0;
        } else if (!strcmp(argv[i], "--save-seal") && i + 1 < argc) {
            save_seal = argv[++i];
        } else if (!strcmp(argv[i], "--check-key") && i + 1 < argc) {
            if (load_key(argv[++i], key) != 0)
                return 2;
            opts.check_key = key;
        } else {
            usage(argv[0]);
            return 2;
        }
    }

    printf("fpprobe %s - read-only probe for Goodix 27c6:5125\n", FP_PROBE_VERSION);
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

    r = fp_probe_run(&io, fp_usb_reset, &opts, stdout, &res);
    fp_usb_close(&io);
    memset(key, 0, sizeof(key));

    if (save_seal) {
        size_t n = res.seal_len < sizeof(res.seal_raw) ? res.seal_len : sizeof(res.seal_raw);
        if (res.seal != FP_SEAL_DPAPI && res.seal != FP_SEAL_OTHER &&
            res.seal != FP_SEAL_PLACEHOLDER) {
            printf("\n--save-seal: no seal record to save.\n");
        } else if (save_file(save_seal, res.seal_raw, n) == 0) {
            printf("\n--save-seal: wrote %zu bytes to %s\n", n, save_seal);
        } else {
            printf("\n--save-seal: could not write %s\n", save_seal);
        }
    }
    return r == 0 ? 0 : 1;
}
