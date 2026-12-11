/* hfp_logrotate.h - keep a log file a sensible size (hfpd and the lock-screen helper)
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * LOG -> LOG.1 -> LOG.2 ... (keep copies), then a fresh LOG. The process keeps writing to the
 * file it has open, so the new one is put on stderr (and stdout, when that went to the log too).
 */
#ifndef HFP_LOGROTATE_H
#define HFP_LOGROTATE_H

#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>

/* also_stdout: stdout writes to the same log (hfpd: launchd's StandardOutPath). 1 = rotated. */
static inline int hfp_log_rotate(const char *path, long max_bytes, int keep, int also_stdout)
{
    struct stat st;
    char from[1100], to[1100];
    if (stat(path, &st) != 0 || st.st_size <= max_bytes || keep < 1)
        return 0;
    fflush(stdout);
    fflush(stderr);
    for (int i = keep - 1; i >= 1; i--) {
        snprintf(from, sizeof(from), "%s.%d", path, i);
        snprintf(to, sizeof(to), "%s.%d", path, i + 1);
        rename(from, to);
    }
    snprintf(to, sizeof(to), "%s.1", path);
    if (rename(path, to) != 0)
        return 0;
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, (mode_t)(st.st_mode & 0777));
    if (fd < 0)
        return 0;
    fchown(fd, st.st_uid, st.st_gid);
    dup2(fd, STDERR_FILENO);
    if (also_stdout)
        dup2(fd, STDOUT_FILENO);
    close(fd);
    fprintf(stderr, "(log continued: the older part is in %s)\n", to);
    return 1;
}

#endif
