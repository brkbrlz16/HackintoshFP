/* hfp-lwtest - CI check for the lock-screen message code (the same functions hfpd uses).
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 *   sudo hfp-lwtest set TEXT   write it the way hfpd does
 *   hfp-lwtest get             read it the way hfpd does
 * CI compares both with `defaults read /Library/Preferences/com.apple.loginwindow`.
 */
#include <stdio.h>
#include <string.h>
#include "hfpd_sys.h"

int main(int argc, char **argv)
{
    char buf[512];
    if (argc == 3 && !strcmp(argv[1], "set"))
        return hfp_lw_text_set(argv[2]) == 0 ? 0 : 1;
    if (argc == 2 && !strcmp(argv[1], "clear"))
        return hfp_lw_text_set(NULL) == 0 ? 0 : 1;
    if (argc == 2 && !strcmp(argv[1], "get")) {
        if (hfp_lw_text_get(buf, sizeof(buf)) != 0) return 1;
        printf("%s\n", buf);
        return 0;
    }
    fprintf(stderr, "usage: hfp-lwtest set TEXT | get | clear\n");
    return 2;
}
