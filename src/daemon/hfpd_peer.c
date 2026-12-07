/* hfpd_peer.c - is the process on the other end of an XPC connection our agent?
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Ported from RidgeKey's peer.c (MIT, (c) 2026 Konstantinos (labrouss)).
 */
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <bsm/libbsm.h>
#include <Security/Security.h>
#include "hfpd_peer.h"
#include "hfp-protocol.h"

/* In libxpc since macOS 10.7 but missing from the SDK headers; widely used. */
extern void xpc_connection_get_audit_token(xpc_connection_t connection, audit_token_t *token);

#define CS_RUNTIME_FLAG 0x10000   /* kSecCodeSignatureRuntime */

/* path and every parent folder: owned by root, not writable by group/other, no links */
static int root_owned_chain(const char *path)
{
    char buf[PATH_MAX];
    struct stat st;
    if (strlen(path) >= sizeof(buf))
        return 0;
    strcpy(buf, path);
    for (;;) {
        if (lstat(buf, &st) != 0 || st.st_uid != 0 || (st.st_mode & (S_IWGRP | S_IWOTH)))
            return 0;
        if (S_ISLNK(st.st_mode))
            return 0;
        char *slash = strrchr(buf, '/');
        if (!slash || slash == buf)
            break;
        *slash = 0;
    }
    return 1;
}

int hfp_peer_is_agent(xpc_connection_t conn, uid_t *euid, pid_t *pid, char *why, size_t whycap)
{
    audit_token_t token;
    SecCodeRef code = NULL;
    SecStaticCodeRef static_code = NULL;
    CFURLRef url = NULL;
    CFDictionaryRef info = NULL;
    char path[PATH_MAX] = "";
    uint32_t flags = 0;
    int ok = 0;

    xpc_connection_get_audit_token(conn, &token);
    if (euid) *euid = audit_token_to_euid(token);
    if (pid)  *pid = audit_token_to_pid(token);

    CFDataRef token_data = CFDataCreate(NULL, (const UInt8 *)&token, sizeof(token));
    const void *keys[1] = { kSecGuestAttributeAudit };
    const void *vals[1] = { token_data };
    CFDictionaryRef attrs = CFDictionaryCreate(NULL, keys, vals, 1, &kCFTypeDictionaryKeyCallBacks,
                                               &kCFTypeDictionaryValueCallBacks);
    CFRelease(token_data);

    if (SecCodeCopyGuestWithAttributes(NULL, attrs, kSecCSDefaultFlags, &code) != errSecSuccess) {
        snprintf(why, whycap, "cannot identify the calling process");
        goto out;
    }
    if (SecCodeCheckValidity(code, kSecCSDefaultFlags, NULL) != errSecSuccess) {
        snprintf(why, whycap, "the calling process's code signature is not valid");
        goto out;
    }
    if (SecCodeCopyStaticCode(code, kSecCSDefaultFlags, &static_code) != errSecSuccess ||
        SecCodeCopyPath(static_code, kSecCSDefaultFlags, &url) != errSecSuccess ||
        !CFURLGetFileSystemRepresentation(url, true, (UInt8 *)path, sizeof(path))) {
        snprintf(why, whycap, "cannot find the calling process's executable");
        goto out;
    }
    /* For a bundle, Security reports the bundle's path; accept the executable too. */
    if (strcmp(path, HFP_AGENT_BUNDLE) != 0 && strcmp(path, HFP_AGENT_PATH) != 0) {
        snprintf(why, whycap, "only the fingerprint agent may do this (caller: %s)", path);
        goto out;
    }
    if (SecCodeCopySigningInformation(static_code, kSecCSSigningInformation, &info) == errSecSuccess && info) {
        CFNumberRef f = CFDictionaryGetValue(info, kSecCodeInfoFlags);
        if (f)
            CFNumberGetValue(f, kCFNumberSInt32Type, &flags);
    }
    if (!(flags & CS_RUNTIME_FLAG)) {
        snprintf(why, whycap, "the agent is not signed with the hardened runtime");
        goto out;
    }
    if (!root_owned_chain(HFP_AGENT_PATH)) {
        snprintf(why, whycap, "the agent or a folder above it is not root-owned and protected");
        goto out;
    }
    ok = 1;
out:
    if (info) CFRelease(info);
    if (url) CFRelease(url);
    if (static_code) CFRelease(static_code);
    if (code) CFRelease(code);
    CFRelease(attrs);
    return ok;
}
