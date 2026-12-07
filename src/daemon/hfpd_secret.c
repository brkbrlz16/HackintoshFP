/* hfpd_secret.c - the user's login password in the System keychain
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Ported from RidgeKey's secret.c (MIT, (c) 2026 Konstantinos (labrouss)).
 * Uses the file-based keychain API (SecKeychain*), deprecated but still the
 * only C API for the System keychain with custom access lists.
 */
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#define __STDC_WANT_LIB_EXT1__ 1   /* memset_s */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <Security/Security.h>
#include "hfpd_secret.h"
#include "hfp-protocol.h"

static pthread_once_t g_once = PTHREAD_ONCE_INIT;
static void no_ui(void) { SecKeychainSetUserInteractionAllowed(false); }  /* a daemon can't answer */

static SecKeychainRef open_kc(void)
{
    SecKeychainRef kc = NULL;
    pthread_once(&g_once, no_ui);
    if (SecKeychainOpen(HFP_SECRET_KEYCHAIN, &kc) != errSecSuccess)
        return NULL;
    return kc;
}

static OSStatus find_item(SecKeychainRef kc, const char *user, SecKeychainItemRef *item,
                          UInt32 *len, void **data)
{
    return SecKeychainFindGenericPassword(kc, (UInt32)strlen(HFP_SECRET_SERVICE), HFP_SECRET_SERVICE,
                                          (UInt32)strlen(user), user, len, data, item);
}

/* ACL: decrypt allowed for any application (callers are root anyway), never prompt. */
static SecAccessRef make_access(void)
{
    SecAccessRef access = NULL;
    if (SecAccessCreate(CFSTR("HackintoshFP stored login password"), NULL, &access) != errSecSuccess)
        return NULL;
    CFArrayRef acls = SecAccessCopyMatchingACLList(access, kSecACLAuthorizationDecrypt);
    if (acls) {
        for (CFIndex i = 0; i < CFArrayGetCount(acls); i++)
            SecACLSetContents((SecACLRef)CFArrayGetValueAtIndex(acls, i), NULL,
                              CFSTR("HackintoshFP"), 0);
        CFRelease(acls);
    }
    return access;
}

int hfp_secret_exists(const char *user)
{
    SecKeychainRef kc = open_kc();
    SecKeychainItemRef item = NULL;
    if (!kc)
        return 0;
    OSStatus st = find_item(kc, user, &item, NULL, NULL);
    if (item) CFRelease(item);
    CFRelease(kc);
    return st == errSecSuccess;
}

char *hfp_secret_load(const char *user, int *missing)
{
    SecKeychainRef kc = open_kc();
    SecKeychainItemRef item = NULL;
    UInt32 len = 0;
    void *data = NULL;
    if (missing) *missing = 0;
    if (!kc)
        return NULL;
    OSStatus st = find_item(kc, user, &item, &len, &data);
    CFRelease(kc);
    if (item) CFRelease(item);
    if (st != errSecSuccess) {
        if (missing && st == errSecItemNotFound) *missing = 1;
        return NULL;
    }
    char *copy = malloc((size_t)len + 1);
    if (copy) {
        memcpy(copy, data, len);
        copy[len] = 0;
    }
    memset(data, 0, len);
    SecKeychainItemFreeContent(NULL, data);
    return copy;
}

void hfp_secret_free(char *password)
{
    if (!password)
        return;
    size_t n = strlen(password);
    memset_s(password, n, 0, n);
    free(password);
}

int hfp_secret_clear(const char *user)
{
    SecKeychainRef kc = open_kc();
    SecKeychainItemRef item = NULL;
    if (!kc)
        return -1;
    OSStatus st = find_item(kc, user, &item, NULL, NULL);
    CFRelease(kc);
    if (st == errSecItemNotFound)
        return 0;
    if (st != errSecSuccess)
        return -1;
    st = SecKeychainItemDelete(item);
    CFRelease(item);
    return st == errSecSuccess ? 0 : -1;
}

int hfp_secret_store(const char *user, const char *password)
{
    const char *label = "HackintoshFP - login password for fingerprint unlock";
    if (hfp_secret_clear(user) != 0)
        return -1;
    SecKeychainRef kc = open_kc();
    if (!kc)
        return -1;
    SecAccessRef access = make_access();
    if (!access) { CFRelease(kc); return -1; }
    SecKeychainAttribute attrs[3];
    attrs[0].tag = kSecServiceItemAttr;
    attrs[0].length = (UInt32)strlen(HFP_SECRET_SERVICE);
    attrs[0].data = (void *)HFP_SECRET_SERVICE;
    attrs[1].tag = kSecAccountItemAttr;
    attrs[1].length = (UInt32)strlen(user);
    attrs[1].data = (void *)user;
    attrs[2].tag = kSecLabelItemAttr;
    attrs[2].length = (UInt32)strlen(label);
    attrs[2].data = (void *)label;
    SecKeychainAttributeList list = { 3, attrs };
    SecKeychainItemRef item = NULL;
    OSStatus st = SecKeychainItemCreateFromContent(kSecGenericPasswordItemClass, &list,
                      (UInt32)strlen(password), password, kc, access, &item);
    CFRelease(access);
    CFRelease(kc);
    if (item) CFRelease(item);
    return st == errSecSuccess ? 0 : -1;
}
