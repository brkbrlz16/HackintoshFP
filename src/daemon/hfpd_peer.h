/* hfpd_peer.h - is the process on the other end of an XPC connection our agent?
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Ported from RidgeKey's peer.c (MIT, (c) 2026 Konstantinos (labrouss)).
 */
#ifndef HFPD_PEER_H
#define HFPD_PEER_H

#include <sys/types.h>
#include <stddef.h>
#include <xpc/xpc.h>

/* 1 when the peer is the installed agent:
 *   - its executable is HFP_AGENT_PATH (from the connection's audit token, so a
 *     reused pid can't be confused with it),
 *   - its code signature is valid right now (no in-memory modification),
 *   - it is signed with the hardened runtime (no DYLD injection, no debugger
 *     attach without root), and
 *   - HFP_AGENT_PATH and every folder above it are owned by root and not
 *     group/world writable.
 * Otherwise 0, with the reason in why. */
int hfp_peer_is_agent(xpc_connection_t conn, uid_t *euid, pid_t *pid, char *why, size_t whycap);

#endif
