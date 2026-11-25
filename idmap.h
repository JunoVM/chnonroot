/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
#ifndef CHNO_IDMAP_H
#define CHNO_IDMAP_H

#include <stddef.h>

/* 1 when newuidmap/newgidmap and a subuid/subgid range for the caller exist; why says what was
 * found or what is missing. */
int chno_idmap_full_available(char *why, size_t len);
/* Writes the uid/gid maps of pid's user namespace for an unprivileged caller: full maps 0 to the
 * caller and 1.. to the subuid/subgid range through newuidmap/newgidmap, otherwise only the
 * caller as 0. err (err_len bytes) receives the reason on failure. Returns 0 or -errno. */
int chno_idmap_write(int pid, int full, char *err, size_t err_len);
/* Removes a tree that may hold files owned by the caller's subuids. Returns 0 or -errno. */
int chno_rmtree(const char *path);

#endif
