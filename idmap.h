/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
#ifndef CHNO_IDMAP_H
#define CHNO_IDMAP_H

#include <stddef.h>

/* 1 when newuidmap/newgidmap and a subuid/subgid range exist; why says what was found or missing. */
int chno_idmap_full_available(char *why, size_t len);
/* Write pid's uid/gid maps: with full, 0 is the caller and 1.. the subid range, else only the
 * caller as 0. err receives the reason on failure. Returns 0 or -errno. */
int chno_idmap_write(int pid, int full, char *err, size_t err_len);
/* Remove a tree that may hold files owned by the caller's subuids. Returns 0 or -errno. */
int chno_rmtree(const char *path);

#endif
