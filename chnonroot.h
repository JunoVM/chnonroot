/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */

/*
 * The two halves of chnonroot: chnonroot.c parses the command line and supervises the child,
 * setup.c runs the sandbox (namespaces, mounts, pivot_root, exec) and seccomp.c holds the
 * filter. Everything the halves share lives here.
 *
 * Exit codes (the contract with the caller, see chnonroot.1):
 *   125  chnonroot itself failed (usage, validation, id maps, mounts, chroot)
 *   126  COMMAND was found but is not runnable
 *   127  COMMAND was not found
 *   else COMMAND's own status; a COMMAND killed by a signal reports 128 + signal
 *
 * Handshake with the child, on the socketpair `sync` (one byte each way, SOCK_CLOEXEC):
 *   child  unshares a user namespace, writes one byte (its namespace exists, the parent may map
 *          it now), then blocks reading one byte.
 *   parent reads that byte (EOF = the child failed first, its own message is already on stderr),
 *          writes the id maps with chno_idmap_write(), then writes one byte ("go"). A failed map
 *          write kills the child and exits 125 itself.
 *   child  proceeds on the byte; EOF instead = the parent is gone, exit 125.
 *
 * Diagnostics: both halves print "chnonroot: ..." on stderr - chno_die in the parent (exit(),
 * so the overlay cleanup runs), chno_fail in the child (_exit(), so it cannot run the parent's
 * cleanup while the mounts still live).
 */

#ifndef CHNONROOT_H
#define CHNONROOT_H

#include <stddef.h>

#define CHNO_SELF	125	/* chnonroot itself failed */
#define CHNO_NORUN	126	/* COMMAND found but not runnable */
#define CHNO_NOTFOUND	127	/* COMMAND not found */

#define CHNO_NS_PID 0x1u	/* also a fresh /proc, COMMAND as pid 1 */
#define CHNO_NS_NET 0x2u
#define CHNO_NS_IPC 0x4u
#define CHNO_NS_UTS 0x8u

#define CHNO_M_NONE	0	/* nothing mounted */
#define CHNO_M_FRESH	1	/* a fresh /proc, or the private minimal /dev */
#define CHNO_M_HOST	2	/* the host's, bind-mounted */

struct chno_bind {
	char *src;		/* host path of the source (absolute, resolved) */
	char *dst;		/* absolute target below NEWROOT */
	int   ro;		/* non-zero: mount it read-only */
};

struct chno_opts {
	const char *newroot;	/* NEWROOT, absolute and resolved */
	int   full_idmap;	/* 1: subuid range through newuidmap, 0: only the caller as 0 */
	unsigned ns;		/* CHNO_NS_*: the namespaces to unshare besides user and mount */
	int   skip_chdir;	/* do not chdir("/") after chroot (NEWROOT was "/") */
	char *const *argv;	/* COMMAND, NULL-terminated, never NULL */
	int   uid;		/* from --userspec; -1: stay 0 */
	int   gid;		/* from --userspec; -1: stay 0 */
	const int *groups;	/* from --groups; NULL: none */
	int   ngroups;
	struct chno_bind *binds;	/* --bind and --bind-ro, in order */
	int   nbinds;
	const char *upper;	/* --overlay: upper and work dir; both NULL: no overlay */
	const char *work;
	int   procmode;		/* CHNO_M_*: /proc below NEWROOT */
	int   devmode;		/* CHNO_M_*: /dev */
	int   sysmode;		/* CHNO_M_*: /sys */
	int   seccomp;		/* non-zero: install the denylist before exec */
	int   no32;		/* non-zero: deny the whole 32-bit ABI */
};

/* root + sub as one allocated path (NEWROOT "/" plus "/x" gives "/x"). Out of memory prints a
 * message and _exits 125 in whichever half called it. */
char *chno_join(const char *root, const char *sub);
/* "chnonroot: ..." on stderr, then 125: exit() in the parent, _exit() in the child. */
void chno_die(const char *fmt, ...) __attribute__((noreturn, format(printf, 1, 2)));
void chno_fail(const char *fmt, ...) __attribute__((noreturn, format(printf, 1, 2)));
/* Install the syscall denylist (and the TIOCSTI/TIOCLINUX block) when FILTER; ALLOW32 lets the
 * i386 ABI through (filtered the same way, or unfiltered without FILTER), else it is denied.
 * 0 on success, -1 with errno
 * set when the kernel refused; an architecture without a filter prints a note and returns 0. */
int chno_seccomp_apply(int filter, int allow32);
/* Block ^C in a process that only waits for another one: the command decides its own status. */
void chno_block_tty(void);

/*
 * Worker side: the forked child. Waits for the "go" byte, unshares the remaining namespaces,
 * builds the root (overlay, /proc /sys /dev, --bind), pivots into it, applies the seccomp
 * filter, --userspec and --groups, closes inherited fds, then execs argv. Never returns: exits with COMMAND's status, CHNO_NORUN,
 * CHNO_NOTFOUND, or CHNO_SELF when the setup itself fails.
 */
void chno_child(struct chno_opts *o, int sync) __attribute__((noreturn));

#endif /* CHNONROOT_H */
