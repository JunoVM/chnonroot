/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */

/*
 * Handshake on the socketpair `sync`, one byte each way: the child unshares a user namespace and
 * writes a byte, the parent writes the id maps and answers with a byte. EOF on either side means
 * the peer failed first and already printed its own message.
 *
 * chno_die() exits so the parent's overlay cleanup runs. chno_fail() _exits so the child never
 * runs that cleanup while its mounts still live.
 */

#ifndef CHNONROOT_H
#define CHNONROOT_H

/* Exit codes; a COMMAND killed by a signal reports 128 + signal. */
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

/* root + sub as one allocated path (NEWROOT "/" plus "/x" gives "/x"). Out of memory _exits 125. */
char *chno_join(const char *root, const char *sub);
/* Print "chnonroot: ..." on stderr, then exit 125. */
void chno_die(const char *fmt, ...) __attribute__((noreturn, format(printf, 1, 2)));
void chno_fail(const char *fmt, ...) __attribute__((noreturn, format(printf, 1, 2)));
/* Install the syscall denylist and the TIOCSTI/TIOCLINUX block when FILTER; ALLOW32 lets the
 * i386 ABI through, else it is denied. Returns 0, or -1 with errno set when the kernel refused.
 * An architecture without a filter prints a note and returns 0. */
int chno_seccomp_apply(int filter, int allow32);
/* Block ^C in a process that only waits for another one: the command decides its own status. */
void chno_block_tty(void);

/* The forked child: sets up the sandbox and execs argv. Never returns. */
void chno_child(struct chno_opts *o, int sync) __attribute__((noreturn));

#endif /* CHNONROOT_H */
