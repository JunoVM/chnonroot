/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */

/*
 * The worker half of chnonroot: everything the forked child does once the parent has written
 * its id maps - the remaining namespaces, the mounts (overlay, /proc /sys /dev, --bind), the
 * switch of root with pivot_root, the seccomp filter, --userspec and --groups, then the exec
 * of COMMAND. Nothing here writes into NEWROOT: /proc, /sys and /dev are mounted over,
 * resolv.conf and friends are left alone, and all mount work happens in this child's own
 * mount namespace.
 *
 * Every failure prints "chnonroot: ..." and _exits 125; the exit status of a successful exec
 * is COMMAND's own, reported by chnonroot.c from the child's exit code.
 */

#include "chnonroot.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/mount.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef CLOSE_RANGE_CLOEXEC
#define CLOSE_RANGE_CLOEXEC (1U << 2)
#endif
#ifndef SYS_close_range
#define SYS_close_range 436
#endif
#ifndef SYS_pivot_root
#error no pivot_root syscall number
#endif

static int is_dir(const char *p)
{
	struct stat st;

	return stat(p, &st) == 0 && S_ISDIR(st.st_mode);
}

/* "lowerdir=ROOT,upperdir=UPPER,workdir=WORK" */
static char *overlay_opts(const char *root, const char *upper, const char *work)
{
	static const char a[] = "lowerdir=", b[] = ",upperdir=", c[] = ",workdir=";
	char *d = malloc(sizeof a + sizeof b + sizeof c +
			 strlen(root) + strlen(upper) + strlen(work)), *p;

	if (!d)
		chno_fail("out of memory");
	p = stpcpy(d, a);
	p = stpcpy(p, root);
	p = stpcpy(p, b);
	p = stpcpy(p, upper);
	p = stpcpy(p, c);
	stpcpy(p, work);
	return d;
}

/*
 * The read-only half of --bind-ro: flip the readonly bit of exactly this one mount.
 * mount_setattr() is the way current kernels expect it - it changes one attribute and leaves
 * every other flag alone, which an unprivileged caller is allowed to do. The classic
 * MS_REMOUNT|MS_BIND call, which replaces the whole flag set, stays as the fallback for
 * kernels older than 5.12 that do not have mount_setattr yet.
 */
static int remount_ro(const char *path)
{
	struct mount_attr attr = { .attr_set = MOUNT_ATTR_RDONLY };
	int fd = open(path, O_PATH | O_CLOEXEC);

	if (fd >= 0) {
		if (syscall(SYS_mount_setattr, fd, "", AT_EMPTY_PATH, &attr, sizeof attr) == 0) {
			close(fd);
			return 0;
		}
		close(fd);
	}
	return mount(NULL, path, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY, NULL);
}

/* bind a --bind SRC on DST below the new root; ro makes that bind read-only */
static void bind_user(const struct chno_bind *b, const char *root)
{
	struct stat s, t;
	char *target = chno_join(root, b->dst);

	if (stat(b->src, &s) < 0)
		chno_fail("cannot bind '%s': %s", b->src, strerror(errno));
	if (stat(target, &t) < 0)
		chno_fail("no '%s' in %s to bind '%s' on", b->dst, root, b->src);
	if (S_ISDIR(s.st_mode) != S_ISDIR(t.st_mode))
		chno_fail("cannot bind '%s' on '%s': they are of different types", b->src, target);
	if (mount(b->src, target, NULL, MS_BIND, NULL) < 0)
		chno_fail("cannot bind '%s' on '%s': %s", b->src, target, strerror(errno));
	if (b->ro && remount_ro(target) < 0)
		chno_fail("cannot make '%s' read-only: %s", target, strerror(errno));
}

/* a tmpfs on TARGET, or fail naming WHAT */
static void mount_tmpfs(const char *target, const char *opts, unsigned long fl, const char *what)
{
	if (mount("tmpfs", target, "tmpfs", fl, opts) < 0)
		chno_fail("cannot mount %s: %s", what, strerror(errno));
}

static void make_file(const char *path)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_CLOEXEC, 0644);

	if (fd < 0)
		chno_fail("cannot create '%s': %s", path, strerror(errno));
	close(fd);
}

static void make_link(const char *target, const char *path)
{
	if (symlink(target, path) < 0)
		chno_fail("cannot create '%s': %s", path, strerror(errno));
}

/* The private /dev: a small tmpfs with the six usual nodes bound from the host (mknod is not
 * allowed here, binding is), its own devpts and a shm. The old host bind is the fallback for
 * devpts on kernels that refuse a new instance in a user namespace. */
static void private_dev(const char *dev)
{
	static const char *const nodes[] = { "null", "zero", "full", "random", "urandom", "tty" };
	char *p, *src;

	mount_tmpfs(dev, "mode=755,size=64k", MS_NOSUID | MS_NOEXEC, "a private /dev");
	for (size_t i = 0; i < sizeof nodes / sizeof nodes[0]; i++) {
		char name[32];

		snprintf(name, sizeof name, "/%s", nodes[i]);
		p = chno_join(dev, name);
		src = chno_join("/dev", name);
		make_file(p);
		if (mount(src, p, NULL, MS_BIND, NULL) < 0)
			chno_fail("cannot bind the host's %s: %s", src, strerror(errno));
	}
	p = chno_join(dev, "/pts");
	if (mkdir(p, 0755) < 0)
		chno_fail("cannot create '%s': %s", p, strerror(errno));
	if (mount("devpts", p, "devpts", MS_NOSUID | MS_NOEXEC,
		  "newinstance,ptmxmode=0666,mode=620") == 0) {
		make_link("pts/ptmx", chno_join(dev, "/ptmx"));
	} else {
		char *ptmx = chno_join(dev, "/ptmx");

		if (mount("/dev/pts", p, NULL, MS_BIND, NULL) < 0)
			chno_fail("cannot mount devpts in the private /dev: %s", strerror(errno));
		make_file(ptmx);
		if (mount("/dev/ptmx", ptmx, NULL, MS_BIND, NULL) < 0)
			chno_fail("cannot bind the host's /dev/ptmx: %s", strerror(errno));
	}
	p = chno_join(dev, "/shm");
	if (mkdir(p, 0755) < 0)
		chno_fail("cannot create '%s': %s", p, strerror(errno));
	mount_tmpfs(p, "mode=1777", MS_NOSUID | MS_NODEV, "/dev/shm");
	make_link("/proc/self/fd", chno_join(dev, "/fd"));
	make_link("/proc/self/fd/0", chno_join(dev, "/stdin"));
	make_link("/proc/self/fd/1", chno_join(dev, "/stdout"));
	make_link("/proc/self/fd/2", chno_join(dev, "/stderr"));
}

/* /proc, /sys and /dev as the options chose: nothing, the host's (bind) or, for /proc and
 * /dev, a fresh one. A mount point NEWROOT does not have is simply skipped - NEWROOT is
 * never written to. */
static void standard_mounts(const struct chno_opts *o)
{
	static const char *const dsts[] = { "/proc", "/sys", "/dev" };
	const int modes[] = { o->procmode, o->sysmode, o->devmode };

	for (size_t i = 0; i < sizeof dsts / sizeof dsts[0]; i++) {
		char *target = chno_join(o->newroot, dsts[i]);

		if (modes[i] == CHNO_M_NONE || !is_dir(target))
			continue;
		if (modes[i] == CHNO_M_FRESH && i == 0) {
			if (mount("proc", target, "proc", 0, NULL) < 0)
				chno_fail("cannot mount a fresh /proc: %s (--compat binds the "
					  "host's)", strerror(errno));
		} else if (modes[i] == CHNO_M_FRESH) {
			private_dev(target);
		} else if (mount(dsts[i], target, NULL, MS_BIND | MS_REC, NULL) < 0) {
			chno_fail("cannot bind the host's %s in the new root: %s",
				  dsts[i], strerror(errno));
		}
	}
}

/* Make NEWROOT the root: it becomes a mount of its own, then pivot_root(".", ".") stacks the
 * old root under it and a lazy unmount drops that. Unlike chroot(2) this leaves no way back
 * out through "..", and the kernel stops treating the process as chrooted. */
static void switch_root(const char *newroot)
{
	if (chdir(newroot) < 0)
		chno_fail("cannot enter '%s': %s", newroot, strerror(errno));
	if (syscall(SYS_pivot_root, ".", ".") < 0)
		chno_fail("cannot pivot into '%s': %s", newroot, strerror(errno));
	if (umount2(".", MNT_DETACH) < 0)
		chno_fail("cannot drop the old root: %s", strerror(errno));
	if (chdir("/") < 0)
		chno_fail("cannot enter the new root: %s", strerror(errno));
}

/* every fd above 2 closes at exec: marked now, so that our own diagnostics keep working */
static void close_inherited(void)
{
	if (syscall(SYS_close_range, 3U, ~0U, CLOSE_RANGE_CLOEXEC) == 0)
		return;
	{
		DIR *d = opendir("/proc/self/fd");

		if (d) {
			struct dirent *e;
			int self = dirfd(d);

			while ((e = readdir(d))) {
				int fd = atoi(e->d_name);

				if (fd > 2 && fd != self)
					fcntl(fd, F_SETFD, FD_CLOEXEC);
			}
			closedir(d);
			return;
		}
	}
	for (int fd = 3; fd < 65536; fd++)
		fcntl(fd, F_SETFD, FD_CLOEXEC);
}

/* --userspec and --groups: the supplementary groups must go first, while still uid 0 */
static void apply_identity(const struct chno_opts *o)
{
	if (o->ngroups > 0) {
		gid_t *g = malloc((size_t)o->ngroups * sizeof *g);

		if (!g)
			chno_fail("out of memory");
		for (int i = 0; i < o->ngroups; i++)
			g[i] = (gid_t)o->groups[i];
		if (setgroups((size_t)o->ngroups, g) < 0)
			chno_fail("cannot set supplementary groups: %s%s", strerror(errno),
				  o->full_idmap ? "" : " (a single-id map has setgroups disabled)");
	}
	if (o->gid >= 0 && setgid((gid_t)o->gid) < 0)
		chno_fail("cannot set gid %d: %s", o->gid, strerror(errno));
	if (o->uid >= 0 && setuid((uid_t)o->uid) < 0)
		chno_fail("cannot set uid %d: %s", o->uid, strerror(errno));
}

void chno_child(struct chno_opts *o, int sync)
{
	char tok = 0;
	int i;

	signal(SIGPIPE, SIG_DFL);	/* only the parent ignored it, for its map handshake */

	if (unshare(CLONE_NEWUSER) < 0)
		chno_fail("cannot create a user namespace: %s", strerror(errno));
	if (write(sync, &tok, 1) != 1)	/* the parent is gone; it prints its own error */
		_exit(CHNO_SELF);
	if (read(sync, &tok, 1) != 1)	/* ... same when it could not write the id maps */
		_exit(CHNO_SELF);

	if (unshare(CLONE_NEWNS) < 0)
		chno_fail("cannot create a mount namespace: %s", strerror(errno));
	if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) < 0)
		chno_fail("cannot stop the mounts from propagating: %s", strerror(errno));

	if (o->ns & CHNO_NS_NET && unshare(CLONE_NEWNET) < 0)
		chno_fail("cannot create a net namespace: %s", strerror(errno));
	if (o->ns & CHNO_NS_IPC && unshare(CLONE_NEWIPC) < 0)
		chno_fail("cannot create an ipc namespace: %s", strerror(errno));
	if (o->ns & CHNO_NS_UTS && unshare(CLONE_NEWUTS) < 0)
		chno_fail("cannot create a uts namespace: %s", strerror(errno));
	if (o->ns & CHNO_NS_PID) {	/* what unshare --pid --fork gives */
		pid_t w;

		if (unshare(CLONE_NEWPID) < 0)
			chno_fail("cannot create a pid namespace: %s", strerror(errno));
		w = fork();
		if (w < 0)
			chno_fail("fork: %s", strerror(errno));
		if (w > 0) {	/* unshare(2) leaves the caller outside: wait for pid 1 */
			int st = CHNO_SELF << 8;

			chno_block_tty();
			while (waitpid(w, &st, 0) < 0 && errno == EINTR)
				;
			_exit(WIFSIGNALED(st) ? 128 + WTERMSIG(st) : WEXITSTATUS(st));
		}
		/* here the first child, pid 1 of the new pid namespace: it does the rest,
		 * so COMMAND is init of that namespace - exactly what unshare --pid --fork
		 * runs, and when it exits the namespace goes with it. */
	}

	if (o->upper) {		/* --overlay: NEWROOT stays untouched, writes land in upper */
		char *data = overlay_opts(o->newroot, o->upper, o->work);

		if (mount("overlay", o->newroot, "overlay", 0, data) < 0)
			chno_fail("cannot overlay '%s': %s", o->newroot, strerror(errno));
	} else if (strcmp(o->newroot, "/") &&	/* pivot_root wants a mount point */
		   mount(o->newroot, o->newroot, NULL, MS_BIND | MS_REC, NULL) < 0) {
		chno_fail("cannot bind '%s' on itself: %s", o->newroot, strerror(errno));
	}
	standard_mounts(o);
	for (i = 0; i < o->nbinds; i++)
		bind_user(&o->binds[i], o->newroot);

	if (strcmp(o->newroot, "/"))
		switch_root(o->newroot);
	else if (!o->skip_chdir && chdir("/") < 0)
		chno_fail("cannot enter the new root: %s", strerror(errno));

	/* before apply_identity: installing a filter needs the capability uid 0 still has */
	if ((o->seccomp || o->no32) && chno_seccomp_apply(o->seccomp, !o->no32) < 0)
		chno_fail("cannot install the seccomp filter: %s (--no-seccomp runs without it)",
			  strerror(errno));
	apply_identity(o);
	close_inherited();
	if (!isatty(0))
		setsid();

	execvp(o->argv[0], o->argv);
	{
		int err = errno;

		fprintf(stderr, "chnonroot: %s: %s\n", o->argv[0], strerror(err));
		_exit(err == ENOENT || err == ENOTDIR ? CHNO_NOTFOUND : CHNO_NORUN);
	}
}
