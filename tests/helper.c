/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */

/*
 * A static helper the tests run inside the sandbox: each sub-command probes one thing and
 * exits 0 when the sandbox held, 1 when it did not (a line on stdout says what it saw).
 *   dotdot MARKER   chroot out of a subdirectory with "..", then look for the host's MARKER
 *   fchdir FD       fchdir() into an fd inherited from the host: must fail with EBADF
 *   tiocsti         ioctl(0, TIOCSTI) on the controlling terminal: must fail with EPERM
 *   bpf             bpf(2): EPERM
 *   handle          name_to_handle_at(2) with a null buffer: EPERM from the filter, EFAULT
 *                   from a kernel with no filter in the way
 */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static int report(const char *what, int err, int want)
{
	printf("%s: %s\n", what, err ? strerror(err) : "succeeded");
	return err == want ? 0 : 1;
}

int main(int argc, char **argv)
{
	struct stat st;

	if (argc < 2)
		return 2;
	if (!strcmp(argv[1], "dotdot") && argc > 2) {
		if (chdir("/tmp") < 0 || (mkdir("x", 0755) < 0 && errno != EEXIST) ||
		    chroot("x") < 0) {
			printf("setup: %s\n", strerror(errno));
			return 2;
		}
		for (int i = 0; i < 64; i++)
			if (chdir("..") < 0)
				break;
		if (chroot(".") < 0) {
			printf("chroot: %s\n", strerror(errno));
			return 2;
		}
		if (stat(argv[2], &st) == 0) {
			printf("escaped: %s is visible\n", argv[2]);
			return 1;
		}
		printf("confined\n");
		return 0;
	}
	if (!strcmp(argv[1], "fchdir") && argc > 2) {
		int fd = atoi(argv[2]);

		return report("fchdir", fchdir(fd) < 0 ? errno : 0, EBADF);
	}
	if (!strcmp(argv[1], "tiocsti"))
		return report("tiocsti", ioctl(0, TIOCSTI, "x") < 0 ? errno : 0, EPERM);
	if (!strcmp(argv[1], "bpf"))
		return report("bpf", syscall(SYS_bpf, 0, 0, 0) < 0 ? errno : 0, EPERM);
	if (!strcmp(argv[1], "handle"))
		return report("handle", syscall(SYS_name_to_handle_at, AT_FDCWD, "/", 0, 0, 0) < 0
			      ? errno : 0, EPERM);
	return 2;
}
