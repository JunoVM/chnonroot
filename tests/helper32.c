/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */

/*
 * A static 32-bit x86 helper, built only where cc -m32 works. Calls go through int 0x80, the
 * i386 ABI itself.
 *   (no argument)  exit 0, like true
 *   bpf            bpf(2): exit 0 when it fails with EPERM
 *   getpid         getpid(2): exit 0 when it returns a pid
 */

#include <string.h>

static long sys3(long nr, long a, long b, long c)
{
	long r;

	__asm__ volatile("int $0x80" : "=a"(r) : "0"(nr), "b"(a), "c"(b), "d"(c) : "memory");
	return r;
}

int main(int argc, char **argv)
{
	if (argc > 1 && !strcmp(argv[1], "bpf"))
		return sys3(357, 0, 0, 0) == -1 /* EPERM */ ? 0 : 1;
	if (argc > 1 && !strcmp(argv[1], "getpid"))
		return sys3(20, 0, 0, 0) > 0 ? 0 : 1;
	return 0;
}
