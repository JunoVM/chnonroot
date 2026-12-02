/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */

/*
 * A static 32-bit x86 helper calling through int 0x80.
 *   (no argument)  exit 0
 *   bpf            exit 0 when bpf(2) fails with EPERM
 *   getpid         exit 0 when getpid(2) returns a pid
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
