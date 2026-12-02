/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */

/*
 * The syscall denylist: EPERM for the listed calls and the TIOCSTI/TIOCLINUX ioctls, everything
 * else allowed so nested containers keep working. A refused ABI kills the process.
 */

#include "chnonroot.h"

#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#if defined(__x86_64__)
#define CHNO_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define CHNO_ARCH AUDIT_ARCH_AARCH64
#elif defined(__i386__)
#define CHNO_ARCH AUDIT_ARCH_I386
#elif defined(__arm__) && defined(__ARMEB__)
#define CHNO_ARCH AUDIT_ARCH_ARMEB
#elif defined(__arm__)
#define CHNO_ARCH AUDIT_ARCH_ARM
#elif defined(__riscv) && __riscv_xlen == 64
#define CHNO_ARCH AUDIT_ARCH_RISCV64
#elif defined(__powerpc64__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define CHNO_ARCH AUDIT_ARCH_PPC64LE
#elif defined(__powerpc64__)
#define CHNO_ARCH AUDIT_ARCH_PPC64
#elif defined(__s390x__)
#define CHNO_ARCH AUDIT_ARCH_S390X
#elif defined(__loongarch64)
#define CHNO_ARCH AUDIT_ARCH_LOONGARCH64
#elif defined(__mips__) && _MIPS_SIM == _ABI64 && defined(__MIPSEL__)
#define CHNO_ARCH AUDIT_ARCH_MIPSEL64
#elif defined(__mips__) && _MIPS_SIM == _ABI64
#define CHNO_ARCH AUDIT_ARCH_MIPS64
#elif defined(__mips__) && _MIPS_SIM == _ABIN32 && defined(__MIPSEL__)
#define CHNO_ARCH AUDIT_ARCH_MIPSEL64N32
#elif defined(__mips__) && _MIPS_SIM == _ABIN32
#define CHNO_ARCH AUDIT_ARCH_MIPS64N32
#elif defined(__mips__) && defined(__MIPSEL__)
#define CHNO_ARCH AUDIT_ARCH_MIPSEL
#elif defined(__mips__)
#define CHNO_ARCH AUDIT_ARCH_MIPS
#endif

#ifndef TIOCSTI
#define TIOCSTI 0x5412
#endif
#ifndef TIOCLINUX
#define TIOCLINUX 0x541C
#endif

#ifdef CHNO_ARCH

#define RET_ERR (SECCOMP_RET_ERRNO | EPERM)
#define RET_KILL SECCOMP_RET_KILL_PROCESS
#define X32_BIT 0x40000000u

static const unsigned denied[] = {
#define D(n) n,
#ifdef __NR_bpf
	D(__NR_bpf)
#endif
#ifdef __NR_perf_event_open
	D(__NR_perf_event_open)
#endif
#ifdef __NR_userfaultfd
	D(__NR_userfaultfd)
#endif
#ifdef __NR_kexec_load
	D(__NR_kexec_load)
#endif
#ifdef __NR_kexec_file_load
	D(__NR_kexec_file_load)
#endif
#ifdef __NR_init_module
	D(__NR_init_module)
#endif
#ifdef __NR_finit_module
	D(__NR_finit_module)
#endif
#ifdef __NR_delete_module
	D(__NR_delete_module)
#endif
#ifdef __NR_keyctl
	D(__NR_keyctl)
#endif
#ifdef __NR_add_key
	D(__NR_add_key)
#endif
#ifdef __NR_request_key
	D(__NR_request_key)
#endif
#ifdef __NR_open_by_handle_at
	D(__NR_open_by_handle_at)
#endif
#ifdef __NR_name_to_handle_at
	D(__NR_name_to_handle_at)
#endif
#ifdef __NR_io_uring_setup
	D(__NR_io_uring_setup)
#endif
#ifdef __NR_io_uring_enter
	D(__NR_io_uring_enter)
#endif
#ifdef __NR_io_uring_register
	D(__NR_io_uring_register)
#endif
#ifdef __NR_kcmp
	D(__NR_kcmp)
#endif
#ifdef __NR_pidfd_getfd
	D(__NR_pidfd_getfd)
#endif
#ifdef __NR_process_vm_readv
	D(__NR_process_vm_readv)
#endif
#ifdef __NR_process_vm_writev
	D(__NR_process_vm_writev)
#endif
#ifdef __NR_syslog
	D(__NR_syslog)
#endif
#ifdef __NR_uselib
	D(__NR_uselib)
#endif
#ifdef __NR_acct
	D(__NR_acct)
#endif
#ifdef __NR_swapon
	D(__NR_swapon)
#endif
#ifdef __NR_swapoff
	D(__NR_swapoff)
#endif
#ifdef __NR_reboot
	D(__NR_reboot)
#endif
#undef D
};

#define NDENIED (sizeof denied / sizeof denied[0])

#ifdef __x86_64__
/* The i386 numbers of the same calls, the 64-bit headers do not carry them. */
static const unsigned denied32[] = {
	357, 336, 374, 283, 128, 350, 129, 288, 286, 287, 342, 341, 425, 426, 427, 349,
	438, 347, 348, 103, 86, 51, 87, 115, 88,
};
#define NDENIED32 (sizeof denied32 / sizeof denied32[0])
#define MAXINSN (2 * (NDENIED + 16) + 8)
#else
#define MAXINSN (NDENIED + 24)
#endif

static struct sock_filter insn(unsigned short code, unsigned jt, unsigned jf, unsigned k)
{
	struct sock_filter i = { code, (unsigned char)jt, (unsigned char)jf, k };

	return i;
}

#define LD(off)		insn(BPF_LD | BPF_W | BPF_ABS, 0, 0, (off))
#define JEQ(k, t, f)	insn(BPF_JMP | BPF_JEQ | BPF_K, (t), (f), (k))
#define RET(k)		insn(BPF_RET | BPF_K, 0, 0, (k))

/* One ABI's block: the denylist (when FILTER) with its ioctl check, ending in allow and deny.
 * X32 also kills on the x32 number range, which would dodge the numbers. */
static unsigned block(struct sock_filter *f, unsigned n, const unsigned *list, unsigned count,
		      unsigned ioctl_nr, int filter, int x32)
{
	unsigned i, first, allow, deny, kill = 0, ioctl_at;

	f[n++] = LD(offsetof(struct seccomp_data, nr));
	first = n;
	if (x32)
		f[n++] = insn(BPF_JMP | BPF_JGE | BPF_K, 0, 0, X32_BIT);
	if (filter)
		for (i = 0; i < count; i++)
			f[n++] = JEQ(list[i], 0, 0);
	ioctl_at = n;
	if (filter) {
		f[n++] = JEQ(ioctl_nr, 0, 0);
		f[n++] = LD(offsetof(struct seccomp_data, args[1]));
		f[n++] = JEQ(TIOCSTI, 0, 0);
		f[n++] = JEQ(TIOCLINUX, 0, 0);
	}
	allow = n;
	f[n++] = RET(SECCOMP_RET_ALLOW);
	deny = n;
	f[n++] = RET(RET_ERR);
	if (x32) {
		kill = n;
		f[n++] = RET(RET_KILL);
	}
	for (i = first; i < ioctl_at; i++)
		f[i].jt = (unsigned char)((x32 && i == first ? kill : deny) - i - 1);
	if (filter) {
		f[ioctl_at].jf = (unsigned char)(allow - ioctl_at - 1);
		f[ioctl_at + 2].jt = (unsigned char)(deny - (ioctl_at + 2) - 1);
		f[ioctl_at + 3].jt = (unsigned char)(deny - (ioctl_at + 3) - 1);
	}
	return n;
}

int chno_seccomp_apply(int filter, int allow32)
{
	struct sock_filter f[MAXINSN];
	struct sock_fprog prog;
	unsigned n = 0, s64, s32 = 0, j64, j32 = 0;
	int with32 = 0;

#ifdef __x86_64__
	with32 = allow32;
#else
	(void)allow32;
#endif
	/* Any other ABI would dodge the numbers, so it is killed. */
	f[n++] = LD(offsetof(struct seccomp_data, arch));
	j64 = n;
	f[n++] = JEQ(CHNO_ARCH, 0, 0);
	if (with32) {
		j32 = n;
		f[n++] = JEQ(AUDIT_ARCH_I386, 0, 0);
	}
	f[n++] = RET(RET_KILL);
	s64 = n;
#ifdef __x86_64__
	n = block(f, n, denied, NDENIED, __NR_ioctl, filter, 1);
	if (with32) {
		s32 = n;
		if (filter)
			n = block(f, n, denied32, NDENIED32, 54, 1, 0);
		else
			f[n++] = RET(SECCOMP_RET_ALLOW);
	}
#else
	n = block(f, n, denied, NDENIED, __NR_ioctl, filter, 0);
#endif
	f[j64].jt = (unsigned char)(s64 - j64 - 1);
	if (with32)
		f[j32].jt = (unsigned char)(s32 - j32 - 1);

	prog.len = (unsigned short)n;
	prog.filter = f;
	return (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog);
}

#else /* no filter for this architecture */

int chno_seccomp_apply(int filter, int allow32)
{
	(void)filter;
	(void)allow32;
	fputs("chnonroot: note: no seccomp filter for this architecture\n", stderr);
	return 0;
}

#endif
