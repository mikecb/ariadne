/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/*
 * Register layouts for uprobe programs, so they build for each target
 * architecture without that architecture's kernel headers installed.
 * bpf2go defines __TARGET_ARCH_<arch>; <bpf/bpf_tracing.h> then picks the
 * register names used below. These are the user-visible ptrace layouts,
 * which are stable ABI.
 */
#ifndef ARIADNE_PTREGS_H
#define ARIADNE_PTREGS_H

#include <linux/types.h>

#if defined(__TARGET_ARCH_x86)
struct pt_regs {
	unsigned long r15, r14, r13, r12, rbp, rbx, r11, r10, r9, r8;
	unsigned long rax, rcx, rdx, rsi, rdi, orig_rax;
	unsigned long rip, cs, eflags, rsp, ss;
};
#elif defined(__TARGET_ARCH_arm64)
struct user_pt_regs {
	__u64 regs[31];
	__u64 sp;
	__u64 pc;
	__u64 pstate;
};
struct pt_regs;
#else
#error "unsupported target architecture: add its register layout here"
#endif

#endif
