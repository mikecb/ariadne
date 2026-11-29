// M0 spike: measures the per-call cost of near-empty functions so the cost of
// a uprobe / uretprobe can be derived by subtraction. The targets differ only
// in their first instruction, because the kernel emulates some instructions
// (push %rbp, nop) and must single-step others out of line.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define TARGET(name, first)                                   \
	__attribute__((naked, noinline)) int name(int x)      \
	{                                                     \
		__asm__(first "\n lea 1(%rdi), %eax\n ret");  \
	}

TARGET(bench_push, "push %rbp\n pop %rbp")
TARGET(bench_nop, "nop")
TARGET(bench_endbr, "endbr64")
TARGET(bench_sub, "sub $8, %rsp\n add $8, %rsp")
TARGET(bench_mov, "mov %rdi, %rsi")

int main(int argc, char **argv)
{
	const char *which = argc > 1 ? argv[1] : "push";
	long n = argc > 2 ? atol(argv[2]) : 50000;
	int (*fn)(int) = !strcmp(which, "push") ? bench_push :
			 !strcmp(which, "nop") ? bench_nop :
			 !strcmp(which, "endbr") ? bench_endbr :
			 !strcmp(which, "sub") ? bench_sub : bench_mov;
	struct timespec a, b;
	volatile int acc = 0;
	clock_gettime(CLOCK_MONOTONIC, &a);
	for (long i = 0; i < n; i++)
		acc = fn(acc);
	clock_gettime(CLOCK_MONOTONIC, &b);
	double ns = (b.tv_sec - a.tv_sec) * 1e9 + (b.tv_nsec - a.tv_nsec);
	printf("%-6s %9.1f ns/call\n", which, ns / n);
	return 0;
}
