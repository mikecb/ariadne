package ossl

//go:generate go tool bpf2go -cc clang -cflags "-O2 -g -Wall -I../../bpf/headers -I/usr/include/x86_64-linux-gnu -D__TARGET_ARCH_x86" ossl ../../bpf/ossl.bpf.c
