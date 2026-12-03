package ossl

// The probes read function arguments from CPU registers, so the object is
// built once per architecture.
//go:generate go tool bpf2go -cc clang -target amd64,arm64 -type group_key -cflags "-O2 -g -Wall -I../../bpf/headers -I/usr/include/x86_64-linux-gnu" ossl ../../bpf/ossl.bpf.c
