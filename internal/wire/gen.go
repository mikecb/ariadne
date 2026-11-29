package wire

//go:generate go tool bpf2go -cc clang -cflags "-O2 -g -Wall -I../../bpf/headers -I/usr/include/x86_64-linux-gnu" -type event -type event_hdr wire ../../bpf/wire.bpf.c
