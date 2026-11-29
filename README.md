# Ariadne

Ariadne observes the cryptography actually used on a Linux host, using eBPF,
for compliance evidence, post-quantum migration planning and verification, and
performance visibility. See [design.md](design.md).

**Status: milestone 1 of 5.** Ariadne currently inventories TLS and SSH
handshakes seen on the wire. Kernel crypto, opt-in OpenSSL probes, policies
and CBOM export are not built yet.

## What it does today

For every TLS or SSH connection made or accepted by a local process:

- which process (executable, systemd unit, container) and in which role;
- TLS version, cipher suite, key-exchange group, and whether that group is a
  post-quantum hybrid;
- what the client offered, so you can see which peers could not do PQ;
- for TLS 1.2 and earlier, the server certificate's key type, size and
  signature algorithm;
- for SSH, the negotiated key exchange, host key, cipher and MAC.

It never reads keys or application data. The kernel programs copy handshake
records only, and pass every packet through untouched.

## Build and run

```
go build -o bin/ariadne ./cmd/ariadne

sudo bin/ariadne run --duration 10m               # table on exit
sudo bin/ariadne run --jsonl capture.jsonl        # until Ctrl-C
sudo bin/ariadne run -- curl https://example.org  # while a command runs
bin/ariadne report capture.jsonl                  # summarise a capture
```

Remote addresses are hashed by default (`--peers full|hashed|none`).

Requirements: Linux with BTF and cgroup v2, root or `CAP_BPF` + `CAP_PERFMON`
+ `CAP_NET_ADMIN`. Developed and tested only on x86_64, kernel 6.18.

## Limits you should know

- TLS 1.3 encrypts the certificate, so the authentication algorithm is not
  visible on the wire.
- QUIC, STARTTLS-style upgrades and connections opened before the capture
  started are not seen.
- A handshake is attributed to the process that sent its first bytes.
- An algorithm that does not appear was not observed in the window; that is
  not proof it is unused.

## Development

```
go test ./...            # the capture test needs root, and skips otherwise
go generate ./...        # only after changing bpf/*.c; needs clang
```

Generated BPF objects are committed, so building does not need clang.
`spike/` holds the milestone 0 experiments and their results.
