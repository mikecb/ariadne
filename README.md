# Ariadne

Ariadne observes the cryptography actually used on a Linux host, using eBPF,
for compliance evidence, post-quantum migration planning and verification, and
performance visibility. See [design.md](design.md).

**Status: all five milestones built; tested on four machines.** Ariadne inventories TLS, QUIC, SSH and IKE
handshakes seen on the wire, cryptography in use inside the kernel, which crypto libraries
running processes have loaded, and public-key operations inside OpenSSL. It checks a capture against policy profiles and
exports a CycloneDX CBOM. It was developed on one x86_64 VM (kernel 6.18,
Ubuntu 24.04), and CI runs the full suite, including the tests that load the
eBPF programs, on Ubuntu 22.04 (kernel 6.8) and 24.04 on x86_64 and on
Ubuntu 24.04 on ARM64. Nothing else has been tried: no RHEL-family or Debian
systems, no kernel older than 6.8, and no production workload.

## What it does today

For every TLS, QUIC, SSH or IKE handshake made or accepted by a local
process:

- which process (executable, systemd unit, container) and in which role;
- TLS version, cipher suite, key-exchange group, and whether that group is a
  post-quantum hybrid;
- what the client offered, so you can see which peers could not do PQ;
- for TLS 1.2 and earlier, the server certificate's key type, size and
  signature algorithm;
- for SSH, the negotiated key exchange, host key, cipher and MAC;
- for IKE (the key negotiation behind IPsec), the encryption, PRF and
  key-exchange methods, any additional post-quantum key exchange, and whether
  a post-quantum pre-shared key is in use.

TLS is found wherever it starts on a connection, not only at the beginning:
after SMTP STARTTLS, a PostgreSQL or MySQL upgrade request, or a proxy
`CONNECT`. QUIC handshakes are read from the Initial packets, which are
encrypted only with keys derived from public values.

Inside the kernel:

- crypto API algorithms that currently have users;
- WireGuard interfaces, and LUKS volumes with their cipher, key size and
  key-derivation function;
- IPsec security associations, only if you pass `--ipsec`;
- whether FIPS mode is on.

And as a statement of what it cannot see into: which workloads have OpenSSL,
GnuTLS, NSS, a JVM, Go's crypto, a statically linked TLS library and so on
loaded.

Inside OpenSSL 1.1 and 3, on by default where it is cheap (see below):

- key generation, key agreement, KEM, signing and verification, by algorithm,
  with counts and latency. This is how TLS 1.3 authentication algorithms and
  crypto outside TLS (token signing, for example) become visible.

It never exports keys or application data. The kernel programs copy handshake
records only, and pass every packet through untouched.

## Build and run

```
make build                                        # or: go build -o bin/ariadne ./cmd/ariadne
sudo bin/ariadne doctor                           # what this host supports, and what probes cost

sudo bin/ariadne run --duration 10m               # table on exit
sudo bin/ariadne run --jsonl capture.jsonl        # until Ctrl-C
sudo bin/ariadne run -- curl https://example.org  # while a command runs
bin/ariadne report capture.jsonl                  # summarise a capture
```

Remote addresses are hashed by default (`--peers full|hashed|none`).
`--metrics-addr 127.0.0.1:9477` serves Prometheus metrics.

### OpenSSL probes

Probing has a cost per probed call that depends heavily on the host: about
1 µs on the machines CI runs on, about 30 µs on the VM this was developed
on. So the default (`--openssl-probe auto`) measures it at startup:

- at or under 5 µs (`--probe-max-cost`), every workload using OpenSSL is
  probed;
- above that, probes stay off and the report says why.

```
sudo bin/ariadne doctor                                        # shows the measured cost and the decision
sudo bin/ariadne run --openssl-probe-exclude unit:db.service   # leave a workload out
sudo bin/ariadne run --openssl-probe none                      # off
sudo bin/ariadne run --openssl-probe unit:nginx.service        # these workloads, whatever the cost
```

Whatever the mode, probes are removed from any process where they cost more
than `--probe-budget` (default 0.5% of one CPU), and at most
`--probe-max-processes` (default 256) are probed at once.

Requirements: Linux with BTF and cgroup v2. Capture needs `CAP_BPF`,
`CAP_NET_ADMIN` and `CAP_PERFMON`; attributing connections to other users'
processes needs `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH`; OpenSSL probes
also need `CAP_SYS_ADMIN`. Root has all of them.

## Running as a service

```
make deb                                  # dist/ariadne_<version>_{amd64,arm64}.deb
sudo dpkg -i dist/ariadne_0.1.0_amd64.deb
sudo ariadne doctor
sudo systemctl enable --now ariadne       # not started automatically
sudo ariadne report --since 24h /var/lib/ariadne/captures
```

The service keeps one capture file per day in `/var/lib/ariadne/captures`
and deletes them after seven days (`--retention`). Options go in
`/etc/ariadne/ariadne.env`. `report` and `verify` take that directory
wherever they take a file. The service holds six capabilities; the sixth,
`CAP_SYS_ADMIN`, is only for the OpenSSL probes, and the env file explains
how to drop it. The package installs and removes cleanly, but the service
itself has not yet been run under systemd.

## Limits you should know

- The built-in profiles are the author's reading of the guidance they name.
  They have not been reviewed by a compliance owner and a PASS is not an
  attestation. A pass also covers only what was observed in the window.
- TLS 1.3 and QUIC encrypt the certificate, and IKE encrypts authentication,
  so authentication algorithms are not visible on the wire.
- Connections opened before the capture started are not seen. Nor is TLS
  that begins more than 16 packets into a connection.
- IKE parsing has only been tested against messages built from the RFCs, not
  against a real IKE daemon. IKEv1 is detected but its proposals are not
  decoded.
- A handshake is attributed to the process that sent its first bytes.
- OpenSSL probes rely on three private struct offsets, checked on 1.1.1w,
  3.0.2, 3.0.13 and 3.5.4 on x86_64 and on Ubuntu 24.04's build on ARM64.
  Other distributions' builds are unchecked. Latency figures include probe
  overhead, which varies a lot by host: about 1 µs per probed call on the
  CI machines, about 30 µs on the development VM, where it exceeds most
  classical operations. `ariadne doctor` measures it, and the report marks
  affected figures. Symmetric ciphers, digests and key sizes are not
  reported.
- On kernels before about 6.10 the process behind a connection is recorded
  when it connects or is accepted, so connections opened before the agent
  started have no process there.
- Kernel crypto is polled, so a transform that lives for less than the poll
  interval is missed. `--kernel-events` hooks allocations instead; it is
  experimental, and has only run in CI tests, not against a real workload.
- IPsec, WireGuard and dm-crypt detection is tested against fixtures, not
  live tunnels or volumes.
- IPsec is off by default, because listing SAs makes the kernel send their
  keys along with the algorithm names. With `--ipsec`, Ariadne uses only the
  names and key lengths and wipes the rest.
- An algorithm that does not appear was not observed in the window; that is
  not proof it is unused.

## Development

```
go test ./...            # tests that load BPF need root, and skip otherwise
# also test the probes against other OpenSSL builds laid out as DIR/<version>/{bin,lib}:
ARIADNE_OPENSSL_DIR=DIR go test ./internal/ossl/
go generate ./...        # only after changing bpf/*.c; needs clang
```

Generated BPF objects are committed, so building does not need clang.
`spike/` holds the milestone 0 experiments and their results.
