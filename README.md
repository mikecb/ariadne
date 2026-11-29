# Ariadne

Ariadne observes the cryptography actually used on a Linux host, using eBPF,
for compliance evidence, post-quantum migration planning and verification, and
performance visibility. See [design.md](design.md).

**Status: all five milestones built; tested on four machines.** Ariadne inventories TLS and SSH handshakes seen
on the wire, cryptography in use inside the kernel, which crypto libraries
running processes have loaded, and, for workloads you opt in, public-key
operations inside OpenSSL. It checks a capture against policy profiles and
exports a CycloneDX CBOM. It was developed on one x86_64 VM (kernel 6.18,
Ubuntu 24.04), and CI runs the full suite, including the tests that load the
eBPF programs, on Ubuntu 22.04 (kernel 6.8) and 24.04 on x86_64 and on
Ubuntu 24.04 on ARM64. Nothing else has been tried: no RHEL-family or Debian
systems, no kernel older than 6.8, and no production workload.

## What it does today

For every TLS or SSH connection made or accepted by a local process:

- which process (executable, systemd unit, container) and in which role;
- TLS version, cipher suite, key-exchange group, and whether that group is a
  post-quantum hybrid;
- what the client offered, so you can see which peers could not do PQ;
- for TLS 1.2 and earlier, the server certificate's key type, size and
  signature algorithm;
- for SSH, the negotiated key exchange, host key, cipher and MAC.

Inside the kernel:

- crypto API algorithms that currently have users;
- WireGuard interfaces, and LUKS volumes with their cipher, key size and
  key-derivation function;
- IPsec security associations, only if you pass `--ipsec`;
- whether FIPS mode is on.

And as a statement of what it cannot see into: which workloads have OpenSSL,
GnuTLS, NSS, a JVM, Go's crypto, a statically linked TLS library and so on
loaded.

For workloads you opt in with `--openssl-probe`, inside OpenSSL 1.1 and 3:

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

```
sudo bin/ariadne run --openssl-probe unit:nginx.service --duration 10m
```

Check a capture, and export it:

```
bin/ariadne report --policy pqc-readiness capture.jsonl
bin/ariadne report --format cbom capture.jsonl > cbom.json

bin/ariadne verify --policy baseline-hygiene --fail-on high capture.jsonl
bin/ariadne verify capture.jsonl \
    --expect 'kex_quantum=pq-hybrid >= 99% where kind=handshake,workload=nginx.service'
```

`verify` exits 0 on pass, 1 on fail and 2 if it could not check, so it can
gate a rollout. A failed expectation lists who did not meet it. Built-in
profiles are `pqc-readiness`, `baseline-hygiene` and `cnsa-2.0`; pass a file
path to use your own, and `ariadne verify --fields` lists what rules can
match on.

OpenSSL probes are off unless you select workloads, because they are not
free: between about 1 µs and 30 µs per probed call on the machines tried so
far. Ariadne measures that cost at startup and removes its probes from any process where they exceed
`--probe-budget` (default 0.5% of one CPU).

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
wherever they take a file. The service runs with the five capture
capabilities only; the env file explains how to grant the sixth if you turn
on OpenSSL probes. The package installs and removes cleanly, but the service
itself has not yet been run under systemd.

## Limits you should know

- The built-in profiles are the author's reading of the guidance they name.
  They have not been reviewed by a compliance owner and a PASS is not an
  attestation. A pass also covers only what was observed in the window.
- TLS 1.3 encrypts the certificate, so the authentication algorithm is not
  visible on the wire.
- QUIC, STARTTLS-style upgrades and connections opened before the capture
  started are not seen.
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
