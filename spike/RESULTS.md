# M0 spike results

Run on 2026-11-29 in one environment: an x86_64 KVM guest on a mainstream
cloud VM, kernel
6.18.44, Ubuntu 24.04, clang 18, Go 1.25, `cilium/ebpf` 0.22. OpenSSL builds
tested: 1.1.1w and 3.5.4 (built from source) and the distro 3.0.13.

Not covered: arm64, bare metal, older kernels, SSH, packets split across TCP
segments (loopback MTU is 64 KB), real server software (only the `openssl`
CLI was used, and its start-up cost is included in every count).

## What was built

| Path | Purpose |
|---|---|
| `spike/symprobe` | Attaches uprobes to a symbol list in any ELF file, runs a command, reports hits per symbol and a sampled argument |
| `spike/bench` | Near-empty functions for measuring per-hit probe cost |
| `spike/run-openssl.sh` | 22 TLS handshake scenarios, one side probed, the other an unprobed copy |
| `spike/wirecap` | `cgroup_skb` capture of handshake bytes for all local sockets |
| `internal/decode/tlswire` | TLS handshake parser with tests (kept for M1) |
| `spike/results/` | Raw output of every run |

## 1. Uprobe cost

| Measurement | Result |
|---|---|
| Empty function, no probe | ~1 ns |
| With uprobe | 26–35 µs per call |
| With uprobe + uretprobe | 26–35 µs per call (no measurable addition) |
| Same uprobe via tracefs, no BPF program | ~29 µs |
| `getppid` syscall | ~0.1 µs |
| `int3` + SIGTRAP handler round trip | ~1.5 µs |

The cost was the same for five different first instructions (`push`, `nop`,
`endbr64`, `sub`, `mov`), so it is not the single-step path. It is the same
without BPF, so it is the kernel's uprobe trap path in this guest, not our
program. I did not find the cause.

This is 15–30x the 1–2 µs commonly quoted, which the design assumed. The host
is a mainstream cloud VM, so this is taken as representative of virtualised
deployments; it is still one VM type, and bare metal has not been measured.
Decision: OpenSSL probes are opt-in per workload in v1.

## 2. OpenSSL probe points

All 22 scenarios completed their handshake under probes (TLS 1.3 with X25519,
P-256, X25519MLKEM768; TLS 1.2 ECDHE; RSA, ECDSA and ML-DSA-65 certificates;
client and server roles).

**Works**

- Asymmetric operation entry points fire on every version: `EVP_PKEY_keygen`,
  `EVP_PKEY_derive`, `EVP_PKEY_encapsulate`/`decapsulate` (3.5),
  `EVP_DigestSignInit[_ex]`, `EVP_DigestVerifyInit[_ex]`. Server-only and
  client-only operations appeared on the expected side.
- The leading `int` of `EVP_PKEY` identifies classical keys on all three
  versions (6 = RSA, 408 = EC, 1034 = X25519).
- Name-carrying calls in 3.x discriminate the key exchange correctly:
  `EVP_PKEY_CTX_new_from_name` saw `X25519`, `EC`, or
  `X25519MLKEM768` + `ML-KEM-768` exactly in the matching scenarios, and
  `EVP_KEM_fetch` fired only in ML-KEM scenarios.
- `EVP_SIGNATURE_fetch` saw `ML-DSA-65` only in the ML-DSA scenarios.

**Does not work as designed**

1. **The handshake bracket is unusable.** `SSL_do_handshake`, `SSL_connect`
   and `SSL_accept` were called zero times in all 22 runs. `s_client` and
   `s_server` handshake implicitly inside `SSL_read`/`SSL_write`, which are
   hot-path functions the design refuses to probe.
2. **PQ keys are invisible to the cheap identification.** For an ML-DSA key
   the leading `EVP_PKEY` field is -1 (provider-native key). The algorithms
   Ariadne most needs to see are exactly the ones this tier cannot name.
3. **Fetching is not using.** Every 3.x run fetched RC4, DES, 3DES, IDEA,
   GOST and about 20 other algorithms while building the `SSL_CTX`, and
   `EVP_KEYMGMT_fetch` ran 74–91 times. Cipher, digest and key-management
   fetches say what the library enumerated, not what was used.
4. **`EVP_PKEY_derive` is mostly not key agreement on 1.1.1.** 25 calls per
   TLS 1.3 handshake, 23 of them HKDF (`EVP_PKEY_CTX_new_id(1036)`).
5. **Hybrid operations nest.** One X25519MLKEM768 exchange produced three
   `encapsulate`/`decapsulate` calls plus one `derive`.
6. **Init functions are noisy and frequent.** 108–336 cipher/digest/HMAC init
   calls per handshake; 72–97 of ~100 `EVP_CipherInit_ex` calls pass a NULL
   cipher (re-keying an existing context).
7. **Deprecated low-level symbols fire from inside OpenSSL itself**
   (`RSA_private_encrypt` when 3.0 signs, `ECDH_compute_key` on 1.1.1,
   `SHA1_Init`/`SHA256_Init` everywhere), so a hit does not mean the
   application uses a deprecated API.
8. Some configuration calls are macros with no symbol
   (`SSL_CTX_set1_groups_list`).

**Hit counts per handshake** (one process, including CLI start-up):

| Probe class | Hits |
|---|---|
| Asymmetric operations and named contexts | 7–32 |
| Cipher / digest / HMAC init | 108–336 |
| `EVP_*Update` (never to be probed) | 264–577 |

## 3. Wire capture

`cgroup_skb` ingress and egress programs attached to the cgroup v2 root
captured and decoded, with no ring-buffer drops:

- TLS 1.3 with `X25519MLKEM768` negotiated, including the 1407-byte
  ClientHello and the client's offered groups and signature algorithms;
- TLS 1.2: suite, server certificate key type and signature algorithm,
  ServerKeyExchange group and signature scheme;
- a real outbound connection made by `curl` from this host;
- TLS 1.3 server authentication correctly reported as not visible.

Observations:

- This host has a hybrid cgroup layout with v2 at `/sys/fs/cgroup/unified`.
  The attach path has to be discovered.
- A loopback connection is seen four times (each socket, each direction).
  Same-host flows need de-duplication.
- The pid read at egress looked right but was not checked against real pids;
  it is not a substitute for the socket-to-process mapping in the design.
- The spike keeps copying after ServerHello up to the per-flow cap (10.7 KB of
  ciphertext in one case). Stopping at the first non-handshake record, as the
  design promises, is not implemented yet.

## 4. Other

- Registering uprobes on a library on this 6.18 kernel triggered a one-time
  kernel `WARNING` at `fs/ext4/inode.c:460` (`ext4_check_map_extents_env`,
  reached from `uprobe_mmap` → `install_breakpoint`). It originates in the
  kernel, nothing malfunctioned afterwards, and I did not investigate it
  further. Operators will see it in `dmesg`.
- Clang repeatedly turned argument selection into variable-offset context or
  stack access that the verifier rejects; the BPF sources carry the
  workarounds.

## Reproducing

```
go generate ./spike/... && go build -o bin/ ./spike/...
gcc -O2 -o bin/bench spike/bench/bench.c
bin/symprobe -lib bin/bench -probes bench_nop -- bin/bench nop 20000
OSSL=/path/to/openssl/builds spike/run-openssl.sh
bin/wirecap -cgroup /sys/fs/cgroup -- curl -s -o /dev/null https://example.org/
```

`go generate` needs clang; the generated objects are committed so `go build`
works without it. The include path in the `go:generate` lines is x86_64-only.
