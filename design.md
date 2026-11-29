# Ariadne — Design

Status: draft v0.1 (2026-11-29). Nothing is implemented yet.

## 1. Goal

Ariadne is a small host agent that observes which cryptography is **actually
used at runtime** on production Linux systems, using eBPF probes, and turns
those observations into an inventory that answers three questions:

| Use case | Question it answers |
|---|---|
| Compliance | Which algorithms, key sizes and protocol versions are in use, by which workload, and do they satisfy policy X? |
| PQC migration | Where is quantum-vulnerable crypto used, which peers block me from turning it off, and did the migration actually take effect? |
| Performance | What do handshakes and asymmetric operations cost today, and what changed after switching algorithms? |

The differentiator against static scanners (source, binary, config and
certificate scanners) is evidence of use: what was negotiated and executed, how
often, and with whom — not what is merely installed or configured.

### Non-goals

- Decrypting or capturing traffic, plaintext, keys or any key material.
- Enforcement or blocking. Ariadne is strictly read-only and fails open.
- Static discovery (certificates on disk, source code, config files). Ariadne
  complements tools such as CBOMkit; it does not replace them.
- Fleet management, UI and a central aggregator (later; see §12).
- Non-Linux platforms.

## 2. Decisions taken

| Topic | Decision |
|---|---|
| Deployment | Host agent first: one static binary, run as a systemd service or one-shot CLI. Kubernetes DaemonSet and central collector later. |
| Stack | BPF programs in C (CO-RE), userspace in Go with `cilium/ebpf`. |
| v1 sources | OpenSSL (`libssl`/`libcrypto`) uprobes; wire-level TLS and SSH handshakes; kernel crypto. |
| Deferred sources | Go `crypto/*`, statically linked BoringSSL, GnuTLS, NSS, libgcrypt, JVM. Detected and reported as coverage gaps in v1, not probed. |
| Licence | Apache-2.0 for Go userspace; BPF C dual-licensed GPL-2.0 / BSD-2-Clause so the kernel accepts it. |
| Privacy defaults | SNI kept, peer addresses hashed. |
| Retention | 7 days by default, configurable. |
| Performance scope | Operation counts, latency histograms for asymmetric operations, handshake duration and handshake size. No CPU profiling. |

## 3. Background

**Prior art.** Runtime crypto discovery with eBPF has been demonstrated
(Sorce, DevConf 2020; a 2026 ePrint paper probing libcrypto/liboqs/TPM; the
QFense agent on GitHub, maturity unverified). TLS-library uprobes are widely
used by observability tools (Pixie, eCapture) but for payload capture, which
Ariadne deliberately avoids. No established open-source tool covers library,
wire and kernel sources together with a CBOM output.

**Inventory format.** CycloneDX added cryptographic assets (CBOM) in 1.6 and
extended them in 1.7 (ECMA-424 2nd edition, Dec 2025). It is the de facto
interchange format and Ariadne's primary export.

**PQC drivers.** NIST IR 8547 sets the deprecation schedule for
quantum-vulnerable public-key algorithms (112-bit deprecated after 2030, all
disallowed after 2035 in the draft; secondary sources report it finalised in
October 2026). CNSA 2.0 has an earlier schedule for national security systems
and stricter symmetric requirements (AES-256, SHA-384/512). Every programme
starts with a cryptographic inventory. Exact dates differ between secondary
sources, so policy profiles are data files (§8) and must be checked against the
primary documents before release.

**What changes on the wire.** Hybrid key agreement in TLS 1.3
(`X25519MLKEM768` = 0x11EC, `SecP256r1MLKEM768` = 0x11EB,
`SecP384r1MLKEM1024` = 0x11ED) and SSH (`mlkem768x25519-sha256`,
`sntrup761x25519-sha512`) is visible in cleartext handshake messages. The
ML-KEM client share is ~1.2 KB, so ClientHello now often spans two TCP
segments — this affects both the capture design and the performance story.

**Probe cost.** A uprobe costs on the order of 1–2 µs per hit; a uretprobe
more. That is negligible for a handshake or a signature and ruinous for a
per-record cipher call. This drives the "cold path only" rule in §5.

## 4. Architecture

```
            ┌──────────────────────────── kernel ────────────────────────────┐
            │  uprobes (libssl/libcrypto)   cgroup_skb (TLS/SSH)   fentry/   │
            │  per-tid state, latency       per-socket handshake   kprobes   │
            │  histograms in BPF maps       byte capture           (crypto)  │
            └───────────┬──────────────────────────┬──────────────────┬──────┘
                 hist maps (polled)          ring buffer (events)     │
            ┌───────────▼──────────────────────────▼──────────────────▼──────┐
            │ ariadne (Go)                                                   │
            │  discovery ─ process/library scan, probe attach, gap detection │
            │  decoders ── TLS / SSH handshake parsers, OpenSSL, kernel      │
            │  snapshotters ─ XFRM, dm-crypt, WireGuard, kTLS (existing state)│
            │  attribution ─ pid → exe, build-id, systemd unit, container    │
            │  aggregator ── usage records, first/last seen, counts          │
            │  classifier ── algorithm registry + policy profiles            │
            │  store (SQLite) → exporters: CBOM, JSONL, Prometheus, CLI      │
            └────────────────────────────────────────────────────────────────┘
```

Principles:

1. **Cold path only.** Probe setup and asymmetric operations, never per-record
   or per-block functions.
2. **Aggregate in the kernel** for anything that can be frequent (counts,
   latency histograms); use ring-buffer events only for low-rate facts.
3. **Parse in userspace.** BPF copies bounded handshake bytes; Go does the
   protocol parsing. No verifier-constrained parsers.
4. **Snapshot plus events.** Long-lived state that predates the agent (tunnels,
   encrypted volumes, loaded libraries) is enumerated at startup; eBPF reports
   changes afterwards.
5. **Report blind spots.** The inventory states what could not be observed.

## 5. Sources

### 5.1 OpenSSL (uprobes)

Targets OpenSSL 1.1.1 and 3.0–3.6, as a shared library or as exported symbols
in an executable (e.g. Node.js). Uprobes attach per file inode, so discovery
(§6) finds every distinct copy, including those inside container filesystems.

| Probe point | Yields |
|---|---|
| `SSL_do_handshake` entry / return | Handshake duration and outcome per thread; sets an "in handshake" flag for the thread |
| `EVP_PKEY_sign`, `EVP_DigestSign*`, `EVP_PKEY_verify`, `EVP_DigestVerify*` | Signature algorithm, count, latency |
| `EVP_PKEY_derive`, `EVP_PKEY_encapsulate`, `EVP_PKEY_decapsulate` | Key agreement / KEM algorithm, count, latency |
| `EVP_PKEY_keygen` / `EVP_PKEY_generate` | Key generation algorithm and size, count, latency |
| `EVP_CipherInit_ex*`, `EVP_EncryptInit_ex*`, `EVP_DecryptInit_ex*`, `EVP_DigestInit_ex*` | Symmetric cipher / digest setup, count only |
| `EVP_*_fetch` (3.x; algorithm name is a string argument) | Algorithm names without struct access, including provider-only algorithms |
| Deprecated low-level entry points (`RSA_*`, `AES_set_*_key`, `SHA*_Init`, `DES_*`, `MD5_*`) | Legacy API usage, count only |

Not probed: `EVP_*Update`, `SSL_read`, `SSL_write`, or anything that carries
payload.

**Algorithm identification** is the fragile part. Order of preference:

1. String arguments (fetch functions) — stable ABI.
2. The leading `int nid`/`type` field of `EVP_CIPHER`, `EVP_MD` and `EVP_PKEY`,
   which has been stable across 1.1.1 and 3.x.
3. Deeper struct fields (e.g. `EVP_PKEY_CTX` → key, key size, provider key
   names), via an offset table keyed by library build-id, generated from
   distro debuginfo in CI. Unknown build → degrade to (1) and (2) and record
   reduced fidelity.

Operations on a thread that is inside `SSL_do_handshake` are tagged as
handshake operations. This recovers what the wire cannot show in TLS 1.3 — the
authentication algorithm (certificate and CertificateVerify are encrypted) —
at process granularity, without reading `SSL` internals.

Milestone 0 is a spike to confirm which of these symbols fire for libssl's
internal calls on each supported version, and how provider-native keys (ML-KEM,
ML-DSA in 3.5+) present in `EVP_PKEY`.

### 5.2 Wire-level TLS and SSH

Library-agnostic view of protocol crypto: covers Java, Go, Rust and static
binaries that §5.1 cannot see.

- **Attach point:** `cgroup_skb` ingress and egress on the root cgroup (v2).
  Covers every local socket including containers, never forwarded traffic, and
  the programs always return "allow". TC is the fallback where cgroup v2 is
  unavailable.
- **Capture:** per-socket state in an LRU map keyed by socket cookie. For each
  direction, copy only the first payload bytes (default 16 KB cap, with TCP
  sequence numbers) to the ring buffer while the stream looks like a TLS
  handshake record or SSH banner/KEXINIT. Stop at ChangeCipherSpec /
  first application-data record / SSH NEWKEYS. Flows that do not match in the
  first bytes are dropped from tracking immediately.
- **Attribution:** socket cookie → pid via `sock:inet_sock_set_state` and
  accept/connect hooks, because ingress runs in softirq context.
- **Reassembly and parsing** in Go.

| Protocol | Extracted |
|---|---|
| TLS 1.3 | Version, cipher suite, negotiated group (incl. hybrids), client-offered groups and signature algorithms, SNI/ALPN, resumption (PSK), HelloRetryRequest, handshake bytes and duration |
| TLS ≤ 1.2 | As above plus server certificate chain (key type and size, signature algorithm, expiry), ServerKeyExchange parameters |
| SSH | Offered and negotiated KEX, host-key, cipher, MAC and compression algorithms (negotiation is deterministic from both KEXINITs); software version banner |

Client-offered lists are kept deliberately: "which peers do not offer a PQ
group" is the core migration-planning question.

Known gaps in v1: TLS started mid-stream (STARTTLS, PostgreSQL/MySQL upgrade),
QUIC (Initial packets need userspace decryption), TLS 1.3 authentication
algorithm when the endpoint is not OpenSSL, ECH inner ClientHello, handshakes
completed before the agent started, and kernel-bypass network stacks (DPDK,
AF_XDP).

### 5.3 Kernel crypto

| Area | Events | Startup snapshot |
|---|---|---|
| Crypto API | fentry/kprobe on `crypto_alloc_*` (algorithm name string; allocation is the cold path) | `/proc/crypto` (available, not used) |
| AF_ALG | `bind` on `AF_ALG` sockets: type and algorithm name requested by userspace | — |
| kTLS | `setsockopt(SOL_TLS, TLS_TX/RX)`: version and cipher | — |
| IPsec | XFRM state add/update | Netlink SA dump: encryption, auth, AEAD algorithms and key lengths |
| WireGuard | Interface creation | Netlink device list (fixed suite; recorded as classical key exchange, PSK presence noted) |
| dm-crypt / LUKS | Target creation | Device-mapper table: cipher spec and key size |
| fscrypt | Policy set | Best-effort per-mount policy |

Kernel allocations are attributed to the calling task where meaningful and to
the subsystem (xfrm, dm-crypt, tls) otherwise.

## 6. Discovery and coverage

- At startup scan `/proc/*/maps` and executables; afterwards follow
  `sched:sched_process_exec` plus a periodic rescan (catches `dlopen`).
- Resolve library files through `/proc/<pid>/root` so container copies are
  found; attach once per inode; record build-id and version.
- Identify crypto implementations Ariadne does **not** probe — Go binaries
  (buildinfo), BoringSSL/AWS-LC symbols, GnuTLS, NSS, libgcrypt, wolfSSL,
  libsodium, JVMs — and emit a `coverage_gap` record per workload. Their
  protocol crypto is still visible through §5.2.

Workload identity: executable path and build-id, command name, uid, systemd
unit, cgroup path, and container ID parsed from the cgroup path when present.

## 7. Data model

The unit of the inventory is a **usage record**, aggregated over time:

```
key:   host, workload identity, source (openssl | tls | ssh | kernel-*),
       asset (primitive, algorithm, parameter set / key size, protocol version),
       role (client | server | local), operation, peer (optional, see §10)
value: first_seen, last_seen, count, error count,
       latency histogram (asymmetric ops, handshakes),
       byte histogram (handshake size), fidelity, policy findings
```

An **algorithm registry** (embedded data, overridable) normalises names across
sources (NIDs, TLS code points, SSH names, kernel names) to one identifier and
carries: primitive, classical security strength, and quantum status
(`vulnerable`, `hybrid`, `pq`, `symmetric-ok`, `symmetric-weak`). Unknown code
points are kept verbatim and flagged, never dropped.

Every export states the observation window. Absence of an algorithm means "not
observed during the window", not "not used".

## 8. Policy and verification

Policies are YAML profiles evaluated against usage records. Shipped profiles:
`pqc-readiness` (IR 8547-aligned), `cnsa-2.0`, `fips-approved`, and
`baseline-hygiene` (TLS < 1.2, SHA-1 signatures, RSA < 2048, 3DES, RC4, MD5).
Rules match on registry attributes and record fields and produce findings with
severity and an optional deadline date.

```
ariadne verify --policy pqc-readiness --window 7d \
    --expect 'tls.group in pq_hybrid >= 99% where unit=nginx.service'
```

`verify` exits non-zero on violation so it can gate a rollout or run from cron.
For migration verification the output lists the residual: which peers still
negotiated a classical group and whether they offered a PQ one.

## 9. Interfaces

- `ariadne run` — daemon. `ariadne scan --duration 10m` — one-shot.
- `ariadne report` — table summary; `--format cbom` (CycloneDX 1.7 JSON),
  `--format jsonl`.
- `ariadne verify` — policy evaluation (§8). `ariadne doctor` — kernel
  feature, privilege and coverage check.
- Prometheus endpoint (off by default, loopback when enabled):
  `ariadne_crypto_ops_total`, `ariadne_crypto_op_duration_seconds`,
  `ariadne_tls_handshakes_total`, `ariadne_tls_handshake_duration_seconds`,
  `ariadne_tls_handshake_bytes`, plus agent self-metrics. Labels are bounded:
  workload, algorithm, role — never peer address or SNI.
- State: SQLite (pure-Go driver, keeps the binary static) under
  `/var/lib/ariadne`. Retention defaults to 7 days and is configurable.

CBOM mapping: algorithms and protocols become `cryptographic-asset`
components; workloads become components that depend on them; runtime evidence
(counts, first/last seen, window) goes in evidence/properties under an
`ariadne:` namespace.

## 10. Safety, privacy and overhead

- **No secrets by construction.** No probe reads key, plaintext or buffer
  arguments. Wire capture is limited to handshake records and stops before
  application data. This is enforced in BPF, not only in userspace.
- **Peer metadata** (remote address, SNI, certificate subject) is sensitive.
  Modes: `full`, `hashed`, `none`; default `hashed` for addresses, SNI kept.
- **Privileges:** runs as root or with `CAP_BPF`, `CAP_PERFMON`,
  `CAP_NET_ADMIN`, `CAP_SYS_PTRACE`. No outbound network connections in v1.
- **Overhead budget:** under 1% of one core and under 100 MB RSS on a typical
  host; under 5 µs added per probed operation. Latency numbers include probe
  overhead, so they are for relative comparison (before/after, algorithm A vs
  B); `doctor` measures and reports the per-host probe cost.
- **Circuit breaker:** if ring-buffer drops or agent CPU exceed thresholds,
  switch count-only probes to sampling, then detach the hottest probes, and
  record the degradation in the inventory.
- Maps are bounded (LRU); all BPF programs are detached on exit.

## 11. Platform requirements

- Linux x86_64 and arm64, kernel 5.15+ with BTF (RHEL 9, Ubuntu 22.04,
  Debian 12 and later). fentry where available, kprobe fallback.
- cgroup v2 for the preferred wire attach point; TC fallback.
- Build: clang/LLVM for BPF objects, `bpf2go`, Go toolchain. CI runs the BPF
  programs against a kernel matrix in VMs and against a matrix of OpenSSL
  versions in containers.

## 12. Milestones

| # | Deliverable |
|---|---|
| M0 | Spike: OpenSSL symbol and struct validation across 1.1.1, 3.0, 3.5; uprobe cost measurement; cgroup_skb capture proof |
| M1 | Wire TLS + SSH inventory, attribution, JSONL and CLI report |
| M2 | OpenSSL probes, latency histograms, Prometheus |
| M3 | Kernel crypto events and snapshotters; coverage-gap detection |
| M4 | Algorithm registry, policy profiles, `verify`, CBOM export |
| M5 | Hardening: circuit breaker, kernel/OpenSSL CI matrix, packaging (deb/rpm, systemd unit) |
| Later | Kubernetes DaemonSet and pod attribution, central aggregator, Go and BoringSSL probes, GnuTLS/NSS, QUIC, STARTTLS, OTLP export |

Proposed layout: `bpf/` (C programs), `cmd/ariadne/`, `internal/{discovery,
probes,decode,attribution,aggregate,registry,policy,store,export}`,
`profiles/`, `test/` (kernel and OpenSSL matrices).

## 13. Risks and open questions

1. **OpenSSL internals drift.** Struct offsets and internal call paths change
   between releases and distro builds. Mitigated by the tiered identification
   in §5.1 and the build-id offset table; M0 decides how much tier 3 is needed.
2. **Coverage is partial by design** in v1 (no Go/BoringSSL/JVM library
   probes). For compliance use this must be explicit in every report.
3. **Segmented and unusual handshakes** (large PQ ClientHello, HRR, record
   fragmentation, middlebox-compat quirks) need a strong parser test corpus.
4. **Latency distortion** from probes on fast operations (tens of µs). Needs
   measurement in M0 before promising absolute numbers.
5. **Policy accuracy.** Deadlines in shipped profiles must be verified against
   the final IR 8547, CNSA 2.0 and current OMB guidance.
## References

- CycloneDX 1.7 release: https://cyclonedx.org/news/cyclonedx-v1.7-released
- ECMA-424: https://ecma-international.org/publications-and-standards/standards/ecma-424/
- CycloneDX CBOM guide: https://cyclonedx.org/guides/OWASP_CycloneDX-Authoritative-Guide-to-CBOM-en.pdf
- TLS 1.3 hybrid key agreement (RFC 10024): https://rfc-editor.org/info/rfc10024/
- S. Sorce, "Checking your cryptography usage with eBPF": https://ssimo.org/slides/devconf-2020-crypto-ebpf.pdf
- Runtime discovery paper (ePrint 2026/2345): https://eprint.iacr.org/2026/2345.pdf
- QFense eBPF agent: https://github.com/AbdullahNadeem1804/QFense-eBPF-Agent
- Cloudflare ebpf_exporter uprobe benchmark: https://github.com/cloudflare/ebpf_exporter/blob/v2.4.1/benchmark
- NIST IR 8547 finalisation (secondary): https://www.helpnetsecurity.com/2026/10/28/nist-post-quantum-cryptography-migration-roadmap/
