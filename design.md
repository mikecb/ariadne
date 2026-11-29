# Ariadne — Design

Status: draft v0.4 (2026-11-29). M0 (spike), M1 (wire TLS/SSH inventory) and
M2 (kernel crypto, library detection, Prometheus) are done. M0 changed several
decisions; see `spike/RESULTS.md`. §5.2, §5.3 and §6 describe what was built.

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
| v1 sources | Wire-level TLS and SSH handshakes and kernel crypto, on by default; OpenSSL (`libssl`/`libcrypto`) uprobes, opt-in per workload. |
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

**Probe cost.** A uprobe is commonly quoted at 1–2 µs per hit. The M0 spike
measured 26–35 µs on a mainstream cloud VM, so virtualised hosts — the common
case — cost more than ten times that; bare metal is still to be measured. Even the low figure is ruinous for a
per-record cipher call, and the high one is significant for a handshake. This
drives the "cold path only" rule in §5 and the per-host budget in §10.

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

OpenSSL probes are **opt-in**: off unless enabled for named workloads (by
systemd unit, executable path or cgroup). M0 measured 26–35 µs per uprobe hit
on a mainstream cloud VM, which is too much to switch on fleet-wide. The
"Default" column below is what an opted-in workload gets.

| Probe point | Yields | Default |
|---|---|---|
| `EVP_PKEY_keygen` / `EVP_PKEY_generate` | Key generation, latency | on |
| `EVP_PKEY_derive` | Key agreement, latency (must exclude KDF contexts, see below) | on |
| `EVP_PKEY_encapsulate`, `EVP_PKEY_decapsulate` | KEM operations, latency | on |
| `EVP_DigestSignInit[_ex]`, `EVP_DigestVerifyInit[_ex]`, `EVP_PKEY_sign`, `EVP_PKEY_verify` | Signature operations and key type | on |
| `EVP_PKEY_CTX_new_from_name`, `EVP_PKEY_Q_keygen`, `EVP_KEM_fetch`, `EVP_SIGNATURE_fetch` (3.x) | Algorithm names for asymmetric operations, including PQ | on |
| `EVP_CipherInit_ex*`, `EVP_DigestInit_ex*`, `HMAC_Init_ex` | Symmetric and digest setup, count only | off (sampled when enabled) |

The default set costs 7–32 probe hits per handshake; the init set adds
108–336 (measured in M0).

Not probed: `EVP_*Update`, `SSL_read`, `SSL_write`, or anything that carries
payload (264–577 `Update` calls per handshake in M0).

**What M0 ruled out**

- *A handshake bracket.* `SSL_do_handshake`/`SSL_connect`/`SSL_accept` were
  never called by the test client or server; handshakes run implicitly inside
  `SSL_read`/`SSL_write`. Library operations are therefore attributed to the
  process, and joined to wire-level handshakes by process and time, not by
  connection.
- *Cipher, digest and key-management fetches as evidence.* libssl fetches its
  whole catalogue (RC4, DES, GOST, ...) when a context is created. Only the
  asymmetric name-carrying calls above tracked actual use.
- *Deprecated low-level symbols as a signal.* OpenSSL calls them internally.
  Using them needs the caller's address to be outside the library; deferred.

**Algorithm identification**, in order of preference:

1. String arguments of the name-carrying calls — stable ABI, and in M0 the
   only tier that named ML-KEM and ML-DSA.
2. The leading `int` of `EVP_PKEY` — correct for RSA, EC and X25519 on 1.1.1,
   3.0 and 3.5, but -1 for provider-native keys such as ML-DSA.
3. Deeper fields (`EVP_PKEY` → key management name, key size), via an offset
   table keyed by library build-id, generated from distro debuginfo in CI.
   M0 shows this tier is required to tie a PQ *key* to an operation; without
   it PQ signatures are identified only at process level through tier 1.

Rules that follow from M0:

- `EVP_PKEY_derive` must be classified by its context: on 1.1.1, 23 of 25
  calls per TLS 1.3 handshake are HKDF, not key agreement.
- Hybrid groups nest (one X25519MLKEM768 exchange is three KEM calls and a
  derive). A per-thread depth counter reports the outermost operation and
  times it once.
- A NULL cipher or digest argument to an init call is a re-key, not a use.

### 5.2 Wire-level TLS and SSH

Library-agnostic view of protocol crypto: covers Java, Go, Rust and static
binaries that §5.1 cannot see.

- **Attach point:** `cgroup_skb` ingress and egress on the root cgroup (v2).
  Covers every local socket including containers, never forwarded traffic, and
  the programs always return "allow". The v2 mount point is discovered from
  the mount table (hybrid hosts put it at `/sys/fs/cgroup/unified`). TC is the
  fallback where cgroup v2 is unavailable (not built).
- **Capture:** per-socket, per-direction state in an LRU map keyed by socket
  cookie. The first payload decides once whether the flow is TLS, SSH or
  ignored. For TLS the program walks record headers in order — including
  headers that straddle packets — and stops at the first record that is not a
  handshake record, so application-data records are never copied; at most
  16 KB per direction. For SSH it copies the first 3 KB per direction (banner
  and KEXINIT; anything after is public key-exchange data or ciphertext and is
  discarded in userspace). A missed segment ends capture for that direction.
- **Attribution:** the task in whose context the first handshake bytes leave
  the socket, read at egress. Handshake messages are written by the
  application, so this is the owning process; it avoids extra kernel hooks and
  was correct in every M1 test, but it is an inference, not a lookup, and has
  not been tested under load or with socket hand-off between processes.
  Userspace resolves the pid to executable, uid, cgroup, systemd unit and
  container ID immediately, because clients can be short-lived.
- **Role:** from the ClientHello direction for TLS. For SSH, from the socket's
  own SYN if it was seen, then KEXINIT role markers, then port numbers
  (flagged as a guess).
- **Same-host connections** produce two records, one per socket. They are not
  merged: each is a different workload's usage in a different role.
- **Reassembly and parsing** in Go; a socket is reported when both directions
  have finished, or after an idle timeout with what was captured, marked
  partial.
- **Timing:** time from first ClientHello byte to first ServerHello byte, and
  ClientHello size. Full handshake duration and total handshake bytes are not
  measurable on the wire for TLS 1.3 and are not reported.

| Protocol | Extracted |
|---|---|
| TLS 1.3 | Version, cipher suite, negotiated group (incl. hybrids), client-offered groups and signature algorithms, SNI/ALPN, resumption (PSK), HelloRetryRequest, handshake bytes and duration |
| TLS ≤ 1.2 | As above plus server certificate chain (key type and size, signature algorithm, expiry), ServerKeyExchange parameters |
| SSH | Offered and negotiated KEX, host-key, cipher, MAC and compression algorithms (negotiation is deterministic from both KEXINITs); software version banner |

Because §5.1 cannot bracket a handshake, the wire view is the authoritative
per-connection record and the default-on source; library probes enrich it at
process level.

Client-offered lists are kept deliberately: "which peers do not offer a PQ
group" is the core migration-planning question.

Known gaps in v1: TLS started mid-stream (STARTTLS, PostgreSQL/MySQL upgrade),
QUIC (Initial packets need userspace decryption), TLS 1.3 authentication
algorithm when the endpoint is not OpenSSL, ECH inner ClientHello, handshakes
completed before the agent started, and kernel-bypass network stacks (DPDK,
AF_XDP).

### 5.3 Kernel crypto

As built in M2. The original plan relied on hooking kernel functions. The
development host refuses fentry and LSM programs and has no kprobes, so that
path could not be run at all; the primary mechanism is now one that needs no
BPF.

| Area | How | Tested against |
|---|---|---|
| Crypto API | `/proc/crypto` reference counts, polled. An algorithm with a count above 1 has live transforms; the count is reported as users. | A live kernel (btrfs mount holding a BLAKE2 transform appears, then disappears on unmount) |
| IPsec | Netlink dump of security associations: ESP/AH algorithms and key lengths | Empty result on a live kernel only; no host with an SA was available |
| WireGuard | sysfs `DEVTYPE=wireguard`; fixed algorithm suite, classical key agreement | Fixtures only |
| dm-crypt | sysfs for the mapping, then the LUKS1/LUKS2 header on the backing device for cipher, key size and KDF | Headers created by `cryptsetup`, checked against `luksDump`; sysfs layout from fixtures |
| FIPS mode | `/proc/sys/crypto/fips_enabled` | Fixtures only |
| Allocation events | fentry on `crypto_alloc_*` and subsystem marker functions (kTLS, AF_ALG, ...), counted in-kernel by algorithm and task. Opt-in (`--kernel-events`) | **Never run**: the program type cannot be loaded on the development host. Only the refusal path is tested |

Consequences and limits:

- Polling sees transforms that are alive at a poll. Short-lived ones, and
  which process asked for one, need allocation events.
- A template such as `gcm(aes)` holds references on its components, so a
  component can show as used only because something built on it is.
- dm-crypt: the device-mapper table is never read, because it returns the
  volume key. Plain (non-LUKS) mappings and detached headers therefore report
  no cipher.
- IPsec: the kernel's netlink reply includes SA key bytes and cannot be asked
  to omit them. Only the algorithm name and key length are used; the key
  bytes are overwritten immediately and never stored or exported. This is the
  one place key material enters the agent's memory. IKE runs in userspace and
  is not observed.
- WireGuard pre-shared keys (which add PQ resistance) and fscrypt are not
  inspected.

## 6. Discovery and coverage

As built in M2 (`internal/libscan`):

- Every process's memory map is checked for known crypto shared libraries
  (OpenSSL, GnuTLS, NSS, libgcrypt, libsodium, wolfSSL, Mbed TLS, Nettle,
  Botan, s2n, the JVM), and its executable for Go build information and for
  statically linked OpenSSL, BoringSSL, AWS-LC, GnuTLS or wolfSSL symbols.
- Scans run at start, on an interval, and at the end. A process is also
  inspected the moment its first handshake is seen, because clients are often
  gone before the next scan.
- Results are grouped by workload and reported as "loaded, calls not
  observed". Their protocol crypto is still visible through §5.2.
- Not detected: Rust TLS stacks (no stable marker), stripped static binaries,
  and libraries loaded and unloaded between scans.

When the opt-in OpenSSL probes arrive (M3) this scan is also how library files
are found: paths are resolved through `/proc/<pid>/root` so container copies
are included, and probes attach once per inode.

Workload identity: executable path, command name, uid, cgroup path, systemd
unit, and container ID parsed from the cgroup path when present.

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
- Prometheus endpoint (`--metrics-addr`, off by default):
  `ariadne_handshakes_total`, `ariadne_tls_hello_latency_seconds`,
  `ariadne_tls_client_hello_bytes`, `ariadne_kernel_crypto_users`,
  `ariadne_crypto_library_processes`, and wire-source counters. Labels never
  include peer addresses or server names, and each metric is capped at 2000
  series.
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
  host. Library probes are opt-in (§5.1). For opted-in workloads, per-hit
  probe cost is measured at startup (and by `doctor`), not assumed: M0 saw
  26–35 µs on a cloud VM against 1–2 µs in the literature. At that cost the
  default probe set adds roughly 0.2–1 ms to each handshake. The agent
  multiplies measured cost by observed hit rate per process and keeps probes
  within a configured budget (default 0.5% of the process's CPU time),
  disabling the init set first and the asymmetric set last. The wire and
  kernel sources do not use uprobes and are unaffected.
- Latency numbers include probe overhead, so they are for relative comparison
  (before/after, algorithm A vs B). Where measured per-hit cost is comparable
  to the operation being timed, latency is reported as unreliable.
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
| M0 | Done — see `spike/RESULTS.md`. OpenSSL symbol validation on 1.1.1, 3.0, 3.5; uprobe cost; cgroup_skb capture proof |
| M1 | Done. Wire TLS + SSH inventory, attribution, JSONL and CLI report |
| M2 | Done. Kernel crypto snapshots, opt-in allocation events (unvalidated), library detection, Prometheus |
| M3 | Opt-in OpenSSL probes, build-id offset table, latency histograms, probe budget |
| M4 | Algorithm registry, policy profiles, `verify`, CBOM export |
| M5 | Hardening: circuit breaker, kernel/OpenSSL CI matrix, packaging (deb/rpm, systemd unit) |
| Later | Kubernetes DaemonSet and pod attribution, central aggregator, Go and BoringSSL probes, GnuTLS/NSS, QUIC, STARTTLS, OTLP export |

Proposed layout: `bpf/` (C programs), `cmd/ariadne/`, `internal/{discovery,
probes,decode,attribution,aggregate,registry,policy,store,export}`,
`profiles/`, `test/` (kernel and OpenSSL matrices).

## 13. Risks and open questions

1. **OpenSSL internals drift.** Struct offsets and internal call paths change
   between releases and distro builds. M0 showed tier 3 is needed for PQ keys,
   so the build-id offset table is on the critical path for M3.
1a. **Uprobe cost on cloud VMs is 26–35 µs per hit** (M0, one VM type; bare
   metal not yet measured). Library probes are therefore opt-in, which means
   v1's default inventory cannot name the TLS 1.3 authentication algorithm or
   see non-protocol crypto (file encryption, token signing) in userspace.
   That gap must be stated in every report. Cheaper mechanisms (USDT, a
   provider shim, newer-kernel uprobe optimisations) are worth a later spike.
1b. **Kernel function hooks are not available everywhere.** The development
   host refuses fentry and LSM programs. Anything that depends on them
   (kernel allocation events, and any future kernel-side attribution) has to
   stay optional, and has not been validated on any kernel yet.
2. **Coverage is partial by design** in v1 (no Go/BoringSSL/JVM library
   probes). For compliance use this must be explicit in every report.
3. **Segmented and unusual handshakes** (large PQ ClientHello, HRR, record
   fragmentation, middlebox-compat quirks) need a strong parser test corpus.
   M1 tests cover segmented handshakes and record headers split across
   packets, but only with Go's and OpenSSL's TLS stacks, on loopback.
4. **Latency distortion** from probes on fast operations (tens of µs).
   Confirmed as a real problem in M0; see §10.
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
