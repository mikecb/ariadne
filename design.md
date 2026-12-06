# Ariadne — Design

Status: draft v0.25 (2026-12-04). M0 to M5 are built, and CI passes on
Ubuntu 22.04 and 24.04 (x86_64) and Ubuntu 24.04 (ARM64), and there also
checks other distributions' OpenSSL builds on both architectures, kernels
5.8 to 6.5, both packages (§11), IKE against strongSwan and QUIC against
quic-go (§5.2). Outstanding: real hosts of other
distributions, package signing, and any run against production workloads. M0 changed several decisions;
see `spike/RESULTS.md`. §5, §6 and §8 to §11 describe what was built.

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
- Fleet management (configuring or upgrading agents centrally) and a UI. The
  aggregator (§9) collects records; it does not manage agents.
- Non-Linux platforms.

## 2. Decisions taken

| Topic | Decision |
|---|---|
| Deployment | Host agent first: one static binary, run as a systemd service or one-shot CLI. Also a Kubernetes DaemonSet (§11) that names pods' workloads. Agents can send their records over OTLP to an aggregator, the same binary, which keeps the fleet's inventory (§9). |
| Stack | BPF programs in C (CO-RE), userspace in Go with `cilium/ebpf`. |
| v1 sources | Wire-level TLS and SSH handshakes and kernel crypto, on by default; OpenSSL (`libcrypto`) uprobes, on by default where a probe hit is measured to be cheap. |
| Deferred sources | Libraries other than those in §5 (Botan; §6): detected and reported as a coverage gap, not probed. s2n does its crypto with `libcrypto` and is covered by §5.1. Go `crypto/*`, the JVM, statically linked BoringSSL, GnuTLS, NSS, libgcrypt, libsodium, Mbed TLS and wolfSSL were deferred and are now sources (§5.4, §5.5, §5.7 to §5.10), as are Rust's aws-lc-rs, ring and pure-Rust crypto crates (§5.6). |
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
            │  store (daily files) → exporters: CBOM, JSONL, Prometheus, CLI │
            └────────────────────────────────────────────────────────────────┘
```

Principles:

1. **Cold path only.** Probe setup and asymmetric operations, never per-record
   or per-block functions. A setup function that some callers also use per
   record or per request is probed only in short, cost-capped sampling
   windows (§5.11).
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

As built in M3 (`internal/ossl`, `bpf/ossl.bpf.c`). Tested against OpenSSL
1.1.1w, 3.0.13 (Ubuntu) and 3.5.4 on x86_64.

**On by default where cheap, and per process.** Probes were opt-in until CI
showed a probe hit costing about 1 µs on two machines, against 27–38 µs on
the development VM. Since the cost differs thirtyfold between hosts, the
default (`--openssl-probe auto`) measures it at startup: at or below
`--probe-max-cost` (5 µs) every workload using OpenSSL is probed; above it,
probes stay off and the report says so. `--openssl-probe none` turns them
off, `--openssl-probe-exclude` leaves workloads out, and naming workloads
(`unit:NAME | exe:PATH | comm:NAME | container:ID | namespace:NAME | pid:N | all`) probes
them whatever the cost.

Probes are attached to each process individually, so cost is confined to
probed processes and the budget can remove them from one process without
affecting others. At most `--probe-max-processes` (256) are probed at once.
Each kind of target has its own entry program (OpenSSL's EVP functions, Go
functions, functions known by name, NSS, libgcrypt, symmetric setups), which
the loader picks from the target's cookie, and they share one return
program: a hit runs only its library's argument handling, and the verifier,
which on 5.x kernels has less room, checks six small programs and not one
that holds every library's.
On Linux 6.6 and later a process takes two multi-uprobe links, entry and
return, each covering all thirteen functions. Earlier kernels need a perf
event and a link per function and direction, 52 file descriptors a process,
so there the open-file limit can cap the count below the option, and the
report says so. Function offsets are read from a library once, not once per
process. Measured with 400 OpenSSL processes present at start (Linux 6.18):
all probed in 0.4 s with 800 descriptors; before these changes, 41 s, and
the 20,000-descriptor limit stopped it at 361. Removal is slower, because
recent kernels wait for a grace period per link and re-examine every
process that maps the library: links are closed concurrently, and leaving
400 live processes still takes about a minute. New processes
are picked up on the poll interval; one that starts and exits within an
interval is missed.

**What is probed.** Thirteen public-key entry points in libcrypto, entry and
return: key generation, key agreement, encapsulation and decapsulation,
signing, verification, and public-key encryption and decryption. The setup
of symmetric ciphers and digests is covered separately (§5.11); their update
functions are never probed: M0 counted 108–336 init calls and 264–577 update
calls per handshake.

**What is recorded.** Per workload, operation and algorithm: a count and a
log2 latency histogram, aggregated in the kernel and polled.

- Only the outermost call on a thread is recorded. OpenSSL nests these calls
  (a hybrid KEM is three encapsulations and a derivation; `keygen` calls
  `generate`), and recording each would count the same work several times.
- Calls made with a NULL output buffer are skipped. OpenSSL's own callers ask
  for the output length that way before every real call, which otherwise
  doubles every count.
- `EVP_PKEY_generate` is counted only for key generation, not parameter
  generation.
- KDFs and MACs that travel through the same entry points (HKDF and TLS1-PRF
  through `EVP_PKEY_derive` on 1.1.1, HMAC through signing) are relabelled
  `kdf` and `mac` rather than reported as key agreement or signatures.

**Algorithm identification.** Private struct layouts, in a three-entry table:

| Family | Read | Checked on |
|---|---|---|
| OpenSSL 4 | `EVP_PKEY_CTX.keytype` (offset 24); `EVP_MD_CTX.pctx` at offset 24 | 4.0.3 (Fedora), 4.1.0 (Arch Linux) |
| OpenSSL 3 | `EVP_PKEY_CTX.keytype` (a name string, offset 24); `EVP_MD_CTX.pctx` at offset 40 | 3.0, 3.1, 3.4, 3.5 as built by a dozen distributions (§11) |
| OpenSSL 1.1 | `EVP_PKEY_CTX.pmeth->pkey_id` (a numeric ID, both at offset 0); `EVP_MD_CTX.pctx` at offset 32 | 1.1.1w (from source and Debian 11), 1.1.1k (AlmaLinux 8) |

The offsets are the same on x86_64 and ARM64.

The family is chosen by the library's soname. OpenSSL 4 made `EVP_MD_CTX`
smaller, so applying the OpenSSL 3 offsets to it leaves every signature
`unidentified`; the offset used agrees with the library's own
`EVP_MD_CTX_get_pkey_ctx`. An executable with OpenSSL linked in has no
soname and is told apart by its symbols; one that looks like OpenSSL 4 is
refused, because no such build has been checked. A process that maps a
libcrypto the probes refuse is reported once per library.

The OpenSSL 3 name is what makes PQ algorithms visible: M0 found the numeric
key type is -1 for ML-DSA, while `keytype` reads `ML-DSA-65` and
`X25519MLKEM768` directly. A value that does not look like an algorithm name
is reported as `unidentified`, never passed through, so a layout mismatch is
visible rather than silent. BoringSSL and AWS-LC export the same function
names with different layouts and are refused here; linked into a program
they are probed by name instead (§5.6, §5.7). The per-build offset table from
debuginfo that earlier drafts planned turned out not to be needed for these
fields; it would be for key sizes, which are not reported.

**Cost control.**

- The cost of one probe hit is measured at startup by probing a function in
  the agent itself (27–38 µs on the development VM).
- Each process's probe hits are counted. If hits x cost exceeds the budget
  (`--probe-budget`, default 0.5% of one CPU), probes are removed from that
  process, it is not re-probed, and the report says so. The count is kept
  per CPU and added up at each poll: every hit of every thread of a process
  increments it, and one shared counter would move between cores on each.
  The per-algorithm aggregates are per CPU too, so that threads doing the
  same operation on different cores do not share an entry's cache lines.
  A per-CPU map's memory is its entries times the number of CPUs, allocated
  up front (280 bytes times 8192 entries is 2.3 MB a core), so the loader
  lowers the entry count where that would pass 64 MB, above 28 CPUs: 1872
  entries on 128. Past the count the least recently used are dropped, and
  the report says when the count was lowered.
- Each record carries an estimate of the probe time inside the measurement:
  one hit's worth, plus two for every nested probed call. On the development
  VM that is ~30 µs for a signature and ~270 µs for a hybrid encapsulation,
  whose real cost is far smaller. Records where the operation is under five
  times the estimate are flagged as unreliable.

**Not built.** Key sizes, a handshake bracket (ruled out in M0), detection
of deprecated low-level API use, and ARM64 offsets.

### 5.2 Wire-level TLS and SSH

Library-agnostic view of protocol crypto: covers Java, Go, Rust and static
binaries that §5.1 cannot see.

- **Attach point:** `cgroup_skb` ingress and egress on the root cgroup (v2).
  Covers every local socket including containers, never forwarded traffic, and
  the programs always return "allow". The v2 mount point is discovered from
  the mount table (hybrid hosts put it at `/sys/fs/cgroup/unified`). TC is the
  fallback where cgroup v2 is unavailable (not built).
- **Capture:** per-socket, per-direction state in an LRU map keyed by socket
  cookie. The first payload decides whether a TCP flow is TLS, SSH or
  something to watch briefly for a late TLS start (below). For TLS the program walks record headers in order — including
  headers that straddle packets — and stops at the first record that is not a
  handshake record, so application-data records are never copied; at most
  16 KB per direction. For SSH it copies the first 3 KB per direction (banner
  and KEXINIT; anything after is public key-exchange data or ciphertext and is
  discarded in userspace). A missed segment ends capture for that direction.
  A retransmission that repeats bytes already seen and goes on past them is
  followed from its first new byte. Two segments of one flow can reach the
  hook on different CPUs at once (incoming segments pass it before the
  socket is locked), so a program claims a flow's state with an atomic
  counter before touching it; one that finds it claimed leaves its packet
  alone, which at worst ends that direction as a missed segment, where
  unsynchronised it could misplace a record boundary.
- **Attribution**, by one of two methods chosen at startup:
  - *Direct* (kernel about 6.10 and later): the capture program asks which
    task is running when the first handshake bytes leave the socket.
    Handshake messages are written by the application, so this is the owning
    process. It is an inference, untested under load or with socket hand-off
    between processes.
  - *Connect and accept hooks* (older kernels, where a packet program may
    not ask for the running task): the task is recorded when a socket
    connects (`cgroup/connect4`, `connect6`) or is accepted (fexit on
    `inet_csk_accept`), and looked up by socket cookie. If the accept hook
    cannot attach, only outgoing connections get a process.

  The first CI run found the direct method is rejected on kernel 6.8, which
  the original design had not anticipated. `doctor` and every report say
  which method is in use and what it leaves out. Userspace resolves the pid
  to executable, uid, cgroup, systemd unit and container ID immediately,
  because clients can be short-lived.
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

| Protocol | Extracted | Tested against |
|---|---|---|
| TLS 1.3 | Version, cipher suite, negotiated group (incl. hybrids), client-offered groups and signature algorithms, SNI/ALPN, resumption (PSK), HelloRetryRequest, ClientHello size, hello latency | Go and OpenSSL stacks |
| TLS ≤ 1.2 | As above plus server certificate chain (key type and size, signature algorithm, expiry), ServerKeyExchange parameters | Go and OpenSSL stacks |
| TLS after other data | The same, flagged `upgraded`: STARTTLS, database TLS upgrades, proxy tunnels | An SMTP-style exchange in the test suite |
| QUIC (v1, v2) | The TLS 1.3 handshake inside the Initial packets: everything listed for TLS 1.3 | `golang.org/x/net/quic` (v1), and quic-go v1 and v2, each with and without a Retry (`interop/`) |
| SSH | Offered and negotiated KEX, host-key, cipher, MAC (negotiation is deterministic from both KEXINITs); banner | Go's SSH library |
| IKEv2 | From IKE_SA_INIT: encryption, PRF, integrity, key exchange, RFC 9370 additional key exchanges, RFC 8784 pre-shared key signalling, what the initiator offered | strongSwan 6.1 live (`scripts/test-ike.sh`), its messages replayed in unit tests, and messages built from the RFCs |
| IKEv1 | From phase 1, main or aggressive mode: encryption, hash, group and authentication method | strongSwan 5.9 live, and its messages replayed |

How the later additions work:

- **TLS that starts late.** A TCP flow whose first bytes are not TLS or SSH
  is watched for its next 64 packets in each direction
  (`--tls-upgrade-packets`; -1 never stops). If one of them begins with a TLS
  record carrying a ClientHello or ServerHello, capture starts there with
  the usual handshake-only rule. The bytes before it are examined in the
  kernel and never copied. No per-protocol knowledge is needed, so the same
  mechanism covers SMTP, IMAP, PostgreSQL, MySQL and HTTP `CONNECT`.
- **QUIC.** Initial packets are protected with keys derived from the
  connection ID in the client's first packet, so they can be opened by any
  observer (RFC 9001 section 5.2). The kernel copies datagrams that start
  with an Initial packet; userspace removes the protection, reassembles the
  CRYPTO frames across packets and reads the TLS messages. Anything
  coalesced after the Initial in the same datagram is under real keys and is
  discarded.
- **IKE.** UDP port 500, and 4500 with the NAT-traversal marker. Only the
  first exchange is copied; ESP on port 4500 is ignored. A negotiated
  additional key exchange with ML-KEM is reported as hybrid; ML-KEM as the
  only exchange as `pq`; a classical exchange with a signalled pre-shared
  key as `pq-psk`. A request refused with INVALID_KE_PAYLOAD and repeated
  with another group is one handshake, marked `retried`. An IKEv1 proposal's
  hash is reported as both PRF and integrity, since it serves as both.
  A datagram larger than one event (4 KB) is copied as up to four and put
  back together, so messages up to 16 KB are read whole.
- Only packets of stream and datagram sockets are considered. A raw socket
  sees copies of other sockets' packets (strongSwan's DHCP plugin opens
  one), and without this check each IKE message was recorded twice.
- Datagram copies are rate-limited per CPU, so a flood of Initials or IKE
  requests cannot swamp the agent.

Because §5.1 cannot bracket a handshake, the wire view is the authoritative
per-connection record and the default-on source; library probes enrich it at
process level.

Client-offered lists are kept deliberately: "which peers do not offer a PQ
group" is the core migration-planning question.

Known gaps: TLS that begins more than 64 packets into a connection (by
default), TLS 1.3 and QUIC authentication algorithms when the endpoint is
not a probed OpenSSL, IKEv2 authentication, ECH inner ClientHello, QUIC
versions other than 1 and 2, handshakes completed before the agent started,
IKE messages beyond 16 KB, IKE daemons other than strongSwan (untested), and
kernel-bypass network stacks (DPDK, AF_XDP).

### 5.3 Kernel crypto

As built in M2. The original plan relied on hooking kernel functions. The
development host refuses fentry and LSM programs and has no kprobes, so that
path could not run there (it does in CI); the primary mechanism is now one that needs no
BPF.

| Area | How | Tested against |
|---|---|---|
| Crypto API | `/proc/crypto` reference counts, polled. An algorithm with a count above 1 has live transforms; the count is reported as users. | A live kernel (btrfs mount holding a BLAKE2 transform appears, then disappears on unmount) |
| IPsec | Off by default (`--ipsec`). Netlink dump of security associations: ESP/AH algorithms and key lengths | Empty result on a live kernel only; no host with an SA was available |
| WireGuard | sysfs `DEVTYPE=wireguard`; fixed algorithm suite, classical key agreement | Fixtures only |
| dm-crypt | sysfs for the mapping, then the LUKS1/LUKS2 header on the backing device for cipher, key size and KDF | Headers created by `cryptsetup`, checked against `luksDump`; sysfs layout from fixtures |
| FIPS mode | `/proc/sys/crypto/fips_enabled` | Fixtures only |
| Allocation events | fentry on `crypto_alloc_*` and subsystem marker functions (kTLS, AF_ALG, ...), counted in-kernel by algorithm and task. Opt-in (`--kernel-events`) | CI on kernels 6.8 and 7.0: the hooks attach and a certificate verification shows up as an RSA allocation. Refused on the development VM. No real workload |

Consequences and limits:

- Polling sees transforms that are alive at a poll. Short-lived ones, and
  which process asked for one, need allocation events.
- A template such as `gcm(aes)` holds references on its components, so a
  component can show as used only because something built on it is.
- dm-crypt: the device-mapper table is never read, because it returns the
  volume key. Plain (non-LUKS) mappings and detached headers therefore report
  no cipher.
- IPsec is opt-in because the kernel's netlink reply includes SA key bytes
  and cannot be asked to omit them. Only the algorithm name and key length are used; the key
  bytes are overwritten immediately and never stored or exported. With `--ipsec`
  this is the one place key material enters the agent's memory. IKE runs in userspace and
  is not observed.
- WireGuard pre-shared keys (which add PQ resistance) and fscrypt are not
  inspected.

### 5.4 Go programs (uprobes)

Built in `internal/ossl`, sharing the OpenSSL probes' manager, selection,
budget and BPF programs. It is on wherever those probes are.

- **Detection.** An executable with Go build information. Function addresses
  come from `.gopclntab`, which survives stripping, joined with the ELF
  symbol table, because Go 1.20 and 1.21 abbreviate generic instantiations
  in the former. The table counts addresses from where Go's code starts,
  which is the start of `.text` only when Go linked the program. An
  external linker, used for cgo programs, can put C code first; that is
  the case for k3s, whose API server the probes crashed in the first CI run
  of the Kubernetes DaemonSet (§11), every probe landing 256 bytes early,
  inside other functions. The start is now read from the table's header or,
  where that is left for a relocation to fill, from the runtime's module
  record, which points at the table.
- **What is probed.** One function per operation and algorithm, listed
  newest name first, since `crypto/*` was reorganised in 1.22 and again in
  1.24 (`crypto/internal/fips140`). Where the exported function is a thin
  wrapper the compiler inlines, the inner function is probed instead. For
  generic code the instantiation's name carries the curve.
- **Entry only.** A return probe rewrites the return address on the stack,
  and Go's runtime, which walks and moves stacks, crashes on that. So a call
  is counted when it starts, and is not timed. The algorithm is a number in
  the probe's cookie, and for public-key operations nothing is read from the
  process (for symmetric setup, see §5.11).
- **After the stack check.** A Go function that needs more stack calls the
  runtime and then starts again from its first instruction, which would
  count that call twice. The probe is placed on the instruction after the
  prologue's stack check, recognised on amd64 and arm64. A function whose
  prologue is not recognised is not probed, and a program where fewer than
  half are recognised is not probed at all: its addresses are wrong, and a
  probe inside an instruction crashes the program.
- **Checked** against a program doing a known number of each operation,
  built by Go 1.20, 1.21, 1.22, 1.23, 1.24, 1.25 and 1.26, by the current
  toolchain stripped, and by it with cgo's external linker and stripped:
  the counts are exact. CI runs three of the older ones.
- **Limits.** A call inlined in a build this was not tried on is missed, so
  counts are a lower bound. No latency, no symmetric ciphers or digests, no
  key sizes. `golang.org/x/crypto` and other modules are not probed. In a
  stripped Go 1.20 or 1.21 program ECDH has no curve.

### 5.5 JVMs (flight recorder)

Built in `internal/jvm`. Off unless workloads are selected with `--java`,
because unlike every other source it asks the observed process to do
something.

- **Why not uprobes.** JIT-compiled code has no stable addresses, and the
  JDK's providers are Java, not a native library.
- **Mechanism.** HotSpot's attach protocol, spoken directly: a Unix socket
  `.java_pid<pid>` in the JVM's temporary directory, reached through
  `/proc/<pid>/root` and named by the PID in the JVM's own namespace. If it
  is absent, an `.attach_pid<pid>` file and `SIGQUIT` make the JVM create
  it. Over it go `jcmd` commands: `JFR.start` an in-memory recording named
  `ariadne` whose settings file enables only `jdk.SecurityProviderService`,
  `JFR.dump` on each collection, `JFR.stop` at the end. The dump is parsed
  by a reader of the JFR chunk format written for this (metadata, constant
  pools, stack traces); no JDK is needed on the agent's side.
- **What the event says.** A provider service was asked for: its type
  (`Signature`, `KeyAgreement`, `Cipher`, …), algorithm and provider, and
  the stack that asked. That is a request, at most one per operation and
  usually fewer, so records are marked as requests and the report shows the
  count with a `+`.
- **Availability checks.** The TLS stack looks up every algorithm it knows
  when it loads, RC4 and DES included, to see which exist. Those are told
  apart by their stack (a static initialiser or an `is…Available` method in
  the JSSE, Bouncy Castle JSSE or Conscrypt packages) and dropped.
- **Refusals.** No signal is sent to a process that does not catch
  `SIGQUIT`, that was started with `-XX:+DisableAttachMechanism`, or that is
  not HotSpot. Files are created exclusively, without following links, and
  given to the JVM's user; a dump is read only if it is a regular file
  owned by that user.
- **Cost.** One recorded event per provider lookup, with a stack trace, in
  the JVM's memory; a dump per interval. At most 64 JVMs are recorded at
  once. Not measured under load.
- **Checked** on OpenJDK 11.0.33, 17.0.21, 21.0.13 and 25.0.5, with the JVM
  running as another user, including a TLS handshake whose key agreement
  and signature check must be reported while the availability checks are
  not, and in a container. JDK 8 (no such event) is reported as
  unsupported. The refusals are tested.
- **Limits.** Requests, not uses. No key sizes or curves. Anything before
  the recording started or after the last collection of a JVM that then
  exits. A `Cipher` can appear under both its transformation and its
  algorithm. Left behind in the JVM: the attach listener, and an empty
  flight recorder directory until it exits. If the agent is killed, the
  recording stays on until the next run finds and stops it.

### 5.6 Rust programs (uprobes)

Built in `internal/ossl` (`rustbin.go`), on the same manager as §5.1 and
§5.4. It covers aws-lc-rs and ring, the two crypto providers of rustls,
and the pure-Rust public-key crates: RustCrypto's (`elliptic-curve` with
`p256` and the other curves, `ecdsa`, `rsa`, `ml-kem`) and the dalek ones
(`ed25519-dalek`, `x25519-dalek`).

- **Detection.** Symbols with the prefix each library's build puts on its C
  code, `aws_lc_0_47_0_` or `ring_core_0_17_14_`, which also gives the
  version reported. A pure-Rust crate is found by its functions alone, and
  its version from its source paths in the executable's read-only data,
  where they are (often not). There is no fallback for a stripped
  executable: Rust has nothing like Go's function table.
- **Named functions.** As for Go, the algorithm comes from which function
  was called. Unlike Go, return probes are safe, so calls are timed, and
  the rule of §5.1 that only the outermost probed call on a thread is
  recorded lets an operation list every function that may implement it.
  - aws-lc-rs: AWS-LC's own C functions below the EVP layer, such as
    `ECDSA_do_sign`, `X25519_keypair`, `ml_kem_768_encapsulate`. The EVP
    layer above would need AWS-LC's struct layouts to name an algorithm.
  - ring: mostly Rust functions, such as
    `ring::ec::suite_b::ecdh::p256_ecdh`. ring's algorithms are tables of
    function pointers, so these cannot have been inlined away.
  - pure-Rust crates: the crate's generic functions, compiled into the
    calling program once per type, such as
    `elliptic_curve::ecdh::diffie_hellman::<p256::NistP256, ...>`, and
    trait methods such as `<rsa::oaep::Oaep as PaddingScheme>::encrypt`.
    Where a build inlined one, the next one listed may still be there
    (ML-KEM encapsulation falls back to the K-PKE encryption inside it,
    which a decapsulation also calls but, being nested, is not counted).
    A key pair is counted when its public key is computed (for EC, the
    generator multiplication, which Rust 1.100 kept where it inlined every
    function that draws the secret scalar), and not inside an agreement or
    signature, where that multiplication is nested.
    PKCS #1 v1.5 encryption is often inlined whole except for its padding
    function, which is then probed at entry and counted without a time
    (cookie bit 43); a record that includes such counts is marked untimed.
- **Rust names.** Symbols are demangled (`ianlancetaylor/demangle`, both
  the legacy and v0 schemes) and reduced to a path without type arguments,
  `<X<T>>::f` written `X::f`, so one spec matches both manglings. A spec
  can use `*` for a part (an implementing type) and require text in the
  full name (`|Secret` for `From<&StaticSecret>`). Only symbols mentioning
  a probed crate are demangled. Closures do not match.
- **Curves.** Where one function serves every curve:
  - ring has a function per curve further down (a scalar multiplication,
    a scalar inversion). These are probed at entry as *markers*: a marker
    is not an operation, it labels the operation it is reached from. About
    one extra probe hit per operation.
  - AWS-LC's per-curve functions are too hot for that (about 40 hits per
    operation when tried). Instead the probe reads the first field of the
    `EC_KEY` argument, a pointer to the key's curve, and looks it up in a
    map of where that process keeps AWS-LC's built-in curves, which the
    loader fills from the symbol table and the process's load address.
    One pointer is read; an unknown one leaves the algorithm as `ECDSA`.
  - In a pure-Rust crate, the v0 mangling (Rust 1.97's default, not 1.90's)
    keeps a generic function's type arguments, so the curve (`NistP256`)
    or ML-KEM parameter set (`MlKem768Params`) is read from its name when
    probes are placed and carried in the cookie (bits 48-63). The legacy
    mangling drops them, and such operations are reported as `ECDSA`,
    `ML-KEM`.
- **Checked** on x86_64 with aws-lc-rs 1.19, ring 0.17.14, and `p256`/`p384`
  0.13, `ecdsa` 0.16, `rsa` 0.9, `ml-kem` 0.2, `ed25519-dalek` 2 and
  `x25519-dalek` 2, built by Rust 1.90 (legacy mangling), 1.97 and 1.100
  (v0):
  exact counts from a program doing a known number of each operation (for
  the pure-Rust one, without curves under the legacy mangling), and from
  three full handshakes between a
  rustls 0.23 client and server on each provider, with the ML-KEM hybrid
  group on aws-lc-rs. A stripped copy must be left alone and still be
  listed by §6. CI runs the same on ARM64.
- **Limits.** Stripped programs. Other versions of either library were not
  tried, and AWS-LC's internal function names can change. The FIPS build of
  AWS-LC and the `boring` crate were not tried. In the pure-Rust crates
  what is inlined depends on the build (in the ones checked, PKCS #1 v1.5
  decryption is not seen, and its encryption is counted untimed); a key
  whose public key is never computed is not counted, one loaded from its
  secret bytes is; ML-DSA, SLH-DSA and
  `k256`'s ECDSA were not tried. Symmetric ciphers, digests and key sizes
  are not reported. A hybrid key exchange is reported as its parts.

### 5.7 BoringSSL (uprobes)

Built in `internal/ossl` (`rustbin.go`), on the same named-function
probes as AWS-LC in §5.6, of which BoringSSL is the ancestor.

- **Detection.** An executable (no `DT_SONAME`) whose symbol table defines
  `BORINGSSL_self_test` and nothing of AWS-LC's. Its functions have no
  prefix and the program carries no version, so none is reported. A
  shared BoringSSL is left to §5.1, which refuses it: the curve lookup
  below would need the library's own load address.
- **Functions.** Those it shares with AWS-LC from the OpenSSL interface
  (`ECDSA_sign`, `X25519_keypair`, `RSA_sign_pss_mgf1`, ...), and its own
  post-quantum ones (`MLKEM768_encap`, `MLDSA65_sign`,
  `SLHDSA_SHA2_128S_sign`).
- **Curves.** As for AWS-LC, from the key's curve pointer and the
  addresses of the built-in curves (`EC_group_p256_storage`, a C++
  file-local name, `_ZL21...`, since BoringSSL moved to C++). In current
  BoringSSL that pointer is the key's second field, after a reference
  count; the probe tries both.
- **TLS key shares.** BoringSSL's TLS stack does ECDH on the NIST curves
  with `EC_POINT_mul(group, r, n, q, m, ctx)`, not `ECDH_compute_key`.
  The probe (cookie bit 44) counts it as a key generation when only `n`
  is given (the generator times a secret), an agreement when only `q` is
  (a peer's point times a secret), and neither when both are. The curve
  is the first argument.
- **Checked** on x86_64 at commit 1008a51 (December 2026): exact counts
  from a C program doing a known number of each operation, and lower
  bounds met by TLS 1.3 handshakes between a client and server over
  X25519MLKEM768, P-256 and X25519. CI builds the same commit on ARM64.
- **Limits.** Stripped programs, which §6 does not list either. Go's
  `GOEXPERIMENT=boringcrypto` build, a 2022 FIPS BoringSSL prefixed
  `_goboringcrypto_`: Go reaches it through generic entry points
  (`EC_POINT_mul`, `EVP_PKEY_encrypt`), allocates its curves on the heap,
  and some of Go's own probed RSA functions wrap the same calls, so it is
  not probed. Older BoringSSL releases were not tried.

### 5.8 GnuTLS and NSS (uprobes)

Built in `internal/ossl` (`sharedlib.go`). Both are shared libraries
whose exported functions say enough to name the operation, so they are
probed by their dynamic symbols, stripped or not, and timed with return
probes. `attach` takes each mapped `libhogweed.so*`, `libleancrypto*`
and `libnss3.so` as candidates beside `libcrypto`.

- **GnuTLS** does public-key arithmetic with Nettle. The probes are named
  targets (§5.6) on `libhogweed`'s exports: RSA (PKCS #1, PSS, OAEP, and
  key generation), DSA, ECDSA, ECDH (`nettle_ecc_point_mul`), X25519,
  X448, Ed25519 and Ed448. An ECC scalar or point starts with a pointer
  to its curve, and Nettle exports its curves (`_nettle_secp_256r1`, ...)
  as dynamic objects; their addresses are relocated by the library's own
  load address, from the process's first mapping of the file. The version
  reported is `libhogweed`'s, from its file name. Not covered: GOST.
- **leancrypto** does GnuTLS's ML-KEM and ML-DSA where GnuTLS is built
  with it (`--with-leancrypto`). GnuTLS calls its generic functions
  (`lc_kyber_keypair`, `lc_kyber_enc`, `lc_dilithium_sign`, ...), which
  take the parameter set as an enum argument (key generation) or as the
  first field of the key, ciphertext or signature. Cookie bit 46 or 45 says
  which (§5.10 describes the mechanism, which these targets were the first
  to use), and userspace turns the enum (1 to 3) into `ML-KEM-768` and so
  on. The
  per-set ML-DSA functions, which the generic ones call, are named
  targets too, for programs that call them directly; nested in a generic
  call they are not counted again. The version is the release, from the
  file name.
- **NSS** does its arithmetic in freebl behind softoken, which export only
  their function tables. The probes are on the PK11 functions of
  `libnss3.so` that NSS's TLS calls, flavor 18. Each target says which
  argument is a PKCS#11 mechanism, which is a `SECKEYPrivateKey` or
  `SECKEYPublicKey` (whose `keyType` is read), and one more read by mode:
  a public key's curve (its DER-encoded parameters) or Kyber parameter
  set, the DER curve OID of an EC key generation, or a ciphertext's
  length. These are public structures of NSS's API (`keythi.h`) and keep
  their layout across releases. Userspace turns mechanism, key type and
  OID into an algorithm. The version is the `3.xx` string NSS keeps in
  its read-only data.
- **Checked** in CI with the Nettle and NSS of Ubuntu 22.04 and 24.04
  (Nettle 3.9.1, NSS 3.98), on x86_64 and ARM64: a C program doing a known
  number of each operation gives exact counts with Nettle and at least
  those with NSS. Servers of each (`gnutls-serv`, `selfserv`), probed
  through TLS 1.3 handshakes with Go clients over X25519 and P-256 with an
  ECDSA certificate and TLS 1.2 handshakes with RSA key transport, have
  each of their key shares, agreements, signatures and RSA decryptions
  counted. leancrypto 1.9.1, built from source
  (`scripts/build-leancrypto.sh`), gives exact counts from a C program
  calling it as GnuTLS does. Not checked: a GnuTLS built with leancrypto
  (no Ubuntu release builds one), other distributions' builds.
- **Limits.** An NSS signature has no curve: the private key does not
  carry it in a public structure. Static links of any of these libraries,
  leancrypto's included. NSS's Kyber parameter sets after 3.98 are
  reported as `ML-KEM`. leancrypto's SLH-DSA and its own hybrids are not
  probed.

### 5.9 libgcrypt (uprobes)

Built in `internal/ossl` (`gcrypt.go`), flavor 19. GnuPG is the main
user: `gpg-agent` holds private keys and does key generation, signing and
decryption for `gpg`, which itself only verifies and encrypts, in
processes too short-lived to probe. libssh's gcrypt flavor, cryptsetup
and systemd's journal sealing use it too. `attach` takes each mapped
`libgcrypt.so*` as a candidate.

- **Targets** are its exported public-key functions: `gcry_pk_genkey`,
  `gcry_pk_sign`, `gcry_pk_hash_sign`, `gcry_pk_verify`,
  `gcry_pk_hash_verify`, `gcry_pk_encrypt`, `gcry_pk_decrypt`,
  `gcry_ecc_mul_point` (X25519 and X448; a NULL point is the generator,
  and the call a key generation), and from 1.11 `gcry_kem_keypair`,
  `gcry_kem_encap` and `gcry_kem_decap`. Each is timed with a return
  probe. Internally libgcrypt calls its own `_gcry_` functions, so one
  call is one operation.
- **Algorithm.** Keys and key-generation parameters are S-expressions,
  stored as tokens: `ST_OPEN` (3) for a list, and `ST_DATA` (1), a 16-bit
  length and the bytes for an atom (`sexp.c`, unchanged since 1.2). The
  kernel side reads the outer list's name, then the algorithm's
  (`rsa`, `ecc`, `dsa`, `elg`, ...) into the record's name, and if the
  algorithm's list starts with `(curve NAME)`, the curve, as libgcrypt and
  GnuPG write keys. Nothing after the curve is read. Userspace maps
  libgcrypt's curve names, aliases and OIDs to the names used elsewhere,
  and an elliptic-curve key used with `gcry_pk_encrypt` or
  `gcry_pk_decrypt` to ECDH, a key agreement. The KEM functions and
  `gcry_ecc_mul_point` take an enum (`gcry_kem_algos`, `gcry_ecc_curves`),
  which goes into the nid with what kind it is.
- **Version** from the banner libgcrypt keeps in its read-only data
  ("This is Libgcrypt 1.10.3 ...").
- **Checked** in CI with Ubuntu 22.04's and 24.04's libgcrypt (1.9.4 and
  1.10.3; the `hash_` functions are from 1.10),
  on x86_64 and ARM64, and with 1.11.0 built from release tarballs
  (`scripts/build-libgcrypt.sh`) for ML-KEM-768: a C program doing a
  known number of each operation as GnuPG calls them gives exact counts.
  A `gpg-agent` probed while `gpg` generates Ed25519, X25519 and P-256
  keys, signs and decrypts has each counted (at least once per request:
  `gpg` also has the agent sign the keys it makes).
- **Limits.** A key that does not start with its curve (explicit curve
  parameters) has no curve. RSA padding is in the data, which is not read.
  GnuPG 2.5's ML-KEM composite is two calls, ML-KEM and ECDH, and is
  counted as two operations, not as one hybrid. Static links are not
  probed.

### 5.10 libsodium, Mbed TLS and wolfSSL (uprobes)

Built in `internal/ossl` (`otherlibs.go`) as named targets (§5.6) on the
shared libraries' dynamic symbols, timed with return probes. `attach`
takes each mapped `libsodium.so*`, `libmbedcrypto.so*` and `libwolfssl.so*`
as a candidate. The version is the release string each keeps in its
read-only data (`1.0.18`, `Mbed TLS 2.28.8`, `wolfSSL 5.6.6`).

- **libsodium**'s functions each name one algorithm: X25519 for the box,
  sealed box, key exchange and scalar multiplication functions (a box is
  counted as an agreement), Ed25519 for signing.
- **Curves and parameter sets** are numbers in the structures the calls
  are given. A target can say where its number is (cookie bits 45 and 46,
  formerly leancrypto's): the argument itself (bit 46), or a 4-byte or
  1-byte (bit 56) value at a byte offset (bits 48 to 55) into the
  structure an argument points at, after following the pointer in one of
  its 8-byte fields first (bits 57 to 62) if that is not zero. The kernel
  side puts the number, marked, into the nid's upper half, and userspace
  looks it up in the target's table: Mbed TLS's `mbedtls_ecp_group_id`,
  wolfSSL's `ecc_curve_id`, ML-KEM types and ML-DSA levels, leancrypto's
  enums. A number not in the table leaves the algorithm unqualified
  (`ECDSA`).
- **Mbed TLS.** The probes are on `libmbedcrypto`'s ECDSA, ECDH (context
  and group functions), RSA and DHM functions, which both its TLS and the
  `mbedtls_pk_*` layer call. A group, ECDSA context and (with the legacy
  ECDH context, as 2.28 builds have it) ECDH context all start with the
  group id. Key generation by group id takes it as an argument.
- **wolfSSL.** The probes are on wolfCrypt's ECC, X25519, X448, Ed25519,
  Ed448, RSA and DH functions, which its TLS calls. An `ecc_key`'s third
  field points at its curve's `ecc_set_type`, whose id is at byte 4. From
  5.8 the ML-KEM functions (`wc_MlKemKey_*`, whose key starts with its
  type, 0 to 2, or 0x10 to 0x12 for the original Kyber) and ML-DSA
  functions (`wc_dilithium_*`, whose key has its level, 2, 3 or 5, at byte
  2) are probed. Before 5.8 the same functions were `wc_KyberKey_*`, whose
  type values meant Kyber or ML-KEM depending on the build, and they are
  reported as `KYBER768/ML-KEM-768`.
- **Checked** in CI with Ubuntu 22.04's and 24.04's builds (libsodium
  1.0.18, Mbed TLS 2.28.8 and wolfSSL 5.6.6 on 24.04), on x86_64 and ARM64,
  and with wolfSSL 5.8.2 built from its release tag
  (`scripts/build-wolfssl.sh`) with ML-KEM and ML-DSA: a C program doing a
  known number of each operation gives exact counts. Servers of Mbed TLS
  (TLS 1.2: ECDHE over X25519 and P-256 with an ECDSA certificate, RSA key
  transport) and wolfSSL (TLS 1.3 over X25519 and P-256 with an ECDSA
  certificate, TLS 1.2 ECDHE with an RSA one), probed through handshakes
  with Go clients, have each key share, agreement, signature and RSA
  decryption counted.
- **Limits.** Mbed TLS 3's context layouts are not checked, and 4.0
  moved the crypto to TF-PSA-Crypto, which is not probed. wolfSSL's ML-DSA
  calls with a context have no parameter set. Static links are not
  probed. Botan, whose API is C++, is not probed; s2n uses `libcrypto`.

### 5.11 Symmetric ciphers and digests

Built in `internal/ossl` (`symmetric.go`) as a probe kind of its own
(flavor 20), in the same programs and the same nesting check as the
public-key probes. Only setup is probed, the call that gives a context its
algorithm and key, as op `cipher` or `digest`. Nothing is timed: a setup's
cost says nothing about the algorithm.

**Which functions, and how often.** M0 ruled out probing every init call.
The record layers are the reason: OpenSSL's TLS 1.3 and QUIC set each
record's nonce with `EVP_CipherInit_ex(ctx, NULL, NULL, NULL, nonce, enc)`,
its 3.x CTR-DRBG rekeys AES-256-ECB and AES-256-CTR on every generate
through the same function, OpenSSL 4's DTLS 1.3 masks record numbers through
`EVP_CipherInit_ex2`, and BoringSSL's TLS CBC suites set each record's IV
through `EVP_EncryptInit_ex`. Hashing is everywhere: one TLS 1.3 handshake
sets up hundreds of digests through HMAC and HKDF. So:

| | OpenSSL 1.1, 3, 4 | BoringSSL (linked in, §5.7) |
|---|---|---|
| **Continuous** | `EVP_{Cipher,Encrypt,Decrypt}Init`, `EVP_{Encrypt,Decrypt}Init_ex`, `EVP_{Encrypt,Decrypt}Init_ex2` | `EVP_AEAD_CTX_init`, `EVP_AEAD_CTX_init_with_direction`, `EVP_{Cipher,Encrypt,Decrypt}Init` |
| **Sampled** | `EVP_CipherInit_ex`, `EVP_CipherInit_ex2`, `EVP_DigestInit`, `EVP_DigestInit_ex`, `EVP_DigestInit_ex2` | `EVP_{Cipher,Encrypt,Decrypt}Init_ex`, `EVP_DigestInit`, `EVP_DigestInit_ex` |

A cipher setup with a NULL key sets an IV or a nonce and is not counted.
Wrappers and the functions they call (`EVP_EncryptInit_ex` calls
`EVP_CipherInit_ex`) count once, through the nesting check. BoringSSL's TLS
installs each record key once, through `EVP_AEAD_CTX_init_with_direction`,
so its record ciphers are counted continuously; OpenSSL's TLS installs them
through `EVP_CipherInit_ex`, so they are only seen in windows. The OpenSSL
TLS server's session tickets (AES-256-CBC, two per TLS 1.3 handshake) are
counted continuously.

**Sampling windows.** Each probed process gets a window at the first poll
after it is probed, and then at most every `--probe-sample-every` (default
10 minutes). The sampled functions are attached in every due process at
once (at most 32 per poll), for up to one second, while `Poll` waits; their
hits are charged to their own counter, not to the probe budget. A window
closes early in a process where it has cost more than 20 ms of CPU. The
next waits until the window's cost is at most half the budget over the
interval. Records from windows have `sampled: true`: the algorithm is in
use, the count is what one window saw.

Attaching and removing probes while a process runs needs care with
nesting. Return probes are attached before entry probes and closed after
them (for every probe kind), or a call made in between is entered and never
left, and every later call on that thread is taken for a nested one; with
return probes going first, a return without its entry is ignored. A thread
inside a sampled call when its window closes will not be seen to return,
so the kernel side keeps how much of each call's nesting depth came from
window probes, and the loader takes it back out after closing them. A
window's probes attach and detach one function at a time, even through one
multi-uprobe link, and in between a function can be seen without the one
it is called from (AES-GCM's CTR mode without AES-GCM, in RustCrypto). So
window probes only count while the process is in `windows_open`, which the
loader sets once all of them are attached and clears before any is
detached; and a window probe's return is only followed where an entry
through a window probe was seen. An untimed named call is entered too, so
that what it calls is not counted again.

**Algorithm.** `EVP_CIPHER` and `EVP_MD` start with their NID, in every
OpenSSL version and in BoringSSL, including algorithms fetched from an
OpenSSL 3 provider, which set the legacy NID. With a NULL algorithm
argument the context's own is used: the first field of `EVP_CIPHER_CTX`
and of OpenSSL's `EVP_MD_CTX`, and field 240 of BoringSSL's `EVP_MD_CTX`,
after its state. NIDs are named by OpenSSL's long names in capitals
(`AES-256-GCM`, `CHACHA20-POLY1305`, `DES-EDE3-CBC`, `SHA384`); BoringSSL's
NIDs agree below 948 and are mapped separately above. BoringSSL's
`EVP_AEAD` has no NID; it is known by its address, from the variables the
`EVP_aead_*` functions return (`EVP_aead_aes_128_gcm_tls13_storage`,
`aead_chacha20_poly1305`, and FIPS builds' `bcm_` names), listed per
process in the same map as the curves.

**Other libraries.** Nettle (GnuTLS), libgcrypt, NSS, Mbed TLS, wolfSSL
and libsodium are probed through their exports (`symlibs.go`), with the
same flavor and windows. A cookie with bit 63 set says the library and the
function's place in its list, and up to two numbers to read: an argument,
or four bytes (or one) behind it, or (bit 62) an address looked up in the
process's map of known algorithm objects, whose value replaces it (0 if it
is not there). The record's nid holds them, and
userspace names the algorithm from the function and the numbers. Most of
these functions are named for their algorithm and nothing is read:

| Library | Continuous | Sampled | Read |
|---|---|---|---|
| Nettle (`libnettle`) | each mode's key setup (`gcm_aes256_set_key`, `chacha_poly1305_set_key`, CCM, EAX, OCB, SIV, XTS); DES, 3DES, RC4, RC2, Blowfish, CAST5 keys | bare AES, Camellia, Serpent, Twofish, SM4, ChaCha20 and Salsa20 key schedules; `*_init` of each digest | key length, for the generic functions |
| libgcrypt | `gcry_cipher_open` | `gcry_md_open`, `gcry_md_enable`, `gcry_md_hash_buffer(s)` | cipher and mode numbers; digest number |
| NSS | `PK11_CreateContextBySymKey` | `PK11_Encrypt`, `PK11_Decrypt`, `PK11_CreateDigestContext`, `PK11_HashBuf` | the mechanism; `PK11SymKey.size` (byte 88); a SECOidTag |
| Mbed TLS | `mbedtls_cipher_setup` | `mbedtls_{sha1,sha256,sha512,md5,ripemd160}_starts(_ret)`, `mbedtls_sha3_starts` | the cipher description's type; `is224`, `is384`, the SHA-3 id |
| wolfSSL | `wc_Aes{Gcm,Ccm,Ctr,Xts}SetKey`, `wc_AesSetKey`, `wc_CamelliaSetKey`, DES, 3DES and RC4 keys | `wc_Chacha_SetKey`, `wc_(X)ChaCha20Poly1305_*`, `wc_Init*` digests | key length |
| libsodium | `crypto_aead_aes256gcm_beforenm`, secret streams' `init_push` and `init_pull` | its AEADs and secret boxes, `crypto_generichash`, `crypto_hash_sha256/512` | nothing |

The split follows how each is called. GnuTLS sets each record key once
through Nettle's mode functions, but its random generator rekeys ChaCha20
per request, and every mode calls the bare key schedules; wolfSSL's TLS
rekeys ChaCha20 per record for Poly1305; libsodium takes the key with every
message. libgcrypt's exported functions are only called from outside it,
since its own code calls internal ones. Weak ciphers are counted
continuously where they can be. A bare key schedule's algorithm has no
mode (`AES-256`).

**Go and Rust programs.** Go's probes (§5.4) stay entry-only. A Go
cookie may name one integer argument by Go's register ABI (RAX, RBX, RCX,
RDI on amd64; X0 to X3 on arm64), whose value, or with bit 44 the byte at
an offset in what it points at (plus 0x100, so a failed read shows), goes
into the nid above the target's index; bit 15 marks a probe attached only
in windows, charged to the windows' counter as flavor 20's are. A Go
function that calls nothing has no stack check, and is probed at its
first instruction only in a binary where another target's check was found
where the runtime's table says.

| | Continuous | Sampled | Read |
|---|---|---|---|
| Go 1.20 to 1.26 | `crypto/aes.NewCipher` (every AES mode, crypto/tls's included), `crypto/tls.aeadChaCha20Poly1305`, `crypto/des.NewCipher`, `NewTripleDESCipher`, `crypto/rc4.NewCipher` | SHA-2's `(*digest).Reset` (which every `New`, `Sum` and `Reset` calls), MD5's and SHA-1's `(*digest).checkSum` | the key's length (the slice's second word); SHA-256's `is224` (byte 112), SHA-512's `function` or, from 1.24, `size` (byte 208) |
| aws-lc-rs | BoringSSL's, under AWS-LC's prefix (`aws_lc_0_47_0_EVP_AEAD_CTX_init`) | BoringSSL's, and `SHA1`, `SHA224` to `SHA512_256` (its one-shot digests) | as BoringSSL, with the digest first in `EVP_MD_CTX` |
| ring | `ring::aead::algorithm::aes_gcm_init_128`, `aes_gcm_init_256`, `chacha20_poly1305_init` (flavor 17, untimed) | `ring::digest::digest`, `ring::digest::Context::new` (flavor 20, ring's code 10) | the `&'static Algorithm` argument (RSI on x86_64, X1 on arm64), looked up by address (bit 62) among `ring::digest::SHA1_FOR_LEGACY_USE_ONLY`, `SHA256`, `SHA384`, `SHA512`, `SHA512_256` |
| RustCrypto | `des::des::gen_keys` (`DES/DES-EDE3`: a 3DES key runs it three times) | the `*crypt*` methods of `<aes_gcm::AesGcm<…> as aead::…>`, `AesGcmSiv`, `ccm::Ccm` and `<chacha20poly1305::ChaChaPoly1305<…> as aead::…>`; `<aes::…::AesN as cipher::block::Block…>::*crypt_with_backend*` called back by `ctr`, `cbc`, `cfb-mode` and `ofb`; `xts_mode::Xts128::*crypt_*` (`encrypt_sector` and the rest); AES's key schedule (`aes::ni::aesN::expand_key`, `aes::armv8::expand::expand_key`, `aes::soft::fixslice::aesN_key_schedule`, `<aes::…::AesN… as KeyInit>::new`); ChaCha20's and XChaCha20's `apply_keystream`, `process_with_backend` and XChaCha20's `new`; `sha2::sha256::compress256`, `sha2::sha512::compress512`, `sha1::compress::compress`, `md5::compress::…`, `keccak::p1600`/`f1600`, `blake2::Blake2{b,s}VarCore::new_with_params` (flavor 17, bit 15) | nothing: the cipher and key size are in the demangled name's generic arguments (`Aes256,`, `XChaChaCore<`) |

Go's AES records name the key size and not the mode: `NewCipher` is where
the key is, and the mode is built on the block it returns. MD5 and SHA-1
are counted where a hash is finished, because their setup is inlined into
`New` and `New` into its callers; single DES is missed in a release that
inlines `des.NewCipher` everywhere (1.22). x/crypto's ChaCha20-Poly1305
outside crypto/tls is inlined into its callers and not seen. AWS-LC's
symmetric probes need only its prefix, so a program that uses aws-lc-rs
for nothing else is covered; its AEADs are known by address as BoringSSL's
are, from the prefixed `EVP_aead_*_storage` and the unprefixed
`aead_chacha20_poly1305`. ring's AEADs are tables of function pointers, so
their key setup is never inlined. ring's digests are found by the
algorithm object passed to them: the `STT_OBJECT` symbols of the five
digests go into the groups map, as BoringSSL's AEADs do. RustCrypto's
AEADs take the key with every message, so they are probed in windows like
libsodium's; each instance is its own monomorphised function, and a
target's `|token` (a substring of the full demangled name, generics
included) names its cipher. A program built with the older mangling has
no generics in its symbols, and its AES-GCM has no key size. RustCrypto's
digests are generic over their block buffers, and only their compression
or setup functions are shared code that is not inlined: SHA-2's serve two
sizes each (`SHA224/SHA256`, `SHA384/SHA512`), Keccak serves SHA-3, SHAKE
and cSHAKE, and the count is of calls (each a batch of blocks), not hashes.
RustCrypto's block modes are inlined into their callers too, but the AES
they run on is called back through a function compiled for the CPU's AES
instructions, whose generic arguments name the mode's closure
(`ctr::backend::Closure`, `cbc::encrypt::Closure`, `cfb_mode::…`,
`ofb::…`) and the key size; XTS keeps a function of its own per sector,
generic over the cipher, whose two keys are each its size (`AES-128-XTS`). With
the software AES (the aes crate's default on arm64) nothing stops that
function being inlined, and a build may leave a mode nothing to probe. AES's
key schedule is shared code; like Nettle's bare key schedules it has no
mode, and every AES mode runs it (AES-GCM-SIV per message, inside its
probed encryption). ChaCha20 on its own is told from ChaCha8 and ChaCha12
by its rounds, a typenum in its generic arguments. DES's key schedule is
the only part of `des` left a function; 3DES runs it for each of its three
keys, and both are weak, so it is counted continuously as `DES/DES-EDE3`.
CFB8, PCBC and the other block ciphers are not probed. md-5 marks
its compression `#[inline]`, and a build can leave nothing of it. A named
(flavor 17) target with bit 15 is attached only in windows, as flavor 20's
sampled ones are.

Only what the library itself reads is read: a probe cannot fault a page in,
and a page the process has not touched reads as nothing. Mbed TLS's cipher
descriptions hold their names, but those strings are never read by Mbed TLS
and the first attempt to read them lost the first calls of each cipher;
their type number is read instead. Its position and its enum changed: an
int at byte 0 until 3.4, the byte at 10 (a bit field) from 3.5; the enum of
2.x had Blowfish and ARC4, which 3.0 removed, and 3.1 added the CCM\*
ciphers. One target per layout is listed, and the library's version (from
its read-only data) picks one; 2.16 to 3.6 are covered, and without a
version the cipher setup is not probed. NSS keeps a key's size in
`PK11SymKey.size`, set when a key is derived with a size, as its TLS
derives record keys, or generated; where it is 0 the name has no size
(`AES-GCM`). libnettle's version is reported as libhogweed's: both count
Nettle's releases, the first two higher.

Two gaps are known. GnuTLS does AES with its own code on CPUs with AES
instructions (x86 AES-NI, Armv8 crypto extensions), which exports nothing,
so the AES of its TLS records on most servers is not seen; its
ChaCha20-Poly1305 and its digests go through Nettle and are. Mbed TLS built
with `MBEDTLS_USE_PSA_CRYPTO` sets record ciphers up through PSA, which is
not probed.

**Classification.** `symmetric-ok` for AES, ChaCha20, XChaCha20, Salsa20,
XSalsa20, AEGIS, Camellia, ARIA, SM4, SEED, Serpent, Twofish, SHA-2, SHA-3,
SHAKE, BLAKE2, SM3, Streebog and Whirlpool; `symmetric-weak` for
DES and 3DES, RC2, RC4, RC5, Blowfish, CAST5, IDEA, MD2, MD4, MD5, MDC2,
SHA-1 and RIPEMD-160. A quantum computer at most halves a symmetric key's
strength, and NIST keeps AES-128 and SHA-256; `cnsa-2.0` asks for more (§8).
ECB is not marked: it is how the random generator and key wrapping build
their modes.

**Budget.** Over budget, a process first loses its continuous symmetric
probes and keeps the public-key ones, with a notice; only if it is still
over is everything removed.

**Checked** on the runner's OpenSSL 3.0 by a C program that sets up a
known number of ciphers through each continuous function, including IV
changes that must not count and an OpenSSL 3 fetched cipher, and then runs
the sampled functions through a window; through the OpenSSL server
handshake test (§5.1), which in every distribution image (§11) checks
the ticket encryption count and, in a window, the TLS record cipher and the
handshake digest; on BoringSSL by its C program (exact counts of AEAD
and `EVP_CIPHER` setups) and its TLS handshakes (record keys); and on the
runner's Nettle, libgcrypt, NSS, Mbed TLS 2.28, wolfSSL and libsodium by a
C program for each (`testdata/*/sym.c`), with exact counts of continuous
setups and the algorithms a window found.

**Limits.** Key sizes beyond what the name says, and how often a sampled
function runs, are not reported. Go's and Rust's symmetric crypto is not
probed, nor are the two gaps above. A cipher set up through a lower-level
API (OpenSSL's `AES_set_encrypt_key` and the like) is not seen.

## 6. Discovery and coverage

As built in M2 (`internal/libscan`):

- Every process's memory map is checked for known crypto shared libraries
  (OpenSSL, GnuTLS, NSS, libgcrypt, libsodium, wolfSSL, Mbed TLS, Nettle,
  Botan, s2n, leancrypto, the JVM), and its executable for Go build information and for
  statically linked OpenSSL, BoringSSL, AWS-LC, GnuTLS or wolfSSL symbols.
- Scans run at start, on an interval, and at the end. A process is also
  inspected the moment its first handshake is seen, because clients are often
  gone before the next scan.
- Results are grouped by workload and reported as "loaded, calls not
  observed". Their protocol crypto is still visible through §5.2.
- Rust has no marker like Go's build information, but a crate's panic
  messages name its source files (`.../ring-0.17.14/src/...`), and those
  strings survive stripping. An executable's read-only data is searched for
  the source paths of rustls, ring, aws-lc-rs and the pure-Rust public-key
  crates, and reported as `rust/<crate>`. Where there is a symbol table,
  crates are also found from their functions' symbols, which catches the
  many crates (`ecdsa`, `p256`, the dalek ones) whose paths are not in the
  data. A stripped build with its paths remapped is missed, except for
  ring and aws-lc-rs.
- Not detected: stripped static binaries of C libraries,
  and libraries loaded and unloaded between scans.

The OpenSSL probes find library files the same way: paths are resolved through `/proc/<pid>/root` so container copies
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
       sampled (counted only in sampling windows, §5.11),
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

As built in M4 (`internal/policy`).

**Facts.** Every observation is flattened into named fields (`kind`,
`protocol`, `role`, `workload`, `endpoint`, `version`, `kex`, `kex_quantum`,
`cipher`, `forward_secrecy`, `auth_key`, `auth_bits`, `algorithm`, `op`, ...).
`ariadne verify --fields` prints the full list. A handshake or kernel object
weighs 1; a library record weighs its operation count.

**Profiles** are YAML files of rules. A rule has an ID, title, severity
(`info` to `critical`), optional deadline and advice, and conditions:
`match` (field equals any of the patterns), `not` (field equals none of them)
and `below` (numeric field under a limit). Patterns are case-insensitive with
`*` and `?`. Unknown keys and unknown fields are errors, so a typo cannot
quietly produce a rule that matches everything or nothing.

Shipped profiles:

| Profile | Covers |
|---|---|
| `pqc-readiness` | Quantum-vulnerable key exchange in TLS and SSH, TLS versions that cannot do PQ, clients that did not offer PQ, classical library operations, WireGuard, classical certificates |
| `baseline-hygiene` | Obsolete TLS versions, broken and CBC suites, no forward secrecy, small RSA keys, SHA-1 signatures, weak SSH algorithms, IKEv1 aggressive mode with a pre-shared key, LUKS1 and weak disk cipher modes, deprecated ciphers and digests set up in OpenSSL and BoringSSL |
| `cnsa-2.0` | Anything other than ML-KEM-1024, ML-DSA-87, AES-256 and SHA-384 where Ariadne can see it, library cipher and digest setup included |

Each profile states its basis and limits. Severities are Ariadne's own
prioritisation. The 2035 deadline in `pqc-readiness` follows NIST IR 8547;
`cnsa-2.0` carries no dates. **None of the profiles has been reviewed against
the primary documents by anyone but the author, and none is a compliance
assessment.** A `fips-approved` profile was planned and is not shipped: the
approved list is too easy to get subtly wrong.

**Verification.**

```
ariadne verify --policy pqc-readiness --fail-on high \
    --expect 'kex_quantum=pq-hybrid >= 99% where kind=handshake,workload=nginx.service' \
    capture.jsonl
```

- Exit 0 if every expectation holds and no finding is at or above
  `--fail-on`; 1 if not; 2 if the check could not be run.
- An expectation is a share: facts meeting the left-hand conditions, out of
  those selected by `where`. A failing or imperfect one lists the residual —
  who did not meet it, and with what value.
- An expectation whose `where` selects nothing fails. Not having observed the
  service is not evidence that it migrated.
- It reads a capture file, so capture and verification can be separate steps.

## 9. Interfaces

- `ariadne run` — capture until interrupted, for `--duration`, or while a
  command runs. Prints the report; `--jsonl` writes the capture.
- `ariadne report FILE` — the same report from a capture; `--policy` adds
  findings; `--format cbom` writes a CBOM.
- `ariadne verify FILE` — policy evaluation (§8).
- `ariadne aggregate` — receive many agents' records (below); `report` and
  `verify` read the fleet store it writes, or one host's directory in it.
- Prometheus endpoint (`--metrics-addr`, off by default, unauthenticated:
  bind it where only the scraper reaches; the Kubernetes manifest limits it
  with a NetworkPolicy):
  `ariadne_handshakes_total`, `ariadne_tls_hello_latency_seconds`,
  `ariadne_tls_client_hello_bytes`, `ariadne_kernel_crypto_users`,
  `ariadne_crypto_library_processes`, `ariadne_library_ops_total`, and
  wire-source counters. Labels never include peer addresses or server names,
  and each metric is capped at 2000 series.
- Capture file: JSON lines, each tagged with a `type` (`meta`, `handshake`,
  `kernel`, `library`, `library-op`). Cumulative records are rewritten as
  they grow; readers keep the fullest.

**CBOM** (`internal/cbom`): CycloneDX 1.6 JSON. Workloads are application
components; each distinct algorithm and protocol is a `cryptographic-asset`;
dependencies link a workload to what it was observed using. Algorithms carry
a primitive and, for public-key algorithms, a NIST quantum security level (0
for classical, the category for ML-KEM and ML-DSA; none is asserted for
symmetric algorithms). Counts, roles, endpoints, first and last seen, the
observation window and the coverage gaps go into `ariadne:` properties,
because CycloneDX has no fields for runtime evidence. Output from a real
capture validates against the official 1.6 schema
(`scripts/validate-cbom.py`). 1.6 rather than 1.7 because that is the schema
it was validated against.

**Store** (`internal/store`, `--store DIR`): one capture file per UTC day,
deleted after `--retention` (default seven days). It replaces the SQLite
database this design first proposed: a day file is an ordinary capture, so
`report` and `verify` read a store directory exactly as they read a file
(with `--since` to limit the period), and retention is deleting whole files.
Each day's file starts with the capture description and the current
cumulative records, so it can be read after older days are gone. Library
operation counts are totals per agent run; readers add runs together. A
`--since` report therefore still shows operation totals since each agent
start, and says so.

**OTLP export** (`internal/otlp`, `run --otlp URL`): records go out as
OpenTelemetry log records over OTLP/HTTP with the JSON encoding, so the same
stream reaches an Ariadne aggregator or an OpenTelemetry Collector. A log
record's body is the capture record as a structured value, keys in their
order, so converting back gives the original line exactly; `event.name` is
`ariadne.<type>`; host, kernel, run and sources are resource attributes
(`host.name`, `os.version`, `ariadne.run`, `ariadne.sources`). JSON rather
than protobuf keeps the module free of a protobuf dependency; every
Collector and OTLP SDK speaks both. The exporter never blocks the capture:
records are batched (five seconds, at most 512), gzip-compressed, and held in
a bounded queue (20,000) while the endpoint is down, dropping the oldest.
429, 502, 503 and 504 are retried with backoff and `Retry-After`; other
refusals drop the batch. After a loss, once the endpoint takes records again,
the agent re-sends its state (meta, kernel, libraries, operation totals), the
same records a store writes at the start of a day, so state records survive
loss and only handshakes in the gap are missing. A bearer token is reread
from `--otlp-token-file` for every request, so a rotated Kubernetes token is
used as soon as it is renewed.

**Aggregator** (`internal/aggregate`, `ariadne aggregate`): receives OTLP
logs at `/v1/logs` and writes a fleet store: one store directory per host,
identical in format to an agent's `--store`, so `report` and `verify` need
nothing new beyond reading several streams. Within a host's directory
records stay in order, which keeps meta records meaningful. If a host's
records arrive without its run's meta record (lost in transit, or the
aggregator restarted), one is written from the resource attributes. The
aggregator keeps each host's latest state records in memory, reloads them
from the latest file on start, and writes them at the start of every day
file, as an agent's store does. Requests are authenticated by a shared token
file or, in Kubernetes, by TokenReview of service account tokens issued for
the audience `ariadne`; a pod-bound token names its node, and the node, not
the records, decides the host directory. Other logs (another scope, or
`event.name` not `ariadne.*`) are counted and ignored; malformed Ariadne
records are rejected through OTLP partial success. One instance, no
replication: losing it loses the inventory since the last backup, not the
agents' own capture.

**Fleet reports**: reading a fleet store, kernel and library records are
kept per host, since `wg0` on two hosts is two interfaces, and shown with a
HOST column when there is more than one host. Handshakes and library
operation counts are totals over the fleet. A record's host is always the
one its stream's meta record names, never a field in the record. Policy
facts for handshakes and kernel records gain `host`. The CBOM has a kernel
component per host and a fleet component listing the hosts.

**`ariadne doctor`** reports whether capture works, whether kernel events
and OpenSSL probes are available, what a probe hit costs on this host, and
which libcrypto builds the probes recognise. It checks each capability the
service is granted: the four capture cannot do without, `CAP_DAC_READ_SEARCH`
(without it other users' processes cannot be read, a warning), and, on
kernels before 5.11 where the locked-memory limit is not already unlimited,
`CAP_SYS_RESOURCE`.

Not built: a single overridable algorithm registry (classification lives
with each source, plus a table in the CBOM exporter).

## 10. Safety, privacy and overhead

- **No secrets by construction.** No probe reads key, plaintext or buffer
  arguments. Wire capture is limited to handshake records and stops before
  application data. This is enforced in BPF, not only in userspace.
- **Peer metadata** (remote address, SNI, certificate subject) is sensitive.
  Modes: `full`, `hashed`, `none`; default `hashed` for addresses, SNI kept.
- **Privileges**, measured by dropping capabilities on the development
  host: handshake capture needs `CAP_BPF`, `CAP_NET_ADMIN` and
  `CAP_PERFMON`; attribution needs `CAP_SYS_PTRACE` and
  `CAP_DAC_READ_SEARCH`; OpenSSL probes additionally need `CAP_SYS_ADMIN`
  (on kernel 6.18; not checked elsewhere). The packaged service holds all
  six, because probes are on by default; without `CAP_SYS_ADMIN` the probes
  report "not permitted" and everything else works. The
  agent makes no outbound network connections.
- **Overhead budget:** under 1% of one core and under 100 MB RSS on a typical
  host. The cost of a probe hit is measured at startup (and by `doctor`),
  never assumed: 27–38 µs on the development VM, about 1 µs on the CI
  machines. Probes are on by default only at or below 5 µs (§5.1). Where
  they are on, the agent multiplies measured cost by each process's hit
  rate and removes its probes from a process that exceeds the budget
  (default 0.5% of one CPU). The wire and kernel sources do not use uprobes
  and are unaffected.
- Latency numbers include probe overhead, so they are for relative comparison
  (before/after, algorithm A vs B). Where measured per-hit cost is comparable
  to the operation being timed, latency is reported as unreliable.
- **Degradation:** OpenSSL probes are removed from a process that exceeds
  the probe budget (§5.1). Ring-buffer drops in the wire source are counted,
  exported as a metric and stated on the report; nothing sheds load
  automatically there, and the agent does not limit its own CPU use.
- **Sampling windows** (§5.11) run inside the poll, up to a second each,
  with their own cost cap and schedule.
- Maps are bounded (LRU); all BPF programs are detached on exit.
- The poll of the probes and of the JVMs runs outside the collector's lock,
  which the handshake path takes: a sampling window sleeps for up to a
  second and a JVM can take as long as it likes to answer, and neither may
  hold up the reader of the kernel's ring buffer. The lock is taken only to
  merge what a poll returned, and a metrics scrape reads counts the poller
  left behind.

## 11. Platform, build and packaging

- **Tested:** developed on x86_64, kernel 6.18, Ubuntu 24.04, in one cloud
  VM. CI runs the whole suite, including the root tests that load the BPF
  programs, on GitHub-hosted runners:

  | Machine | Kernel | Attribution | Probe hit | Kernel events |
  |---|---|---|---|---|
  | Ubuntu 22.04, x86_64 | 6.8 | connect/accept hooks | ~1.4 µs | attach |
  | Ubuntu 24.04, x86_64 | 7.0 | not recorded | not recorded | not recorded |
  | Ubuntu 24.04, ARM64 | 7.0 | not recorded | ~1 µs | attach |
  | Development VM, x86_64 | 6.18 | direct | 27–38 µs | refused |

  The first CI run found that the capture program did not load on kernel
  6.8 (§5.2), which is now fixed and tested there. Not tried: real hosts of
  RHEL-family, Debian or SUSE systems, real server software, and any
  production load.
- **Older kernels:** Ubuntu's kernel builds booted in QEMU with the test
  binaries in the initramfs (`scripts/test-kernel.sh`), under emulation on
  the development VM and with KVM in CI, with the same results:

  | Kernel | Capture | Attribution | Kernel events | OpenSSL probes |
  |---|---|---|---|---|
  | 5.4 (not in CI) | does not load (no ring buffer) | – | no | no |
  | 5.8 | passes | outgoing connections only | no (no BTF in this build) | no |
  | 5.11 | passes | outgoing connections only | attach | no |
  | 5.15, 5.19, 6.2, 6.5 | passes | connect/accept hooks | attach | pass |

  The probes need attach cookies, which arrived in 5.15. So the minimum is
  5.8 for capture and 5.15 for everything; on an older kernel the agent
  says which version is needed rather than quoting the kernel's error.
  These are Ubuntu's builds on x86_64 only: another vendor's 5.14 (RHEL 9's,
  for one) carries backports and may behave differently, and is untested.
- **Distribution OpenSSL builds:** the probe test runs inside each
  distribution's container image (`scripts/test-distro-openssl.sh`). In CI,
  on x86_64 and ARM64, it passes against Debian 12 (3.0.22) and 13 (3.5.9);
  AlmaLinux 8 (1.1.1k), 9 and 10 (3.5.9); Fedora (4.0.3); Amazon Linux 2023
  (3.5.8); openSUSE Leap 15.6 (3.1.4); Alpine (3.5.10, musl); and, on
  x86_64 only, Arch Linux (4.1.0), which has no ARM64 image. On the
  development VM it also passed against Debian 11 (1.1.1w), Rocky Linux and
  Oracle Linux 9, openSUSE Tumbleweed (3.5.3) and Clear Linux (3.4.1).
  Debian 11 failed in the first CI run because its archive no longer serves
  the `openssl` package; CI now uses an image that already contains it. The
  kernel is the host's in every case.
- **ARM64:** capture, kernel crypto and the OpenSSL probes pass their tests
  on the ARM64 runner, and the distribution matrix passes there for all
  three layouts (1.1.1k, 3.x, 4.0.3). The older kernels were not booted on
  ARM64.
- **Requires:** Linux 5.8 and a cgroup v2 mount; BTF for kernel events. There
  is no TC fallback and no kprobe fallback for kernel events.
- **OpenSSL builds checked:** besides the distribution builds above, 1.1.1w
  and 3.5.4 built from source, Ubuntu 24.04's 3.0.13 (x86_64 and ARM64) and
  Ubuntu 22.04's 3.0.2. Libraries are recognised by soname
  (`libcrypto.so.4`, `libcrypto.so.3`, `libcrypto.so.1.1`); anything else,
  including a future `libcrypto.so.5`, is refused rather than assumed
  compatible. The probe test runs against every build under
  `ARIADNE_OPENSSL_DIR`.
- **Build:** Go only. Generated BPF objects are committed; `make generate`
  needs clang and is only for changing `bpf/*.c`.
- **Packaging:** `make deb` and `make rpm` build amd64 and arm64 packages
  with a static binary, a systemd unit and `/etc/ariadne/ariadne.env`. The
  service is not enabled on install. Neither package is signed. The deb is
  xz-compressed, because Debian 11 cannot read Ubuntu's default zstd; it
  installs and purges on Debian 11 to 13. The RPM installs, verifies and
  removes on AlmaLinux 8 to 10, Fedora (with `--nosignature`), Amazon Linux
  2023 and openSUSE Leap 15.6. All of that was in container images.
- **Service:** CI installs the deb on an Ubuntu 24.04 runner and the RPM in
  an AlmaLinux 9 container with systemd as its init. In both the service
  started with its six capabilities and OpenSSL probes on by default (a hit
  cost 2 to 3 µs), recorded a TLS handshake and stopped with a clean exit;
  removing the RPM stopped and disabled it (`scripts/test-service.sh`,
  `scripts/test-rpm.sh`). It has run for seconds, not days.
- **Kubernetes:** `deploy/kubernetes/ariadne.yaml` is a DaemonSet with a
  distroless image built by the `Dockerfile`. The agent shares the node's
  PID namespace and attaches at the node's cgroup root, mounted from the
  host, so one agent per node sees every pod. It runs with the service's
  capabilities, plus `CAP_SYS_RESOURCE` for the locked-memory limit on
  kernels before 5.11, and unconfined seccomp and AppArmor, since a
  runtime's default profile may refuse `bpf()` and `perf_event_open()`.

  Attribution keeps the cgroup path as the key. The pod's UID is in it
  (`pod<uid>` with the cgroupfs driver, `-pod<uid with _>.slice` with the
  systemd one) and so is the container's ID, the innermost 64-hex ID: on a
  node that is itself a container, as in kind, the outer one is the node's.
  From inside the agent's cgroup namespace, paths start with `/../..`, which
  changes neither. The agent lists its own node's pods from the API server
  (`fieldSelector=spec.nodeName`, served from the API server's cache), with
  no client library: one GET, a service-account token read afresh each
  time, and the cluster's CA. It maps pod UID and container ID to
  namespace, controlling owner and container name; a ReplicaSet whose name
  ends in the pod's `pod-template-hash` is reported as its Deployment. The
  list is refreshed every 30 seconds and, at most once a second, on a miss.
  A watch would be cheaper on large nodes and is not done.

  Process IDs: the eBPF programs report them as the kernel's initial PID
  namespace numbers them, and the agent looks them up in its own `/proc`.
  With `hostPID` on a node that is a machine, the two agree. On a node that
  is itself a container, as in kind, they do not, and the first CI run in
  kind found every handshake without a process. Translating in the programs
  (`bpf_get_ns_current_pid_tgid`) would fix it, but reaches packet programs
  only from 6.10, so it is not done; the agent and `doctor` warn instead.

  Checked: the parsing against systemd, cgroupfs, CRI-O and kind paths; the
  API client against a fake API server; the image's runtime stage, run in
  Docker with exactly the manifest's capabilities and the host's PID
  namespace, recorded another container's handshakes and named it by
  container ID; and CI runs the DaemonSet in k3s on the runner
  (`scripts/test-kubernetes.sh`).
  Not tried: managed clusters (GKE, EKS, AKS), CRI-O and cgroupfs nodes,
  nodes with cgroup v1, and large nodes.
- **CI:** `.github/workflows/ci.yml` runs unit tests, `doctor` and the root
  tests on Ubuntu 22.04 and 24.04 and on an ARM64 runner; the distribution
  OpenSSL matrix on x86_64 and ARM64; kernels 5.8 to 6.5 in QEMU; and
  builds, installs and runs both packages; and deploys the DaemonSet to a
  k3s cluster.

## 12. Milestones

| # | Deliverable |
|---|---|
| M0 | Done — see `spike/RESULTS.md`. OpenSSL symbol validation on 1.1.1, 3.0, 3.5; uprobe cost; cgroup_skb capture proof |
| M1 | Done. Wire TLS + SSH inventory, attribution, JSONL and CLI report |
| M2 | Done. Kernel crypto snapshots, opt-in allocation events (unvalidated), library detection, Prometheus |
| M3 | Done. Per-process OpenSSL probes (opt-in at first, now on by default where cheap), latency histograms, self-calibrated probe budget |
| M4 | Done. Policy profiles, `verify` with expectations, CycloneDX CBOM export |
| M5 | Done except as noted. Built: store and retention, `doctor`, deb and RPM packaging and systemd unit, ARM64 builds, CI on three runners, which also checks a dozen distributions' OpenSSL builds on both architectures and kernels 5.8 to 6.5. Outstanding: package signing; real hosts of other distributions |
| After M5 | Done. Go `crypto/*` probes (§5.4), JVM flight recordings (§5.5), Rust probes: aws-lc-rs, ring and the pure-Rust crates (§5.6), statically linked BoringSSL (§5.7) |
| After M5 | Done. Kubernetes DaemonSet and pod attribution (§11) |
| After M5 | Done. OTLP export and the aggregator, fleet reports, Kubernetes token authentication (§9) |
| After M5 | Done. GnuTLS (through Nettle, and leancrypto for ML-KEM and ML-DSA) and NSS probes, checked through handshakes (§5.8) |
| After M5 | Done. libgcrypt probes, ML-KEM included, checked through gpg-agent (§5.9) |
| After M5 | Done. libsodium, Mbed TLS and wolfSSL probes, wolfSSL's ML-KEM and ML-DSA included, checked through handshakes (§5.10) |

Proposed layout: `bpf/` (C programs), `cmd/ariadne/`, `internal/{discovery,
probes,decode,attribution,aggregate,registry,policy,store,export}`,
`profiles/`, `test/` (kernel and OpenSSL matrices).

## 13. Risks and open questions

1. **OpenSSL internals drift.** The probes read three private struct fields.
   They are now checked on a dozen distributions' builds (§11), on x86_64
   and ARM64. A build with a different layout would produce
   `unidentified` records (visible) or, if the bytes happen to look like a
   name, a wrong one (not visible). OpenSSL 4 showed the first kind of
   drift: one offset moved. It is checked on two builds, 4.0.3 and 4.1.0.
1a. **Uprobe cost varies thirtyfold between hosts**: 26–35 µs per hit on
   the development VM, about 1 µs on the CI runners. Which is typical of
   production hosts is unknown, so the agent measures it and turns probes
   on by default only where a hit is cheap. On a host where they stay off,
   the inventory cannot name the TLS 1.3 authentication algorithm or see
   non-protocol crypto in userspace, and the report says so. Default-on
   probing has been run against 400 idle OpenSSL processes (§5.1), which
   measures attaching and removing probes; what it costs hundreds of busy
   processes still rests on the per-process budget and has not been
   measured on a production host.
1b. **Kernel function hooks are not available everywhere.** The development
   host refuses fentry and LSM programs. Anything that depends on them
   (kernel allocation events, and any future kernel-side attribution) has to
   stay optional. The accept hook used for attribution on older kernels is
   one such dependency.
2. **Coverage is partial by design** (no probes for libraries beyond
   those in §5, Botan the most used of them, nor stripped static
   BoringSSL, nor a GnuTLS built with leancrypto or Mbed TLS 3 checked end
   to end;
   Go counted but not timed; JVMs only where selected). For compliance use this must be explicit in every report.
3. **Segmented and unusual handshakes** (large PQ ClientHello, HRR, record
   fragmentation, middlebox-compat quirks) need a strong parser test corpus.
   M1 tests cover segmented handshakes and record headers split across
   packets, but only with Go's and OpenSSL's TLS stacks, on loopback.
4. **Latency distortion.** On a cloud VM the probe costs more than most
   classical operations and several times more than a hybrid KEM once nested
   hits are counted. Library latencies there are useful for slow operations
   (ML-DSA and RSA signing) and for large relative changes, not as
   measurements. The overhead estimate is itself approximate: return probes
   are assumed to cost the same as entry probes.
5. **Policy accuracy.** The shipped profiles encode the author's reading of
   IR 8547, CNSA 2.0 and common deprecations. They need review by someone
   who owns compliance before anyone relies on a PASS.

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
