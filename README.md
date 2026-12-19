# Ariadne

Ariadne observes the cryptography actually used on a Linux host, using eBPF,
for compliance evidence, post-quantum migration planning and verification, and
performance visibility. See [design.md](design.md).

**Status: all five milestones built; tested on test machines only.** Ariadne inventories TLS, QUIC, SSH and IKE
handshakes seen on the wire, cryptography in use inside the kernel, which crypto libraries
running processes have loaded, and public-key operations inside OpenSSL. It checks a capture against policy profiles and
exports a CycloneDX CBOM. It was developed on one x86_64 VM (kernel 6.18,
Ubuntu 24.04), and CI runs the full suite, including the tests that load the
eBPF programs, on Ubuntu 22.04 (kernel 6.8) and 24.04 on x86_64 and on
Ubuntu 24.04 on ARM64. CI also runs it on kernels 5.8 to 6.5 in QEMU,
against the OpenSSL of a dozen distributions in their container images, and
as a systemd service from both packages (see [Platforms](#platforms)). It
has not been run on a real RHEL, Debian or SUSE host, or against any
production workload.

## What it does today

For every TLS, QUIC, SSH or IKE handshake made or accepted by a local
process:

- which process (executable, systemd unit, container) and in which role;
- TLS version, cipher suite, key-exchange group, and whether that group is
  classical, a post-quantum hybrid, or post-quantum alone;
- what the client offered, so you can see which peers could not do PQ;
- for TLS 1.2 and earlier, the server certificate's key type, size and
  signature algorithm;
- for SSH, the negotiated key exchange, host key, cipher and MAC;
- for IKE (the key negotiation behind IPsec), the encryption, PRF and
  key-exchange methods, any additional post-quantum key exchange, and whether
  a post-quantum pre-shared key is in use; for IKEv1, also the mode (main or
  aggressive) and the authentication method.

TLS is found wherever it starts on a connection, not only at the beginning:
after SMTP STARTTLS, a PostgreSQL or MySQL upgrade request, or a proxy
`CONNECT`. The first 64 packets each way are checked for this
(`--tls-upgrade-packets`). QUIC handshakes, version 1 or 2, are read from
the Initial packets, which are encrypted only with keys derived from public
values.

Inside the kernel:

- crypto API algorithms that currently have users;
- WireGuard interfaces, and LUKS volumes with their cipher, key size and
  key-derivation function;
- IPsec security associations, only if you pass `--ipsec`;
- whether FIPS mode is on.

And as a statement of what it cannot see into: which workloads have OpenSSL,
GnuTLS, NSS, a JVM, a statically linked TLS library, Rust crypto crates and
so on loaded.

Inside OpenSSL 1.1 and 3, on by default where it is cheap (see below):

- key generation, key agreement, KEM, signing and verification, by algorithm,
  with counts and latency. This is how TLS 1.3 authentication algorithms and
  crypto outside TLS (token signing, for example) become visible.
- which symmetric ciphers and digests are set up (`cipher AES-256-GCM`,
  `digest SHA384`), counted, here and in BoringSSL. Digests, and the setup
  a record layer repeats per record, are only looked at in short sampling
  windows.

Inside Go programs, wherever the OpenSSL probes are on:

- the same operations in Go's own `crypto/*` packages (RSA, ECDSA, Ed25519,
  ECDH, X25519, ML-KEM, ML-DSA), counted but not timed.

Inside Rust programs, wherever the OpenSSL probes are on:

- the same operations in aws-lc-rs and ring, the two libraries rustls runs
  on, and in the pure-Rust crates (RustCrypto's `p256`, `p384`, `rsa`,
  `ml-kem` and the rest, and `ed25519-dalek` and `x25519-dalek`), with
  counts and latency, unless the program has been stripped.

Inside programs with BoringSSL linked in (Envoy, gRPC's C core, and other
C and C++ servers), wherever the OpenSSL probes are on:

- the same operations, ML-DSA and SLH-DSA included, with counts and
  latency, unless the program has been stripped.

Inside JVMs, only where you ask for it with `--java`:

- which algorithms the program asks its security providers for (signatures,
  key agreement, KEMs, ciphers, digests, MACs, KDFs), by provider, with how
  often.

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
`--metrics-addr 127.0.0.1:9477` serves Prometheus metrics. They name the
host's workloads and the algorithms each uses, and are served to whoever
can connect, so keep the address to one only the scraper can reach.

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

On Linux 6.6 and later a probed process costs the agent four file
descriptors, two more during a sampling window, and 400 processes were
probed in half a second. Before 6.6 it costs up to 80 for OpenSSL, 20 more
during a window (four per probed function: more for a process using GnuTLS,
whose Nettle has more functions to probe), so the open-file limit can set a lower bound than
`--probe-max-processes`; the report says when it does. Removing probes is
the slow direction on recent kernels: about a minute to leave 400 running
processes at once, which is what stopping the agent on such a host takes.

### Go programs

Where probes are on they also cover Go's own crypto, in programs built with
Go 1.20 to 1.26, stripped or not (`--go-probes=false` leaves them out). A
return probe would crash a Go program, so calls are counted on entry and not
timed, and there is one probe hit per call. A call the compiler inlined into
its caller is not seen, which makes the counts a lower bound; the functions
probed were chosen to be ones it does not inline, and the test program's
counts are exact on every version listed. In a stripped program built with
Go 1.20 or 1.21, ECDH is reported without its curve.

### Rust programs

Where probes are on they also cover the two crypto libraries rustls can run
on, aws-lc-rs and ring, and the pure-Rust public-key crates, in any Rust
program that has them (`--rust-probes=false` leaves them out). Operations
are counted and timed, at about two probe hits each. The curve of an
elliptic-curve operation is reported (`ECDSA-P-256`); a key generated
without saying what it is for is `EC-P-256`. A hybrid key exchange appears
as its parts, ML-KEM-768 and X25519.

The pure-Rust crates are reported by the crate that does the work:
`elliptic-curve` (EC key generation and ECDH, for `p256`, `p384`, `p521`
and `k256`), `ecdsa`, `rsa`, `ml-kem`, `ed25519-dalek` and `x25519-dalek`.

What it cannot do:

- A stripped program is not probed. The functions are found by name, and
  Rust keeps names only in the symbol table. The program is still listed
  under the libraries it has (`rust/ring`, `rust/rustls`, ...), which are
  recognised from strings that stripping leaves.
- In the pure-Rust crates the curve and the ML-KEM parameter set come from
  the function's name, which only the newer of Rust's two symbol manglings
  (v0, which Rust 1.97 uses by default and 1.90 did not) spells
  out. A program built with the older one gets `ECDSA` and `ML-KEM`.
- What the compiler inlined is not seen, which in the pure-Rust crates
  depends on the build. In the builds checked: PKCS #1 v1.5 encryption is
  counted and not timed, and the record that includes it says so; PKCS #1
  v1.5 decryption is not seen at all.
- In the pure-Rust crates a key pair is counted when its public key is
  computed: an EC, Ed25519 or X25519 key whose public key never is (one
  side's key in a bare ECDH, say) is not counted, and a key loaded from
  its secret bytes is. A crate's version is reported where its
  source paths are in the program, which for most is not the case.
- For aws-lc-rs, the curve comes from reading one pointer out of the key
  (which curve it is on, nothing of the key itself). If a future AWS-LC
  moves that pointer, the operation is still counted, as `ECDSA`.

Checked with aws-lc-rs 1.19 (AWS-LC built by aws-lc-sys 0.47), ring
0.17.14, and `p256`/`p384` 0.13, `ecdsa` 0.16, `rsa` 0.9, `ml-kem` 0.2,
`ed25519-dalek` 2 and `x25519-dalek` 2, built by Rust 1.90, 1.97 and 1.100
(1.90 names functions differently from the others, and 1.100 inlines more): a program doing a known number of each
operation gives exact counts, and so do handshakes between a rustls 0.23
client and server on each library. Not run on ARM64 outside CI, and not
against other versions of these crates.

### BoringSSL

Where probes are on they also cover BoringSSL linked statically into a
program (`--boringssl-probes=false` leaves it out). As in Rust programs,
the functions are found by name and the algorithm comes from which one
was called; operations are counted and timed, at about two probe hits
each, with the curve of an elliptic-curve operation. BoringSSL has no
releases and keeps no version in the program, so none is reported.

BoringSSL's TLS stack computes ECDH on the NIST curves with
`EC_POINT_mul`, which is counted as a key generation when it multiplies
the curve's generator and as a key agreement when it multiplies the
peer's point. Other code that calls `EC_POINT_mul` with one of those
shapes is counted the same way.

What it cannot do:

- A stripped program is not probed, and is not listed either: nothing
  in it names BoringSSL.
- BoringSSL as a shared `libcrypto.so` is not probed; it is reported as a
  library the probes do not support.
- Go programs built with `GOEXPERIMENT=boringcrypto` hand ECDSA, ECDH on
  the NIST curves and RSA to BoringSSL. Those operations are not
  observed, and some RSA operations are counted by the Go probes.

Checked with BoringSSL at commit 1008a51 (December 2026), built by
`scripts/build-boringssl.sh`: a C program doing a known number of each
operation gives exact counts, and so do TLS 1.3 handshakes between a
BoringSSL client and server over X25519MLKEM768, P-256 and X25519.

### GnuTLS and NSS

Where probes are on they also cover GnuTLS and NSS, as the shared
libraries distributions ship (`--gnutls-probes=false` and
`--nss-probes=false` leave them out). Their exported functions are
probed, so unlike Rust programs and BoringSSL they are covered even
stripped. Operations are counted and timed, at about two probe hits each.

GnuTLS does its public-key arithmetic with Nettle, and the probes are on
Nettle's `libhogweed`: `nettle_ecdsa_sign`, `nettle_rsa_pss_sha256_sign_digest_tr`,
`nettle_curve25519_mul` and the rest, each of which names its operation.
Operations are reported with library `nettle` and the version of
`libhogweed` (6.8 is Nettle 3.9), and also count programs that use Nettle
without GnuTLS. The curve of an ECDSA or ECDH operation comes from the
key's pointer to one of Nettle's curves.

Where GnuTLS is built with leancrypto, it does ML-KEM (and so the
X25519MLKEM768 key exchange) and ML-DSA with it, and the probes are also
on `libleancrypto`'s exports: `lc_kyber_enc`, `lc_dilithium_sign` and the
rest. Those take the parameter set as an argument or as the first field of
the key, ciphertext or signature, and it is read from there, so operations
are reported as `ML-KEM-768`, `ML-DSA-65` and so on, with library
`leancrypto` and its release. `--gnutls-probes=false` leaves this out too.

NSS does its arithmetic in a library that exports nothing to probe, so the
probes are on its PK11 interface in `libnss3.so` (`PK11_SignWithMechanism`,
`PK11_PubDeriveWithKDF`, `PK11_GenerateKeyPair`, `PK11_Encapsulate`, ...),
which NSS's own TLS and every NSS application go through. The algorithm
comes from the PKCS#11 mechanism the call names or the type of the key it
is given, and the curve from the public key or the key generation's
parameters. These are NSS's public structures, which keep their layout
across releases. Operations are reported with library `nss` and NSS's
version.

What it cannot do:

- GnuTLS's GOST algorithms are not probed, nor are leancrypto's other
  algorithms (SLH-DSA, its own hybrids) or a leancrypto linked statically
  into GnuTLS.
- In NSS, a signature names no curve (the private key does not carry it in
  a public structure): `sign ECDSA`, where the verification is
  `verify ECDSA-P-256`. NSS 3.98's Kyber is reported as `KYBER768`;
  later parameter sets as `ML-KEM`, and a decapsulation, whose key does not
  say, by its ciphertext's size.
- A program that links either library statically is not probed.

Checked in CI with the Nettle and NSS of Ubuntu 22.04 and 24.04 (Nettle
3.9.1 and NSS 3.98 on 24.04), on x86_64 and ARM64: a C program doing a
known number of each operation gives exact counts with Nettle, and at least
those counts with NSS. So does a GnuTLS server (`gnutls-serv`) and an NSS
one (`selfserv`) through TLS 1.3 handshakes over X25519 and P-256 with an
ECDSA certificate and TLS 1.2 handshakes with RSA key transport: their
key shares, agreements, signatures and RSA decryptions are all counted.
leancrypto 1.9.1, built from source since Ubuntu's GnuTLS does not use it,
gives exact counts from a C program calling it as GnuTLS does; a GnuTLS
built with it has not been run.

### libgcrypt

Where probes are on they also cover libgcrypt (`--gcrypt-probes=false`
leaves it out), which GnuPG (`gpg-agent` holds the private keys and does
the signing and decryption), libssh's gcrypt flavor, cryptsetup and
systemd's journal sealing use. Its exported functions are probed:
`gcry_pk_genkey`, `gcry_pk_sign`, `gcry_pk_verify`, `gcry_pk_encrypt`,
`gcry_pk_decrypt` and their `hash_` variants, `gcry_ecc_mul_point`, and in
1.11 and later the KEM functions `gcry_kem_keypair`, `gcry_kem_encap` and
`gcry_kem_decap`. Operations are counted and timed, at about two probe hits
each, and reported with library `libgcrypt` and its release.

libgcrypt passes keys as S-expressions, and a key says its algorithm, and
for an elliptic-curve key its curve, in its first list:
`(private-key (ecc (curve "NIST P-256") ...))`. The probes read those two
names and nothing after them. An elliptic-curve key used to encrypt or
decrypt is ECDH, as GnuPG uses it, and is reported as a key agreement. The
KEM functions and `gcry_ecc_mul_point` name their algorithm with a number:
ML-KEM-512, 768 and 1024, sntrup761, Classic McEliece, and the ECDH-based
KEMs.

What it cannot do:

- A key whose curve is not the first thing in it (explicit curve
  parameters, for example) is reported without one: `sign ECDSA`.
- The padding of an RSA operation (PKCS #1 or PSS, OAEP) is in the data,
  which is not read: `sign RSA`.
- A program that links libgcrypt statically is not probed.

Checked in CI with the libgcrypt of Ubuntu 22.04 and 24.04 (1.9.4 and
1.10.3; the `hash_` variants are from 1.10), on x86_64 and ARM64, and with libgcrypt 1.11.0 built from source
(`scripts/build-libgcrypt.sh`) for ML-KEM: a C program doing a known number
of each operation, as GnuPG calls them, gives exact counts. A `gpg-agent`,
probed while `gpg` makes Ed25519, X25519 and P-256 keys, signs and
decrypts, has each of those counted.

### libsodium, Mbed TLS and wolfSSL

Where probes are on they also cover these three
(`--sodium-probes=false`, `--mbedtls-probes=false` and
`--wolfssl-probes=false` leave each out). Their exported public-key
functions are probed, timed, and reported with library `libsodium`,
`mbedtls` or `wolfssl` and the release, which each keeps in its read-only
data.

- **libsodium**'s functions name their algorithm: `crypto_box_*`,
  `crypto_kx_*` and `crypto_scalarmult*` are X25519 (a box is an
  agreement as well as a cipher), and `crypto_sign_*` Ed25519.
- **Mbed TLS**: the probes are on `libmbedcrypto`, whose ECDSA, ECDH and
  RSA functions its TLS calls (`mbedtls_ecdsa_write_signature`,
  `mbedtls_ecdh_make_public`, `mbedtls_ecdh_calc_secret`,
  `mbedtls_rsa_pkcs1_decrypt`, ...). The curve is the first field of the
  group, ECDSA or ECDH context the call is given, and is read from there:
  `sign ECDSA-P-256`, `key-agreement X25519`.
- **wolfSSL**: the probes are on wolfCrypt's functions in `libwolfssl`
  (`wc_ecc_sign_hash`, `wc_ecc_shared_secret`,
  `wc_curve25519_shared_secret`, `wc_RsaPSS_Sign`, ...). An ECC key
  points at its curve's parameters, whose id is read. From 5.8, ML-KEM
  (`wc_MlKemKey_*`) and ML-DSA (`wc_dilithium_*`) are probed too, and the
  parameter set is read from the key: `encapsulate ML-KEM-768`,
  `sign ML-DSA-65`.

What it cannot do:

- Before wolfSSL 5.8 its Kyber functions (`wc_KyberKey_*`) could be
  either Kyber or ML-KEM, depending on how it was built, and are reported
  as `KYBER768/ML-KEM-768`.
- In wolfSSL, an ML-DSA call with a context (`wc_dilithium_sign_ctx_msg`)
  is reported without its parameter set: `sign ML-DSA`.
- Mbed TLS is checked only at 2.28. In Mbed TLS 3 the probed functions are
  the same, but the context layout is not checked; in 4.0 the crypto moved
  to TF-PSA-Crypto, which is not probed. Its `mbedtls_pk_*` functions call
  the probed ones and are not probed themselves.
- Botan is not probed: its API is C++, and few programs use its C one.
  s2n does its crypto with `libcrypto`, which the OpenSSL probes cover.
- A program that links any of these statically is not probed.

Checked in CI with the libsodium, Mbed TLS and wolfSSL of Ubuntu 22.04 and
24.04 (1.0.18, 2.28.8 and 5.6.6 on 24.04), on x86_64 and ARM64, and with
wolfSSL 5.8.2 built from source with ML-KEM and ML-DSA
(`scripts/build-wolfssl.sh`): a C program doing a known number of each
operation gives exact counts. So does an Mbed TLS server through TLS 1.2
handshakes (Mbed TLS 2 has no TLS 1.3) with ECDHE over X25519 and P-256 and
an ECDSA certificate, and with RSA key transport; and a wolfSSL server
through TLS 1.3 handshakes over X25519 and P-256 with an ECDSA certificate
and TLS 1.2 ECDHE handshakes with an RSA one. Their key shares,
agreements, signatures and RSA decryptions are all counted.

### Symmetric ciphers and digests

Where probes are on, the setup of symmetric ciphers and digests in OpenSSL,
in programs with BoringSSL linked in, in Nettle (GnuTLS), libgcrypt, NSS,
Mbed TLS, wolfSSL and libsodium, and in Go programs and Rust programs
(aws-lc-rs, ring and RustCrypto) is probed too
(`--symmetric-probes=false` leaves it out): op `cipher` or `digest`, the
algorithm (`AES-256-GCM`, `CHACHA20-POLY1305`, `DES-EDE3-CBC`, `SHA384`),
and `symmetric-ok` or `symmetric-weak` (DES, 3DES, RC4, Blowfish, MD5,
SHA-1 and the like). They are counted, not timed. Encryption and hashing
themselves are never probed, and no key is read.

Some setup functions are cheap to watch and some are not. A call that
installs a key, through `EVP_EncryptInit_ex`, `EVP_DecryptInit_ex2` and
the rest, or through BoringSSL's `EVP_AEAD_CTX_init`, which is how its TLS
sets up record keys, is counted continuously. A call that only sets a new
IV or nonce is not counted. But OpenSSL's TLS 1.3 and QUIC set every
record's nonce through `EVP_CipherInit_ex`, and every handshake sets up
hundreds of digests. So those functions, and all digest setup, are only
probed in a sampling window: up to a second, in each probed process, at
the first poll and then every `--probe-sample-every` (default 10 minutes;
0 for never), and longer apart if a window was costly. A window stops early
in a process where it has cost 20 ms of CPU. Its records are marked
`sampled`, and shown with `~` in the report: the algorithm is in use, but
the count says nothing about how often. OpenSSL's TLS record ciphers are
among them; its servers' session-ticket encryption is counted continuously.
In a window you will also see the AES-256-ECB and AES-256-CTR keys OpenSSL
3's random generator sets up; ECB is not marked weak for that reason.

The other libraries are probed the same way, through functions they
export, at the point each one's TLS (or its users) installs a key:

| Library | Counted continuously | In sampling windows |
|---|---|---|
| Nettle (`libnettle`) | each mode's key setup (`gcm_aes256_set_key`, `chacha_poly1305_set_key`, CCM, EAX, OCB, SIV, XTS), and DES, 3DES, RC4, RC2, Blowfish and CAST5 keys | a bare block or stream cipher's key schedule (`AES-128`, `CHACHA20`), which modes and random generators also call; digests |
| libgcrypt | `gcry_cipher_open`, with its cipher and mode | `gcry_md_open`, `gcry_md_enable`, `gcry_md_hash_buffer(s)` |
| NSS | `PK11_CreateContextBySymKey`, with the mechanism and, where NSS knows it (as for the keys its TLS derives), the key's size | `PK11_Encrypt`, `PK11_Decrypt`, `PK11_CreateDigestContext`, `PK11_HashBuf` |
| Mbed TLS (2.16 to 3.6) | `mbedtls_cipher_setup` | the SHA-1, SHA-2, SHA-3, MD5 and RIPEMD-160 `*_starts` functions |
| wolfSSL | AES (GCM, CCM, CTR, XTS, and bare keys), Camellia, DES, 3DES and RC4 key setup, with the key's length | ChaCha20 and ChaCha20-Poly1305 (rekeyed per record), digests |
| libsodium | AES-256-GCM key expansion, secret streams | its AEADs and secret boxes, which take the key with each message; hashing |
| Go programs (1.20 to 1.26) | `aes.NewCipher`, with the key's size (it serves every AES mode, crypto/tls's included), crypto/tls's ChaCha20-Poly1305 keys, DES, 3DES and RC4 | SHA-2 setup, with the variant; MD5 and SHA-1, where a hash is finished |
| Rust: aws-lc-rs | as BoringSSL: AEAD keys (`EVP_AEAD_CTX_init`) | as BoringSSL, and its one-shot digests |
| Rust: ring | AEAD keys (AES-GCM, ChaCha20-Poly1305) | digests (`digest::digest` and `digest::Context::new`), named by the algorithm object they are passed |
| Rust: RustCrypto | DES's key schedule, which 3DES runs for each of its keys (`DES/DES-EDE3`) | encryption and decryption with `aes-gcm`, `aes-gcm-siv`, `ccm` and `chacha20poly1305`, which take the key with each message; AES in `ctr`, `cbc`, `cfb-mode`, `ofb` and `xts-mode` modes; ChaCha20 and XChaCha20 on their own; AES's key schedule; `sha2`, `sha1`, `md-5`, `sha3`/Keccak and `blake2` compression or setup. The cipher, mode and key size are read from the function's name |

Where only a key schedule is seen, the algorithm has no mode (`AES-256`);
in Go programs that is every AES record. Go probes only count at function
entry, as for public-key operations. Known gaps: in Go, x/crypto's
ChaCha20-Poly1305 outside crypto/tls, and single DES where the compiler
inlined `des.NewCipher` (Go 1.22); in Rust, RustCrypto's other modes and
ciphers (`cfb8`, `pcbc`, ChaCha8 and ChaCha12, Blowfish and the rest), MD5 where the compiler inlined its compression (it is marked
`#[inline]`), the block modes where the compiler inlined them with the software
AES they run on (the aes crate's default on arm64), and, in programs built with the older symbol mangling, the
key size of AES-GCM, AES-GCM-SIV, AES-CCM and AES-XTS, and the other modes and
ChaCha20 on its own. RustCrypto's AES key schedule runs in every AES mode,
so a program using AES-GCM shows `AES-256` too. RustCrypto's SHA-2 is seen
through its compression functions, which serve two sizes each
(`SHA224/SHA256`, `SHA384/SHA512`), and its SHA-3, SHAKE and Keccak all as
`KECCAK`. GnuTLS does
AES with its own code on hardware with AES instructions, which exports
nothing to probe, so the AES of its TLS records on most servers is not
seen (its ChaCha20-Poly1305 and its digests are).
Mbed TLS built to use PSA for TLS (`MBEDTLS_USE_PSA_CRYPTO`) sets up its
record ciphers through PSA, which is not probed.

A process that goes over `--probe-budget` loses its symmetric probes first
and keeps the public-key ones.

Checked in CI on the runner's OpenSSL 3.0 by a C program with known counts,
through the OpenSSL server handshake test in each distribution image
(ticket encryption, and in a window the TLS record cipher and handshake
digest), on BoringSSL by its C program and TLS handshakes, and on the
runner's Nettle, libgcrypt, NSS, Mbed TLS, wolfSSL and libsodium by a C
program for each, with known counts and a sampling window; Go by a program
built with each tested toolchain, stripped and externally linked too; and
Rust by a program for aws-lc-rs, for ring and for the RustCrypto crates,
and in rustls's handshakes.

### Java

```
sudo bin/ariadne run --java unit:tomcat.service   # or exe:, comm:, container:, pid:, all
```

This is off unless asked for, because it is not passive. For each matching
HotSpot JVM, Ariadne:

- connects to the JVM's attach socket, the mechanism `jcmd` uses. If the
  socket is not there yet it asks for it as `jcmd` does, with a file in the
  JVM's working or temporary directory and a `SIGQUIT`, and the JVM then
  keeps an attach listener thread;
- starts an in-memory flight recording with one event enabled,
  `jdk.SecurityProviderService`, with stack traces;
- every `--java-interval` (default one minute) has the JVM write the
  recording to a file in its temporary directory, reads it and deletes it;
- stops the recording when the capture ends. The JVM keeps an empty flight
  recorder directory in its temporary directory until it exits.

It does not signal a process that would be harmed by it: one that does not
handle `SIGQUIT` (`-Xrs`), one started with `-XX:+DisableAttachMechanism`
(which would print a thread dump), or a JVM that is not HotSpot (OpenJ9).

What is recorded is a request for an algorithm (`Signature.getInstance` and
the like), not each use: a count of 3 means it was asked for three times,
and marked `+` in the report because each object may have been used many
times. Lookups the JDK's TLS stack makes only to see which algorithms exist
are left out. A `Cipher` may be listed twice, as `AES/GCM/NoPadding` and as
`AES`, because the JDK looks it up both ways. Key sizes and curves are not
recorded.

It needs JDK 11.0.20, 17.0.8, 20 or later, and was run against OpenJDK
11.0.33, 17.0.21, 21.0.13 and 25.0.5, on the host and in a container as
another user. JDK 8 has no such event, and the report says so. Other JVM
builds (GraalVM native images, Android) were not tried. Ariadne must run as
root for this.

Requirements: Linux with BTF and cgroup v2. Capture needs `CAP_BPF`,
`CAP_NET_ADMIN` and `CAP_PERFMON`; attributing connections to other users'
processes needs `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH`; OpenSSL probes
also need `CAP_SYS_ADMIN`. Before Linux 5.11, loading the programs also
needs `CAP_SYS_RESOURCE` unless the locked-memory limit is already
unlimited. Root has all of them, and `ariadne doctor` says which are missing.

## Platforms

| | Works | Notes |
|---|---|---|
| Linux 5.15 and later | everything | 5.15, 5.19, 6.2, 6.5 in QEMU; 6.8, 6.18, 7.0 on cloud VMs |
| Linux 5.8 to 5.14 | capture and kernel crypto | no OpenSSL probes; no process for accepted connections (5.8 and 5.11 in QEMU) |
| Linux 5.4 | kernel crypto polling only | the capture program does not load; earlier kernels were not tried |

The kernels in QEMU were Ubuntu's builds, on x86_64.
`ariadne doctor` says which of these a host supports.

The OpenSSL probes are checked in CI, on x86_64 and ARM64, against the
OpenSSL shipped by: Debian 12 (3.0) and 13 (3.5); Ubuntu 22.04 and 24.04;
AlmaLinux 8 (1.1.1k), 9 and 10 (3.5); Fedora (4.0); Amazon Linux 2023
(3.5); openSUSE Leap 15.6 (3.1); Alpine (3.5, musl); and, on x86_64 only,
Arch Linux (4.1). Debian 11 (1.1.1w), Rocky and Oracle Linux 9, openSUSE
Tumbleweed and Clear Linux were checked once by hand on x86_64. A libcrypto
they do not recognise, such as a future OpenSSL 5, or a shared BoringSSL or
AWS-LC, is not probed, and the report says so.
`scripts/test-distro-openssl.sh` reruns this.

## Releases

Each [release](https://github.com/mikecb/ariadne/releases) has the agent as
a static binary, a `.deb` and an `.rpm`, for amd64 and arm64, and a
container image at `ghcr.io/mikecb/ariadne:<version>`. All of them carry
signed build provenance, and the image a signed bill of materials. This
agent runs as root, so check what you downloaded before installing it: that
it was built in this repository, by the release workflow, from that tag.

```
gh attestation verify ariadne_0.1.0_amd64.deb \
  --repo mikecb/ariadne \
  --signer-workflow mikecb/ariadne/.github/workflows/release.yml \
  --source-ref refs/tags/v0.1.0

gh attestation verify oci://ghcr.io/mikecb/ariadne:0.1.0 \
  --repo mikecb/ariadne \
  --signer-workflow mikecb/ariadne/.github/workflows/release.yml \
  --source-ref refs/tags/v0.1.0
```

The second command prints the image's digest. Put that digest in the
manifest (`ghcr.io/mikecb/ariadne@sha256:...`), not the tag, so the nodes
run the image that was checked.

To release, push a tag `vX.Y.Z` on main. The release workflow publishes only
if the tag is on main, every job in `ci.yml` passes on it, and the
provenance of every file and of the image verifies. A pull request that
changes the workflow runs the builds as a dry run.

## Running as a service

Install a package from a release, or build one:

```
make deb                                  # dist/ariadne_<version>_{amd64,arm64}.deb
make rpm                                  # dist/ariadne-<version>-1.{x86_64,aarch64}.rpm
sudo dpkg -i dist/ariadne_0.1.0_amd64.deb # or: sudo rpm -i dist/ariadne-0.1.0-1.x86_64.rpm
sudo ariadne doctor
sudo systemctl enable --now ariadne       # not started automatically
sudo ariadne report --since 24h /var/lib/ariadne/captures
```

The service keeps one capture file per day in `/var/lib/ariadne/captures`
and deletes them after seven days (`--retention`). Options go in
`/etc/ariadne/ariadne.env`. `report` and `verify` take that directory
wherever they take a file. The service holds six capabilities; the sixth,
`CAP_SYS_ADMIN`, is only for the OpenSSL probes, and the env file explains
how to drop it.

The packages are not signed. Fedora's `rpm` refuses unsigned packages unless
given `--nosignature` (or `dnf install --nogpgcheck`). Removing the RPM
leaves `/var/lib/ariadne` in place; `dpkg --purge` deletes it.

CI installs and purges the deb on Debian 11 to 13 and Ubuntu 20.04 and
22.04, and installs, verifies and removes the RPM on AlmaLinux 8 to 10,
Fedora, Amazon Linux 2023 and openSUSE Leap 15.6, all in container images.
It also starts the service under systemd, checks that it captures a
handshake and stops cleanly (`scripts/test-service.sh`): from the deb on an
Ubuntu 24.04 runner, with OpenSSL probes on by default, and from the RPM in
an AlmaLinux 9 container.

## Collecting from many hosts

Agents can send their records over OTLP, OpenTelemetry's protocol, as they
capture: to an Ariadne aggregator, which keeps the fleet's inventory, or to
an OpenTelemetry Collector and on to any log backend.

```
# on the aggregator host
ariadne aggregate --store /var/lib/ariadne/fleet --token-file /etc/ariadne/token

# on every host, besides or instead of --store
sudo ariadne run --otlp http://aggregator:4318 --otlp-token-file /etc/ariadne/token

# the whole fleet, or one host
ariadne report /var/lib/ariadne/fleet
ariadne verify --policy cnsa-2.0 /var/lib/ariadne/fleet/web-1
```

Each record is one OpenTelemetry log record: the body is the record itself,
as a structured value, and `event.name` says which kind
(`ariadne.handshake`, `ariadne.kernel`, `ariadne.library-op`, ...). The host,
kernel and agent run are resource attributes (`host.name`, `os.version`,
`ariadne.run`). Only OTLP/HTTP with the JSON encoding is spoken; a Collector
forwarding to the aggregator needs `encoding: json` on its `otlp_http`
exporter (`otlphttp` in older Collectors). The agent also honours `OTEL_EXPORTER_OTLP_ENDPOINT`,
`OTEL_EXPORTER_OTLP_HEADERS` and `OTEL_EXPORTER_OTLP_CERTIFICATE` (or their
`_LOGS_` forms), so `--otlp` can be left out.

The agent never waits on the network. Records queue for up to five seconds,
and while the endpoint cannot be reached up to 20,000 wait; beyond that the
oldest are dropped. When the endpoint takes records again, the agent sends
its current kernel, library and operation state once more, so what was
lost of it is restored; dropped handshakes stay lost, and the
`ariadne_otlp_records_total` metric counts them.

The aggregator keeps one store directory per host, in the format `run
--store` writes, one file per day, and deletes files after 30 days
(`--retention`). `report` and `verify` read that directory as a fleet: kernel
and library state is per host (a HOST column appears when there is more
than one), while handshakes and library operation counts are fleet totals.
Policy rules can test `host` on handshakes and kernel records. A CycloneDX
CBOM of a fleet has one kernel component per host.

The aggregator needs one of `--token-file` (a shared bearer token: every
agent holding it can write as any host), `--kubernetes-auth` (below) or, for
a network you trust, `--insecure-no-auth`. `--tls-cert` and `--tls-key`
serve HTTPS; agents then take `--otlp-ca` for a private CA. It also serves
`/healthz` and Prometheus `/metrics`. It runs as one instance; there is no
replication.

## Running on Kubernetes

`deploy/kubernetes/ariadne.yaml` runs the agent as a DaemonSet, one per
node. The manifest names the image `ariadne:dev`. Change that to a released
image by digest (see [Releases](#releases)), or build your own and make it
available to the nodes, then apply it:

```
docker build -t ariadne:dev .             # or use ghcr.io/mikecb/ariadne@sha256:...
kubectl apply -f deploy/kubernetes/ariadne.yaml
kubectl -n ariadne exec deploy/ariadne-aggregator -- ariadne report /var/lib/ariadne
kubectl -n ariadne logs ds/ariadne        # one JSON object per observation
```

Each agent sees the whole node, not only its own pod: it shares the node's
process namespace (`hostPID`) and attaches the capture program at the node's
cgroup root, mounted at `/host/cgroup`. It holds the systemd unit's
capabilities, plus `CAP_SYS_RESOURCE` for older kernels, rather than running
privileged. Nodes need cgroup v2, and must not themselves be containers:
on a kind node, which has its own PID namespace, the kernel's process IDs
name nothing the agent can see, so handshakes have no process and no pod.
`ariadne doctor` and the agent's start-up warn of this.

The agents serve their metrics on the pod's address, port 9477. The
manifest's NetworkPolicy lets only pods in the `monitoring` namespace
connect: change it to wherever your scraper runs, or drop `--metrics-addr`
if nothing scrapes. It needs a network plugin that enforces policies.

Workloads in pods are named by namespace, controller and container:
`k8s:shop/deployment/web/nginx`. Every replica of a Deployment shares that
name, and it survives rollouts. A DaemonSet, StatefulSet or Job is named as
itself (`k8s:kube-system/daemonset/agent/agent`), and a pod nothing manages
as `pod/NAME`. To get there, each agent lists the pods on its own node from
the API server with its service account, which may only get and list pods.
It lists them again every 30 seconds, and at most once a second when it
meets a pod or container it does not know. Records also carry `namespace`,
`controller` and `container_name` fields; policy rules can test
`namespace`, and `--openssl-probe namespace:NAME` probes one namespace.

The agent turns this on by itself when it finds a service account in a pod
(`--kubernetes auto`); `--kubernetes off` names pods' processes by container
ID as on a plain host. If the API server cannot be reached, or refuses, at
start, the agent stops and says so.

The manifest also runs an aggregator (a Deployment with one replica and a
5 GiB volume), and every agent sends to it. An agent proves who it is with a
service account token issued for the audience `ariadne`, mounted into its
pod and renewed by the kubelet, which is no use against the API server or
anything else. The aggregator checks each token with the API server's
TokenReview API (its service account may do that and nothing more) and
accepts the agents' service account only. On Kubernetes 1.30 and later the
token names the node its pod runs on, and records are filed under that node
whatever they say, so one node's agent cannot write as another. Traffic
between them is plain HTTP inside the cluster; see the manifest for TLS.
An agent in a pod names its host after the node (`NODE_NAME`), not the pod.

Observations also go to the pod's log, one JSON object per line, for
whatever collects the cluster's logs. Save a log to a file and `ariadne
report` and `verify` read it as a capture. CI deploys the manifest to a k3s
cluster and checks that a Deployment's TLS handshakes are named by pod and
reach the aggregator under the node's name, and that the aggregator refuses
an ordinary pod's token (`scripts/test-kubernetes.sh`). Another CI job sends
an agent's records through an OpenTelemetry Collector to an aggregator
(`scripts/test-otel-collector.sh`).

## Limits you should know

- The built-in profiles are the author's reading of the guidance they name.
  They have not been reviewed by a compliance owner and a PASS is not an
  attestation. A pass also covers only what was observed in the window.
- TLS 1.3 and QUIC encrypt the certificate, and IKEv2 encrypts
  authentication, so those authentication algorithms are not visible on the
  wire. IKEv1 negotiates its authentication method in the clear, and that is
  reported.
- Connections opened before the capture started are not seen. Nor is TLS
  that begins more than 64 packets into a connection, unless
  `--tls-upgrade-packets` is raised (-1 checks every packet of every
  connection that is not TLS or SSH, for as long as it lasts).
- IKE is checked against strongSwan 6.1 (IKEv2 with ML-KEM, alone and as an
  additional exchange, and with a post-quantum pre-shared key) and strongSwan
  5.9 (IKEv1), by `scripts/test-ike.sh`. Other IKE daemons were not tried.
  An IKE message over 16 KB is cut off there. IKEv2 exchanges after the
  first are encrypted, so additional key exchanges are known from what was
  negotiated, not from seeing them happen.
- QUIC is checked against quic-go, versions 1 and 2, with and without a
  Retry (`interop/`). Other versions of QUIC are not read.
- A handshake is attributed to the process that sent its first bytes.
- OpenSSL probes rely on three private struct offsets, checked on the
  builds listed under [Platforms](#platforms). OpenSSL 4 is checked on two
  builds (Fedora's 4.0.3 and Arch Linux's 4.1.0); an executable with OpenSSL 4 linked in statically is not probed. Latency
  figures include probe
  overhead, which varies a lot by host: about 1 µs per probed call on the
  CI machines, about 30 µs on the development VM, where it exceeds most
  classical operations. `ariadne doctor` measures it, and the report marks
  affected figures. Key sizes are not reported. Symmetric ciphers and
  digests are, only from OpenSSL and BoringSSL; digests and OpenSSL's TLS
  record ciphers only from sampling windows.
- On kernels before about 6.10 the process behind a connection is recorded
  when it connects or is accepted, so connections opened before the agent
  started have no process there. Before 5.15, accepted connections have no
  process at all, and the OpenSSL probes do not load.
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
sudo scripts/test-distro-openssl.sh      # the probes against each distribution's OpenSSL (docker)
sudo scripts/test-kernel.sh jammy 5.15   # the eBPF tests on another kernel (QEMU)
sudo scripts/test-rpm.sh dist/ariadne-0.1.0-1.x86_64.rpm   # install the RPM in containers
sudo scripts/test-ike.sh                 # IKE between real strongSwan daemons (docker)
(cd interop && sudo go test ./...)       # QUIC against quic-go; a module of its own, so
                                         # quic-go is not a dependency of the agent
go generate ./...        # only after changing bpf/*.c; needs clang
```

Generated BPF objects are committed, so building does not need clang.
`spike/` holds the milestone 0 experiments and their results.
