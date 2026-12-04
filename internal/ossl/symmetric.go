package ossl

import (
	"debug/elf"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/cilium/ebpf/link"
)

// Symmetric ciphers and digests are set up far more often than public-key
// operations run: a TLS record layer may set a nonce on every record through
// the same function that installs a key. So only setup is probed, never
// encryption or hashing, and only where it is cold:
//
//   - Functions whose callers pass a key once per key are probed
//     continuously, and a call that sets no key (an IV or a nonce) is not
//     counted.
//   - Functions that a record layer or a random generator calls per record
//     or per request (EVP_CipherInit_ex, and in OpenSSL 4
//     EVP_CipherInit_ex2), and every digest setup, are probed only in short
//     sampling windows, under their own cost cap. What they find says which
//     algorithms are in use; their counts are a sample, not a total.
//
// All of these go through the same nesting check as the public-key probes,
// so a wrapper and the function it calls count once.
const flavorSym = 20

// The library that a symmetric record came from, as the kernel side keeps it.
const (
	symOpenSSL = iota + 1
	symBoringSSL
)

// symTarget is a probed setup function.
type symTarget struct {
	symbol string
	op     uint64
	// key and alg are the arguments (from 1) that are the key and the
	// algorithm. No key: a digest, which is always counted.
	key, alg uint64
	// ctxOff is where the context (the first argument) keeps its algorithm,
	// used when the algorithm argument is NULL.
	ctxOff uint64
	// byAddr: the algorithm is known by its address (BoringSSL's EVP_AEAD
	// has no NID).
	byAddr bool
	// sampled: only attached in sampling windows.
	sampled bool
}

// osslSym are OpenSSL's, in every supported version: EVP_CIPHER_CTX and
// EVP_MD_CTX keep the algorithm in their first field, and EVP_CIPHER and
// EVP_MD keep their NID in theirs (also for algorithms fetched from a
// provider, which set the legacy NID).
var osslSym = []symTarget{
	{symbol: "EVP_CipherInit", op: opCipher, key: 3, alg: 2},
	{symbol: "EVP_EncryptInit", op: opCipher, key: 3, alg: 2},
	{symbol: "EVP_DecryptInit", op: opCipher, key: 3, alg: 2},
	{symbol: "EVP_EncryptInit_ex", op: opCipher, key: 4, alg: 2},
	{symbol: "EVP_DecryptInit_ex", op: opCipher, key: 4, alg: 2},
	{symbol: "EVP_EncryptInit_ex2", op: opCipher, key: 3, alg: 2},
	{symbol: "EVP_DecryptInit_ex2", op: opCipher, key: 3, alg: 2},
	// TLS 1.3 and QUIC set each record's nonce through EVP_CipherInit_ex,
	// the 3.x CTR-DRBG rekeys through it, and OpenSSL 4's DTLS 1.3 masks
	// record numbers through EVP_CipherInit_ex2.
	{symbol: "EVP_CipherInit_ex", op: opCipher, key: 4, alg: 2, sampled: true},
	{symbol: "EVP_CipherInit_ex2", op: opCipher, key: 3, alg: 2, sampled: true},
	{symbol: "EVP_DigestInit", op: opDigest, alg: 2, sampled: true},
	{symbol: "EVP_DigestInit_ex", op: opDigest, alg: 2, sampled: true},
	{symbol: "EVP_DigestInit_ex2", op: opDigest, alg: 2, sampled: true},
}

// bsSym are BoringSSL's. Its TLS installs each record key once, through
// EVP_AEAD_CTX_init_with_direction; its CBC cipher suites set each record's
// IV through EVP_EncryptInit_ex and EVP_DecryptInit_ex.
var bsSym = []symTarget{
	{symbol: "EVP_AEAD_CTX_init", op: opCipher, key: 3, alg: 2, byAddr: true},
	{symbol: "EVP_AEAD_CTX_init_with_direction", op: opCipher, key: 3, alg: 2, byAddr: true},
	{symbol: "EVP_CipherInit", op: opCipher, key: 3, alg: 2},
	{symbol: "EVP_EncryptInit", op: opCipher, key: 3, alg: 2},
	{symbol: "EVP_DecryptInit", op: opCipher, key: 3, alg: 2},
	{symbol: "EVP_CipherInit_ex", op: opCipher, key: 4, alg: 2, sampled: true},
	{symbol: "EVP_EncryptInit_ex", op: opCipher, key: 4, alg: 2, sampled: true},
	{symbol: "EVP_DecryptInit_ex", op: opCipher, key: 4, alg: 2, sampled: true},
	// EVP_MD_CTX keeps the digest after its state, at 240.
	{symbol: "EVP_DigestInit", op: opDigest, alg: 2, ctxOff: 240, sampled: true},
	{symbol: "EVP_DigestInit_ex", op: opDigest, alg: 2, ctxOff: 240, sampled: true},
}

// lcSym are AWS-LC's, as aws-lc-rs calls them: BoringSSL's, with the
// digest first in EVP_MD_CTX.
var lcSym = func() []symTarget {
	out := append([]symTarget(nil), bsSym...)
	for i := range out {
		if out[i].op == opDigest {
			out[i].ctxOff = 0
		}
	}
	return out
}()

// symLayoutAWSLC tells AWS-LC's records from BoringSSL's, which share its
// library code.
const symLayoutAWSLC = 1

// cookieLibrary is the library a probe's cookie belongs to, for leaving
// some libraries out.
func cookieLibrary(c uint64) string {
	switch (c >> 16) & 0xff {
	case flavorNamed:
		if t := int(c>>24) & 0xffff; t < len(namedTargets) {
			return namedTargets[t].library
		}
	case flavorGo:
		return "go"
	case flavorSym:
		code := byte(c >> 24)
		switch {
		case c>>63 != 0:
			return libSyms[code].name
		case code == symOpenSSL:
			return "openssl"
		case byte(c>>32) == symLayoutAWSLC:
			return "aws-lc"
		}
		return "boringssl"
	}
	return ""
}

// symCookie packs a setup function for the kernel side.
func symCookie(t symTarget, library, layout uint64) uint64 {
	c := t.op | t.key<<8 | t.alg<<11 | flavorSym<<16 | library<<24 | layout<<32 | t.ctxOff<<40
	if t.byAddr {
		c |= 1 << 14
	}
	if t.sampled {
		c |= 1 << 15
	}
	return c
}

// addSym adds the setup functions a file has to the library, split into
// those probed continuously and those probed in sampling windows. offset
// gives a function's file offset from its name.
func (lib *library) addSym(targets []symTarget, library, layout uint64, offset func(name string) (uint64, bool)) {
	for _, t := range targets {
		off, ok := offset(t.symbol)
		if !ok {
			continue
		}
		if t.sampled {
			lib.winSymbols, lib.winOffsets, lib.winCookies = append(lib.winSymbols, t.symbol), append(lib.winOffsets, off), append(lib.winCookies, symCookie(t, library, layout))
		} else {
			lib.symSymbols, lib.symOffsets, lib.symCookies = append(lib.symSymbols, t.symbol), append(lib.symOffsets, off), append(lib.symCookies, symCookie(t, library, layout))
		}
	}
}

// funcOffsets maps the defined functions of an ELF file to file offsets.
func funcOffsets(f *elf.File, want map[string]bool) map[string]uint64 {
	out := map[string]uint64{}
	dyn, _ := f.DynamicSymbols()
	syms, _ := f.Symbols()
	for _, group := range [][]elf.Symbol{dyn, syms} {
		for _, s := range group {
			if !want[s.Name] || s.Section == elf.SHN_UNDEF || elf.ST_TYPE(s.Info) != elf.STT_FUNC {
				continue
			}
			if _, ok := out[s.Name]; ok {
				continue
			}
			for _, p := range f.Progs {
				if p.Type == elf.PT_LOAD && p.Flags&elf.PF_X != 0 && s.Value >= p.Vaddr && s.Value < p.Vaddr+p.Memsz {
					out[s.Name] = s.Value - p.Vaddr + p.Off
				}
			}
		}
	}
	return out
}

func symNames(targets []symTarget) map[string]bool {
	out := map[string]bool{}
	for _, t := range targets {
		out[t.symbol] = true
	}
	return out
}

var osslSymNames, bsSymNames = symNames(osslSym), symNames(bsSym)

// bsAEADs are BoringSSL's AEADs, by the variable each EVP_aead_* function
// returns. The loader lists where each process has them, and the probe
// reports the one a context is set up with as symAEAD plus its index here.
var bsAEADs = []struct{ object, name string }{
	{"EVP_aead_aes_128_gcm_storage", "AES-128-GCM"},
	{"EVP_aead_aes_192_gcm_storage", "AES-192-GCM"},
	{"EVP_aead_aes_256_gcm_storage", "AES-256-GCM"},
	{"EVP_aead_aes_128_gcm_randnonce_storage", "AES-128-GCM"},
	{"EVP_aead_aes_256_gcm_randnonce_storage", "AES-256-GCM"},
	{"EVP_aead_aes_128_gcm_tls12_storage", "AES-128-GCM"},
	{"EVP_aead_aes_256_gcm_tls12_storage", "AES-256-GCM"},
	{"EVP_aead_aes_128_gcm_tls13_storage", "AES-128-GCM"},
	{"EVP_aead_aes_256_gcm_tls13_storage", "AES-256-GCM"},
	{"EVP_aead_aes_128_ccm_bluetooth_storage", "AES-128-CCM"},
	{"EVP_aead_aes_128_ccm_bluetooth_8_storage", "AES-128-CCM"},
	{"EVP_aead_aes_128_ccm_matter_storage", "AES-128-CCM"},
	{"aead_chacha20_poly1305", "CHACHA20-POLY1305"},
	{"aead_xchacha20_poly1305", "XCHACHA20-POLY1305"},
	{"aead_aes_128_gcm_siv", "AES-128-GCM-SIV"},
	{"aead_aes_256_gcm_siv", "AES-256-GCM-SIV"},
	{"aead_aes_128_gcm_siv_asm", "AES-128-GCM-SIV"},
	{"aead_aes_256_gcm_siv_asm", "AES-256-GCM-SIV"},
	{"aead_aes_128_eax", "AES-128-EAX"},
	{"aead_aes_256_eax", "AES-256-EAX"},
	{"aead_aes_128_ctr_hmac_sha256", "AES-128-CTR-HMAC-SHA256"},
	{"aead_aes_256_ctr_hmac_sha256", "AES-256-CTR-HMAC-SHA256"},
	{"aead_aes_128_cbc_sha1_tls", "AES-128-CBC-HMAC-SHA1"},
	{"aead_aes_128_cbc_sha1_tls_implicit_iv", "AES-128-CBC-HMAC-SHA1"},
	{"aead_aes_128_cbc_sha256_tls", "AES-128-CBC-HMAC-SHA256"},
	{"aead_aes_256_cbc_sha1_tls", "AES-256-CBC-HMAC-SHA1"},
	{"aead_aes_256_cbc_sha1_tls_implicit_iv", "AES-256-CBC-HMAC-SHA1"},
	{"aead_des_ede3_cbc_sha1_tls", "DES-EDE3-CBC-HMAC-SHA1"},
	{"aead_des_ede3_cbc_sha1_tls_implicit_iv", "DES-EDE3-CBC-HMAC-SHA1"},
	{"aead_null_sha1_tls", "NULL-HMAC-SHA1"},
}

// symAEAD is added to an index in bsAEADs to tell it from a NID.
const symAEAD = 0x10000

var bsAEADIndex = func() map[string]int {
	m := map[string]int{}
	for i, a := range bsAEADs {
		m[a.object] = i
	}
	return m
}()

// cppObject is the name of a variable in C++ with internal linkage:
// _ZL22aead_chacha20_poly1305, or in an anonymous namespace
// _ZN12_GLOBAL__N_1L20aead_aes_256_gcm_sivE. A suffix a compiler adds to a
// local's name (".0", ".llvm.123") is dropped.
var cppObject = regexp.MustCompile(`^_Z(?:N12_GLOBAL__N_1)?L(\d+)`)

// A FIPS build names the AEADs that live in its module bcm_*.
func objectName(sym string) string {
	if m := cppObject.FindStringSubmatch(sym); m != nil {
		var n int
		fmt.Sscan(m[1], &n)
		if rest := sym[len(m[0]):]; n <= len(rest) {
			return rest[:n]
		}
	}
	if i := strings.IndexByte(sym, '.'); i > 0 {
		sym = sym[:i]
	}
	return strings.TrimPrefix(sym, "bcm_")
}

// symNIDNames names the ciphers and digests by OpenSSL NID (obj_mac.h),
// as their long names, in capitals. BoringSSL's NIDs agree below 948.
var symNIDNames = map[int32]string{
	3: "MD2", 4: "MD5", 5: "RC4", 29: "DES-ECB", 30: "DES-CFB", 31: "DES-CBC", 32: "DES-EDE", 33: "DES-EDE3", 34: "IDEA-CBC", 35: "IDEA-CFB", 36: "IDEA-ECB", 37: "RC2-CBC", 38: "RC2-ECB", 39: "RC2-CFB", 40: "RC2-OFB", 43: "DES-EDE-CBC", 44: "DES-EDE3-CBC", 45: "DES-OFB", 46: "IDEA-OFB", 60: "DES-EDE-CFB", 61: "DES-EDE3-CFB", 62: "DES-EDE-OFB", 63: "DES-EDE3-OFB", 64: "SHA1", 80: "DESX-CBC", 91: "BF-CBC", 92: "BF-ECB", 93: "BF-CFB", 94: "BF-OFB", 95: "MDC2", 97: "RC4-40", 98: "RC2-40-CBC", 108: "CAST5-CBC", 109: "CAST5-ECB", 110: "CAST5-CFB",
	111: "CAST5-OFB", 114: "MD5-SHA1", 117: "RIPEMD160", 120: "RC5-CBC", 121: "RC5-ECB", 122: "RC5-CFB", 123: "RC5-OFB", 166: "RC2-64-CBC", 246: "DES-EDE3-WRAP", 257: "MD4", 418: "AES-128-ECB", 419: "AES-128-CBC", 420: "AES-128-OFB", 421: "AES-128-CFB", 422: "AES-192-ECB", 423: "AES-192-CBC", 424: "AES-192-OFB", 425: "AES-192-CFB", 426: "AES-256-ECB", 427: "AES-256-CBC", 428: "AES-256-OFB", 429: "AES-256-CFB", 643: "DES-CDMF", 650: "AES-128-CFB1", 651: "AES-192-CFB1", 652: "AES-256-CFB1", 653: "AES-128-CFB8", 654: "AES-192-CFB8", 655: "AES-256-CFB8", 656: "DES-CFB1", 657: "DES-CFB8", 658: "DES-EDE3-CFB1", 659: "DES-EDE3-CFB8", 672: "SHA256", 673: "SHA384", 674: "SHA512", 675: "SHA224", 751: "CAMELLIA-128-CBC", 752: "CAMELLIA-192-CBC", 753: "CAMELLIA-256-CBC", 754: "CAMELLIA-128-ECB", 755: "CAMELLIA-192-ECB", 756: "CAMELLIA-256-ECB", 757: "CAMELLIA-128-CFB", 758: "CAMELLIA-192-CFB", 759: "CAMELLIA-256-CFB", 760: "CAMELLIA-128-CFB1", 761: "CAMELLIA-192-CFB1", 762: "CAMELLIA-256-CFB1", 763: "CAMELLIA-128-CFB8", 764: "CAMELLIA-192-CFB8", 765: "CAMELLIA-256-CFB8", 766: "CAMELLIA-128-OFB", 767: "CAMELLIA-192-OFB", 768: "CAMELLIA-256-OFB", 776: "SEED-ECB", 777: "SEED-CBC", 778: "SEED-OFB", 779: "SEED-CFB", 788: "AES-128-WRAP", 789: "AES-192-WRAP", 790: "AES-256-WRAP", 804: "WHIRLPOOL", 895: "AES-128-GCM", 896: "AES-128-CCM", 897: "AES-128-WRAP-PAD", 898: "AES-192-GCM", 899: "AES-192-CCM", 900: "AES-192-WRAP-PAD", 901: "AES-256-GCM", 902: "AES-256-CCM", 903: "AES-256-WRAP-PAD", 904: "AES-128-CTR",
	905: "AES-192-CTR", 906: "AES-256-CTR", 913: "AES-128-XTS", 914: "AES-256-XTS", 916: "AES-128-CBC-HMAC-SHA1",
	917: "AES-192-CBC-HMAC-SHA1", 918: "AES-256-CBC-HMAC-SHA1", 948: "AES-128-CBC-HMAC-SHA256", 949: "AES-192-CBC-HMAC-SHA256", 950: "AES-256-CBC-HMAC-SHA256", 958: "AES-128-OCB", 959: "AES-192-OCB", 960: "AES-256-OCB", 961: "CAMELLIA-128-GCM", 962: "CAMELLIA-128-CCM", 963: "CAMELLIA-128-CTR", 965: "CAMELLIA-192-GCM", 966: "CAMELLIA-192-CCM", 967: "CAMELLIA-192-CTR", 969: "CAMELLIA-256-GCM", 970: "CAMELLIA-256-CCM", 971: "CAMELLIA-256-CTR", 1018: "CHACHA20-POLY1305", 1019: "CHACHA20", 1056: "BLAKE2B512",
	1057: "BLAKE2S256", 1065: "ARIA-128-ECB", 1066: "ARIA-128-CBC", 1067: "ARIA-128-CFB", 1068: "ARIA-128-OFB",
	1069: "ARIA-128-CTR", 1070: "ARIA-192-ECB", 1071: "ARIA-192-CBC", 1072: "ARIA-192-CFB", 1073: "ARIA-192-OFB",
	1074: "ARIA-192-CTR", 1075: "ARIA-256-ECB", 1076: "ARIA-256-CBC", 1077: "ARIA-256-CFB", 1078: "ARIA-256-OFB",
	1079: "ARIA-256-CTR", 1080: "ARIA-128-CFB1", 1081: "ARIA-192-CFB1", 1082: "ARIA-256-CFB1", 1083: "ARIA-128-CFB8", 1084: "ARIA-192-CFB8", 1085: "ARIA-256-CFB8", 1094: "SHA512-224", 1095: "SHA512-256", 1096: "SHA3-224", 1097: "SHA3-256", 1098: "SHA3-384", 1099: "SHA3-512", 1100: "SHAKE128", 1101: "SHAKE256", 1120: "ARIA-128-CCM", 1121: "ARIA-192-CCM", 1122: "ARIA-256-CCM", 1123: "ARIA-128-GCM", 1124: "ARIA-192-GCM", 1125: "ARIA-256-GCM", 1133: "SM4-ECB", 1134: "SM4-CBC", 1135: "SM4-OFB", 1136: "SM4-CFB1", 1137: "SM4-CFB", 1138: "SM4-CFB8", 1139: "SM4-CTR", 1143: "SM3", 1198: "AES-128-SIV", 1199: "AES-192-SIV", 1200: "AES-256-SIV",
	1248: "SM4-GCM", 1249: "SM4-CCM", 1290: "SM4-XTS",
}

// bsNIDNames are where BoringSSL's NIDs differ from OpenSSL's.
var bsNIDNames = map[int32]string{950: "CHACHA20-POLY1305", 962: "SHA512-256"}

// symAlgorithm names what a symmetric probe found.
func symAlgorithm(library byte, nid int32) string {
	if library == symBoringSSL {
		if nid >= symAEAD && int(nid-symAEAD) < len(bsAEADs) {
			return bsAEADs[nid-symAEAD].name
		}
		if n, ok := bsNIDNames[nid]; ok {
			return n
		}
		if nid >= 948 {
			return fmt.Sprintf("nid:%d", nid)
		}
	}
	if n, ok := symNIDNames[nid]; ok {
		return n
	}
	if nid > 0 && nid < 100000 {
		return fmt.Sprintf("nid:%d", nid)
	}
	return "unidentified"
}

// symQuantum says whether a symmetric algorithm is one in good standing
// ("symmetric-ok": a quantum computer at most halves its security, which
// leaves AES-128 and SHA-256 acceptable to NIST) or one deprecated for
// classical reasons ("symmetric-weak": small blocks or keys, or broken).
// HMAC with SHA-1 in a TLS AEAD is not marked either; it is not broken.
// An ECB mode is not marked: OpenSSL's random generator uses AES-256-ECB
// to build CTR mode, as do key-wrap and many protocols.
func symQuantum(alg string) string {
	u := strings.ToUpper(alg)
	if u == "BF" {
		return "symmetric-weak"
	}
	for _, p := range []string{"DES", "RC4", "RC2", "RC5", "BF-", "CAST5", "IDEA", "MD2", "MD4", "MD5", "MDC2", "SHA1", "RIPEMD160", "NULL"} {
		if strings.HasPrefix(u, p) {
			return "symmetric-weak"
		}
	}
	for _, p := range []string{"AES", "CHACHA20", "XCHACHA20", "CAMELLIA", "ARIA", "SM4", "SHA224", "SHA256", "SHA384", "SHA512", "SHA3-", "SHAKE", "BLAKE2", "SM3", "SEED", "WHIRLPOOL",
		"SALSA20", "XSALSA20", "SERPENT", "TWOFISH", "AEGIS", "STREEBOG", "KECCAK"} {
		if strings.HasPrefix(u, p) {
			return "symmetric-ok"
		}
	}
	return ""
}

// Sampling windows: how many processes one may cover, how often each is
// checked, and what it may cost one process before it is closed early.
const (
	windowProcs = 32
	windowCheck = 50 * time.Millisecond
	windowCost  = 20 * time.Millisecond
)

// sample opens a sampling window in each process that is due one, waits
// for it to close, and schedules the next. A window closes early in a
// process where its probes have cost more than windowCost; the next then
// waits until the window's cost is no more than half the budget over the
// time between them.
func (m *Manager) sample(now time.Time) (notices []string) {
	type open struct {
		pid   int
		p     *proc
		links []link.Link
		start uint64
		cost  time.Duration
	}
	var due []*open
	for pid, p := range m.procs {
		if len(p.windows) == 0 || !now.After(p.nextWindow) {
			continue
		}
		if len(due) == windowProcs {
			break // the rest in the next poll
		}
		o := &open{pid: pid, p: p}
		m.objs.SampledHits.Lookup(uint32(pid), &o.start)
		var err error
		for _, w := range p.windows {
			var ex *link.Executable
			if ex, err = link.OpenExecutable(w.path); err != nil {
				break
			}
			var ls []link.Link
			ls, err = m.probeSet(ex, pid, w.lib.winSymbols, w.lib.winOffsets, w.lib.winCookies, w.lib.flavor != flavorGo)
			o.links = append(o.links, ls...)
			if err != nil {
				break
			}
		}
		if err != nil {
			closeAll(o.links)
			p.nextWindow = now.Add(m.opts.SampleEvery)
			notices = append(notices, fmt.Sprintf("sampling window not opened in pid %d (%s): %v", pid, p.workload.Name(), err))
			continue
		}
		// Only now that every probe is in: see windowsOpen.
		m.objs.WindowsOpen.Put(uint32(pid), uint8(1))
		due = append(due, o)
	}
	if len(due) == 0 {
		return notices
	}
	cost := func(o *open) time.Duration {
		var n uint64
		if m.objs.SampledHits.Lookup(uint32(o.pid), &n) != nil || n < o.start {
			return 0
		}
		return time.Duration(n-o.start) * m.HitCost
	}
	begin := time.Now()
	for live := len(due); live > 0 && time.Since(begin) < m.opts.SampleWindow; {
		time.Sleep(min(windowCheck, m.opts.SampleWindow-time.Since(begin)))
		for _, o := range due {
			if o.links != nil {
				if o.cost = cost(o); o.cost > windowCost {
					m.objs.WindowsOpen.Delete(uint32(o.pid))
					closeAll(o.links)
					o.links, live = nil, live-1
				}
			}
		}
	}
	var rest []link.Link
	for _, o := range due {
		m.objs.WindowsOpen.Delete(uint32(o.pid))
		rest = append(rest, o.links...)
	}
	closeAll(rest)
	pids := map[uint32]bool{}
	for _, o := range due {
		pids[uint32(o.pid)] = true
	}
	m.unwindWindow(pids)
	end := now.Add(time.Since(begin))
	for _, o := range due {
		o.cost = cost(o)
		wait := time.Duration(float64(o.cost) / (m.opts.Budget / 2))
		o.p.nextWindow = end.Add(max(m.opts.SampleEvery, wait))
	}
	return notices
}

// unwindWindow takes out of the call-nesting state the calls made through
// sampling-window probes that are now closed: a thread that was inside one
// will not be seen to return from it. Without this, the thread's calls
// would be taken for nested ones, and not recorded, until the entry went
// stale. (A probe firing on the same thread meanwhile can be lost; the
// entry then goes stale as before.)
func (m *Manager) unwindWindow(pids map[uint32]bool) {
	var k uint64
	var v osslCall
	type fix struct {
		k uint64
		v osslCall
	}
	var fixes []fix
	it := m.objs.Calls.Iterate()
	for it.Next(&k, &v) {
		if pids[uint32(k>>32)] && v.Wdepth > 0 {
			fixes = append(fixes, fix{k, v})
		}
	}
	for _, f := range fixes {
		if f.v.Depth <= f.v.Wdepth {
			m.objs.Calls.Delete(f.k)
			continue
		}
		f.v.Depth -= f.v.Wdepth
		f.v.Wdepth = 0
		m.objs.Calls.Update(f.k, f.v, 0)
	}
}
