package libscan

import (
	"bytes"
	"debug/elf"
	"sort"
	"strconv"
	"strings"
)

// rustCrates are the crates looked for in an executable: the TLS stack, its
// two crypto backends, and the pure-Rust public-key implementations.
var rustCrates = []string{
	"rustls", "ring", "aws-lc-rs", "aws-lc-fips-sys", "boring",
	"rsa", "ecdsa", "p256", "p384", "p521", "k256", "ed25519-dalek", "x25519-dalek", "curve25519-dalek",
	"ml-kem", "ml-dsa", "slh-dsa", "pqcrypto",
}

// maxRodata bounds how much of an executable is searched.
const maxRodata = 256 << 20

// rustLibs names the Rust crypto crates compiled into an executable, as
// "rust/<crate>". Rust has no marker like Go's build information, but a
// crate's panic messages name its source files,
// ".../ring-0.17.14/src/ec/suite_b.rs", and those strings survive stripping.
// The C parts of ring and aws-lc-rs are also recognised by the prefix on
// their symbols, for a build that had its paths trimmed, and any crate by
// the Rust symbols of its functions, where there is a symbol table.
func rustLibs(f *elf.File, symbols map[string]bool) []string {
	found := map[string]bool{}
	if sec := f.Section(".rodata"); sec != nil && sec.Size <= maxRodata {
		if data, err := sec.Data(); err == nil {
			for _, c := range cratesIn(data) {
				found[c] = true
			}
		}
	}
	for name := range symbols {
		switch {
		case strings.HasPrefix(name, "ring_core_"):
			found["ring"] = true
		case strings.HasPrefix(name, "aws_lc_fips_"):
			found["aws-lc-fips-sys"] = true
		case strings.HasPrefix(name, "aws_lc_") && !found["aws-lc-fips-sys"]:
			found["aws-lc-rs"] = true
		case strings.HasPrefix(name, "_R") || strings.HasPrefix(name, "_ZN"):
			if c := crateOf(name); c != "" {
				found[c] = true
			}
		}
	}
	out := make([]string, 0, len(found))
	for c := range found {
		out = append(out, "rust/"+c)
	}
	sort.Strings(out)
	return out
}

// cratesIn finds source paths of the crates in rustCrates: the crate's
// name, a version, and "/src/".
func cratesIn(data []byte) (out []string) {
	for _, crate := range rustCrates {
		needle := []byte("/" + crate + "-")
		for rest := data; ; {
			at := bytes.Index(rest, needle)
			if at < 0 {
				break
			}
			rest = rest[at+len(needle):]
			// A version, "0.17.14" or "1.0.0-rc.2", then the source tree.
			end := 0
			for end < len(rest) && end < 40 && (rest[end] == '.' || rest[end] == '-' || rest[end] == '+' ||
				rest[end] >= '0' && rest[end] <= '9' || rest[end] >= 'a' && rest[end] <= 'z') {
				end++
			}
			if end > 0 && rest[0] >= '0' && rest[0] <= '9' && bytes.HasPrefix(rest[end:], []byte("/src/")) {
				out = append(out, crate)
				break
			}
		}
	}
	return out
}

// crateSymbols are the crates of rustCrates as a function symbol starts its
// path: in the newer mangling "_" (ending the crate's hash), then the
// name's length and the name with "_" for "-"; in the older, "_ZN" then
// the same.
var crateSymbols = func() (out []struct{ v0, legacy, crate string }) {
	for _, c := range rustCrates {
		id := strings.ReplaceAll(c, "-", "_")
		id = strconv.Itoa(len(id)) + id
		out = append(out, struct{ v0, legacy, crate string }{"_" + id, "_ZN" + id, c})
	}
	return out
}()

// crateOf returns the crate of rustCrates that a Rust symbol's path is in.
func crateOf(sym string) string {
	v0 := strings.HasPrefix(sym, "_R")
	for _, c := range crateSymbols {
		if v0 && strings.Contains(sym, c.v0) || !v0 && strings.HasPrefix(sym, c.legacy) {
			return c.crate
		}
	}
	return ""
}
