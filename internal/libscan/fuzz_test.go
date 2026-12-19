package libscan

import "testing"

// FuzzCratesIn feeds arbitrary bytes to the scan for crate paths, which reads
// the executables of every process on the host.
func FuzzCratesIn(f *testing.F) {
	f.Add([]byte("x\x00/root/.cargo/registry/src/index.crates.io-6f17d22bba15001f/ring-0.17.14/src/ec/suite_b.rs\x00" +
		"/cargo/registry/src/x/rustls-0.23.47/src/client/hs.rs\x00/x/ml-kem-0.3.0-pre.2/src/kem.rs\x00"))
	f.Add([]byte("/x/my-rsa-0.9.0/src/lib.rs\x00/x/p256-notes/src/a\x00/srv/ecdsa-/src/\x00"))
	f.Add([]byte("-0./src/"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		seen := map[string]bool{}
		for _, crate := range cratesIn(data) {
			if crate == "" || seen[crate] {
				t.Fatalf("cratesIn returned an empty or repeated name: %q", cratesIn(data))
			}
			seen[crate] = true
		}
	})
}
