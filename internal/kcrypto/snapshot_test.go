package kcrypto

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/mikecb/ariadne/internal/inventory"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func find(uses []inventory.KernelUse, subsystem, object string) *inventory.KernelUse {
	for i, u := range uses {
		if u.Subsystem == subsystem && (object == "" || u.Object == object) {
			return &uses[i]
		}
	}
	return nil
}

const procCrypto = `name         : gcm(aes)
driver       : generic-gcm-aesni
module       : aesni_intel
priority     : 400
refcnt       : 5
selftest     : passed
internal     : no
type         : aead
async        : yes

name         : sha256
driver       : sha256-ni
refcnt       : 1
type         : shash

name         : pkcs1pad(rsa,sha256)
driver       : pkcs1pad(rsa-generic,sha256)
refcnt       : 2
type         : akcipher
`

func TestSnapshotFromFixtures(t *testing.T) {
	root := t.TempDir()
	proc, sys, dev := root+"/proc", root+"/sys", root+"/dev"
	write(t, proc+"/crypto", procCrypto)
	write(t, proc+"/sys/crypto/fips_enabled", "1\n")
	write(t, sys+"/class/net/wg0/uevent", "DEVTYPE=wireguard\nINTERFACE=wg0\nIFINDEX=7\n")
	write(t, sys+"/class/net/eth0/uevent", "INTERFACE=eth0\nIFINDEX=2\n")

	l2, _ := os.ReadFile("testdata/luks2.hdr")
	l1, _ := os.ReadFile("testdata/luks1.hdr")
	write(t, sys+"/block/dm-0/dm/uuid", "CRYPT-LUKS2-0123456789abcdef0123456789abcdef-root\n")
	write(t, sys+"/block/dm-0/dm/name", "root\n")
	write(t, sys+"/block/dm-0/slaves/sda2/dev", "8:2\n")
	write(t, dev+"/sda2", string(l2))
	write(t, sys+"/block/dm-1/dm/uuid", "CRYPT-LUKS1-0123456789abcdef0123456789abcdef-old\n")
	write(t, sys+"/block/dm-1/dm/name", "old\n")
	write(t, sys+"/block/dm-1/slaves/sdb1/dev", "8:17\n")
	write(t, dev+"/sdb1", string(l1))
	write(t, sys+"/block/dm-2/dm/uuid", "CRYPT-PLAIN-swap\n")
	write(t, sys+"/block/dm-2/dm/name", "swap\n")
	write(t, sys+"/block/dm-3/dm/uuid", "LVM-abcdef\n") // not crypt
	write(t, sys+"/block/dm-4/dm/uuid", "CRYPT-LUKS2-ffff-detached\n")
	write(t, sys+"/block/dm-4/dm/name", "detached\n")
	write(t, sys+"/block/dm-4/slaves/sdc/dev", "8:32\n")
	write(t, dev+"/sdc", "not a luks header, the header is detached")

	s := &Snapshotter{Proc: proc, Sys: sys, Dev: dev, IPsec: func() ([]inventory.KernelUse, error) {
		return []inventory.KernelUse{{Subsystem: "ipsec", Object: "esp spi 0x00000001 tunnel"}}, nil
	}}
	uses, errs := s.Snapshot(time.Now())
	if len(errs) != 0 {
		t.Fatal(errs)
	}

	var api []inventory.KernelUse
	for _, u := range uses {
		if u.Source != "snapshot" || u.Time.IsZero() {
			t.Errorf("unstamped record %+v", u)
		}
		if u.Subsystem == "crypto-api" {
			api = append(api, u)
		}
	}
	if len(api) != 2 {
		t.Fatalf("crypto-api records: %+v (sha256 has no users and must be absent)", api)
	}
	if a := api[0]; a.Algorithms[0].Name != "gcm(aes)" || a.Algorithms[0].Use != "aead" || a.Count != 4 || a.Algorithms[0].Quantum != "" {
		t.Errorf("gcm: %+v", a)
	}
	if a := api[1]; a.Algorithms[0].Quantum != "vulnerable" || a.Algorithms[0].Use != "public-key-encryption" || a.Count != 1 {
		t.Errorf("rsa: %+v", a)
	}

	if u := find(uses, "wireguard", "wg0"); u == nil || len(u.Algorithms) != 3 || u.Algorithms[0].Quantum != "vulnerable" {
		t.Errorf("wireguard: %+v", u)
	}
	if find(uses, "wireguard", "eth0") != nil {
		t.Error("eth0 reported as WireGuard")
	}
	if u := find(uses, "fips-mode", ""); u == nil || u.Object != "enabled" {
		t.Errorf("fips: %+v", u)
	}
	if find(uses, "ipsec", "") == nil {
		t.Error("ipsec record missing")
	}

	// Expected values are what `cryptsetup luksDump` printed for the same headers.
	if u := find(uses, "dm-crypt", "root"); u == nil || len(u.Algorithms) != 2 ||
		u.Algorithms[0] != (inventory.KernelAlg{Use: "cipher", Name: "aes-xts-plain64", KeyBits: 512}) ||
		u.Algorithms[1] != (inventory.KernelAlg{Use: "kdf", Name: "pbkdf2-sha256"}) {
		t.Errorf("luks2: %+v", u)
	}
	if u := find(uses, "dm-crypt", "old"); u == nil || len(u.Algorithms) != 2 ||
		u.Algorithms[0] != (inventory.KernelAlg{Use: "cipher", Name: "aes-cbc-essiv:sha256", KeyBits: 256}) ||
		u.Algorithms[1] != (inventory.KernelAlg{Use: "kdf", Name: "pbkdf2-sha256"}) {
		t.Errorf("luks1: %+v", u)
	}
	if u := find(uses, "dm-crypt", "swap"); u == nil || len(u.Algorithms) != 0 || u.Note == "" {
		t.Errorf("plain: %+v", u)
	}
	if u := find(uses, "dm-crypt", "detached"); u == nil || len(u.Algorithms) != 0 || u.Note == "" {
		t.Errorf("detached header: %+v", u)
	}
	var dm int
	for _, u := range uses {
		if u.Subsystem == "dm-crypt" {
			dm++
		}
	}
	if dm != 4 {
		t.Errorf("%d dm-crypt records, want 4", dm)
	}
}

func TestIPsecOffByDefault(t *testing.T) {
	root := t.TempDir()
	write(t, root+"/proc/crypto", "")
	s := &Snapshotter{Proc: root + "/proc", Sys: root + "/sys", Dev: root + "/dev"}
	if s.IPsec != nil {
		t.Fatal("IPsec listing must be opt-in")
	}
	if uses, errs := s.Snapshot(time.Now()); len(uses) != 0 || len(errs) != 0 {
		t.Errorf("uses %v errs %v", uses, errs)
	}
}

func TestSnapshotMissingEverything(t *testing.T) {
	root := t.TempDir()
	write(t, root+"/proc/crypto", "")
	s := &Snapshotter{Proc: root + "/proc", Sys: root + "/sys", Dev: root + "/dev",
		IPsec: func() ([]inventory.KernelUse, error) { return nil, nil }}
	uses, errs := s.Snapshot(time.Now())
	if len(uses) != 0 || len(errs) != 0 {
		t.Errorf("uses %v errs %v", uses, errs)
	}
}

// TestSnapshotLive runs against the real host. With root and btrfs tools it
// also checks that a transform held by a mounted filesystem shows up and
// disappears again.
func TestSnapshotLive(t *testing.T) {
	// As root, IPsec is opted in to exercise the netlink call (listing SAs
	// needs CAP_NET_ADMIN). Unprivileged, the default sources must still work.
	var s Snapshotter
	if os.Geteuid() == 0 {
		s.IPsec = IPsecNetlink
	}
	if _, errs := s.Snapshot(time.Now()); len(errs) != 0 {
		t.Errorf("live snapshot errors: %v", errs)
	}
	mkfs, err := exec.LookPath("mkfs.btrfs")
	if err != nil || os.Geteuid() != 0 {
		t.Skip("needs root and mkfs.btrfs for the live transform check")
	}
	dir := t.TempDir()
	img, mnt := dir+"/img", dir+"/mnt"
	os.Mkdir(mnt, 0o755)
	if err := os.WriteFile(img, nil, 0o600); err != nil || os.Truncate(img, 200<<20) != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(mkfs, "-q", "--csum", "blake2", img).CombinedOutput(); err != nil {
		t.Skipf("mkfs.btrfs: %v %s", err, out)
	}
	if out, err := exec.Command("mount", "-o", "loop", img, mnt).CombinedOutput(); err != nil {
		t.Skipf("mount: %v %s", err, out)
	}
	blake := func() *inventory.KernelUse {
		uses, _ := s.Snapshot(time.Now())
		for i, u := range uses {
			if u.Subsystem == "crypto-api" && u.Algorithms[0].Name == "blake2b-256" {
				return &uses[i]
			}
		}
		return nil
	}
	mounted := blake()
	if out, err := exec.Command("umount", mnt).CombinedOutput(); err != nil {
		t.Fatalf("umount: %v %s", err, out)
	}
	if mounted == nil {
		t.Skip("this kernel's btrfs does not take its checksum from the crypto API")
	}
	if mounted.Count == 0 || mounted.Algorithms[0].Use != "hash" {
		t.Errorf("mounted: %+v", mounted)
	}
	if after := blake(); after != nil {
		t.Errorf("still reported after unmount: %+v", after)
	}
}
