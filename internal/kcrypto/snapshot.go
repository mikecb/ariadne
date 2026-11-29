package kcrypto

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mikecb/ariadne/internal/inventory"
)

// Snapshotter reads kernel crypto state that already exists, without BPF.
// The roots are overridable for tests.
type Snapshotter struct {
	Proc string // default /proc
	Sys  string // default /sys
	Dev  string // default /dev
	// IPsec lists security associations. Nil, the default, means IPsec is
	// not inspected: the only way to list SAs makes the kernel hand over
	// their keys (see IPsecNetlink). Set it to IPsecNetlink to opt in.
	IPsec func() ([]inventory.KernelUse, error)
}

func (s *Snapshotter) proc() string { return orDefault(s.Proc, "/proc") }
func (s *Snapshotter) sys() string  { return orDefault(s.Sys, "/sys") }
func (s *Snapshotter) dev() string  { return orDefault(s.Dev, "/dev") }

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

// Snapshot collects everything it can. Each failing collector contributes an
// error and no records; the others still report.
func (s *Snapshotter) Snapshot(now time.Time) ([]inventory.KernelUse, []error) {
	var out []inventory.KernelUse
	var errs []error
	add := func(name string, uses []inventory.KernelUse, err error) {
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
			return
		}
		for i := range uses {
			uses[i].Time, uses[i].Source = now, "snapshot"
		}
		out = append(out, uses...)
	}
	u, err := s.cryptoAPI()
	add("crypto API", u, err)
	u, err = s.wireguard()
	add("WireGuard", u, err)
	u, err = s.dmcrypt()
	add("dm-crypt", u, err)
	if s.IPsec != nil {
		u, err = s.IPsec()
		add("IPsec", u, err)
	}
	if u := s.fips(); u != nil {
		add("FIPS mode", []inventory.KernelUse{*u}, nil)
	}
	sort.SliceStable(out, func(i, j int) bool { return Key(out[i]) < Key(out[j]) })
	return out, errs
}

// cryptoAPI reports algorithms that have live users right now. /proc/crypto
// lists every registered implementation with a reference count; each
// allocated transform holds one reference beyond the registration itself.
// Templates such as gcm(aes) also hold references on their components, so a
// component can appear in use only because something built on it is.
func (s *Snapshotter) cryptoAPI() ([]inventory.KernelUse, error) {
	f, err := os.Open(filepath.Join(s.proc(), "crypto"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []inventory.KernelUse
	rec := map[string]string{}
	flush := func() {
		ref, _ := strconv.Atoi(rec["refcnt"])
		if name := rec["name"]; name != "" && ref > 1 {
			out = append(out, inventory.KernelUse{
				Subsystem: "crypto-api", Count: uint64(ref - 1), Note: "driver " + rec["driver"],
				Algorithms: []inventory.KernelAlg{{Use: apiUse(rec["type"]), Name: name, Quantum: Quantum(name)}},
			})
		}
		clear(rec)
	}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			flush()
			continue
		}
		rec[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	flush()
	return out, sc.Err()
}

// apiUse maps a /proc/crypto type to the vocabulary used for allocations.
func apiUse(t string) string {
	switch t {
	case "skcipher", "lskcipher", "cipher":
		return "cipher"
	case "shash", "ahash":
		return "hash"
	case "akcipher":
		return "public-key-encryption"
	case "sig":
		return "signature"
	case "kpp":
		return "key-agreement"
	case "acomp", "scomp", "compression":
		return "compression"
	}
	return t // aead, rng and anything new
}

// wireguard finds WireGuard interfaces. The protocol's algorithms are fixed.
func (s *Snapshotter) wireguard() ([]inventory.KernelUse, error) {
	dir := filepath.Join(s.sys(), "class/net")
	ents, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []inventory.KernelUse
	for _, e := range ents {
		b, err := os.ReadFile(filepath.Join(dir, e.Name(), "uevent"))
		if err != nil || !strings.Contains(string(b), "DEVTYPE=wireguard") {
			continue
		}
		out = append(out, inventory.KernelUse{
			Subsystem: "wireguard", Object: e.Name(),
			Algorithms: []inventory.KernelAlg{
				{Use: "key-agreement", Name: "curve25519", Quantum: "vulnerable"},
				{Use: "aead", Name: "chacha20poly1305", KeyBits: 256},
				{Use: "hash", Name: "blake2s"},
			},
			Note: "an optional pre-shared key adds post-quantum resistance; whether one is set is not inspected",
		})
	}
	return out, nil
}

// dmcrypt finds device-mapper crypt devices through sysfs and, for LUKS,
// reads the cipher from the on-disk header. It never asks device-mapper for
// the table, because that returns the volume key.
func (s *Snapshotter) dmcrypt() ([]inventory.KernelUse, error) {
	blocks, err := filepath.Glob(filepath.Join(s.sys(), "block/dm-*"))
	if err != nil {
		return nil, err
	}
	var out []inventory.KernelUse
	for _, b := range blocks {
		uuid := readTrim(filepath.Join(b, "dm/uuid"))
		if !strings.HasPrefix(uuid, "CRYPT-") {
			continue
		}
		name := readTrim(filepath.Join(b, "dm/name"))
		if name == "" {
			name = filepath.Base(b)
		}
		kind := strings.SplitN(strings.TrimPrefix(uuid, "CRYPT-"), "-", 2)[0]
		u := inventory.KernelUse{Subsystem: "dm-crypt", Object: name}
		switch kind {
		case "LUKS1", "LUKS2":
			algs, err := luksFromSlaves(b, s.dev())
			if err != nil {
				u.Note = kind + "; header not readable: " + err.Error()
			} else {
				u.Algorithms, u.Note = algs, kind
			}
		default:
			// PLAIN, TCRYPT, BITLK, ...: the cipher is only in the
			// device-mapper table, which we do not read.
			u.Note = strings.ToLower(kind) + " mapping; cipher not determined"
		}
		out = append(out, u)
	}
	return out, nil
}

func luksFromSlaves(block, dev string) ([]inventory.KernelAlg, error) {
	slaves, _ := os.ReadDir(filepath.Join(block, "slaves"))
	if len(slaves) == 0 {
		return nil, fmt.Errorf("no backing device")
	}
	var last error
	for _, sl := range slaves {
		f, err := os.Open(filepath.Join(dev, sl.Name()))
		if err != nil {
			last = err
			continue
		}
		algs, err := ParseLUKS(f)
		f.Close()
		if err == nil {
			return algs, nil
		}
		last = err
	}
	return nil, last
}

func (s *Snapshotter) fips() *inventory.KernelUse {
	v := readTrim(filepath.Join(s.proc(), "sys/crypto/fips_enabled"))
	switch v {
	case "1":
		return &inventory.KernelUse{Subsystem: "fips-mode", Object: "enabled"}
	case "0":
		return &inventory.KernelUse{Subsystem: "fips-mode", Object: "disabled"}
	}
	return nil // kernel built without FIPS support
}

func readTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
