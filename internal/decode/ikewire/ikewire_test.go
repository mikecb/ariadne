package ikewire

import (
	"encoding/hex"
	"os"
	"slices"
	"strings"
	"testing"

	ikt "github.com/mikecb/ariadne/internal/decode/ikewire/ikewiretest"
)

func TestSAInit(t *testing.T) {
	sa := append(
		ikt.Proposal(false, 1,
			ikt.Transform(false, 1, 20, 256), // AES-GCM-16, 256-bit
			ikt.Transform(false, 2, 7, 0),    // PRF HMAC-SHA2-512
			ikt.Transform(false, 4, 31, 0),   // curve25519
			ikt.Transform(false, 6, 36, 0),   // additional KE 1: ML-KEM-768
			ikt.Transform(true, 7, 0, 0)),    // additional KE 2: none
		ikt.Proposal(true, 2,
			ikt.Transform(false, 1, 12, 128), // AES-CBC-128
			ikt.Transform(false, 3, 2, 0),    // HMAC-SHA1-96
			ikt.Transform(false, 2, 2, 0),
			ikt.Transform(true, 4, 2, 0))...) // modp1024
	nonce := ikt.Payload{Type: 40, Body: make([]byte, 32)}
	ppk := ikt.Payload{Type: 41, Body: []byte{0, 0, 0x40, 0x33}} // USE_PPK = 16435

	req, err := Parse(ikt.Message(false, ikt.Payload{Type: 33, Body: sa}, ikt.KE(31, 32), nonce, ppk))
	if err != nil {
		t.Fatal(err)
	}
	if req.Version != "IKEv2" || req.Response || req.KEGroup != 31 || !req.UsePPK || len(req.Proposals) != 2 {
		t.Fatalf("request: %+v", req)
	}
	p := req.Proposals[0]
	if !slices.Equal(p.Encr, []string{"aes-gcm-16-256"}) || !slices.Equal(p.PRF, []string{"hmac-sha2-512"}) ||
		!slices.Equal(p.KE, []uint16{31}) || !slices.Equal(p.AddKE, []uint16{36}) || len(p.Integ) != 0 {
		t.Errorf("first proposal: %+v", p)
	}
	q := req.Proposals[1]
	if !slices.Equal(q.Encr, []string{"aes-cbc-128"}) || !slices.Equal(q.Integ, []string{"hmac-sha1-96"}) || !slices.Equal(q.KE, []uint16{2}) || len(q.AddKE) != 0 {
		t.Errorf("second proposal: %+v", q)
	}
	if KEName(36) != "ml-kem-768" || !IsPQ(36) || IsPQ(31) || KEName(31) != "curve25519" || KEName(999) != "ke-999" {
		t.Error("key-exchange naming")
	}

	resp, err := Parse(ikt.Message(true, ikt.Payload{Type: 33, Body: ikt.Proposal(true, 1,
		ikt.Transform(false, 1, 20, 256), ikt.Transform(false, 2, 7, 0), ikt.Transform(false, 4, 31, 0), ikt.Transform(true, 6, 36, 0))}, ikt.KE(31, 32)))
	if err != nil {
		t.Fatal(err)
	}
	if !resp.Response || resp.InitiatorSPI != req.InitiatorSPI || len(resp.Proposals) != 1 || !slices.Equal(resp.Proposals[0].AddKE, []uint16{36}) || resp.UsePPK {
		t.Errorf("response: %+v", resp)
	}
}

func TestRejectsAndTruncation(t *testing.T) {
	full := ikt.Message(false, ikt.Payload{Type: 33, Body: ikt.Proposal(true, 1, ikt.Transform(false, 1, 20, 256), ikt.Transform(true, 4, 19, 0))}, ikt.KE(19, 64))
	for i := 0; i < len(full); i++ {
		Parse(full[:i]) // must not panic
	}
	if _, err := Parse(full[:27]); err != ErrNotIKE {
		t.Errorf("short message: %v", err)
	}
	auth := slices.Clone(full)
	auth[18] = 35 // IKE_AUTH: encrypted, not ours
	if _, err := Parse(auth); err != ErrNotIKE {
		t.Errorf("IKE_AUTH accepted: %v", err)
	}
	v1 := make([]byte, 28)
	v1[17], v1[18] = 0x10, 2
	m, err := Parse(v1)
	if err != nil || m.Version != "IKEv1" || m.Response || len(m.Proposals) != 0 {
		t.Errorf("IKEv1: %+v %v", m, err)
	}
	// A proposal that claims more transforms than it holds.
	lying := ikt.Proposal(true, 1, ikt.Transform(true, 1, 20, 256))
	lying[7] = 200
	if m, err := Parse(ikt.Message(false, ikt.Payload{Type: 33, Body: lying})); err != nil || len(m.Proposals) != 1 || len(m.Proposals[0].Encr) != 1 {
		t.Errorf("over-counted proposal: %+v %v", m, err)
	}
}

// recorded returns the messages in testdata/strongswan.txt by name.
func recorded(t *testing.T) map[string][]byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/strongswan.txt")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, line := range strings.Split(string(raw), "\n") {
		name, h, ok := strings.Cut(line, " ")
		if !ok || strings.HasPrefix(line, "#") {
			continue
		}
		b, err := hex.DecodeString(h)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		out[name] = b
	}
	return out
}

// TestStrongSwan parses messages recorded from strongSwan, and checks them
// against what strongSwan itself reported negotiating.
func TestStrongSwan(t *testing.T) {
	msgs := recorded(t)
	parse := func(name string) *Message {
		t.Helper()
		m, err := Parse(msgs[name])
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return m
	}

	// AES_GCM_16-256/PRF_HMAC_SHA2_384/CURVE_25519/KE1_ML_KEM_768
	req, resp := parse("hybrid-request"), parse("hybrid-response")
	if req.Response || !resp.Response || req.KEGroup != 31 || resp.KEGroup != 31 || len(resp.Proposals) != 1 {
		t.Fatalf("hybrid: %+v / %+v", req, resp)
	}
	p := resp.Proposals[0]
	if !slices.Equal(p.Encr, []string{"aes-gcm-16-256"}) || !slices.Equal(p.PRF, []string{"hmac-sha2-384"}) ||
		!slices.Equal(p.KE, []uint16{31}) || !slices.Equal(p.AddKE, []uint16{36}) || KEName(36) != "ml-kem-768" {
		t.Errorf("hybrid selection: %+v", p)
	}
	if !slices.Equal(req.Proposals[0].AddKE, []uint16{36}) {
		t.Errorf("hybrid offer: %+v", req.Proposals)
	}

	// AES_GCM_16-256/PRF_HMAC_SHA2_384/ML_KEM_768: ML-KEM as the only exchange.
	req, resp = parse("mlkem-request"), parse("mlkem-response")
	if req.KEGroup != 36 || resp.KEGroup != 36 || !slices.Equal(resp.Proposals[0].KE, []uint16{36}) || len(resp.Proposals[0].AddKE) != 0 {
		t.Errorf("ml-kem alone: %+v / %+v", req, resp)
	}

	// .../CURVE_25519/PPK
	if req, resp = parse("ppk-request"), parse("ppk-response"); !req.UsePPK || !resp.UsePPK {
		t.Errorf("PPK notification missed: %v %v", req.UsePPK, resp.UsePPK)
	}
	if parse("hybrid-request").UsePPK {
		t.Error("PPK reported where none was used")
	}

	// The responder refused modp2048 and asked for curve25519.
	if req = parse("retry-request-1"); req.KEGroup != 14 {
		t.Errorf("first request: group %d", req.KEGroup)
	}
	if refusal := parse("retry-invalid-ke"); !refusal.Response || len(refusal.Proposals) != 0 {
		t.Errorf("INVALID_KE_PAYLOAD: %+v", refusal)
	}
	if req, resp = parse("retry-request-2"), parse("retry-response"); req.KEGroup != 31 || resp.KEGroup != 31 {
		t.Errorf("second attempt: %d %d", req.KEGroup, resp.KEGroup)
	}

	// IKEv1 main mode: offered aes128-sha1-modp1024 and aes256-sha256-modp2048,
	// both with a pre-shared key; the responder chose the second.
	req, resp = parse("v1-main-1"), parse("v1-main-2")
	if req.Version != "IKEv1" || req.Mode != "main" || req.Response || !resp.Response || len(req.Proposals) != 2 || len(resp.Proposals) != 1 {
		t.Fatalf("main mode: %+v / %+v", req, resp)
	}
	if o := req.Proposals[0]; !slices.Equal(o.Encr, []string{"aes-cbc-128"}) || !slices.Equal(o.PRF, []string{"hmac-sha1"}) || !slices.Equal(o.KE, []uint16{2}) {
		t.Errorf("main mode first offer: %+v", o)
	}
	p = resp.Proposals[0]
	if !slices.Equal(p.Encr, []string{"aes-cbc-256"}) || !slices.Equal(p.PRF, []string{"hmac-sha2-256"}) || !slices.Equal(p.Integ, []string{"hmac-sha2-256"}) ||
		!slices.Equal(p.KE, []uint16{14}) || !slices.Equal(p.Auth, []string{"psk"}) {
		t.Errorf("main mode selection: %+v", p)
	}
	if ke := parse("v1-main-3"); len(ke.Proposals) != 0 {
		t.Errorf("main mode key exchange message has proposals: %+v", ke)
	}

	// IKEv1 aggressive mode: 3des-sha1-modp1536.
	req, resp = parse("v1-aggressive-1"), parse("v1-aggressive-2")
	if req.Mode != "aggressive" || resp.Mode != "aggressive" || !resp.Response || len(resp.Proposals) != 1 {
		t.Fatalf("aggressive mode: %+v / %+v", req, resp)
	}
	p = resp.Proposals[0]
	if !slices.Equal(p.Encr, []string{"3des"}) || !slices.Equal(p.PRF, []string{"hmac-sha1"}) || !slices.Equal(p.KE, []uint16{5}) || !slices.Equal(p.Auth, []string{"psk"}) {
		t.Errorf("aggressive mode selection: %+v", p)
	}

	// Truncating any recorded message anywhere must not panic.
	for _, b := range msgs {
		for n := 0; n < len(b); n += 7 {
			Parse(b[:n])
		}
	}
}
