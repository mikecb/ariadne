package ikewire

import (
	"slices"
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
