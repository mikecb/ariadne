package wire

import (
	"encoding/hex"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mikecb/ariadne/internal/inventory"
)

// TestTrackerStrongSwan replays IKE exchanges recorded between real
// strongSwan daemons through the tracker, as the initiating host saw them.
func TestTrackerStrongSwan(t *testing.T) {
	raw, err := os.ReadFile("../decode/ikewire/testdata/strongswan.txt")
	if err != nil {
		t.Fatal(err)
	}
	msgs := map[string][]byte{}
	for _, line := range strings.Split(string(raw), "\n") {
		if name, h, ok := strings.Cut(line, " "); ok && !strings.HasPrefix(line, "#") {
			if msgs[name], err = hex.DecodeString(h); err != nil {
				t.Fatal(err)
			}
		}
	}
	local, remote := netip.MustParseAddrPort("10.99.0.3:500"), netip.MustParseAddrPort("10.99.0.2:500")
	// run feeds messages alternately out and in, starting with a request.
	run := func(names ...string) inventory.Handshake {
		t.Helper()
		var got []inventory.Handshake
		tr := &Tracker{Idle: time.Second, Emit: func(h inventory.Handshake) { got = append(got, h) },
			Resolve: func(pid int, comm string) inventory.Workload { return inventory.Workload{PID: pid, Comm: comm} }}
		now := time.Now()
		for i, n := range names {
			if msgs[n] == nil {
				t.Fatalf("no recorded message %q", n)
			}
			e := Event{Cookie: 7, Proto: ProtoIKE, Flags: FlagLast, Dir: DirEgress, PID: 42, Comm: "charon", Src: local, Dst: remote, Data: msgs[n]}
			if i%2 == 1 {
				e.Dir, e.PID, e.Comm, e.Src, e.Dst = DirIngress, 0, "", remote, local
			}
			// Every message arrives as two events, as large ones do.
			half := e
			half.Flags, half.Data = 0, e.Data[:len(e.Data)/2]
			tr.Handle(half, now)
			e.Seq, e.Data = uint32(len(half.Data)), e.Data[len(half.Data):]
			tr.Handle(e, now)
		}
		tr.Sweep(now.Add(time.Minute), false)
		if len(got) != 1 {
			t.Fatalf("%v: %d handshakes reported, want 1: %+v", names, len(got), got)
		}
		if h := got[0]; h.Protocol != "ike" || h.Role != "client" || h.Workload.PID != 42 || h.IKE == nil {
			t.Fatalf("%v: %+v", names, h)
		}
		return got[0]
	}

	h := run("hybrid-request", "hybrid-response")
	if h.KexQuantum != inventory.QuantumHybrid || h.IKE.Kex() != "curve25519+ml-kem-768" || !h.ClientOffersPQ || h.IKE.Encr != "aes-gcm-16-256" || h.IKE.Integrity != "" {
		t.Errorf("hybrid: %+v %+v", h, h.IKE)
	}
	// ML-KEM with no classical exchange beside it is not a hybrid.
	h = run("mlkem-request", "mlkem-response")
	if h.KexQuantum != inventory.QuantumPQ || h.IKE.Kex() != "ml-kem-768" {
		t.Errorf("ml-kem alone: %+v %+v", h, h.IKE)
	}
	h = run("ppk-request", "ppk-response")
	if h.KexQuantum != inventory.QuantumPSK || !h.IKE.PPK {
		t.Errorf("ppk: %+v %+v", h, h.IKE)
	}
	// A refused first attempt is one handshake, reported with what the
	// second attempt settled on.
	h = run("retry-request-1", "retry-invalid-ke", "retry-request-2", "retry-response")
	if h.KexQuantum != inventory.QuantumVulnerable || h.IKE.KE != "curve25519" || !h.IKE.Retried || len(h.Partial) != 0 {
		t.Errorf("retry: %+v %+v", h, h.IKE)
	}
	// If the initiator never tries again, what it asked for is still reported.
	h = run("retry-request-1", "retry-invalid-ke")
	if h.KexQuantum != inventory.QuantumUnknown || !h.IKE.Retried || !slices.Contains(h.Partial, "no-response") || !slices.Contains(h.IKE.OfferedKE, "modp2048") {
		t.Errorf("abandoned retry: %+v %+v", h, h.IKE)
	}
	// IKEv1 main mode; the third message has no proposals and changes nothing.
	h = run("v1-main-1", "v1-main-2", "v1-main-3")
	if i := h.IKE; i.Version != "IKEv1" || i.Mode != "main" || i.Encr != "aes-cbc-256" || i.PRF != "hmac-sha2-256" || i.KE != "modp2048" || i.Auth != "psk" ||
		h.KexQuantum != inventory.QuantumVulnerable || !slices.Equal(i.OfferedKE, []string{"modp1024", "modp2048"}) {
		t.Errorf("IKEv1 main mode: %+v %+v", h, i)
	}
	h = run("v1-aggressive-1", "v1-aggressive-2")
	if i := h.IKE; i.Mode != "aggressive" || i.Encr != "3des" || i.KE != "modp1536" || i.Auth != "psk" {
		t.Errorf("IKEv1 aggressive mode: %+v %+v", h, i)
	}
}
