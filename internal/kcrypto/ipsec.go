package kcrypto

import (
	"errors"
	"fmt"
	"syscall"

	"github.com/vishvananda/netlink"

	"github.com/mikecb/ariadne/internal/inventory"
)

// IPsecNetlink lists IPsec security associations over netlink. It is opt-in.
//
// The kernel's reply to this request includes each SA's key bytes, and there
// is no way to ask for the algorithms without them. Only the name and the
// key length are used; the key bytes are overwritten as soon as the length
// has been read and are never stored, logged or exported.
//
// The key exchange that produced an SA (IKE) happens in a userspace daemon
// and is not visible here.
func IPsecNetlink() ([]inventory.KernelUse, error) {
	states, err := netlink.XfrmStateList(netlink.FAMILY_ALL)
	if err != nil {
		// A kernel without XFRM is not an error worth reporting.
		if errors.Is(err, syscall.EPROTONOSUPPORT) || errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.ENOENT) {
			return nil, nil
		}
		return nil, err
	}
	var out []inventory.KernelUse
	for _, st := range states {
		u := inventory.KernelUse{
			Subsystem: "ipsec",
			Object:    fmt.Sprintf("%s spi 0x%08x %s", st.Proto, uint32(st.Spi), st.Mode),
			Note:      "key exchange (IKE) happens in userspace and is not observed",
		}
		for _, a := range []struct {
			use string
			alg *netlink.XfrmStateAlgo
		}{{"aead", st.Aead}, {"cipher", st.Crypt}, {"integrity", st.Auth}} {
			if a.alg == nil {
				continue
			}
			u.Algorithms = append(u.Algorithms, inventory.KernelAlg{Use: a.use, Name: a.alg.Name, KeyBits: len(a.alg.Key) * 8})
			clear(a.alg.Key)
		}
		out = append(out, u)
	}
	return out, nil
}
