// Package ikewiretest builds IKE messages for tests. They follow the layouts
// in RFC 7296 and RFC 9370; they are not captures from an IKE daemon.
package ikewiretest

import "encoding/binary"

func Transform(last bool, typ byte, id uint16, keyLen int) []byte {
	t := []byte{3, 0, 0, 0, typ, 0, 0, 0}
	if last {
		t[0] = 0
	}
	binary.BigEndian.PutUint16(t[6:], id)
	if keyLen > 0 {
		t = append(t, 0x80, 14, byte(keyLen>>8), byte(keyLen))
	}
	binary.BigEndian.PutUint16(t[2:], uint16(len(t)))
	return t
}

func Proposal(last bool, num byte, transforms ...[]byte) []byte {
	p := []byte{2, 0, 0, 0, num, 1 /* IKE */, 0, byte(len(transforms))}
	if last {
		p[0] = 0
	}
	for _, t := range transforms {
		p = append(p, t...)
	}
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	return p
}

type Payload struct {
	Type byte
	Body []byte
}

func Message(response bool, payloads ...Payload) []byte {
	m := make([]byte, 28)
	copy(m, []byte{1, 2, 3, 4, 5, 6, 7, 8})
	m[17], m[18] = 0x20, 34
	m[19] = 0x08 // initiator
	if response {
		copy(m[8:], []byte{9, 9, 9, 9, 9, 9, 9, 9})
		m[19] = 0x20
	}
	if len(payloads) > 0 {
		m[16] = payloads[0].Type
	}
	for i, p := range payloads {
		next := byte(0)
		if i+1 < len(payloads) {
			next = payloads[i+1].Type
		}
		h := []byte{next, 0, 0, 0}
		binary.BigEndian.PutUint16(h[2:], uint16(4+len(p.Body)))
		m = append(append(m, h...), p.Body...)
	}
	binary.BigEndian.PutUint32(m[24:], uint32(len(m)))
	return m
}

func KE(group uint16, n int) Payload {
	b := make([]byte, 4+n)
	binary.BigEndian.PutUint16(b, group)
	return Payload{Type: 34, Body: b}
}
