package quicwire

import (
	"crypto/tls"
	"testing"

	"github.com/mikecb/ariadne/internal/decode/tlswire"
)

// FuzzParse feeds arbitrary datagrams to the QUIC decoder. Initial packets
// are encrypted with keys anyone can derive, so a mutated packet rarely opens;
// this target covers the header parsing and key derivation in front of that.
// FuzzFrames covers what is inside.
func FuzzParse(f *testing.F) {
	toServer, toClient := handshake(f, []tls.CurveID{tls.X25519})
	for _, d := range append(toServer, toClient...) {
		f.Add(d, []byte{})
	}
	f.Add([]byte{0xc0, 0, 0, 0, 1, 0, 0}, []byte{1, 2, 3, 4})
	f.Add([]byte{}, []byte{})
	f.Fuzz(func(t *testing.T, datagram, dcid []byte) {
		Parse(datagram, nil)
		Parse(datagram, [][]byte{dcid})
	})
}

// FuzzFrames feeds arbitrary bytes to the frame parser as an opened packet's
// payload, then reassembles the CRYPTO frames and reads them as TLS, the way
// the tracker does. A frame's offset and length are the sender's to choose.
func FuzzFrames(f *testing.F) {
	toServer, _ := handshake(f, []tls.CurveID{tls.X25519MLKEM768})
	var dcids [][]byte
	for _, d := range toServer {
		for _, p := range Parse(d, dcids) {
			dcids = append(dcids, p.DCID)
			for _, frame := range p.Crypto {
				// A CRYPTO frame as it is on the wire: type 6, offset, length, data.
				seed := []byte{6, 0x40 | byte(frame.Offset>>8), byte(frame.Offset), 0x40 | byte(len(frame.Data)>>8), byte(len(frame.Data))}
				f.Add(append(seed, frame.Data...))
			}
		}
	}
	f.Add([]byte{6, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1, 0})
	f.Add([]byte{0, 0, 1, 6, 0, 0})
	f.Fuzz(func(t *testing.T, payload []byte) {
		var stream Stream
		stream.Add(frames(payload))
		stream.Add(frames(payload))
		tlswire.ParseHandshake(stream.Bytes())
	})
}
