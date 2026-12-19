package ikewire

import "testing"

// FuzzParse feeds arbitrary datagrams to the IKE decoder. Anyone who can send
// a UDP packet to port 500 or 4500 chooses these bytes. Seeds are the
// messages recorded from strongSwan.
func FuzzParse(f *testing.F) {
	for _, message := range recorded(f) {
		f.Add(message)
	}
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, datagram []byte) {
		message, err := Parse(datagram)
		if err != nil && message != nil {
			t.Fatalf("Parse returned a message with the error %v", err)
		}
	})
}
