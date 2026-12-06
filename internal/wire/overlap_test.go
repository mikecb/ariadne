package wire

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/mikecb/ariadne/internal/inventory"
)

// clientHello returns the bytes of a ClientHello record as crypto/tls
// writes it.
func clientHello(t *testing.T) []byte {
	t.Helper()
	ours, theirs := net.Pipe()
	defer theirs.Close()
	go func() {
		tls.Client(ours, &tls.Config{ServerName: "overlap.test", InsecureSkipVerify: true}).Handshake()
		ours.Close()
	}()
	theirs.SetReadDeadline(time.Now().Add(5 * time.Second))
	hello := make([]byte, 5)
	if _, err := io.ReadFull(theirs, hello); err != nil {
		t.Fatal(err)
	}
	hello = append(hello, make([]byte, binary.BigEndian.Uint16(hello[3:]))...)
	if _, err := io.ReadFull(theirs, hello[5:]); err != nil {
		t.Fatal(err)
	}
	return hello
}

// tcpSeqs asks the kernel for a connection's next sequence numbers to send
// and to receive, by way of TCP_REPAIR.
func tcpSeqs(c *net.TCPConn) (snd, rcv uint32, err error) {
	const (
		tcpRepair      = 19
		tcpRepairQueue = 20
		tcpQueueSeq    = 21
		recvQueue      = 1
		sendQueue      = 2
		repairOffNoWP  = -1 // leave repair mode without a window probe
	)
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, 0, err
	}
	cerr := raw.Control(func(fd uintptr) {
		if err = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpRepair, 1); err != nil {
			return
		}
		defer syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpRepair, repairOffNoWP)
		for _, q := range []struct {
			queue int
			seq   *uint32
		}{{sendQueue, &snd}, {recvQueue, &rcv}} {
			if err = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpRepairQueue, q.queue); err != nil {
				return
			}
			var n int
			if n, err = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpQueueSeq); err != nil {
				return
			}
			*q.seq = uint32(n)
		}
	})
	if cerr != nil {
		return 0, 0, cerr
	}
	return snd, rcv, err
}

// forgeSegment sends a TCP segment on loopback as if from one end of a
// connection, the way a retransmission would arrive.
func forgeSegment(t *testing.T, sport, dport int, seq, ack uint32, payload []byte) {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	seg := make([]byte, 20, 20+len(payload))
	binary.BigEndian.PutUint16(seg[0:], uint16(sport))
	binary.BigEndian.PutUint16(seg[2:], uint16(dport))
	binary.BigEndian.PutUint32(seg[4:], seq)
	binary.BigEndian.PutUint32(seg[8:], ack)
	seg[12] = 5 << 4 // header length, in words
	seg[13] = 0x18   // PSH, ACK
	binary.BigEndian.PutUint16(seg[14:], 65535)
	seg = append(seg, payload...)
	// The checksum covers a pseudo-header: addresses, protocol, length.
	lo := []byte{127, 0, 0, 1}
	pseudo := append(append(append([]byte{}, lo...), lo...), 0, syscall.IPPROTO_TCP, byte(len(seg)>>8), byte(len(seg)))
	var sum uint32
	for _, b := range [][]byte{pseudo, seg} {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i:]))
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(seg[16:], ^uint16(sum))
	if err := syscall.Sendto(fd, seg, 0, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
}

// TestRetransmissionOverlap sends a ClientHello as a first segment and then a
// segment that repeats part of the first and goes on to the end, as a sender
// does when it retransmits with segments joined or cut elsewhere. The bytes
// after the repeated ones are new and must be captured: the receiving
// socket takes them, and nothing sends them again.
func TestRetransmissionOverlap(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	hello := clientHello(t)
	const first, repeated = 120, 50 // bytes in the first segment, and of them in the second
	if len(hello) < 2*first {
		t.Fatalf("ClientHello of %d bytes", len(hello))
	}

	src, err := Open(Options{Idle: time.Second, Resolve: func(pid int, comm string) inventory.Workload {
		return inventory.Workload{PID: pid, Comm: comm}
	}})
	if err != nil {
		t.Fatalf("%+v", err)
	}
	defer src.Close()

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	var mu sync.Mutex
	var chunks []chunk // what was copied of the listener's side, as it arrived
	var flags uint8
	src.tap = func(e Event) {
		mu.Lock()
		defer mu.Unlock()
		if e.Dir == DirIngress && int(e.Dst.Port()) == port {
			flags |= e.Flags
			if len(e.Data) > 0 {
				chunks = append(chunks, chunk{e.Seq, append([]byte(nil), e.Data...)})
			}
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() { runDone <- src.Run(ctx, func(inventory.Handshake) {}) }()
	time.Sleep(100 * time.Millisecond)

	client, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	// Neither end's kernel will agree with the other about what was sent:
	// close with a reset.
	client.(*net.TCPConn).SetLinger(0)
	server.(*net.TCPConn).SetLinger(0)

	seq, ack, err := tcpSeqs(client.(*net.TCPConn))
	if err != nil {
		t.Skipf("cannot read the connection's sequence numbers: %v", err)
	}
	if _, err := client.Write(hello[:first]); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(hello))
	server.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(server, got[:first]); err != nil {
		t.Fatal(err)
	}
	forgeSegment(t, client.LocalAddr().(*net.TCPAddr).Port, port, seq+first-repeated, ack, hello[first-repeated:])
	if _, err := io.ReadFull(server, got[first:]); err != nil {
		t.Skipf("the kernel did not deliver the forged segment: %v", err)
	}
	if !bytes.Equal(got, hello) {
		t.Fatal("the listener did not receive the ClientHello")
	}

	time.Sleep(300 * time.Millisecond)
	cancel()
	if err := <-runDone; err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	var copied []byte
	next := seq
	for _, c := range chunks {
		if c.seq != next {
			t.Errorf("chunk at sequence %d, want %d", c.seq-seq, next-seq)
		}
		copied = append(copied, c.data...)
		next += uint32(len(c.data))
	}
	if !bytes.Equal(copied, hello) {
		t.Errorf("copied %d bytes of a %d-byte ClientHello: the bytes after the repeated ones are missing", len(copied), len(hello))
	}
	if flags&FlagGap != 0 {
		t.Error("the flow was ended as having a gap")
	}
}
