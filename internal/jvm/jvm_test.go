package jvm

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mikecb/ariadne/internal/inventory"
)

// javas returns the java commands to test against: the one on PATH and any
// JDK under /usr/lib/jvm.
func javas() []string {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		if real, err := filepath.EvalSymlinks(p); err == nil && !seen[real] {
			seen[real] = true
			out = append(out, p)
		}
	}
	if p, err := exec.LookPath("java"); err == nil {
		add(p)
	}
	more, _ := filepath.Glob("/usr/lib/jvm/*/bin/java")
	jre, _ := filepath.Glob("/usr/lib/jvm/*/jre/bin/java") // JDK 8
	more = append(more, jre...)
	for _, p := range more {
		add(p)
	}
	return out
}

func TestRecording(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	list := javas()
	if len(list) == 0 {
		t.Skip("needs a JDK")
	}
	// Compiled once, for the oldest JVM there could be, somewhere an
	// unprivileged user can read.
	classes, err := os.MkdirTemp("", "ariadne-jvm-test")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(classes)
	os.Chmod(classes, 0o755)
	javac, err := exec.LookPath("javac")
	if err != nil {
		t.Skip("needs javac")
	}
	if out, err := exec.Command(javac, "--release", "8", "-nowarn", "-d", classes, "testdata/Crypto.java").CombinedOutput(); err != nil {
		t.Fatalf("javac: %v\n%s", err, out)
	}
	filepath.Walk(classes, func(p string, _ os.FileInfo, _ error) error { return os.Chmod(p, 0o755) })
	// A TLS server for the program to connect to, with an ECDSA certificate.
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{ecdsaCert(t)}}
	srv.StartTLS()
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	for _, java := range list {
		t.Run(java, func(t *testing.T) {
			c := exec.Command(java, "-cp", classes, "Crypto", port)
			// Not as root: the usual case, and the one where file
			// ownership and socket permissions matter.
			c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
			c.Dir = "/"
			for _, e := range os.Environ() {
				if !strings.HasPrefix(e, "JAVA_TOOL_OPTIONS=") && !strings.HasPrefix(e, "_JAVA_OPTIONS=") {
					c.Env = append(c.Env, e)
				}
			}
			in, _ := c.StdinPipe()
			outPipe, _ := c.StdoutPipe()
			c.Stderr = os.Stderr
			if err := c.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { in.Close(); c.Wait() }()
			out := bufio.NewReader(outPipe)
			expect := func(want string) {
				t.Helper()
				for {
					line, err := out.ReadString('\n')
					if err != nil {
						t.Fatalf("waiting for %q: %v", want, err)
					}
					if strings.TrimSpace(line) == want {
						return
					}
				}
			}
			expect("ready")

			pid := c.Process.Pid
			m := Open(Options{Match: func(w inventory.Workload) bool { return w.PID == pid }, Interval: time.Millisecond})
			now := time.Now()
			if _, notices := m.Poll(now); len(notices) == 1 && strings.Contains(notices[0], "JDK 8") && m.Recorded() == 0 {
				// It has the recorder but not the event, and run as
				// another user it does not answer at all.
				t.Logf("as expected: %s", notices[0])
				return
			} else if len(notices) != 0 || m.Recorded() != 1 {
				t.Fatalf("recording %d JVMs, notices %v", m.Recorded(), notices)
			}
			fmt.Fprintln(in)
			expect("done")
			// Twice, to check that a second collection does not count the
			// same events again.
			_, notices := m.Poll(now.Add(time.Second))
			ops, more := m.Poll(now.Add(2 * time.Second))
			if len(more) != 0 {
				t.Errorf("notices: %v", more)
			}
			got := map[string]uint64{}
			for _, o := range ops {
				if o.Library != "java" || o.Layout == "" || o.Provider == "" || !o.Untimed || !o.Requests || o.Workload.PID != 0 {
					t.Errorf("record: %+v", o)
				}
				got[o.Op+" "+o.Algorithm+" "+o.Quantum] += o.Count
			}
			if len(ops) == 0 {
				// JDK 8 has the recorder but not the event.
				if len(notices) == 1 && strings.Contains(notices[0], "JDK 8") && m.Recorded() == 0 {
					t.Logf("as expected: %s", notices[0])
					return
				}
				t.Fatalf("nothing recorded; notices %v", notices)
			}
			t.Logf("JDK %s: %v", ops[0].Layout, got)
			// Exactly what the program asked for, where the JDK does not
			// ask for the same thing on its own account.
			for k, want := range map[string]uint64{"keygen EC vulnerable": 3} {
				if got[k] < want || got[k] > want+2 {
					t.Errorf("%-40s recorded %d, requested %d", k, got[k], want)
				}
			}
			// The JDK asks for these itself too. A cipher transformation is
			// looked up whole or by its algorithm, depending on the JDK.
			got["cipher AES "] += got["cipher AES/GCM/NoPadding "]
			for k, most := range map[string]uint64{"keygen DiffieHellman vulnerable": 8, "key-agreement DiffieHellman vulnerable": 8,
				"cipher RSA vulnerable": 8, "cipher AES ": 20, "digest SHA-384 ": 8} {
				if got[k] < 3 || got[k] > most {
					t.Errorf("%-40s recorded %d, requested 3", k, got[k])
				}
			}
			// The TLS handshake: its key agreement and the check of the
			// server's ECDSA signature are uses, not availability checks.
			agreed := got["key-agreement X25519 vulnerable"] + got["key-agreement ECDH vulnerable"] + got["key-agreement XDH vulnerable"]
			if agreed == 0 || got["signature SHA256withECDSA vulnerable"] < 4 {
				t.Errorf("the TLS handshake's operations are missing: %v", got)
			}
			// Asked for only by the TLS stack, to see whether they exist.
			for k := range got {
				if strings.Contains(k, "RC4") || strings.Contains(k, "DES") || strings.Contains(k, "ARCFOUR") {
					t.Errorf("an availability check was recorded as a use: %s", k)
				}
			}
			m.Close(now.Add(3 * time.Second))
			if out, err := m.procsForTest(pid); err == nil && strings.Contains(out, recording) {
				t.Errorf("the recording was left running: %s", out)
			}
			left, _ := filepath.Glob("/tmp/.ariadne-*")
			if len(left) != 0 {
				t.Errorf("files left in the JVM's temporary directory: %v", left)
			}
		})
	}
}

// procsForTest asks a JVM which recordings it has.
func (m *Manager) procsForTest(pid int) (string, error) {
	t, err := reach(m.opts.Proc, pid)
	if err != nil {
		return "", err
	}
	return t.jcmd("JFR.check")
}

func ecdsaCert(t *testing.T) tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// TestRefusals checks the cases where asking a JVM for its attach socket
// would do harm. One with attaching disabled prints a thread dump on SIGQUIT.
func TestRefusals(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	java, err := exec.LookPath("java")
	javac, err2 := exec.LookPath("javac")
	if err != nil || err2 != nil {
		t.Skip("needs a JDK")
	}
	classes := t.TempDir()
	if out, err := exec.Command(javac, "--release", "8", "-nowarn", "-d", classes, "testdata/Crypto.java").CombinedOutput(); err != nil {
		t.Fatalf("javac: %v\n%s", err, out)
	}
	c := exec.Command(java, "-XX:+DisableAttachMechanism", "-cp", classes, "Crypto")
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "JAVA_TOOL_OPTIONS=") && !strings.HasPrefix(e, "_JAVA_OPTIONS=") {
			c.Env = append(c.Env, e)
		}
	}
	in, _ := c.StdinPipe()
	outPipe, _ := c.StdoutPipe()
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	out := bufio.NewReader(outPipe)
	if line, _ := out.ReadString('\n'); strings.TrimSpace(line) != "ready" {
		t.Fatalf("got %q", line)
	}
	pid := c.Process.Pid
	m := Open(Options{Match: func(w inventory.Workload) bool { return w.PID == pid }})
	_, notices := m.Poll(time.Now())
	if m.Recorded() != 0 || len(notices) != 1 || !strings.Contains(notices[0], "does not accept attach requests") {
		t.Errorf("recording %d JVMs, notices %v", m.Recorded(), notices)
	}
	// Still alive, and it printed nothing in response.
	fmt.Fprintln(in)
	if line, _ := out.ReadString('\n'); strings.TrimSpace(line) != "done" {
		t.Errorf("after the refusal the JVM printed %q", line)
	}
	in.Close()
	if err := c.Wait(); err != nil {
		t.Errorf("the JVM did not exit cleanly: %v", err)
	}
}

// TestReachChecks uses a made-up /proc: a process that does not handle
// SIGQUIT would be killed by it, and OpenJ9 answers it with a dump file.
// Neither may be signalled. (The PID is this test's own, so a signal sent by
// mistake would be noticed.)
func TestReachChecks(t *testing.T) {
	pid := os.Getpid()
	for name, c := range map[string]struct{ maps, sigcgt, want string }{
		"no SIGQUIT handler": {"7f00-7f01 r-xp 0 0:0 0 /usr/lib/jvm/x/lib/server/libjvm.so\n", "0000000000000000", "does not handle SIGQUIT"},
		"OpenJ9":             {"7f00-7f01 r-xp 0 0:0 0 /opt/j9/lib/default/libjvm.so\n7f02-7f03 r-xp 0 0:0 0 /opt/j9/lib/default/libj9vm29.so\n", "0000000000000004", "not a HotSpot JVM"},
		"not a JVM":          {"7f00-7f01 r-xp 0 0:0 0 /usr/bin/cat\n", "0000000000000004", "not a HotSpot JVM"},
	} {
		proc := t.TempDir()
		dir := filepath.Join(proc, fmt.Sprint(pid))
		os.MkdirAll(filepath.Join(dir, "root", "tmp"), 0o755)
		os.WriteFile(filepath.Join(dir, "maps"), []byte(c.maps), 0o644)
		os.WriteFile(filepath.Join(dir, "status"), []byte(fmt.Sprintf("NSpid:\t%d\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nSigCgt:\t%s\n", pid, c.sigcgt)), 0o644)
		if _, err := reach(proc, pid); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
