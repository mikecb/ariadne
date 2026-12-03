package jvm

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// HotSpot's attach mechanism, as jcmd uses it. A JVM listens on a Unix socket
// in its temporary directory once asked to: the request is a file named
// .attach_pid<pid> followed by SIGQUIT. A command is then one connection:
// the protocol version, the command, and three arguments, each ending in a
// zero byte; the reply is a status line and the command's output.
//
// Everything is addressed through /proc/<pid>/root and by the process's ID in
// its own PID namespace, so a JVM in a container is reached the same way.

// target is what is needed to reach one JVM.
type target struct {
	pid      int
	nspid    string // its PID as it sees it
	uid, gid int    // its effective IDs
	tmp      string // its temporary directory, as this process sees it
}

var (
	errNotHotSpot = errors.New("not a HotSpot JVM")
	errNoAttach   = errors.New("the JVM does not accept attach requests")
)

func procStatus(proc string, pid int) (map[string][]string, error) {
	raw, err := os.ReadFile(filepath.Join(proc, strconv.Itoa(pid), "status"))
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok {
			out[k] = strings.Fields(v)
		}
	}
	return out, nil
}

// reach checks that a process is a JVM that can be attached to safely, and
// makes sure its attach socket exists.
func reach(proc string, pid int) (*target, error) {
	root := filepath.Join(proc, strconv.Itoa(pid))
	maps, err := os.ReadFile(filepath.Join(root, "maps"))
	if err != nil {
		return nil, err
	}
	// OpenJ9 also has a libjvm.so, and answers SIGQUIT by writing a dump
	// file. Only HotSpot is handled.
	if !bytes.Contains(maps, []byte("/libjvm.so")) || bytes.Contains(maps, []byte("/libj9")) {
		return nil, errNotHotSpot
	}
	st, err := procStatus(proc, pid)
	if err != nil {
		return nil, err
	}
	if len(st["NSpid"]) == 0 || len(st["Uid"]) < 2 || len(st["Gid"]) < 2 {
		return nil, fmt.Errorf("unexpected %s/status", root)
	}
	t := &target{pid: pid, nspid: st["NSpid"][len(st["NSpid"])-1], tmp: filepath.Join(root, "root", "tmp")}
	t.uid, _ = strconv.Atoi(st["Uid"][1])
	t.gid, _ = strconv.Atoi(st["Gid"][1])
	if _, err := os.Lstat(t.socket()); err == nil {
		return t, nil
	}

	// The socket has to be asked for, with SIGQUIT. That is only safe if
	// the JVM handles the signal and will take it as an attach request:
	// one started with -Xrs does not catch it and would be killed, and one
	// with attaching disabled prints a thread dump instead.
	if len(st["SigCgt"]) != 1 {
		return nil, errNoAttach
	}
	caught, err := strconv.ParseUint(st["SigCgt"][0], 16, 64)
	if err != nil || caught&(1<<(uint(syscall.SIGQUIT)-1)) == 0 {
		return nil, fmt.Errorf("%w: it does not handle SIGQUIT (-Xrs)", errNoAttach)
	}
	for _, f := range []string{"cmdline", "environ"} {
		if raw, _ := os.ReadFile(filepath.Join(root, f)); bytes.Contains(raw, []byte("+DisableAttachMechanism")) {
			return nil, fmt.Errorf("%w: -XX:+DisableAttachMechanism", errNoAttach)
		}
	}
	// The JVM looks for the request in its working directory, then in its
	// temporary directory.
	var request string
	for _, dir := range []string{filepath.Join(root, "cwd"), t.tmp} {
		path := filepath.Join(dir, ".attach_pid"+t.nspid)
		if err = t.create(path, nil); err == nil {
			request = path
			break
		}
	}
	if request == "" {
		return nil, fmt.Errorf("%w: cannot write the request file: %v", errNoAttach, err)
	}
	defer os.Remove(request)
	if err := syscall.Kill(pid, syscall.SIGQUIT); err != nil {
		return nil, err
	}
	for i := 0; i < 50; i++ {
		time.Sleep(100 * time.Millisecond)
		if _, err := os.Lstat(t.socket()); err == nil {
			return t, nil
		}
	}
	return nil, fmt.Errorf("%w: no attach socket appeared", errNoAttach)
}

func (t *target) socket() string { return filepath.Join(t.tmp, ".java_pid"+t.nspid) }

// create writes a new file the JVM's user owns. The directory can be
// world-writable, so an existing name is never opened or followed.
func (t *target) create(path string, content []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o644)
	if err != nil {
		return err
	}
	_, err = f.Write(content)
	if cerr := f.Chown(t.uid, t.gid); err == nil && cerr != nil && os.Geteuid() == 0 {
		err = cerr
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}

// read returns a file the JVM wrote, and removes it. Anything that is not a
// regular file of the JVM's user is refused.
func (t *target) read(path string, limit int64) ([]byte, error) {
	defer os.Remove(path)
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); !st.Mode().IsRegular() || !ok || int(sys.Uid) != t.uid {
		return nil, fmt.Errorf("%s is not a file the JVM wrote", path)
	}
	if st.Size() > limit {
		return nil, fmt.Errorf("%s is %d bytes, more than is read", path, st.Size())
	}
	return io.ReadAll(io.LimitReader(f, limit))
}

// jcmd runs one diagnostic command in the JVM and returns its output.
func (t *target) jcmd(command string) (string, error) {
	conn, err := net.DialTimeout("unix", t.socket(), 5*time.Second)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := conn.Write([]byte("1\x00jcmd\x00" + command + "\x00\x00\x00")); err != nil {
		return "", err
	}
	raw, err := io.ReadAll(io.LimitReader(conn, 1<<20))
	if err != nil && len(raw) == 0 {
		return "", err
	}
	status, out, _ := strings.Cut(string(raw), "\n")
	if status != "0" {
		return out, fmt.Errorf("%s: status %s: %s", strings.Fields(command)[0], status, strings.TrimSpace(out))
	}
	return out, nil
}
