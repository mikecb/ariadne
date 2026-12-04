package store

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func names(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

func TestRotationAndRetention(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	now := time.Date(2026, 3, 1, 23, 59, 0, 0, time.UTC)
	// Open with a controllable clock: create, then replace Now before use.
	s, err := Open(dir, 48*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	os.RemoveAll(dir)
	os.MkdirAll(dir, 0o700)
	s = &Store{dir: dir, retention: 48 * time.Hour, Now: func() time.Time { return now }}
	rotations := 0
	s.OnRotate = func() {
		rotations++
		// What a caller does: start the new file with its own header.
		s.Write([]byte("header\n"))
	}
	// Someone else's file and a malformed name must be left alone.
	os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("keep"), 0o600)
	os.WriteFile(filepath.Join(dir, "ariadne-garbage.jsonl"), []byte("keep"), 0o600)

	write := func(line string) {
		t.Helper()
		if _, err := s.Write([]byte(line + "\n")); err != nil {
			t.Fatal(err)
		}
	}
	write("a")
	write("b")
	if rotations != 0 {
		t.Errorf("first file counted as a rotation")
	}
	now = now.Add(2 * time.Minute) // crosses midnight UTC
	write("c")
	if rotations != 1 {
		t.Errorf("%d rotations, want 1", rotations)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "ariadne-2026-03-02.jsonl"))
	if string(b) != "header\nc\n" {
		t.Errorf("new day's file = %q: the header must precede the record that caused the rotation", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "ariadne-2026-03-01.jsonl")); string(b) != "a\nb\n" {
		t.Errorf("first day's file = %q", b)
	}

	for i := 0; i < 4; i++ {
		now = now.Add(24 * time.Hour)
		write("x")
	}
	// It is now 2026-03-06 00:01. With 48h retention, files whose day ended
	// before 03-04 00:01 are gone: 03-01, 03-02 and 03-03.
	got := names(t, dir)
	want := []string{"ariadne-2026-03-04.jsonl", "ariadne-2026-03-05.jsonl", "ariadne-2026-03-06.jsonl", "ariadne-garbage.jsonl", "notes.txt"}
	if !slices.Equal(got, want) {
		t.Errorf("after pruning: %v\nwant %v", got, want)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(filepath.Join(dir, "ariadne-2026-03-06.jsonl")); st.Mode().Perm() != 0o600 {
		t.Errorf("capture file mode %v", st.Mode().Perm())
	}
}

func TestKeepForever(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	s := &Store{dir: dir, Now: func() time.Time { return now }}
	for i := 0; i < 30; i++ {
		s.Write([]byte("x\n"))
		now = now.Add(24 * time.Hour)
	}
	if n := len(names(t, dir)); n != 30 {
		t.Errorf("%d files kept, want all 30", n)
	}
}

func TestFiles(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"2026-03-01", "2026-03-02", "2026-03-03"} {
		os.WriteFile(filepath.Join(dir, "ariadne-"+d+".jsonl"), nil, 0o600)
	}
	os.WriteFile(filepath.Join(dir, "other.jsonl"), nil, 0o600)

	all, err := Files(dir, time.Time{})
	if err != nil || len(all) != 3 || !strings.HasSuffix(all[0], "03-01.jsonl") {
		t.Errorf("all: %v %v", all, err)
	}
	// 03-02 18:00 falls inside the 03-02 file, so that file is needed.
	some, _ := Files(dir, time.Date(2026, 3, 2, 18, 0, 0, 0, time.UTC))
	if len(some) != 2 || !strings.HasSuffix(some[0], "03-02.jsonl") {
		t.Errorf("since 03-02 18:00: %v", some)
	}
	if _, err := Files(dir, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)); err == nil {
		t.Error("no files in range should be an error, not an empty report")
	}
	single := filepath.Join(dir, "other.jsonl")
	if got, err := Files(single, time.Now()); err != nil || !slices.Equal(got, []string{single}) {
		t.Errorf("single file: %v %v", got, err)
	}
	if _, err := Files(filepath.Join(dir, "missing"), time.Time{}); err == nil {
		t.Error("missing path accepted")
	}
}

func TestOpenUnwritable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write anywhere")
	}
	if _, err := Open("/proc/ariadne-cannot-exist", time.Hour); err == nil {
		t.Error("unwritable directory accepted")
	}
}

// TestOpenAt checks the first file is named by the given clock, not the
// real one, so the first write on another day does not rotate.
func TestOpenAt(t *testing.T) {
	dir := t.TempDir()
	day := time.Date(2020, 1, 2, 3, 0, 0, 0, time.UTC)
	s, err := OpenAt(dir, 0, func() time.Time { return day })
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.OnRotate = func() { t.Error("rotated on the first write") }
	if _, err := s.Write([]byte("a\n")); err != nil {
		t.Fatal(err)
	}
	if got := names(t, dir); !slices.Equal(got, []string{"ariadne-2020-01-02.jsonl"}) {
		t.Errorf("files %q", got)
	}
}
