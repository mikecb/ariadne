// Package store keeps captures on disk as one JSON-lines file per UTC day and
// deletes files older than the retention period.
//
// A file per day keeps retention trivial (delete whole files) and keeps the
// on-disk format identical to a single capture, so every tool that reads a
// capture file also reads a store.
package store

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	prefix     = "ariadne-"
	suffix     = ".jsonl"
	dayLayout  = "2006-01-02"
	filePerm   = 0o600
	storePerm  = 0o700
	maxDayDiff = 24 * time.Hour
)

// Store is an append-only daily-rotated capture directory.
type Store struct {
	dir       string
	retention time.Duration
	// Now is replaceable for tests.
	Now func() time.Time
	// OnRotate is called after a new day's file has been opened and before
	// the write that triggered it, so the caller can start the file with
	// whatever a reader needs to interpret it on its own.
	OnRotate func()

	f   *os.File
	day string
}

// Open prepares dir for writing. retention <= 0 keeps everything.
func Open(dir string, retention time.Duration) (*Store, error) {
	return OpenAt(dir, retention, time.Now)
}

// OpenAt is Open with the clock that names the day files. The first file
// is opened by it too: setting Now after Open would leave that file named
// by the real clock, and the first write would rotate.
func OpenAt(dir string, retention time.Duration, now func() time.Time) (*Store, error) {
	if err := os.MkdirAll(dir, storePerm); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, retention: retention, Now: now}
	// Fail now rather than at the first observation if the directory is not writable.
	if err := s.rotate(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) rotate() error {
	day := s.Now().UTC().Format(dayLayout)
	if s.f != nil && day == s.day {
		return nil
	}
	f, err := os.OpenFile(filepath.Join(s.dir, prefix+day+suffix), os.O_CREATE|os.O_WRONLY|os.O_APPEND, filePerm)
	if err != nil {
		return err
	}
	first := s.f == nil
	if s.f != nil {
		s.f.Close()
	}
	s.f, s.day = f, day
	s.prune()
	if !first && s.OnRotate != nil {
		s.OnRotate()
	}
	return nil
}

// Write appends one record, starting a new file when the UTC day changes.
// Each call must be one complete line, which is what json.Encoder produces.
func (s *Store) Write(p []byte) (int, error) {
	if err := s.rotate(); err != nil {
		return 0, err
	}
	return s.f.Write(p)
}

// File is the path of the file being written.
func (s *Store) File() string {
	return filepath.Join(s.dir, prefix+s.day+suffix)
}

// Close closes the current file.
func (s *Store) Close() error {
	if s.f == nil {
		return nil
	}
	err := s.f.Close()
	s.f = nil
	return err
}

// prune deletes day files that ended before the retention period began.
// Failures are ignored: a file that cannot be deleted now is retried at the
// next rotation, and must not stop the capture.
func (s *Store) prune() {
	if s.retention <= 0 {
		return
	}
	cutoff := s.Now().Add(-s.retention)
	files, _ := list(s.dir)
	for _, f := range files {
		if f.day.Add(maxDayDiff).Before(cutoff) {
			os.Remove(f.path)
		}
	}
}

type dayFile struct {
	path string
	day  time.Time // 00:00 UTC of the day the file covers
}

func list(dir string) ([]dayFile, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []dayFile
	for _, e := range ents {
		name := e.Name()
		if e.IsDir() || !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, suffix) {
			continue
		}
		day, err := time.Parse(dayLayout, strings.TrimSuffix(strings.TrimPrefix(name, prefix), suffix))
		if err != nil {
			continue // not ours
		}
		out = append(out, dayFile{filepath.Join(dir, name), day})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].day.Before(out[j].day) })
	return out, nil
}

// Stream is the capture files of one agent, oldest first, to be read in
// order. Name is the subdirectory they are in, for a fleet store, or "".
type Stream struct {
	Name  string
	Files []string
}

// Streams returns what to read for a path: a capture file; a store
// directory, as one agent writes; or a fleet store, as the aggregator
// writes, with one store directory per host in it. For a directory, only
// day files that can contain records at or after since (zero means all) are
// included.
func Streams(path string, since time.Time) ([]Stream, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return []Stream{{Files: []string{path}}}, nil
	}
	if files, err := list(path); err != nil {
		return nil, err
	} else if len(files) > 0 {
		f, err := Files(path, since)
		if err != nil {
			return nil, err
		}
		return []Stream{{Files: f}}, nil
	}
	ents, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	var out []Stream
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		f, err := Files(filepath.Join(path, e.Name()), since)
		if err == nil {
			out = append(out, Stream{Name: e.Name(), Files: f})
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no capture files in %s for the requested period", path)
	}
	return out, nil
}

// Files returns the capture files to read for a path, oldest first. A file
// path is returned as is. For a store directory it returns the day files
// that can contain records at or after since (zero means all).
func Files(path string, since time.Time) ([]string, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return []string{path}, nil
	}
	files, err := list(path)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, f := range files {
		if since.IsZero() || !f.day.Add(maxDayDiff).Before(since) {
			out = append(out, f.path)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no capture files in %s for the requested period", path)
	}
	return out, nil
}
