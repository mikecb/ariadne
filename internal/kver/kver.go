// Package kver turns "the kernel refused this program" into "this kernel is
// too old", where that is the reason. The minimum versions come from booting
// Ubuntu's kernels (scripts/test-kernel.sh), not from reading changelogs.
package kver

import (
	"fmt"
	"os"
	"strings"
)

// release is replaced in tests.
var release = func() string {
	b, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	return strings.TrimSpace(string(b))
}

// Explain returns err unchanged when the running kernel is at least
// major.minor, or its version cannot be read. On an older kernel it returns
// an error that names the requirement and keeps err as the cause.
func Explain(err error, feature string, major, minor int) error {
	if err == nil {
		return nil
	}
	rel := release()
	var a, b int
	if n, _ := fmt.Sscanf(rel, "%d.%d", &a, &b); n != 2 {
		return err
	}
	if a > major || a == major && b >= minor {
		return err
	}
	return fmt.Errorf("%s: Linux %d.%d or later is needed, and this is %s (%w)", feature, major, minor, rel, err)
}
