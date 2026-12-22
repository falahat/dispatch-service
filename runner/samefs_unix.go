//go:build unix

package runner

import (
	"os"
	"syscall"
)

// sameFilesystem reports whether existing paths a and b reside on the same
// mounted filesystem (same device ID), so hardlinks between them will not
// fail with EXDEV.
func sameFilesystem(a, b string) bool {
	ia, err := os.Stat(a)
	if err != nil {
		return false
	}
	ib, err := os.Stat(b)
	if err != nil {
		return false
	}
	sa, oka := ia.Sys().(*syscall.Stat_t)
	sb, okb := ib.Sys().(*syscall.Stat_t)
	return oka && okb && sa.Dev == sb.Dev
}
