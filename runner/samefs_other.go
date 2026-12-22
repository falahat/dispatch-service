//go:build !unix

package runner

import (
	"path/filepath"
	"strings"
)

// sameFilesystem compares volume names (e.g. "C:") on non-Unix platforms.
func sameFilesystem(a, b string) bool {
	aa, err1 := filepath.Abs(a)
	bb, err2 := filepath.Abs(b)
	if err1 != nil || err2 != nil {
		return false
	}
	return strings.EqualFold(filepath.VolumeName(aa), filepath.VolumeName(bb))
}
