//go:build !unix && !windows

package runner

import "os"

// hardLinked cannot read a link count here. Runners deploy on Linux and
// Windows, where links_unix.go and links_windows.go refuse hard-linked outputs.
func hardLinked(*os.File, os.FileInfo) bool { return false }
