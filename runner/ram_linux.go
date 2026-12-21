//go:build linux

package runner

import (
	"os"
	"strconv"
	"strings"
)

const maxRAMFreeMB = 4194304

// readRAMFreeMB reads available host RAM in MiB from /proc/meminfo, clamped to
// the wire schema range [0, 4194304], or nil if unreadable.
func readRAMFreeMB() *int {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return nil
	}
	return parseMeminfoMB(string(b))
}

func parseMeminfoMB(content string) *int {
	var freeFallback *int
	for _, line := range strings.Split(content, "\n") {
		key, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		if key != "MemAvailable" && key != "MemFree" {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		kib, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil || kib < 0 {
			continue
		}
		mb := kib / 1024
		if mb > maxRAMFreeMB {
			mb = maxRAMFreeMB
		}
		v := int(mb)
		if key == "MemAvailable" {
			return &v
		}
		freeFallback = &v
	}
	return freeFallback
}
