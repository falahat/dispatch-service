//go:build !linux && !windows

package runner

// readRAMFreeMB is unavailable on this platform; omitting ram_free_mb keeps the
// runner eligible for jobs without host-RAM filtering.
func readRAMFreeMB() *int { return nil }
