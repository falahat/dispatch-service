//go:build windows

package runner

import (
	"syscall"
	"unsafe"
)

const maxRAMFreeMB = 4194304

type memoryStatusEx struct {
	length               uint32
	memoryLoad           uint32
	totalPhys            uint64
	availPhys            uint64
	totalPageFile        uint64
	availPageFile        uint64
	totalVirtual         uint64
	availVirtual         uint64
	availExtendedVirtual uint64
}

var procGlobalMemoryStatusEx = syscall.NewLazyDLL("kernel32.dll").NewProc("GlobalMemoryStatusEx")

// readRAMFreeMB returns the host's currently available physical RAM in MiB,
// clamped to the wire schema range [0, 4194304], or nil if unreadable.
func readRAMFreeMB() *int {
	var st memoryStatusEx
	st.length = uint32(unsafe.Sizeof(st))
	r1, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&st)))
	if r1 == 0 {
		return nil
	}
	mb := st.availPhys / (1024 * 1024)
	if mb > maxRAMFreeMB {
		mb = maxRAMFreeMB
	}
	v := int(mb)
	return &v
}
