//go:build windows

package runner

import (
	"os"
	"runtime"
	"syscall"
)

// hardLinked reports whether a file has another name. A hard link in an output
// could publish a file the compute was never given, so outputs refuse it.
func hardLinked(file *os.File, _ os.FileInfo) bool {
	if file == nil {
		return true
	}
	var info syscall.ByHandleFileInformation
	err := syscall.GetFileInformationByHandle(syscall.Handle(file.Fd()), &info)
	runtime.KeepAlive(file)
	if err != nil {
		return true
	}
	return info.NumberOfLinks != 1
}
