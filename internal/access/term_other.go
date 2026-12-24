//go:build !linux && !darwin && !freebsd && !openbsd && !netbsd && !dragonfly && !windows

package access

import (
	"io"
	"os"
)

// IsTerminal reports whether w is backed by a character device terminal.
func IsTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}
