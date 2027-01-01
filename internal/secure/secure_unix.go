//go:build !windows

package secure

import (
	"fmt"
	"os"
)

func protectDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

func protectFile(file string) error {
	return os.Chmod(file, 0o600)
}

func exposed(path string) string {
	info, err := os.Stat(path)
	if err != nil {
		return ""
	}
	if mode := info.Mode().Perm(); mode&0o077 != 0 {
		return fmt.Sprintf("group or others (mode %#o)", mode)
	}
	return ""
}
