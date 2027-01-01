// Package secure keeps the agent's secrets (API key, private key, SSH known
// hosts, log) readable only by the service account and administrators.
//
// On Linux the file modes do that. On Windows they do not: files inherit
// the access list of their folder, and C:\ProgramData lets every local user
// read. There the data folder gets its own protected access list (SYSTEM and
// Administrators only, nothing inherited), set again at every start.
package secure

import (
	"fmt"
	"os"
	"path/filepath"
)

// Prepare makes the folder private and checks the file (which may not
// exist yet): when the folder cannot be made private and others can read
// it, the agent must not keep secrets there.
func Prepare(dir string, files ...string) error {
	if err := protectDir(dir); err != nil {
		if who := exposed(dir); who != "" {
			return fmt.Errorf("%s is readable by %s and cannot be protected (%v): run the agent as administrator/root or choose another data_dir", dir, who, err)
		}
	}
	for _, file := range files {
		if _, err := os.Stat(file); err != nil {
			continue
		}
		if who := exposed(file); who != "" {
			if err := protectFile(file); err != nil || exposed(file) != "" {
				return fmt.Errorf("%s is readable by %s: restrict it to administrators/root", file, who)
			}
		}
	}
	return nil
}

// Dir creates the folder private, for a file about to be written in it.
func Dir(dir string) error {
	if err := protectDir(dir); err != nil {
		if who := exposed(dir); who != "" {
			return fmt.Errorf("%s is readable by %s: %w", dir, who, err)
		}
	}
	return nil
}

// File restricts one file the agent just wrote, when others can read it.
func File(file string) error {
	if exposed(file) == "" {
		return nil
	}
	if err := protectFile(file); err != nil {
		return err
	}
	if who := exposed(file); who != "" {
		return fmt.Errorf("%s is still readable by %s", file, who)
	}
	return nil
}

// Exposed names who else can read the path ("" when nobody).
func Exposed(path string) string {
	return exposed(filepath.Clean(path))
}
