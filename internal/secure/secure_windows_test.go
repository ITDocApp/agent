//go:build windows

package secure

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func setSDDL(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, info, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

// A folder that lets every user read (like C:\ProgramData) is closed, and
// so is the file it already holds.
func TestPrepareClosesABroadFolder(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// The owner keeps WRITE_DAC, so the folder can always be opened again for cleanup.
	t.Cleanup(func() { setSDDL(t, dir, "D:P(A;OICI;FA;;;WD)") })
	setSDDL(t, dir, "D:P(A;OICI;FA;;;WD)(A;OICI;FR;;;BU)")
	file := filepath.Join(dir, "agent.key")
	if err := os.WriteFile(file, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if who := Exposed(file); who == "" {
		t.Fatal("the test file should start readable by everyone")
	}

	if err := apply(dir); err != nil {
		t.Fatal(err)
	}
	if who := Exposed(dir); who != "" {
		t.Fatalf("folder still readable by %s", who)
	}
	if who := Exposed(file); who != "" {
		t.Fatalf("file still readable by %s", who)
	}
}
