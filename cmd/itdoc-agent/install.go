package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// readKey fills key from standard input ("-") or from a file, so that the
// API key need not be written on the command line.
func readKey(key *string, file string) error {
	var source io.Reader
	switch {
	case file != "":
		if *key != "" {
			return errors.New("use -key or -key-file, not both")
		}
		handle, err := os.Open(file)
		if err != nil {
			return err
		}
		defer handle.Close()
		source = handle
	case *key == "-":
		fmt.Fprint(os.Stderr, "API key: ")
		source = os.Stdin
	default:
		return nil
	}
	line, err := bufio.NewReader(source).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	*key = strings.TrimSpace(line)
	if *key == "" {
		return errors.New("no API key read")
	}
	return nil
}

// binaryTarget is where the service binary lives: a folder only
// administrators (root) can write to.
func binaryTarget() string {
	switch runtime.GOOS {
	case "windows":
		base := os.Getenv("ProgramFiles")
		if base == "" {
			base = `C:\Program Files`
		}
		return filepath.Join(base, "ITDoc Agent", "itdoc-agent.exe")
	case "linux":
		return "/usr/local/bin/itdoc-agent"
	}
	return ""
}

// installBinary copies the running executable to binaryTarget and returns
// the path the service must run.
func installBinary() (string, error) {
	current, err := os.Executable()
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(current); err == nil {
		current = resolved
	}
	target := binaryTarget()
	if target == "" || samePath(current, target) {
		return current, nil
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return "", err
	}
	source, err := os.Open(current)
	if err != nil {
		return "", err
	}
	defer source.Close()

	staged := target + ".new"
	out, err := os.OpenFile(staged, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return "", err
	}
	_, err = io.Copy(out, source)
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(staged, target)
	}
	if err != nil {
		os.Remove(staged)
		return "", fmt.Errorf("copy to %s: %w (stop or uninstall the running service first)", target, err)
	}
	return target, nil
}

func samePath(a, b string) bool {
	a, b = filepath.Clean(a), filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}
