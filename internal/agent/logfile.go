package agent

import (
	"io"
	"os"
	"path/filepath"
	"sync"
)

// maxLogSize before the log is rotated to agent.log.1 (one previous file kept).
const maxLogSize = 10 << 20

// LogFile is an append-only log in the data directory, for Windows services
// where standard error goes nowhere.
type LogFile struct {
	path string
	mu   sync.Mutex
	file *os.File
	size int64
}

func OpenLogFile(dataDir string) (*LogFile, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	l := &LogFile{path: filepath.Join(dataDir, "agent.log")}
	return l, l.open()
}

func (l *LogFile) open() error {
	file, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return err
	}
	l.file, l.size = file, info.Size()
	return nil
}

func (l *LogFile) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.size+int64(len(p)) > maxLogSize {
		l.file.Close()
		_ = os.Rename(l.path, l.path+".1")
		if err := l.open(); err != nil {
			return 0, err
		}
	}
	n, err := l.file.Write(p)
	l.size += int64(n)
	return n, err
}

var _ io.Writer = (*LogFile)(nil)
