package flow

import (
	"encoding/json"
	"sync"
	"time"
)

const (
	// traceEntries bounds a trace: a for_each step over thousands of items
	// shows its first requests only.
	traceEntries = 60
	// tracePerStep is how many requests of one step are shown.
	tracePerStep = 3
	// traceSample bounds the part of an answer shown.
	traceSample = 4 << 10
)

// Trace is what a test reading did, request by request, for the person who
// writes a template. It never holds headers, the login body or the
// credential: only the path, the status, the size and the start of the
// answer.
type Trace struct {
	mu      sync.Mutex
	Entries []TraceEntry `json:"entries"`
	// Omitted counts the requests not shown.
	Omitted int `json:"omitted"`
	perStep map[string]int
}

type TraceEntry struct {
	Step       string `json:"step"`
	Request    string `json:"request"` // GET /path, POST /login, ssh: command, snmp: table
	Status     int    `json:"status,omitempty"`
	DurationMS int64  `json:"duration_ms"`
	Bytes      int    `json:"bytes,omitempty"`
	Error      string `json:"error,omitempty"`
	Sample     string `json:"sample,omitempty"`
	Truncated  bool   `json:"truncated,omitempty"`
}

// NewTrace starts an empty trace.
func NewTrace() *Trace {
	return &Trace{Entries: []TraceEntry{}, perStep: map[string]int{}}
}

func (t *Trace) add(entry TraceEntry, started time.Time) {
	if t == nil {
		return
	}
	entry.DurationMS = time.Since(started).Milliseconds()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.perStep[entry.Step]++
	if len(t.Entries) >= traceEntries || (t.perStep[entry.Step] > tracePerStep && entry.Error == "") {
		t.Omitted++
		return
	}
	t.Entries = append(t.Entries, entry)
}

// sample writes the start of an answer as text.
func sample(value any) (string, bool) {
	var text string
	switch v := value.(type) {
	case string:
		text = v
	case []byte:
		text = string(v)
	default:
		raw, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return "", false
		}
		text = string(raw)
	}
	if len(text) > traceSample {
		return text[:traceSample], true
	}
	return text, false
}
