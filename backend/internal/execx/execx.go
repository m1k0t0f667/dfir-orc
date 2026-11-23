// Package execx runs external tools with bounded output capture.
package execx

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"sync"
)

// Tail keeps the last N bytes written to it.
type Tail struct {
	mu  sync.Mutex
	max int
	buf []byte
}

func NewTail(max int) *Tail { return &Tail{max: max} }

func (t *Tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if len(t.buf) > t.max {
		t.buf = append([]byte(nil), t.buf[len(t.buf)-t.max:]...)
	}
	return len(p), nil
}

func (t *Tail) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(bytes.ToValidUTF8(t.buf, []byte("?")))
}

type Opts struct {
	Dir    string
	Env    []string
	Stdout *bytes.Buffer // if set, stdout is captured in full here
}

// Run executes name with args. Stderr (and stdout when not captured) goes
// to a bounded tail that is included in the returned error.
func Run(ctx context.Context, o Opts, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = o.Dir
	if len(o.Env) > 0 {
		cmd.Env = append(cmd.Environ(), o.Env...)
	}
	tail := NewTail(32 << 10)
	if o.Stdout != nil {
		cmd.Stdout = o.Stdout
	} else {
		cmd.Stdout = tail
	}
	cmd.Stderr = tail
	err := cmd.Run()
	out := tail.String()
	if err != nil {
		return out, fmt.Errorf("%s: %w\n%s", name, err, lastLines(out, 20))
	}
	return out, nil
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
