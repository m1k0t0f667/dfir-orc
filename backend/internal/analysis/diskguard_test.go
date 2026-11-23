package analysis

import (
	"errors"
	"testing"
)

func TestCheckDisk(t *testing.T) {
	dir := t.TempDir()
	if err := checkDisk(dir, 0); err != nil {
		t.Fatalf("disabled guard: %v", err)
	}
	if err := checkDisk(dir, 1); err != nil {
		t.Fatalf("1 byte minimum: %v", err)
	}
	err := checkDisk(dir, 1<<62) // more than any disk
	var low *ErrLowDisk
	if !errors.As(err, &low) || low.Free == 0 {
		t.Fatalf("expected ErrLowDisk, got %v", err)
	}
	w := &eventWriter{guard: func() error { return err }, rows: [][]any{{1}}}
	if ferr := w.flush(); !errors.As(ferr, &low) {
		t.Fatalf("writer must stop before writing: %v", ferr)
	}
}
