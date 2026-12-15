package active

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"
)

type endless struct{}

func (endless) Read(p []byte) (int, error) { return len(p), nil }

func TestWaitStopsWork(t *testing.T) {
	r := New()
	ctx, end := r.Begin(context.Background(), Collection(1))
	_, endOther := r.Begin(context.Background(), Collection(2))
	defer endOther()
	res := make(chan error, 1)
	go func() {
		_, err := io.Copy(io.Discard, Reader(ctx, endless{}))
		time.Sleep(20 * time.Millisecond)
		res <- err
		end()
		end() // idempotent
	}()
	if err := r.Wait(context.Background(), Collection(1), Collector(1)); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-res:
		if !errors.Is(err, ErrDeleted) {
			t.Fatalf("cause = %v", err)
		}
	default:
		t.Fatal("Wait returned before the end of the work")
	}
	short, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := r.Wait(short, Collection(2)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("work that does not stop must be reported, got %v", err)
	}
}
