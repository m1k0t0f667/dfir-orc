// Package active tracks the work in progress on a collection or a collector
// (upload, extraction, analysis, build), so that a deletion can stop it and
// wait for its end before erasing the files.
package active

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
)

// ErrDeleted is the cancellation cause of work stopped by a deletion.
var ErrDeleted = errors.New("arrêté : suppression demandée")

func Collection(id int64) string { return fmt.Sprintf("collection:%d", id) }
func Collector(id int64) string  { return fmt.Sprintf("collector:%d", id) }

type op struct {
	cancel context.CancelCauseFunc
	done   chan struct{}
}

// Registry is safe for concurrent use. A nil Registry tracks nothing.
type Registry struct {
	mu  sync.Mutex
	ops map[string]map[*op]struct{}
}

func New() *Registry { return &Registry{ops: map[string]map[*op]struct{}{}} }

// Begin registers work on key. The returned context is cancelled when the
// target gets deleted; end must be called once the work no longer touches any
// file. Callers check in the database, after Begin, that the target is not
// being deleted: a deletion requested earlier is then seen there, a later one
// cancels the context.
func (r *Registry) Begin(ctx context.Context, key string) (_ context.Context, end func()) {
	if r == nil {
		return ctx, func() {}
	}
	ctx, cancel := context.WithCancelCause(ctx)
	o := &op{cancel: cancel, done: make(chan struct{})}
	r.mu.Lock()
	if r.ops[key] == nil {
		r.ops[key] = map[*op]struct{}{}
	}
	r.ops[key][o] = struct{}{}
	r.mu.Unlock()
	var once sync.Once
	return ctx, func() {
		once.Do(func() {
			r.mu.Lock()
			delete(r.ops[key], o)
			if len(r.ops[key]) == 0 {
				delete(r.ops, key)
			}
			r.mu.Unlock()
			cancel(nil)
			close(o.done)
		})
	}
}

func (r *Registry) list(keys []string) []*op {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []*op
	for _, k := range keys {
		for o := range r.ops[k] {
			out = append(out, o)
		}
	}
	return out
}

// Cancel asks the work in progress on keys to stop, without waiting.
func (r *Registry) Cancel(keys ...string) {
	for _, o := range r.list(keys) {
		o.cancel(ErrDeleted)
	}
}

// Wait cancels the work in progress on keys and waits for its end.
func (r *Registry) Wait(ctx context.Context, keys ...string) error {
	ops := r.list(keys)
	for _, o := range ops {
		o.cancel(ErrDeleted)
	}
	for _, o := range ops {
		select {
		case <-o.done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

type reader struct {
	ctx context.Context
	r   io.Reader
}

func (r reader) Read(p []byte) (int, error) {
	if r.ctx.Err() != nil {
		return 0, context.Cause(r.ctx)
	}
	return r.r.Read(p)
}

// Reader stops a long copy as soon as ctx is cancelled.
func Reader(ctx context.Context, r io.Reader) io.Reader { return reader{ctx, r} }
