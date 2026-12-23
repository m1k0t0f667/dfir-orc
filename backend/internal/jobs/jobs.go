// Package jobs is a small durable job queue backed by PostgreSQL.
package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	KindCollectorBuild   = "collector.build"
	KindCollectionIngest = "collection.ingest"
	KindCollectionUnlock = "collection.unlock"
	KindCollectionMove   = "collection.move"
	KindMemoryExtract    = "memory.extract"
	KindAnalysisRun      = "analysis.run"
	KindSourcesUpdate    = "sources.update"
	KindSourcesCheck     = "sources.check"
	KindYaraCompile      = "yara.compile"
	KindVeloCatalog      = "velociraptor.catalog"
	// A job still "running" when the process starts was interrupted by a
	// crash (often an OOM kill caused by that very job). It is re-queued at
	// most this many times, so a job that kills the process cannot put the
	// container in a restart loop.
	maxAttempts  = 3
	pollInterval = 2 * time.Second
)

type Handler func(ctx context.Context, payload json.RawMessage) error

// evidence are the jobs working on a case. Their errors may quote file names,
// host names or indicators: the handler records them in the case, the queue
// and the logs only say that the job failed (ADR 0021).
var evidence = map[string]bool{KindCollectorBuild: true, KindCollectionIngest: true, KindCollectionUnlock: true,
	KindCollectionMove: true, KindMemoryExtract: true, KindAnalysisRun: true}

const evidenceError = "échec : détail dans le dossier"

// AbandonFunc records the failure of a job whose handler never returned: it
// panicked, or crashed the process repeatedly (e.g. marks its collection
// failed).
type AbandonFunc func(ctx context.Context, payload json.RawMessage, msg string)

type Queue struct {
	db       *pgxpool.Pool
	mu       sync.RWMutex
	handlers map[string]Handler
	abandon  map[string]AbandonFunc
	wake     chan struct{}
}

func New(db *pgxpool.Pool) *Queue {
	return &Queue{db: db, handlers: map[string]Handler{}, abandon: map[string]AbandonFunc{}, wake: make(chan struct{}, 1)}
}

func (q *Queue) Handle(kind string, h Handler) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.handlers[kind] = h
}

// OnAbandon registers fn to run when a job of this kind panics, or is given
// up after crashing the process maxAttempts times.
func (q *Queue) OnAbandon(kind string, fn AbandonFunc) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.abandon[kind] = fn
}

// Enqueue adds a job and returns its id.
func (q *Queue) Enqueue(ctx context.Context, kind string, payload any) (int64, error) {
	b, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}
	var id int64
	err = q.db.QueryRow(ctx, `INSERT INTO jobs (kind, payload) VALUES ($1,$2) RETURNING id`, kind, b).Scan(&id)
	if err == nil {
		select {
		case q.wake <- struct{}{}:
		default:
		}
	}
	return id, err
}

// EnqueueUnique enqueues a job unless an identical one is already pending.
func (q *Queue) EnqueueUnique(ctx context.Context, kind string, payload any) (int64, error) {
	b, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}
	var id int64
	err = q.db.QueryRow(ctx, `SELECT id FROM jobs WHERE kind=$1 AND payload=$2::jsonb AND status='queued' LIMIT 1`, kind, b).Scan(&id)
	if err == nil {
		return id, nil
	}
	return q.Enqueue(ctx, kind, payload)
}

// Run starts n workers and blocks until ctx is cancelled.
func (q *Queue) Run(ctx context.Context, n int) {
	q.recoverInterrupted(ctx)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			q.worker(ctx)
		}()
	}
	wg.Wait()
}

// recoverInterrupted re-queues the jobs left running by a previous process,
// except those that already crashed it maxAttempts times: they fail.
func (q *Queue) recoverInterrupted(ctx context.Context) {
	msg := fmt.Sprintf("abandonné : le serveur s'est arrêté %d fois pendant ce traitement (mémoire insuffisante ?)", maxAttempts)
	rows, err := q.db.Query(ctx, `UPDATE jobs SET status='failed', error=$1, finished_at=now()
		WHERE status='running' AND attempts >= $2 RETURNING id, kind, payload`, msg, maxAttempts)
	if err != nil {
		slog.Error("job queue: recover", "err", err)
	} else {
		type dead struct {
			id      int64
			kind    string
			payload []byte
		}
		var ds []dead
		for rows.Next() {
			var d dead
			if rows.Scan(&d.id, &d.kind, &d.payload) == nil {
				ds = append(ds, d)
			}
		}
		rows.Close()
		for _, d := range ds {
			slog.Error("job abandoned after repeated crashes", "id", d.id, "kind", d.kind)
			q.mu.RLock()
			fn := q.abandon[d.kind]
			q.mu.RUnlock()
			if fn != nil {
				fn(ctx, d.payload, msg)
			}
		}
	}
	_, _ = q.db.Exec(ctx, `UPDATE jobs SET status='queued', started_at=NULL WHERE status='running'`)
}

func (q *Queue) worker(ctx context.Context) {
	for {
		ran, err := q.runOne(ctx)
		if err != nil && ctx.Err() == nil {
			slog.Error("job queue", "err", err)
		}
		if ran {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-q.wake:
		case <-time.After(pollInterval):
		}
	}
}

func (q *Queue) runOne(ctx context.Context) (bool, error) {
	var (
		id      int64
		kind    string
		payload []byte
	)
	err := q.db.QueryRow(ctx, `UPDATE jobs SET status='running', started_at=now(), attempts=attempts+1
		WHERE id = (SELECT id FROM jobs WHERE status='queued' AND run_after <= now()
			ORDER BY id FOR UPDATE SKIP LOCKED LIMIT 1)
		RETURNING id, kind, payload`).Scan(&id, &kind, &payload)
	if err == pgx.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	q.mu.RLock()
	h := q.handlers[kind]
	q.mu.RUnlock()

	start := time.Now()
	var runErr error
	if h == nil {
		runErr = fmt.Errorf("no handler for job kind %q", kind)
	} else {
		runErr = safeRun(ctx, h, payload)
	}
	status, msg := "done", ""
	if runErr != nil {
		status, msg = "failed", runErr.Error()
		var p panicError
		if errors.As(runErr, &p) {
			q.mu.RLock()
			fn := q.abandon[kind]
			q.mu.RUnlock()
			if fn != nil {
				fn(context.WithoutCancel(ctx), payload, "erreur interne : "+p.value)
			}
		}
		if evidence[kind] {
			msg = evidenceError
			if p.stack != "" {
				msg += "\n" + p.stack
			}
		}
		slog.Error("job failed", "id", id, "kind", kind, "err", msg)
	} else {
		slog.Info("job done", "id", id, "kind", kind, "duration", time.Since(start).Round(time.Millisecond))
	}
	_, err = q.db.Exec(context.WithoutCancel(ctx), `UPDATE jobs SET status=$2, error=$3, finished_at=now() WHERE id=$1`, id, status, msg)
	return true, err
}

// panicError is a panic of a handler. The stack holds no value, only code
// locations and addresses.
type panicError struct{ value, stack string }

func (p panicError) Error() string { return "panic: " + p.value + "\n" + p.stack }

func safeRun(ctx context.Context, h Handler, payload []byte) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = panicError{fmt.Sprint(r), panicStack()}
		}
	}()
	return h(ctx, payload)
}

// panicStack lists the functions that led to the panic, without arguments.
func panicStack() string {
	pcs := make([]uintptr, 32)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(4, pcs)])
	var b strings.Builder
	for {
		f, more := frames.Next()
		fmt.Fprintf(&b, "%s (%s:%d)\n", f.Function, filepath.Base(f.File), f.Line)
		if !more {
			return b.String()
		}
	}
}

type Job struct {
	ID         int64           `json:"id"`
	Kind       string          `json:"kind"`
	Payload    json.RawMessage `json:"payload"`
	Status     string          `json:"status"`
	Error      string          `json:"error"`
	CreatedAt  time.Time       `json:"created_at"`
	StartedAt  *time.Time      `json:"started_at"`
	FinishedAt *time.Time      `json:"finished_at"`
}

func (q *Queue) Recent(ctx context.Context, limit int) ([]Job, error) {
	rows, err := q.db.Query(ctx, `SELECT id, kind, payload, status, error, created_at, started_at, finished_at
		FROM jobs ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Job
	for rows.Next() {
		var j Job
		if err := rows.Scan(&j.ID, &j.Kind, &j.Payload, &j.Status, &j.Error, &j.CreatedAt, &j.StartedAt, &j.FinishedAt); err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// Cleanup removes finished jobs older than the given age.
func (q *Queue) Cleanup(ctx context.Context, age time.Duration) {
	_, _ = q.db.Exec(ctx, `DELETE FROM jobs WHERE status IN ('done','failed') AND finished_at < now() - $1::interval`,
		fmt.Sprintf("%d seconds", int(age.Seconds())))
}
