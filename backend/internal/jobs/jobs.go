// Package jobs is a small durable job queue backed by PostgreSQL.
package jobs

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"runtime/debug"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	KindCollectorBuild   = "collector.build"
	KindCollectionIngest = "collection.ingest"
	KindCollectionUnlock = "collection.unlock"
	KindAnalysisRun      = "analysis.run"
	KindSourcesUpdate    = "sources.update"
	KindSourcesCheck     = "sources.check"
	KindYaraCompile      = "yara.compile"
	KindVeloCatalog      = "velociraptor.catalog"
	maxAttempts          = 1
	pollInterval         = 2 * time.Second
)

type Handler func(ctx context.Context, payload json.RawMessage) error

type Queue struct {
	db       *pgxpool.Pool
	mu       sync.RWMutex
	handlers map[string]Handler
	wake     chan struct{}
}

func New(db *pgxpool.Pool) *Queue {
	return &Queue{db: db, handlers: map[string]Handler{}, wake: make(chan struct{}, 1)}
}

func (q *Queue) Handle(kind string, h Handler) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.handlers[kind] = h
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
	// Jobs left running by a previous process are re-queued.
	_, _ = q.db.Exec(ctx, `UPDATE jobs SET status='queued', started_at=NULL WHERE status='running'`)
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
		slog.Error("job failed", "id", id, "kind", kind, "err", runErr)
	} else {
		slog.Info("job done", "id", id, "kind", kind, "duration", time.Since(start).Round(time.Millisecond))
	}
	_, err = q.db.Exec(context.WithoutCancel(ctx), `UPDATE jobs SET status=$2, error=$3, finished_at=now() WHERE id=$1`, id, status, msg)
	return true, err
}

func safeRun(ctx context.Context, h Handler, payload []byte) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v\n%s", r, debug.Stack())
		}
	}()
	return h(ctx, payload)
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
