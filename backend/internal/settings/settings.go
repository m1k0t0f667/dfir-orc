// Package settings stores runtime-editable platform settings.
package settings

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type Settings struct {
	// AutoUpdate enables the periodic update of sources marked auto_update.
	AutoUpdate bool `json:"auto_update"`
	// UpdateIntervalHours is the period between automatic update runs.
	UpdateIntervalHours int `json:"update_interval_hours"`
	// AutoReanalyze re-runs impacted engines on every collection when
	// detection rules or engines are updated.
	AutoReanalyze bool `json:"auto_reanalyze"`
	// LastAutoUpdate is maintained by the scheduler.
	LastAutoUpdate *time.Time `json:"last_auto_update"`
}

type Store struct {
	DB       *pgxpool.Pool
	Defaults Settings
}

const key = "platform"

func (s *Store) Get(ctx context.Context) (Settings, error) {
	out := s.Defaults
	var raw []byte
	err := s.DB.QueryRow(ctx, `SELECT value FROM settings WHERE key=$1`, key).Scan(&raw)
	if err == nil {
		_ = json.Unmarshal(raw, &out)
	}
	if out.UpdateIntervalHours <= 0 {
		out.UpdateIntervalHours = 24
	}
	return out, nil
}

func (s *Store) Put(ctx context.Context, v Settings) error {
	if v.UpdateIntervalHours <= 0 {
		v.UpdateIntervalHours = 24
	}
	b, _ := json.Marshal(v)
	_, err := s.DB.Exec(ctx, `INSERT INTO settings (key, value) VALUES ($1,$2)
		ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value`, key, b)
	return err
}
