package transfer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/hbriffaux/dfir-orc/backend/internal/active"
	"github.com/hbriffaux/dfir-orc/backend/internal/analysis"
	"github.com/hbriffaux/dfir-orc/backend/internal/cases"
	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
	"github.com/hbriffaux/dfir-orc/backend/internal/jobs"
	"github.com/hbriffaux/dfir-orc/backend/internal/purge"
)

// Mover takes a collection from one case to another: its rows are copied to
// the other database, its directory is renamed, then nothing of it is left in
// the first case.
type Mover struct {
	Cases        *cases.Manager
	Analysis     *analysis.Service
	Q            *jobs.Queue
	Active       *active.Registry
	MinFreeBytes uint64
}

type movePayload struct {
	CollectionID int64  `json:"collection_id"`
	From         int64  `json:"from_case_id"`
	To           int64  `json:"to_case_id"`
	Status       string `json:"status"` // before the move
}

// Request locks the collection and queues its move.
func (m *Mover) Request(ctx context.Context, from *cases.Case, id, to int64) error {
	if from.ID == to {
		return httpx.Errorf(http.StatusBadRequest, "la collecte est déjà dans ce dossier")
	}
	if _, err := m.Cases.Open(ctx, to); errors.Is(err, pgx.ErrNoRows) {
		return httpx.Errorf(http.StatusBadRequest, "dossier de destination introuvable")
	} else if err != nil {
		return err
	}
	busy := httpx.Errorf(http.StatusConflict, "traitement en cours sur la collecte : attendez sa fin avant de la déplacer")
	var status string
	err := pgx.BeginFunc(ctx, from.DB, func(tx pgx.Tx) error {
		// The lock makes new analysis runs wait, then refuses them.
		var runs int
		if err := tx.QueryRow(ctx, `SELECT status FROM collections WHERE id=$1 AND deleting_at IS NULL FOR UPDATE`, id).Scan(&status); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM analysis_runs WHERE collection_id=$1 AND status IN ('queued','running')`, id).Scan(&runs); err != nil {
			return err
		}
		// An extraction from memory writes in the directory that will be renamed.
		var extracts int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM memory_extracts WHERE collection_id=$1 AND status IN ('queued','running')`, id).Scan(&extracts); err != nil {
			return err
		}
		if runs > 0 || extracts > 0 || (status != "ready" && status != "failed") {
			return busy
		}
		_, err := tx.Exec(ctx, `UPDATE collections SET status='moving', error='' WHERE id=$1`, id)
		return err
	})
	if err != nil {
		return err
	}
	if _, err := m.Q.Enqueue(ctx, jobs.KindCollectionMove, movePayload{id, from.ID, to, status}); err != nil {
		m.release(ctx, from, id, status, "")
		return err
	}
	return nil
}

func (m *Mover) release(ctx context.Context, c *cases.Case, id int64, status, msg string) {
	_, _ = c.DB.Exec(context.WithoutCancel(ctx), `UPDATE collections SET status=$2, error=$3 WHERE id=$1 AND status='moving'`, id, status, msg)
}

// Abandon gives the collection back to its case when the move panicked or
// crashed the server repeatedly.
func (m *Mover) Abandon(ctx context.Context, raw json.RawMessage, msg string) {
	var p movePayload
	if json.Unmarshal(raw, &p) != nil {
		return
	}
	if c, err := m.Cases.ForItem(ctx, cases.Collection, p.CollectionID); err == nil && c.ID == p.From {
		m.release(ctx, c, p.CollectionID, p.Status, "déplacement impossible : "+msg)
	}
}

// Run is the job handler. It can be replayed at any step.
func (m *Mover) Run(ctx context.Context, raw json.RawMessage) error {
	var p movePayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return err
	}
	ctx, end := m.Active.Begin(ctx, active.Collection(p.CollectionID))
	defer end()
	c, err := m.Cases.ForItem(ctx, cases.Collection, p.CollectionID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil // deleted before the move began: nothing was copied
	}
	if err != nil {
		return err
	}
	if c.ID == p.From {
		if err := m.copy(ctx, c, p); err != nil {
			m.release(ctx, c, p.CollectionID, p.Status, "déplacement impossible : "+err.Error())
			return err
		}
	} else if c.ID != p.To {
		return nil
	}
	for try := 1; ; try++ {
		if err = m.settle(ctx, p); err == nil || try == 3 || ctx.Err() != nil {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
		}
	}
	if err != nil && ctx.Err() == nil {
		if to, oerr := m.Cases.Open(ctx, p.To); oerr == nil {
			_, _ = to.DB.Exec(ctx, `UPDATE collections SET error=$2 WHERE id=$1`, p.CollectionID,
				"déplacement inachevé, une copie reste dans le dossier d'origine : "+err.Error())
		}
	}
	return err
}

// copy writes the collection in its new case, then registers it there.
func (m *Mover) copy(ctx context.Context, from *cases.Case, p movePayload) error {
	to, err := m.Cases.Open(ctx, p.To)
	if errors.Is(err, pgx.ErrNoRows) {
		return errors.New("le dossier de destination a été supprimé")
	}
	if err != nil {
		return err
	}
	if err := m.room(ctx, from, p.CollectionID); err != nil {
		return err
	}
	ids := []int64{p.CollectionID}
	src, err := from.DB.Acquire(ctx)
	if err != nil {
		return err
	}
	defer src.Release()
	err = pgx.BeginFunc(ctx, to.DB, func(tx pgx.Tx) error {
		// Left by a move interrupted before the registration.
		if _, err := tx.Exec(ctx, `DELETE FROM collections WHERE id=$1`, p.CollectionID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM audit_log WHERE `+cases.AuditOf(ids, nil)); err != nil {
			return err
		}
		if err := copyCollections(ctx, src.Conn(), "public", tx, ids, p.Status); err != nil {
			return err
		}
		_, err := pipe(ctx, src.Conn().PgConn(), tx.Conn().PgConn(), `SELECT user_id, action, target, details, created_at FROM audit_log
			WHERE `+cases.AuditOf(ids, nil)+` ORDER BY id`, "audit_log", "user_id, action, target, details, created_at")
		return err
	})
	if err != nil {
		return err
	}
	// Refused when either case, or the collection, is being deleted.
	tag, err := m.Cases.DB.Exec(ctx, `WITH open AS (SELECT 1 FROM cases WHERE id=$2 AND deleting_at IS NULL FOR SHARE)
		UPDATE case_items SET case_id=$3 WHERE kind='collection' AND id=$1 AND case_id=$2 AND deleting_at IS NULL AND EXISTS (SELECT 1 FROM open)`,
		p.CollectionID, p.From, p.To)
	if err == nil && tag.RowsAffected() == 0 {
		err = errors.New("collecte supprimée pendant le déplacement")
	}
	if err != nil {
		_, _ = to.DB.Exec(context.WithoutCancel(ctx), `DELETE FROM collections WHERE id=$1`, p.CollectionID)
		return err
	}
	return nil
}

// settle finishes a registered move: files, then erasure from the first case.
func (m *Mover) settle(ctx context.Context, p movePayload) error {
	to, err := m.Cases.Open(ctx, p.To)
	if err != nil {
		return err
	}
	defer m.Cases.Touch(p.From)
	defer m.Cases.Touch(p.To)
	// Still there: a case cannot be deleted while a move job concerns it.
	from, err := m.Cases.Open(ctx, p.From)
	if err != nil {
		return err
	}
	// No longer listed in the first case, whatever happens next.
	if _, err := from.DB.Exec(ctx, `UPDATE collections SET deleting_at=COALESCE(deleting_at, now()) WHERE id=$1`, p.CollectionID); err != nil {
		return err
	}
	if err := moveDir(from.CollectionDir(p.CollectionID), to.CollectionDir(p.CollectionID)); err != nil {
		return err
	}
	err = pgx.BeginFunc(ctx, from.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM audit_log WHERE `+cases.AuditOf([]int64{p.CollectionID}, nil)); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM collections WHERE id=$1`, p.CollectionID)
		return err
	})
	if err != nil {
		return err
	}
	if p.Status == "ready" {
		// The IOCs of the new case apply now, those of the first one no more.
		m.Analysis.ChainIOC(ctx, to, p.CollectionID)
	}
	// As for a deletion, the first case must not keep a trace on the disk.
	if _, err := purge.RewriteCase(ctx, from, m.MinFreeBytes); err != nil {
		slog.Warn("tables not rewritten after a move", "case", p.From, "err", err)
		return nil
	}
	if _, err := purge.DropWAL(ctx, m.Cases.DB); err != nil {
		slog.Warn("WAL not rotated after a move", "case", p.From, "err", err)
	}
	return nil
}

func (m *Mover) room(ctx context.Context, from *cases.Case, id int64) error {
	free, ok := purge.FreeBytes(m.Cases.Root)
	if !ok {
		return nil
	}
	var need int64
	if err := from.DB.QueryRow(ctx, `SELECT (pg_total_relation_size('events')
		* ((SELECT count(*) FROM events WHERE collection_id=$1)::float8 / GREATEST((SELECT count(*) FROM events), 1)))::bigint`, id).Scan(&need); err != nil {
		return err
	}
	if free < uint64(need)+m.MinFreeBytes {
		return fmt.Errorf("espace disque insuffisant : %.1f Go nécessaires", float64(uint64(need)+m.MinFreeBytes)/(1<<30))
	}
	return nil
}
