package analysis

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hbriffaux/dfir-orc/backend/internal/active"
	"github.com/hbriffaux/dfir-orc/backend/internal/casestest"
)

// The states an extraction goes through, without Volatility: the image is
// missing, which fails every run before the tool is looked for.
func TestIntegrationMemoryExtractStates(t *testing.T) {
	ctx := context.Background()
	m := casestest.New(t)
	c := casestest.Case(t, m, "MEM")
	coll := casestest.Collection(t, m, c, "srv-web01")
	s := &Service{DB: m.DB, Cases: m, Active: active.New()}
	add := func(token, status string) int64 {
		return casestest.Int(t, c.DB, `INSERT INTO memory_extracts (collection_id, token, image, os, kind, pid, status) VALUES ($1,$2,'mem/x.lime','linux','exe',412,$3) RETURNING id`,
			coll, token, status)
	}
	state := func(id int64) (status, msg string, finished bool) {
		t.Helper()
		if err := c.DB.QueryRow(ctx, `SELECT status, error, finished_at IS NOT NULL FROM memory_extracts WHERE id=$1`, id).Scan(&status, &msg, &finished); err != nil {
			t.Fatal(err)
		}
		return
	}
	payload := func(id int64) json.RawMessage {
		b, _ := json.Marshal(MemExtractPayload{CollectionID: coll, ExtractID: id})
		return b
	}
	leave := func(token string) string {
		t.Helper()
		dir := MemExtractDir(c, coll, token)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "reste.dmp"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}

	queued := add("aaaa", "queued")
	if err := s.MemoryExtract(ctx, payload(queued)); err != nil {
		t.Fatal(err)
	}
	if st, msg, fin := state(queued); st != "failed" || !strings.Contains(msg, "introuvable") || !fin {
		t.Fatalf("queued: %s %q %v", st, msg, fin)
	}

	// Handed out again after the server stopped in the middle: it runs, and
	// what the first attempt wrote is not kept.
	again := add("bbbb", "running")
	dir := leave("bbbb")
	if err := s.MemoryExtract(ctx, payload(again)); err != nil {
		t.Fatal(err)
	}
	if st, _, fin := state(again); st != "failed" || !fin {
		t.Fatalf("handed out again: %s %v", st, fin)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("files of a failed extraction left: %v", err)
	}

	// A finished extraction is not run again, a deleted one is nothing.
	done := add("cccc", "done")
	if err := s.MemoryExtract(ctx, payload(done)); err != nil {
		t.Fatal(err)
	}
	if st, msg, _ := state(done); st != "done" || msg != "" {
		t.Fatalf("done: %s %q", st, msg)
	}
	if err := s.MemoryExtract(ctx, payload(done+100)); err != nil {
		t.Fatalf("deleted meanwhile: %v", err)
	}
	// The collection of the payload must be the one of the extraction.
	other := casestest.Collection(t, m, c, "autre")
	foreign, _ := json.Marshal(MemExtractPayload{CollectionID: other, ExtractID: add("dddd", "queued")})
	if err := s.MemoryExtract(ctx, foreign); err != nil {
		t.Fatal(err)
	}
	if n := casestest.Int(t, c.DB, `SELECT count(*) FROM memory_extracts WHERE token='dddd' AND status='queued'`); n != 1 {
		t.Fatal("extraction run through another collection")
	}

	// A collection that is moved or deleted takes no extraction, and one asked
	// just before does not run.
	late := add("ffff", "queued")
	for _, sql := range []string{`UPDATE collections SET status='moving' WHERE id=$1`, `UPDATE collections SET status='ready', deleting_at=now() WHERE id=$1`} {
		casestest.Exec(t, c.DB, sql, coll)
		if _, err := c.DB.Exec(ctx, `INSERT INTO memory_extracts (collection_id, token, image, os, kind, pid) VALUES ($1,'gggg','mem/x.lime','linux','exe',1)`, coll); err == nil ||
			!strings.Contains(err.Error(), "DL001") {
			t.Fatalf("extraction added after %q: %v", sql, err)
		}
	}
	if err := s.MemoryExtract(ctx, payload(late)); err != nil {
		t.Fatal(err)
	}
	if st, msg, _ := state(late); st != "failed" || !strings.Contains(msg, "non prête") {
		t.Fatalf("collection being deleted: %s %q", st, msg)
	}
	casestest.Exec(t, c.DB, `UPDATE collections SET deleting_at=NULL WHERE id=$1`, coll)

	// Given up by the queue: failed, with the reason, and nothing on disk.
	lost := add("eeee", "running")
	dir = leave("eeee")
	s.AbandonMemoryExtract(ctx, payload(lost), "abandonné : le serveur s'est arrêté 3 fois")
	if st, msg, fin := state(lost); st != "failed" || !strings.Contains(msg, "abandonné") || !fin {
		t.Fatalf("abandoned: %s %q %v", st, msg, fin)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("files of an abandoned extraction left: %v", err)
	}
	// Abandoning does not touch a finished one.
	keep := leave("cccc")
	s.AbandonMemoryExtract(ctx, payload(done), "x")
	if st, _, _ := state(done); st != "done" {
		t.Fatalf("done after abandon: %s", st)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatalf("files of a finished extraction removed: %v", err)
	}
}
