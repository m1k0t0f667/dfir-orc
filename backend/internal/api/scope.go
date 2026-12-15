package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"sync"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hbriffaux/dfir-orc/backend/internal/cases"
	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
)

// Access to the evidence: every handler gets the case it works on here, and
// only holds a connection to the database of that case (ADR 0021).

// pathCase opens the case of a /cases/{case}/… route.
func (s *Server) pathCase(r *http.Request) (*cases.Case, error) {
	id, err := httpx.PathID(r, "case")
	if err != nil {
		return nil, err
	}
	return s.Cases.Open(r.Context(), id)
}

// pathItem opens the case of the collection, collector… named by {id}.
func (s *Server) pathItem(r *http.Request, kind string) (*cases.Case, int64, error) {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return nil, 0, err
	}
	c, err := s.Cases.ForItem(r.Context(), kind, id)
	return c, id, err
}

// sharedItem opens the case of an IOC or a suppression; nil when it belongs
// to the whole platform. db is where the item is written.
func (s *Server) sharedItem(r *http.Request, kind string) (c *cases.Case, db *pgxpool.Pool, id int64, err error) {
	c, id, err = s.pathItem(r, kind)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, s.DB, id, nil // the caller finds out whether it exists
	}
	if err != nil {
		return nil, nil, 0, err
	}
	return c, c.DB, id, nil
}

// gather runs a query on one case, or on every available case when id is "".
func gather[T any](ctx context.Context, m *cases.Manager, id string, read func(context.Context, *cases.Case) ([]T, error)) ([]T, error) {
	out := []T{}
	if id != "" {
		n, err := strconv.ParseInt(id, 10, 64)
		if err != nil {
			return nil, httpx.Errorf(http.StatusBadRequest, "dossier invalide")
		}
		c, err := m.Open(ctx, n)
		if err != nil {
			return nil, err
		}
		list, err := read(ctx, c)
		return append(out, list...), err
	}
	var mu sync.Mutex
	err := m.Each(ctx, func(ctx context.Context, c *cases.Case) error {
		list, err := read(ctx, c)
		if err != nil {
			return err
		}
		mu.Lock()
		out = append(out, list...)
		mu.Unlock()
		return nil
	})
	return out, err
}

// requiredCase opens the case chosen for a new collection or collector.
func (s *Server) requiredCase(ctx context.Context, id int64) (*cases.Case, error) {
	if id <= 0 {
		return nil, httpx.Errorf(http.StatusBadRequest, "choisissez un dossier")
	}
	c, err := s.Cases.Open(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, httpx.Errorf(http.StatusBadRequest, "dossier introuvable")
	}
	return c, err
}
