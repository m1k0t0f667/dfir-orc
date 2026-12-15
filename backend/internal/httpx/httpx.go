// Package httpx holds small JSON/HTTP helpers shared by the API handlers.
package httpx

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type Error struct {
	Status  int
	Message string
}

func (e *Error) Error() string { return e.Message }

func Errorf(status int, msg string) *Error { return &Error{Status: status, Message: msg} }

var (
	ErrNotFound     = Errorf(http.StatusNotFound, "introuvable")
	ErrForbidden    = Errorf(http.StatusForbidden, "accès refusé")
	ErrUnauthorized = Errorf(http.StatusUnauthorized, "authentification requise")
)

// CodeDeleting is raised by the database when something is added to a case or
// a collection being deleted (migration 008).
const CodeDeleting = "DL001"

func JSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func Fail(w http.ResponseWriter, r *http.Request, err error) {
	var he *Error
	var pe *pgconn.PgError
	switch {
	case errors.As(err, &he):
		JSON(w, he.Status, map[string]string{"error": he.Message})
	case errors.As(err, &pe) && pe.Code == CodeDeleting:
		JSON(w, http.StatusConflict, map[string]string{"error": pe.Message})
	case errors.Is(err, pgx.ErrNoRows):
		JSON(w, http.StatusNotFound, map[string]string{"error": "introuvable"})
	default:
		slog.Error("request failed", "method", r.Method, "path", r.URL.Path, "err", err)
		JSON(w, http.StatusInternalServerError, map[string]string{"error": "erreur interne : " + err.Error()})
	}
}

// HandlerFunc is an http handler that may return an error.
type HandlerFunc func(w http.ResponseWriter, r *http.Request) error

func (h HandlerFunc) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := h(w, r); err != nil {
		Fail(w, r, err)
	}
}

func Decode(r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 8<<20))
	if err := dec.Decode(v); err != nil {
		return Errorf(http.StatusBadRequest, "JSON invalide : "+err.Error())
	}
	return nil
}

func PathID(r *http.Request, name string) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue(name), 10, 64)
	if err != nil || id <= 0 {
		return 0, Errorf(http.StatusBadRequest, "identifiant invalide")
	}
	return id, nil
}

func QueryInt(r *http.Request, name string, def, max int) int {
	v, err := strconv.Atoi(r.URL.Query().Get(name))
	if err != nil || v < 0 {
		return def
	}
	if max > 0 && v > max {
		return max
	}
	return v
}
