// Package casestest gives each integration test its own control database and
// its own cases, on the disposable server named by DFIRLAB_TEST_DB:
//
//	DFIRLAB_TEST_DB=postgres://postgres:test@127.0.0.1:55432/t go test -p 1 ./... -run Integration -v
package casestest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hbriffaux/dfir-orc/backend/internal/cases"
	"github.com/hbriffaux/dfir-orc/backend/internal/db"
)

// Empty creates a control database without any table. It and the databases of
// its cases are dropped at the end of the test.
func Empty(t *testing.T) *pgxpool.Pool {
	t.Helper()
	server := os.Getenv("DFIRLAB_TEST_DB")
	if server == "" {
		t.Skip("set DFIRLAB_TEST_DB to run database tests")
	}
	ctx := context.Background()
	admin, err := db.Open(ctx, server)
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 5)
	_, _ = rand.Read(b)
	name := "dfirtest_" + hex.EncodeToString(b)
	Exec(t, admin, `CREATE DATABASE `+name+` TEMPLATE template0`)
	t.Cleanup(func() {
		defer admin.Close()
		rows, err := admin.Query(ctx, `SELECT datname::text FROM pg_database WHERE starts_with(datname, $1)`, name)
		if err != nil {
			t.Error(err)
			return
		}
		list, _ := pgx.CollectRows(rows, pgx.RowTo[string])
		for _, n := range list {
			if _, err := admin.Exec(ctx, `DROP DATABASE IF EXISTS `+pgx.Identifier{n}.Sanitize()+` WITH (FORCE)`); err != nil {
				t.Error(err)
			}
		}
	})
	u, err := url.Parse(server)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	pool, err := db.Open(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// New creates an up-to-date control database and an empty data directory.
func New(t *testing.T) *cases.Manager {
	t.Helper()
	pool := Empty(t)
	if err := db.Migrate(context.Background(), pool); err != nil {
		t.Fatal(err)
	}
	return Manager(t, pool)
}

func Manager(t *testing.T, pool *pgxpool.Pool) *cases.Manager {
	t.Helper()
	root := t.TempDir()
	t.Cleanup(func() { // tests leave read-only directories
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, _ error) error {
			if d != nil && d.IsDir() {
				_ = os.Chmod(p, 0o700)
			}
			return nil
		})
	})
	m := cases.New(pool, filepath.Join(root, "cases"))
	t.Cleanup(m.Close)
	if err := m.Startup(context.Background()); err != nil {
		t.Fatal(err)
	}
	return m
}

// NoRecycle makes the server drop old WAL segments, as in production.
func NoRecycle(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	for _, q := range []string{`ALTER SYSTEM SET wal_recycle=off`, `ALTER SYSTEM SET min_wal_size='32MB'`, `SELECT pg_reload_conf()`} {
		Exec(t, pool, q)
	}
	time.Sleep(300 * time.Millisecond) // reload
}

func Exec(t *testing.T, pool *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// Int runs a query returning one number.
func Int(t *testing.T, pool *pgxpool.Pool, sql string, args ...any) (n int64) {
	t.Helper()
	if err := pool.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return n
}

func User(t *testing.T, m *cases.Manager, name, hash, role string) int64 {
	t.Helper()
	return Int(t, m.DB, `INSERT INTO users (username, password_hash, role) VALUES ($1,$2,$3) RETURNING id`, name, hash, role)
}

func Case(t *testing.T, m *cases.Manager, name string) *cases.Case {
	t.Helper()
	uid := Int(t, m.DB, `SELECT COALESCE(min(id), 0) FROM users`)
	if uid == 0 {
		uid = User(t, m, "test", "x", "admin")
	}
	c, err := m.Create(context.Background(), name, "", uid)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Collection adds a ready collection to a case.
func Collection(t *testing.T, m *cases.Manager, c *cases.Case, name string) int64 {
	t.Helper()
	id, err := m.NewItem(context.Background(), cases.Collection, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	Exec(t, c.DB, `INSERT INTO collections (id, name, original_filename, hostname, status, sha256, size) VALUES ($1,$2,$2||'.zip',$2,'ready','abc123',42)`, id, name)
	return id
}

// Item adds a collector, an IOC or a suppression to a case; sql receives its
// number as $1.
func Item(t *testing.T, m *cases.Manager, c *cases.Case, kind, sql string, args ...any) int64 {
	t.Helper()
	id, err := m.NewItem(context.Background(), kind, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	Exec(t, c.DB, sql, append([]any{id}, args...)...)
	return id
}
