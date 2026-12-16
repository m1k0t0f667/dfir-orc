// Package cases is the only way to the evidence. Each case has its own
// database and its own directory (ADR 0021): Manager.Open and Manager.ForItem
// check that a case is available and return an access limited to it. Nothing
// else in the application holds a connection able to read evidence.
package cases

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/db"
	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
)

// Kinds of numbered items: their identifiers are unique across cases.
const (
	Collection  = "collection"
	Collector   = "collector"
	IOC         = "ioc"
	Suppression = "suppression"
)

var sequences = map[string]string{Collection: "collections_id_seq", Collector: "collectors_id_seq", IOC: "iocs_id_seq",
	Suppression: "finding_suppressions_id_seq"}

// States of a case. StateLegacy: its evidence has not been copied out of the
// tables shared by older versions yet (internal/transfer).
const (
	StateLegacy   = "legacy"
	StateCreating = "creating"
	StateReady    = "ready"
)

var (
	ErrConverting = httpx.Errorf(http.StatusServiceUnavailable, "dossier en cours de conversion, réessayez dans quelques minutes")
	errNotReady   = httpx.Errorf(http.StatusServiceUnavailable, "dossier indisponible")
)

// Info describes a case, as registered in the control database.
type Info struct {
	// Member and Permissions: the session user in this case, when listed
	// for one.
	Member      bool
	Permissions []string
	ID          int64
	UUID        string
	Name        string
	Description string
	Status      string
	State       string
	StateError  string
	CreatedBy   string
	CreatedAt   time.Time
}

// Case is an open case: its database and its directory.
type Case struct {
	Info
	DB  *pgxpool.Pool
	Dir string
}

func (c *Case) CollectionDir(id int64) string {
	return filepath.Join(c.Dir, "collections", strconv.FormatInt(id, 10))
}
func (c *Case) FilesDir(id int64) string  { return filepath.Join(c.CollectionDir(id), "files") }
func (c *Case) UploadDir(id int64) string { return filepath.Join(c.CollectionDir(id), "upload") }
func (c *Case) CollectorDir(id int64) string {
	return filepath.Join(c.Dir, "collectors", strconv.FormatInt(id, 10))
}

// conn is the pool of a case, kept for the life of the process. It holds no
// connection while the case is idle.
type conn struct {
	mu   sync.Mutex // held while the pool is opened or the shared rows copied
	pool *pgxpool.Pool
	rev  int64 // version of the shared rows in the case database
}

type Manager struct {
	// DB is the control database: no evidence in it.
	DB *pgxpool.Pool
	// Root holds one directory per case.
	Root string

	cfg    *pgxpool.Config
	prefix string
	mu     sync.Mutex
	conns  map[int64]*conn
	stats  stats
}

// New prepares the access to the cases registered in control.
func New(control *pgxpool.Pool, root string) *Manager {
	cfg := control.Config()
	// Idle connections are closed quickly: there may be many cases, and they
	// share the connections of one server.
	cfg.MaxConns, cfg.MinConns, cfg.MinIdleConns = 8, 0, 0
	cfg.MaxConnIdleTime, cfg.HealthCheckPeriod = 30*time.Second, 15*time.Second
	return &Manager{DB: control, Root: root, cfg: cfg, prefix: prefix(cfg.ConnConfig.Database), conns: map[int64]*conn{}, stats: newStats()}
}

// prefix starts the name of the case databases of an instance. PostgreSQL
// limits names to 63 bytes; a long name is hashed, never just cut: two
// instances of a server must not take each other's databases for their own.
func prefix(control string) string {
	if len(control) > 24 {
		control = fmt.Sprintf("%s_%x", strings.ToValidUTF8(control[:11], ""), sha256.Sum256([]byte(control)))[:24]
	}
	return control + "_case_"
}

// IsCaseDatabase tells whether a database has the name of a case of this
// instance, registered or not.
func (m *Manager) IsCaseDatabase(name string) bool {
	id, ok := strings.CutPrefix(name, m.prefix)
	return ok && len(id) == 32 && strings.Trim(id, "0123456789abcdef") == ""
}

// Close closes every case database.
func (m *Manager) Close() {
	m.mu.Lock()
	conns := m.conns
	m.conns = map[int64]*conn{}
	m.mu.Unlock()
	for _, c := range conns {
		if c.pool != nil {
			c.pool.Close()
		}
	}
}

// DatabaseName is the database of the case with this uuid. The name of the
// control database comes first: several instances may share a server.
func (m *Manager) DatabaseName(uuid string) string {
	return m.prefix + strings.ReplaceAll(uuid, "-", "")
}

// Dir is the directory of the case with this uuid.
func (m *Manager) Dir(uuid string) string { return filepath.Join(m.Root, uuid) }

const infoCols = `c.id, c.uuid::text, c.name, c.description, c.status, c.state, c.state_error, COALESCE(u.username, ''), c.created_at`
const infoFrom = ` FROM cases c LEFT JOIN users u ON u.id = c.created_by`

func scanInfo(row pgx.Row, more ...any) (Info, error) {
	var i Info
	err := row.Scan(append([]any{&i.ID, &i.UUID, &i.Name, &i.Description, &i.Status, &i.State, &i.StateError, &i.CreatedBy, &i.CreatedAt}, more...)...)
	return i, err
}

const revCol = `, (SELECT rev FROM shared_state)`

// Open gives access to a case, to its members only (access.go). A case being
// deleted does not exist any more (pgx.ErrNoRows).
func (m *Manager) Open(ctx context.Context, id int64) (*Case, error) {
	var rev int64
	i, err := scanInfo(m.DB.QueryRow(ctx, `SELECT `+infoCols+revCol+infoFrom+` WHERE c.id=$1 AND c.deleting_at IS NULL`, id), &rev)
	if err != nil {
		return nil, err
	}
	return m.open(ctx, i, rev)
}

// Info describes a case without opening it, whatever its state.
func (m *Manager) Info(ctx context.Context, id int64) (Info, error) {
	i, err := scanInfo(m.DB.QueryRow(ctx, `SELECT `+infoCols+infoFrom+` WHERE c.id=$1 AND c.deleting_at IS NULL AND c.state <> 'creating'`, id))
	if err != nil {
		return i, err
	}
	if err := m.check(ctx, id); err != nil {
		return i, err
	}
	list, err := m.visible(ctx, []Info{i})
	if err != nil || len(list) == 0 {
		return i, err
	}
	return list[0], nil
}

// ForItem gives access to the case of a collection, a collector, an IOC or a
// suppression.
func (m *Manager) ForItem(ctx context.Context, kind string, id int64) (*Case, error) {
	var rev int64
	i, err := scanInfo(m.DB.QueryRow(ctx, `SELECT `+infoCols+revCol+infoFrom+` JOIN case_items x ON x.case_id = c.id
		WHERE x.kind=$1 AND x.id=$2 AND x.deleting_at IS NULL AND c.deleting_at IS NULL`, kind, id), &rev)
	if err != nil {
		return nil, err
	}
	return m.open(ctx, i, rev)
}

// OpenAny also opens a case, or a case with items, being deleted. Only
// deletions and transfers need it.
func (m *Manager) OpenAny(ctx context.Context, id int64) (*Case, error) {
	var rev int64
	i, err := scanInfo(m.DB.QueryRow(ctx, `SELECT `+infoCols+revCol+infoFrom+` WHERE c.id=$1`, id), &rev)
	if err != nil {
		return nil, err
	}
	return m.open(ctx, i, rev)
}

func (m *Manager) open(ctx context.Context, i Info, rev int64) (*Case, error) {
	if err := m.check(ctx, i.ID); err != nil {
		return nil, err
	}
	switch i.State {
	case StateReady:
	case StateLegacy:
		if i.StateError != "" {
			return nil, httpx.Errorf(http.StatusServiceUnavailable, "la conversion du dossier a échoué : "+i.StateError)
		}
		return nil, ErrConverting
	default:
		return nil, errNotReady
	}
	m.mu.Lock()
	c := m.conns[i.ID]
	if c == nil {
		c = &conn{}
		m.conns[i.ID] = c
	}
	m.mu.Unlock()

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pool == nil {
		pool, have, err := m.Connect(ctx, i.UUID)
		if err != nil {
			slog.Error("case database", "case", i.ID, "err", err)
			return nil, errNotReady
		}
		c.pool, c.rev = pool, have
	}
	if c.rev < rev {
		have, err := syncShared(ctx, m.DB, c.pool)
		if err != nil {
			return nil, fmt.Errorf("shared rows of case %d: %w", i.ID, err)
		}
		c.rev = have
	}
	return &Case{Info: i, DB: c.pool, Dir: m.Dir(i.UUID)}, nil
}

// Connect opens the database of a case, applies its migrations and closes
// the uploads cut by the last shutdown. The caller owns the pool: only the
// conversion needs one of its own, everything else goes through Open.
func (m *Manager) Connect(ctx context.Context, uuid string) (*pgxpool.Pool, int64, error) {
	cfg := m.cfg.Copy()
	cfg.ConnConfig.Database = m.DatabaseName(uuid)
	pool, err := pgxpool.NewWithConfig(context.WithoutCancel(ctx), cfg)
	if err != nil {
		return nil, 0, err
	}
	var rev int64
	if err = db.MigrateCase(ctx, pool); err == nil {
		_, err = pool.Exec(ctx, `UPDATE collections SET status='failed', error='envoi interrompu par un arrêt du serveur' WHERE status='uploading'`)
	}
	if err == nil {
		err = pool.QueryRow(ctx, `SELECT shared_rev FROM case_state`).Scan(&rev)
	}
	if err != nil {
		pool.Close()
		return nil, 0, err
	}
	return pool, rev, nil
}

// --------------------------------------------------------------- lifecycle

// Create registers a case and creates its database and its directory.
func (m *Manager) Create(ctx context.Context, name, description string, userID int64) (*Case, error) {
	var id int64
	var uuid string
	if err := m.DB.QueryRow(ctx, `INSERT INTO cases (name, description, created_by, state) VALUES ($1,$2,$3,'creating') RETURNING id, uuid::text`,
		name, description, userID).Scan(&id, &uuid); err != nil {
		return nil, err
	}
	err := m.CreateStorage(ctx, uuid)
	if err == nil && userID != 0 {
		// The creator leads the case.
		err = m.AddMember(ctx, id, userID, auth.RoleLead, &userID)
	}
	if err == nil {
		_, err = m.DB.Exec(ctx, `UPDATE cases SET state='ready' WHERE id=$1`, id)
	}
	if err != nil {
		cctx := context.WithoutCancel(ctx)
		if derr := m.DropStorage(cctx, id, uuid); derr != nil {
			slog.Error("case creation undone", "case", id, "err", derr)
		} else {
			_, _ = m.DB.Exec(cctx, `DELETE FROM cases WHERE id=$1`, id)
		}
		return nil, fmt.Errorf("création du dossier : %w", err)
	}
	return m.Open(ctx, id)
}

// CreateStorage creates the empty database and the directory of a case.
func (m *Manager) CreateStorage(ctx context.Context, uuid string) error {
	if err := os.MkdirAll(m.Dir(uuid), 0o750); err != nil {
		return err
	}
	name := pgx.Identifier{m.DatabaseName(uuid)}.Sanitize()
	// template0: template1 cannot be copied while anyone is connected to it.
	if _, err := m.DB.Exec(ctx, `CREATE DATABASE `+name+` TEMPLATE template0`); err != nil {
		return err
	}
	_, err := m.DB.Exec(ctx, `REVOKE ALL ON DATABASE `+name+` FROM PUBLIC`)
	return err
}

// DropStorage removes the database and the directory of a case. It can be
// replayed. Connections still open on the database are cut.
func (m *Manager) DropStorage(ctx context.Context, id int64, uuid string) error {
	if uuid == "" {
		return errors.New("case without uuid")
	}
	m.forget(id)
	if err := m.DropDatabase(ctx, uuid); err != nil {
		return err
	}
	return RemoveTree(m.Dir(uuid))
}

// DropDatabase removes the database of a case, not its directory.
func (m *Manager) DropDatabase(ctx context.Context, uuid string) error {
	_, err := m.DB.Exec(ctx, `DROP DATABASE IF EXISTS `+pgx.Identifier{m.DatabaseName(uuid)}.Sanitize()+` WITH (FORCE)`)
	return err
}

// forget closes the pool of a case, once its last query has ended.
func (m *Manager) forget(id int64) {
	m.mu.Lock()
	c := m.conns[id]
	delete(m.conns, id)
	m.mu.Unlock()
	m.stats.drop(id)
	if c != nil {
		go func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.pool != nil {
				c.pool.Close()
			}
		}()
	}
}

// Startup removes what a creation interrupted by a shutdown left behind. It
// must run before the server accepts requests.
func (m *Manager) Startup(ctx context.Context) error {
	if err := os.MkdirAll(m.Root, 0o750); err != nil {
		return err
	}
	rows, err := m.DB.Query(ctx, `SELECT `+infoCols+infoFrom+` WHERE c.state='creating'`)
	if err != nil {
		return err
	}
	list, err := collectInfos(rows)
	if err != nil {
		return err
	}
	for _, i := range list {
		if err := m.DropStorage(ctx, i.ID, i.UUID); err != nil {
			return err
		}
		if _, err := m.DB.Exec(ctx, `DELETE FROM cases WHERE id=$1`, i.ID); err != nil {
			return err
		}
	}
	return nil
}

func collectInfos(rows pgx.Rows) ([]Info, error) {
	defer rows.Close()
	out := []Info{}
	for rows.Next() {
		i, err := scanInfo(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

// ------------------------------------------------------------------- items

// NewItems reserves n identifiers for items of a case. It fails when the case
// is being deleted.
func (m *Manager) NewItems(ctx context.Context, kind string, caseID int64, n int) ([]int64, error) {
	seq := sequences[kind]
	if seq == "" {
		return nil, fmt.Errorf("unknown item kind %q", kind)
	}
	rows, err := m.DB.Query(ctx, `INSERT INTO case_items (kind, id, case_id) SELECT $1, nextval('`+seq+`'), $2 FROM generate_series(1, $3::int) RETURNING id`,
		kind, caseID, n)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[int64])
}

func (m *Manager) NewItem(ctx context.Context, kind string, caseID int64) (int64, error) {
	ids, err := m.NewItems(ctx, kind, caseID, 1)
	if err != nil {
		return 0, err
	}
	return ids[0], nil
}

// DropItems releases identifiers. Their numbers are not used again.
func (m *Manager) DropItems(ctx context.Context, kind string, ids ...int64) error {
	_, err := m.DB.Exec(context.WithoutCancel(ctx), `DELETE FROM case_items WHERE kind=$1 AND id=ANY($2)`, kind, ids)
	return err
}

// Deleting tells whether an item is being deleted, or is already gone.
func (m *Manager) Deleting(ctx context.Context, kind string, id int64) (bool, error) {
	var open bool
	err := m.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM case_items x JOIN cases c ON c.id=x.case_id
		WHERE x.kind=$1 AND x.id=$2 AND x.deleting_at IS NULL AND c.deleting_at IS NULL)`, kind, id).Scan(&open)
	return !open, err
}

// --------------------------------------------------------------- all cases

// List returns the registered cases, whatever their state, that the
// session user may enter with the permission of the request.
func (m *Manager) List(ctx context.Context) ([]Info, error) {
	list, err := m.ListAll(ctx)
	if err != nil {
		return nil, err
	}
	return m.visible(ctx, list)
}

// ListAll returns every registered case, for the holders of cases.admin.
// Member and Permissions say where the session user belongs.
func (m *Manager) ListAll(ctx context.Context) ([]Info, error) {
	rows, err := m.DB.Query(ctx, `SELECT `+infoCols+infoFrom+` WHERE c.deleting_at IS NULL AND c.state <> 'creating' ORDER BY c.status, c.created_at DESC`)
	if err != nil {
		return nil, err
	}
	list, err := collectInfos(rows)
	if err != nil {
		return nil, err
	}
	if u := sessionUser(ctx); u != nil {
		mine, err := m.Memberships(ctx, u.ID)
		if err != nil {
			return nil, err
		}
		for k := range list {
			list[k].Permissions, list[k].Member = mine[list[k].ID]
		}
	}
	return list, nil
}

// Each runs fn on every available case, a few at a time. A case that cannot
// be read is logged and left out: it must not hide the others.
func (m *Manager) Each(ctx context.Context, fn func(context.Context, *Case) error) error {
	list, err := m.List(ctx)
	if err != nil {
		return err
	}
	ids := []int64{}
	for _, i := range list {
		if i.State == StateReady {
			ids = append(ids, i.ID)
		}
	}
	return m.each(ctx, ids, fn)
}

func (m *Manager) each(ctx context.Context, ids []int64, fn func(context.Context, *Case) error) error {
	var wg sync.WaitGroup
	slots := make(chan struct{}, 4)
	for _, id := range ids {
		if ctx.Err() != nil {
			break
		}
		slots <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-slots; wg.Done() }()
			c, err := m.Open(ctx, id)
			if errors.Is(err, pgx.ErrNoRows) {
				return // deleted meanwhile
			}
			if err == nil {
				err = fn(ctx, c)
				// Nobody else is using this case: give its connections back now,
				// a sweep over many cases must not exhaust the server.
				if c.DB.Stat().AcquiredConns() == 0 {
					c.DB.Reset()
				}
			}
			if err != nil && ctx.Err() == nil {
				slog.Error("case skipped", "case", id, "err", err)
			}
		}()
	}
	wg.Wait()
	return ctx.Err()
}

// ------------------------------------------------------------------- files

// RemoveTree deletes dir and makes sure it is gone. Read-only directories
// extracted from an archive are made writable first when needed.
func RemoveTree(dir string) error {
	if err := os.RemoveAll(dir); err != nil {
		_ = filepath.WalkDir(dir, func(p string, e os.DirEntry, _ error) error {
			if e != nil && e.IsDir() {
				_ = os.Chmod(p, 0o700)
			}
			return nil
		})
		if err := os.RemoveAll(dir); err != nil {
			return err
		}
	}
	return Absent(dir)
}

func Absent(dir string) error {
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%s existe encore", dir)
	}
	return nil
}
