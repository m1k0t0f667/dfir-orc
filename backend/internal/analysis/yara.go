package analysis

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hbriffaux/dfir-orc/backend/internal/execx"
	"github.com/hbriffaux/dfir-orc/backend/internal/sources"
)

// Yara maintains a compiled ruleset built from every enabled YARA source plus
// the custom rules stored in the database. The ruleset is rebuilt whenever
// its inputs change (new source version, rule edited...).
type Yara struct {
	db  *pgxpool.Pool
	reg *sources.Registry
	dir string
	mu  sync.Mutex
}

func NewYara(db *pgxpool.Pool, reg *sources.Registry, dir string) *Yara {
	return &Yara{db: db, reg: reg, dir: dir}
}

type Ruleset struct {
	Version string            `json:"version"`
	Path    string            `json:"path"`
	Files   int               `json:"files"`
	Skipped map[string]string `json:"skipped"`
	Inputs  map[string]string `json:"inputs"`
}

// Variables used by common rule sets (signature-base, THOR...).
func externalDefs() []string {
	return []string{"-d", "filename=", "-d", "filepath=", "-d", "extension=", "-d", "filetype=", "-d", "owner=", "-d", "filemode=0"}
}

type ruleFile struct{ namespace, path string }

func (y *Yara) inputs(ctx context.Context, tmp string) ([]ruleFile, map[string]string, error) {
	srcs, err := y.reg.ByRole(ctx, sources.RoleYaraRules)
	if err != nil {
		return nil, nil, err
	}
	var files []ruleFile
	inputs := map[string]string{}
	for _, s := range srcs {
		inputs[s.ID] = s.Version
		_ = filepath.WalkDir(s.Dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() {
				return nil
			}
			ext := strings.ToLower(filepath.Ext(p))
			if ext == ".yar" || ext == ".yara" {
				rel, _ := filepath.Rel(s.Dir, p)
				files = append(files, ruleFile{namespace: s.ID + ":" + rel, path: p})
			}
			return nil
		})
	}
	rows, err := y.db.Query(ctx, `SELECT id, name, content, updated_at FROM yara_rules WHERE enabled ORDER BY id`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	h := sha256.New()
	nCustom := 0
	for rows.Next() {
		var (
			id      int64
			name    string
			content string
			upd     any
		)
		if err := rows.Scan(&id, &name, &content, &upd); err != nil {
			return nil, nil, err
		}
		fmt.Fprintf(h, "%d|%s|%s\n", id, name, content)
		if tmp != "" {
			p := filepath.Join(tmp, fmt.Sprintf("custom-%d.yar", id))
			if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
				return nil, nil, err
			}
			files = append(files, ruleFile{namespace: "custom:" + name, path: p})
		}
		nCustom++
	}
	if nCustom > 0 {
		inputs["custom"] = hex.EncodeToString(h.Sum(nil))[:12]
	}
	sort.Slice(files, func(i, j int) bool { return files[i].namespace < files[j].namespace })
	return files, inputs, rows.Err()
}

func fingerprint(inputs map[string]string) string {
	keys := make([]string, 0, len(inputs))
	for k := range inputs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		fmt.Fprintf(h, "%s=%s\n", k, inputs[k])
	}
	return hex.EncodeToString(h.Sum(nil))[:12]
}

// Versions returns the current input versions (for staleness checks).
func (y *Yara) Versions(ctx context.Context) (map[string]string, error) {
	_, in, err := y.inputs(ctx, "")
	return in, err
}

func (y *Yara) Current() *Ruleset {
	b, err := os.ReadFile(filepath.Join(y.dir, "ruleset.json"))
	if err != nil {
		return nil
	}
	var rs Ruleset
	if json.Unmarshal(b, &rs) != nil {
		return nil
	}
	return &rs
}

// Ensure returns an up-to-date compiled ruleset, compiling it if needed.
func (y *Yara) Ensure(ctx context.Context) (*Ruleset, error) {
	y.mu.Lock()
	defer y.mu.Unlock()
	_, inputs, err := y.inputs(ctx, "")
	if err != nil {
		return nil, err
	}
	want := fingerprint(inputs)
	if cur := y.Current(); cur != nil && cur.Version == want && fileExists(cur.Path) {
		return cur, nil
	}
	return y.compile(ctx)
}

func (y *Yara) compile(ctx context.Context) (*Ruleset, error) {
	yarac, err := exec.LookPath("yarac")
	if err != nil {
		return nil, fmt.Errorf("yarac introuvable")
	}
	if err := os.MkdirAll(y.dir, 0o755); err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp(y.dir, "compile-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	files, inputs, err := y.inputs(ctx, tmp)
	if err != nil {
		return nil, err
	}
	version := fingerprint(inputs)
	if len(files) == 0 {
		return nil, fmt.Errorf("aucune règle YARA active")
	}
	// Validate each file on its own: one broken or incompatible rule file
	// (unsupported module, syntax error) must not disable the whole set.
	skipped := map[string]string{}
	var valid []ruleFile
	sem := make(chan struct{}, 8)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, f := range files {
		wg.Add(1)
		sem <- struct{}{}
		go func(f ruleFile) {
			defer wg.Done()
			defer func() { <-sem }()
			args := append(externalDefs(), "-w", f.path, filepath.Join(tmp, "check-"+hex.EncodeToString([]byte(f.namespace))[:16]+".yarc"))
			_, err := execx.Run(ctx, execx.Opts{}, yarac, args...)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				skipped[f.namespace] = firstLine(err.Error())
			} else {
				valid = append(valid, f)
			}
		}(f)
	}
	wg.Wait()
	if len(valid) == 0 {
		return nil, fmt.Errorf("aucun fichier YARA valide (%d rejetés)", len(skipped))
	}
	sort.Slice(valid, func(i, j int) bool { return valid[i].namespace < valid[j].namespace })
	out := filepath.Join(y.dir, "ruleset-"+version+".yarc")
	args := append(externalDefs(), "-w")
	for _, f := range valid {
		// One namespace per file avoids clashes between rule names.
		args = append(args, nsName(f.namespace)+":"+f.path)
	}
	args = append(args, out)
	if _, err := execx.Run(ctx, execx.Opts{}, yarac, args...); err != nil {
		return nil, err
	}
	rs := &Ruleset{Version: version, Path: out, Files: len(valid), Skipped: skipped, Inputs: inputs}
	b, _ := json.Marshal(rs)
	if err := os.WriteFile(filepath.Join(y.dir, "ruleset.json"), b, 0o644); err != nil {
		return nil, err
	}
	// Remove previous compiled sets.
	if old, _ := filepath.Glob(filepath.Join(y.dir, "ruleset-*.yarc")); len(old) > 0 {
		for _, o := range old {
			if o != out {
				_ = os.Remove(o)
			}
		}
	}
	slog.Info("yara ruleset compiled", "version", version, "files", len(valid), "skipped", len(skipped))
	return rs, nil
}

func nsName(s string) string {
	b := []byte(s)
	for i, c := range b {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
			b[i] = '_'
		}
	}
	return string(b)
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		rest := strings.TrimSpace(s[i+1:])
		if rest != "" {
			return strings.SplitN(rest, "\n", 2)[0]
		}
		return s[:i]
	}
	return s
}

// Validate compiles a single rule text and returns the compiler error.
func (y *Yara) Validate(ctx context.Context, content string) error {
	yarac, err := exec.LookPath("yarac")
	if err != nil {
		return fmt.Errorf("yarac introuvable")
	}
	tmp, err := os.MkdirTemp("", "yara-validate-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	in := filepath.Join(tmp, "rule.yar")
	if err := os.WriteFile(in, []byte(content), 0o644); err != nil {
		return err
	}
	args := append(externalDefs(), "-w", in, filepath.Join(tmp, "out.yarc"))
	if out, err := execx.Run(ctx, execx.Opts{}, yarac, args...); err != nil {
		msg := strings.TrimSpace(out)
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("%s", strings.ReplaceAll(msg, in, "règle"))
	}
	return nil
}
