package cases

import (
	"context"
	"strconv"
	"strings"

	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
)

// auditKept are the details the control database may keep: nothing that names
// a machine, a file or an indicator.
var auditKept = []string{"id", "case_id", "collection_id", "size", "sha256", "engines", "format", "tool", "os", "arch", "count", "status",
	"added", "existing", "errors", "collections", "indicators", "skipped", "enabled", "severity", "engine", "tlp", "scope", "from_case_id", "deletion", "user_id", "role"}

// AuditKept returns the details allowed outside the case.
func AuditKept() []string { return append([]string{}, auditKept...) }

// IDList writes identifiers as an SQL array, for COPY which takes no parameter.
func IDList(ids []int64) string {
	s := make([]string, len(ids))
	for i, id := range ids {
		s[i] = strconv.FormatInt(id, 10)
	}
	return `'{` + strings.Join(s, ",") + `}'::bigint[]`
}

// AuditOf is the condition selecting the audit entries about these
// collections and collectors. They are matched by id, never by name: names
// are not unique.
func AuditOf(collections, collectors []int64) string {
	in := func(key string, ids []int64) string {
		return `details->>'` + key + `' IN (SELECT unnest(` + IDList(ids) + `)::text)`
	}
	return `((action LIKE 'collection.%' AND ` + in("id", collections) + `)
		OR (action LIKE 'collector.%' AND ` + in("id", collectors) + `)
		OR (action LIKE 'finding.%' AND ` + in("collection_id", collections) + `))`
}

// Redact is the assignment that leaves who, what and when in audit entries.
// $1 is AuditKept().
const Redact = `target='', details=(SELECT COALESCE(jsonb_object_agg(k, v), '{}') FROM jsonb_each(details) e(k, v) WHERE k = ANY($1))`

// Audit records an action on a case: in full in the case, where it disappears
// with it, and with identifiers only in the control database.
func (m *Manager) Audit(ctx context.Context, c *Case, action, target string, details map[string]any) {
	full := map[string]any{}
	short := map[string]any{"case_id": c.ID}
	for k, v := range details {
		full[k] = v
	}
	for _, k := range auditKept {
		if v, ok := details[k]; ok && k != "case_id" {
			short[k] = v
		}
	}
	var uid *int64
	if u := auth.FromContext(ctx); u != nil {
		uid = &u.ID
		if t := u.TokenID(); t != 0 {
			full["api_token"] = t
		}
	}
	_, _ = c.DB.Exec(context.WithoutCancel(ctx), `INSERT INTO audit_log (user_id, action, target, details) VALUES ($1,$2,$3,$4)`, uid, action, target, full)
	// The last activity of the case is one of its counters.
	m.Touch(c.ID)
	auth.Audit(ctx, m.DB, action, "", short)
}
