package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/cases"
	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
)

type caseRow struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Status      string `json:"status"`
	// State: ready, or legacy while the case has no database of its own yet.
	State       string    `json:"state"`
	StateError  string    `json:"state_error"`
	CreatedBy   string    `json:"created_by"`
	CreatedAt   time.Time `json:"created_at"`
	Collections int       `json:"collections"`
	Collectors  int       `json:"collectors"`
	Critical    int       `json:"critical"`
	High        int       `json:"high"`
	// Rules, as the list of findings shows them: with an open finding of that
	// severity, and with a finding nobody has looked at.
	CriticalRules int `json:"critical_rules"`
	HighRules     int `json:"high_rules"`
	ToTriage      int `json:"to_triage"`
	Machines      int `json:"machines"`
	// The last thing anybody, or an engine, did in the case.
	LastActivity *time.Time `json:"last_activity"`
	// User names of the members.
	Members []string `json:"members"`
	// The session user in this case: a holder of cases.admin also sees the
	// cases they do not belong to, and can join them.
	Member      bool     `json:"member"`
	Permissions []string `json:"permissions"`
}

func (s *Server) caseRows(ctx context.Context, list []cases.Info) ([]caseRow, error) {
	stats, err := s.Cases.Stats(ctx, list)
	if err != nil {
		return nil, err
	}
	var ids []int64
	for _, i := range list {
		if i.Member {
			ids = append(ids, i.ID)
		}
	}
	members := map[int64][]string{}
	rows, err := s.DB.Query(ctx, `SELECT cm.case_id, u.username FROM case_members cm JOIN users u ON u.id = cm.user_id
		WHERE cm.case_id = ANY($1) ORDER BY cm.case_id, u.username`, ids)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id int64
		var name string
		if err := rows.Scan(&id, &name); err != nil {
			rows.Close()
			return nil, err
		}
		members[id] = append(members[id], name)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]caseRow, 0, len(list))
	for _, i := range list {
		v := stats[i.ID]
		if !i.Member {
			v = cases.Stats{} // the name only
		}
		who := members[i.ID]
		if who == nil {
			who = []string{}
		}
		perms := i.Permissions
		if perms == nil {
			perms = []string{}
		}
		out = append(out, caseRow{ID: i.ID, Name: i.Name, Description: i.Description, Status: i.Status, State: i.State, StateError: i.StateError,
			CreatedBy: i.CreatedBy, CreatedAt: i.CreatedAt, Collections: v.Collections, Collectors: v.Collectors,
			Critical: v.Severities["critical"], High: v.Severities["high"], CriticalRules: v.Rules["critical"], HighRules: v.Rules["high"],
			ToTriage: v.ToTriage, Machines: v.Machines, LastActivity: v.LastActivity, Members: who, Member: i.Member, Permissions: perms})
	}
	return out, nil
}

func (s *Server) listCases(w http.ResponseWriter, r *http.Request) error {
	list, err := s.Cases.List(r.Context())
	if auth.FromContext(r.Context()).Can(auth.PermCasesAdmin) {
		list, err = s.Cases.ListAll(r.Context())
	}
	if err != nil {
		return err
	}
	out, err := s.caseRows(r.Context(), list)
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusOK, out)
	return nil
}

func (s *Server) getCase(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	return s.writeCase(w, r, http.StatusOK, id)
}

func (s *Server) writeCase(w http.ResponseWriter, r *http.Request, status int, id int64) error {
	i, err := s.Cases.Info(r.Context(), id)
	if err != nil {
		return err
	}
	out, err := s.caseRows(r.Context(), []cases.Info{i})
	if err != nil {
		return err
	}
	httpx.JSON(w, status, out[0])
	return nil
}

func (s *Server) createCase(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		return httpx.Errorf(http.StatusBadRequest, "nom requis")
	}
	c, err := s.Cases.Create(r.Context(), in.Name, strings.TrimSpace(in.Description), auth.FromContext(r.Context()).ID)
	if err != nil {
		return err
	}
	s.Cases.Audit(r.Context(), c, "case.create", in.Name, map[string]any{"id": c.ID})
	return s.writeCase(w, r, http.StatusCreated, c.ID)
}

func (s *Server) updateCase(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		Name        *string `json:"name"`
		Description *string `json:"description"`
		Status      *string `json:"status"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.Name != nil {
		if *in.Name = strings.TrimSpace(*in.Name); *in.Name == "" {
			return httpx.Errorf(http.StatusBadRequest, "nom requis")
		}
	}
	if in.Status != nil && *in.Status != "open" && *in.Status != "closed" {
		return httpx.Errorf(http.StatusBadRequest, "statut invalide")
	}
	if _, err := s.Cases.Info(r.Context(), id); err != nil {
		return err
	}
	if _, err := s.DB.Exec(r.Context(), `UPDATE cases SET name=COALESCE($2,name), description=COALESCE($3,description),
		status=COALESCE($4,status) WHERE id=$1 AND deleting_at IS NULL`, id, in.Name, in.Description, in.Status); err != nil {
		return err
	}
	return s.getCase(w, r)
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	out := map[string]any{}
	// Only the cases of the user count.
	var open, collections, collectors, runningJobs int
	_ = s.DB.QueryRow(ctx, `SELECT count(*) FROM jobs WHERE status IN ('queued','running')`).Scan(&runningJobs)
	list, err := s.Cases.List(ctx)
	if err != nil {
		return err
	}
	stats, err := s.Cases.Stats(ctx, list)
	if err != nil {
		return err
	}
	for _, i := range list {
		if i.Status == "open" {
			open++
		}
	}
	sev := map[string]int{}
	for _, v := range stats {
		collections += v.Collections
		collectors += v.Collectors
		for k, n := range v.Severities {
			sev[k] += n
		}
	}
	out["open_cases"], out["collections"], out["collectors"], out["active_jobs"] = open, collections, collectors, runningJobs
	out["severities"] = sev
	out["top_findings"] = cases.Top(stats)

	srcs, err := s.Reg.List(ctx)
	if err != nil {
		return err
	}
	updates, errs, missing := 0, 0, 0
	for _, src := range srcs {
		if !src.Enabled {
			continue
		}
		if src.UpdateAvailable() {
			updates++
		}
		if src.LastError != "" {
			errs++
		}
		if src.CurrentVersion == "" {
			missing++
		}
	}
	out["sources"] = map[string]int{"total": len(srcs), "updates_available": updates, "errors": errs, "not_installed": missing}
	st, _ := s.Settings.Get(ctx)
	out["last_auto_update"] = st.LastAutoUpdate
	httpx.JSON(w, http.StatusOK, out)
	return nil
}
