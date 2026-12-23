package analysis

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/hbriffaux/dfir-orc/backend/internal/casestest"
)

// TestIntegrationWALBench measures what the WAL settings of the platform
// (ADR 0021: wal_recycle=off, min_wal_size=32MB) cost when a large
// timeline is imported, against PostgreSQL's defaults. It is a measure, not
// a check: it runs on demand only, on a server of its own since it changes
// server settings.
//
//	DFIRLAB_WAL_BENCH=3000000 DFIRLAB_TEST_DB=postgres://… go test ./internal/analysis -run WALBench -v -timeout 2h
//
// Each round writes that many events through the timeline's writer into a
// new case, once per configuration, in alternation.
func TestIntegrationWALBench(t *testing.T) {
	rows, _ := strconv.Atoi(os.Getenv("DFIRLAB_WAL_BENCH"))
	if rows <= 0 {
		t.Skip("mesure à la demande : DFIRLAB_WAL_BENCH=<nombre d'événements>")
	}
	rounds := 3
	if n, _ := strconv.Atoi(os.Getenv("DFIRLAB_WAL_BENCH_ROUNDS")); n > 0 {
		rounds = n
	}
	ctx := context.Background()
	m := casestest.New(t)
	configs := []struct {
		name string
		set  []string
	}{
		{"défauts PostgreSQL (wal_recycle=on, min_wal_size=80MB)", []string{"wal_recycle=on", "min_wal_size='80MB'"}},
		{"plateforme (wal_recycle=off, min_wal_size=32MB)", []string{"wal_recycle=off", "min_wal_size='32MB'"}},
	}
	t.Cleanup(func() { // leave the server as the other tests expect it
		for _, q := range []string{`ALTER SYSTEM RESET wal_recycle`, `ALTER SYSTEM RESET min_wal_size`, `SELECT pg_reload_conf()`} {
			_, _ = m.DB.Exec(ctx, q)
		}
	})

	// One event of a Windows timeline: about 700 bytes with its data.
	artifacts := []string{"Windows.EventLogs.Evtx/Security", "Windows.EventLogs.Evtx/System", "Windows.NTFS.MFT", "Windows.Registry.UserAssist", "Windows.System.Pslist"}
	event := func(i int) (*time.Time, string, string, []byte) {
		ts := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(i) * 137 * time.Millisecond)
		h := uint64(i)*0x9E3779B97F4A7C15 + 0x1234567
		msg := fmt.Sprintf("EventID %d : ouverture de session du compte svc-%04d depuis 192.0.2.%d, processus C:\\Windows\\System32\\prog%05d.exe (%016x)",
			4624+i%40, h%5000, h%250, h%90000, h)
		data, _ := json.Marshal(map[string]any{
			"EventID": 4624 + i%40, "Computer": fmt.Sprintf("poste-%03d.corp.example", h%400), "Channel": "Security",
			"TargetUserName": fmt.Sprintf("svc-%04d", h%5000), "IpAddress": fmt.Sprintf("192.0.2.%d", h%250),
			"LogonType": 3 + i%8, "ProcessName": fmt.Sprintf(`C:\Windows\System32\prog%05d.exe`, h%90000),
			"SubjectLogonId": fmt.Sprintf("0x%x", h), "TargetLogonId": fmt.Sprintf("0x%x", h>>7), "RecordNumber": i,
			"KeyLength": 128, "LmPackageName": "NTLM V2", "WorkstationName": fmt.Sprintf("POSTE-%03d", h%400),
			"TransmittedServices": "-", "AuthenticationPackageName": "Negotiate", "Hash": fmt.Sprintf("%064x", h*31),
		})
		return &ts, artifacts[i%len(artifacts)], msg, data
	}

	type result struct {
		elapsed     time.Duration
		wal         int64
		checkpoints int64
	}
	results := make([][]result, len(configs))
	for round := 0; round < rounds; round++ {
		for ci, cfg := range configs {
			for _, s := range cfg.set {
				casestest.Exec(t, m.DB, `ALTER SYSTEM SET `+s)
			}
			casestest.Exec(t, m.DB, `SELECT pg_reload_conf()`)
			time.Sleep(500 * time.Millisecond)
			c := casestest.Case(t, m, fmt.Sprintf("wal-%d-%d", round, ci))
			coll := casestest.Collection(t, m, c, "poste")
			var run int64
			if err := c.DB.QueryRow(ctx, `INSERT INTO analysis_runs (collection_id, engine, status) VALUES ($1,'timeline','running') RETURNING id`, coll).Scan(&run); err != nil {
				t.Fatal(err)
			}
			casestest.Exec(t, m.DB, `CHECKPOINT`)
			var lsn0 string
			if err := m.DB.QueryRow(ctx, `SELECT pg_current_wal_insert_lsn()::text`).Scan(&lsn0); err != nil {
				t.Fatal(err)
			}
			cp0 := casestest.Int(t, m.DB, `SELECT num_timed + num_requested FROM pg_stat_checkpointer`)

			w := &eventWriter{ctx: ctx, db: c.DB, coll: coll, run: run}
			start := time.Now()
			for i := 0; i < rows; i++ {
				if err := w.add(event(i)); err != nil {
					t.Fatal(err)
				}
			}
			if err := w.flush(); err != nil {
				t.Fatal(err)
			}
			r := result{elapsed: time.Since(start)}
			r.wal = casestest.Int(t, m.DB, `SELECT pg_wal_lsn_diff(pg_current_wal_insert_lsn(), $1::pg_lsn)::bigint`, lsn0)
			r.checkpoints = casestest.Int(t, m.DB, `SELECT num_timed + num_requested FROM pg_stat_checkpointer`) - cp0
			results[ci] = append(results[ci], r)
			t.Logf("tour %d, %s : %s, %d Mio de WAL, %d points de contrôle", round+1, cfg.name, r.elapsed.Round(100*time.Millisecond), r.wal>>20, r.checkpoints)
			// Free the disk for the next round.
			casestest.Exec(t, c.DB, `TRUNCATE events`)
		}
	}
	means := make([]float64, len(configs))
	for ci, cfg := range configs {
		var sum time.Duration
		best, worst := results[ci][0].elapsed, results[ci][0].elapsed
		for _, r := range results[ci] {
			sum += r.elapsed
			best, worst = min(best, r.elapsed), max(worst, r.elapsed)
		}
		means[ci] = sum.Seconds() / float64(len(results[ci]))
		t.Logf("%s : %d événements en %.1f s en moyenne (de %.1f à %.1f), soit %.0f événements/s", cfg.name, rows, means[ci],
			best.Seconds(), worst.Seconds(), float64(rows)/means[ci])
	}
	t.Logf("écart : %+.1f %%", (means[1]/means[0]-1)*100)
}
