package journald

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fixture unpacks testdata/<name>.journal.gz (see testdata/README.md).
func fixture(t *testing.T, name string) string {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", name+".journal.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), name+".journal")
	w, err := os.Create(out)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(w, gz); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out
}

func readAll(t *testing.T, path string) ([]*Entry, Stats) {
	t.Helper()
	var out []*Entry
	st, err := Read(context.Background(), path, func(e *Entry) error { out = append(out, e); return nil })
	if err != nil {
		t.Fatal(err)
	}
	return out, st
}

// Every variant journald writes holds the same twenty-two entries: with and
// without the compact layout, with each compression.
func TestRead(t *testing.T) {
	for _, name := range []string{"zstd-compact", "zstd-regular", "lz4-compact", "lz4-regular", "plain-compact", "xz-compact"} {
		t.Run(name, func(t *testing.T) {
			es, st := readAll(t, fixture(t, name))
			if len(es) != 22 || st.Entries != 22 || st.Declared != 22 || st.BadEntries != 0 || st.Stopped != "" {
				t.Fatalf("%d entrées, stats %+v", len(es), st)
			}
			if st.State != "hors ligne" {
				t.Errorf("état %q", st.State)
			}
			first := es[0]
			if first.Seqnum != 1 || !first.Realtime.Equal(time.Date(2026, 11, 30, 8, 15, 0, 0, time.UTC)) ||
				first.Monotonic != 120*time.Second || first.BootID != "5f1c2a9be4d04c1f9a6b7c8d9e0f1a2b" {
				t.Errorf("première entrée : %+v", first)
			}
			if f := first.Fields; f["_TRANSPORT"] != "kernel" || f["SYSLOG_IDENTIFIER"] != "kernel" ||
				!strings.HasPrefix(f["MESSAGE"], "Linux version 6.1.0-28-amd64") || f["_PID"] != "" {
				t.Errorf("champs de la première entrée : %v", f)
			}
			sshd := es[2]
			if !sshd.Realtime.Equal(time.Date(2026, 11, 30, 8, 15, 10, 0, time.UTC)) {
				t.Errorf("heure sshd : %s", sshd.Realtime)
			}
			want := map[string]string{
				"MESSAGE": "Failed password for root from 203.0.113.45 port 50122 ssh2", "SYSLOG_IDENTIFIER": "sshd",
				"_PID": "2301", "_HOSTNAME": "srv-web01", "_SYSTEMD_UNIT": "ssh.service", "SYSLOG_FACILITY": "10",
				"_EXE": "/usr/sbin/sshd", "_UID": "0", "_SOURCE_REALTIME_TIMESTAMP": "1796026509999850",
				"_MACHINE_ID": "0a1b2c3d4e5f60718293a4b5c6d7e8f9",
			}
			for k, v := range want {
				if sshd.Fields[k] != v {
					t.Errorf("sshd %s = %q, attendu %q", k, sshd.Fields[k], v)
				}
			}
			if len(sshd.Fields) != 16 {
				t.Errorf("%d champs : %v", len(sshd.Fields), sshd.Fields)
			}
			if m := es[16].Fields["MESSAGE"]; m != "  deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/bash" {
				t.Errorf("sudo : %q", m)
			}
			if m := es[19].Fields["MESSAGE"]; m != "premiere ligne\nseconde ligne ? fin" {
				t.Errorf("champ binaire : %q", m)
			}
			if es[21].Seqnum != 22 || es[21].Realtime.Sub(first.Realtime) != 100*time.Second {
				t.Errorf("dernière entrée : %+v", es[21])
			}

			trace, long := es[18].Fields["MESSAGE"], es[20].Fields["MESSAGE"]
			if name == "xz-compact" {
				// XZ is not decoded: both long messages are left out, and said so.
				if trace != "" || long != "" || st.Undecoded["xz"] != 2 || len(st.Undecoded) != 1 {
					t.Errorf("xz : %d et %d caractères, %v", len(trace), len(long), st.Undecoded)
				}
				if es[18].Fields["_PID"] != "2500" {
					t.Errorf("les autres champs de l'entrée doivent rester : %v", es[18].Fields)
				}
				return
			}
			if len(st.Undecoded) != 0 {
				t.Errorf("champs non lus : %v", st.Undecoded)
			}
			if len(trace) != 1719 || !strings.HasPrefix(trace, "Traceback (most recent call last): File") ||
				!strings.HasSuffix(trace, "ValueError: fin de trace") {
				t.Errorf("trace : %d caractères, %q…", len(trace), trace[:min(len(trace), 60)])
			}
			if len(long) != MaxValue || !strings.HasPrefix(long, "DEBUT 0123456789abcdef") || st.Truncated != 1 {
				t.Errorf("long message : %d caractères, %d tronqués", len(long), st.Truncated)
			}
		})
	}
}

func TestReadRejectsOtherFiles(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string][]byte{
		"vide.journal":  nil,
		"texte.journal": bytes.Repeat([]byte("Nov 30 08:15:00 srv-web01 sshd[1]: test\n"), 20),
	} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, content, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Read(context.Background(), p, func(*Entry) error { return nil }); !errors.Is(err, ErrNotJournal) {
			t.Errorf("%s : %v", name, err)
		}
	}
}

// A journal cut short, or damaged in the middle, gives what precedes the
// damage and says where it stopped; nothing panics on arbitrary bytes.
func TestReadDamaged(t *testing.T) {
	raw, err := os.ReadFile(fixture(t, "zstd-compact"))
	if err != nil {
		t.Fatal(err)
	}
	count := func(b []byte) (int, Stats, error) {
		n := 0
		st, err := read(context.Background(), bytes.NewReader(b), int64(len(b)), func(*Entry) error { n++; return nil })
		return n, st, err
	}
	full, st, err := count(raw)
	if err != nil || full != 22 {
		t.Fatalf("%d entrées, %v", full, err)
	}
	end := bytes.LastIndex(raw, []byte("Disconnected from user deploy"))
	if end < 0 {
		t.Fatal("dernier message introuvable")
	}

	// Cut inside the last message: the entries before it are read.
	n, st, err := count(raw[:end])
	if err != nil || n != 21 || !strings.HasPrefix(st.Stopped, "objet invalide à l'offset") {
		t.Errorf("fichier coupé : %d entrées, %v, %+v", n, err, st)
	}

	// An object header overwritten: reading stops there and says so.
	damaged := bytes.Clone(raw)
	off := int(leU64(raw[88:])) // first object, the field hash table
	for i := 0; i < 5; i++ {
		off += int((leU64(damaged[off+8:]) + 7) &^ 7)
	}
	for i := 0; i < 16; i++ {
		damaged[off+i] = 0xEE
	}
	n, st, err = count(damaged)
	if err != nil || n >= 22 || !strings.HasPrefix(st.Stopped, "objet invalide à l'offset") {
		t.Errorf("objet abîmé : %d entrées, %v, %+v", n, err, st)
	}

	// The same object wiped: a hole before the last object is not the end
	// of the journal, and is reported as such.
	wiped := bytes.Clone(raw)
	for i := 0; i < int((leU64(raw[off+8:])+7)&^7); i++ {
		wiped[off+i] = 0
	}
	n, st, err = count(wiped)
	if err != nil || n >= 22 || !strings.HasPrefix(st.Stopped, "zone vide à l'offset") {
		t.Errorf("objet effacé : %d entrées, %v, %+v", n, err, st)
	}

	// Noise after a valid header must not panic nor loop.
	noise := bytes.Clone(raw[:end])
	for i := int(leU64(raw[88:])); i < len(noise); i += 7 {
		noise[i] ^= 0x5A
	}
	if _, _, err := count(noise); err != nil {
		t.Errorf("bruit : %v", err)
	}
}

// A journal built to make its reader decompress large fields over and over
// loses those fields, and says so; its entries are all still read.
func TestReadWorkBudget(t *testing.T) {
	path := fixture(t, "zstd-compact")
	factor, floor := workBudgetFactor, workBudgetFloor
	defer func() { workBudgetFactor, workBudgetFloor = factor, floor }()

	// The fixture needs well under a mebibyte.
	workBudgetFactor, workBudgetFloor = 0, 1<<20
	if es, st := readAll(t, path); len(es) != 22 || st.Stopped != "" {
		t.Fatalf("%d entrées, %+v", len(es), st)
	}
	// Without room for the two compressed messages, they are left out;
	// the entries that carry them keep their other fields, and the entry
	// that follows is whole.
	workBudgetFloor = 1 << 10
	es, st := readAll(t, path)
	if len(es) != 22 || st.Stopped != "" || st.Undecoded[OverBudget] != 2 {
		t.Fatalf("%d entrées, %+v", len(es), st)
	}
	if _, has := es[20].Fields["MESSAGE"]; has || es[20].Fields["_PID"] != "2500" || es[21].Fields["MESSAGE"] != "Disconnected from user deploy 203.0.113.45 port 50150" {
		t.Errorf("entrées 21 et 22 : %v, %v", es[20].Fields, es[21].Fields["MESSAGE"])
	}
}

func leU64(b []byte) uint64 {
	var v uint64
	for i := 7; i >= 0; i-- {
		v = v<<8 | uint64(b[i])
	}
	return v
}

func TestUnlz4(t *testing.T) {
	// "abcabcabcabc" : 3 literals, then a match of 9 at distance 3 (overlapping).
	src := append([]byte{12, 0, 0, 0, 0, 0, 0, 0}, 0x35, 'a', 'b', 'c', 3, 0)
	out, more, err := unlz4(src)
	if err != nil || more || string(out) != "abcabcabcabc" {
		t.Errorf("%q %v %v", out, more, err)
	}
	for _, bad := range [][]byte{
		{12, 0, 0, 0, 0, 0, 0, 0},                            // no block
		{12, 0, 0, 0, 0, 0, 0, 0, 0x35, 'a', 'b', 'c', 9, 0}, // distance beyond the output
		{12, 0, 0, 0, 0, 0, 0, 0, 0x35, 'a', 'b', 'c', 0, 0}, // distance zero
		{12, 0, 0, 0, 0, 0, 0, 0, 0xF0, 255},                 // literal length runs past the end
		{99, 0, 0, 0, 0, 0, 0, 0, 0x30, 'a', 'b', 'c'},       // size does not match
	} {
		if _, _, err := unlz4(bad); err == nil {
			t.Errorf("accepté : %v", bad)
		}
	}
}
