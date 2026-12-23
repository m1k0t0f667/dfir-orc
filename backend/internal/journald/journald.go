// Package journald reads systemd journal files (*.journal) without systemd:
// the header, then the objects in file order, keeping the entries and
// resolving the fields they point to. Reading in file order rather than
// through the entry arrays keeps working on a journal copied while it was
// being written, whose indexes may be behind.
//
// Format: https://systemd.io/JOURNAL_FILE_FORMAT/
package journald

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
)

const (
	signature = "LPKSHHRH"

	// The header grew over time; these fields exist since the first format.
	headerMinSize = 208

	objectHeaderSize = 16
	objectData       = 1
	objectEntry      = 3
	objectTypeMax    = 7

	flagXZ   = 1 << 0
	flagLZ4  = 1 << 1
	flagZSTD = 1 << 2

	incompatCompact = 1 << 4
	incompatKnown   = 1<<5 - 1

	entryItemsOffset = 64
	// systemd refuses more than 1024 fields per entry.
	maxEntryItems = 1024

	// MaxValue is the longest field kept; longer ones (core dumps stored in
	// the journal reach megabytes) are cut there.
	MaxValue = 64 << 10
	// A compressed field larger than this is not read at all.
	maxCompressed = 4 << 20

	cacheBudget    = 64 << 20
	cacheMaxPerKey = 4 << 10
)

// A journal is evidence taken from a machine an attacker controlled: it may
// be built to exhaust whoever reads it, with entries that all point to large
// compressed fields. Small fields are read once and remembered, as are the
// last few large ones; the other large ones are read again each time,
// within a budget for the whole file. Over budget, large fields are left
// out and counted, and every entry is still delivered with its other
// fields: giving up on the file would let its author hide what follows. A
// journal written by journald stays far below the budget: a large field
// belongs to one entry.
var (
	workBudgetFactor int64 = 8 // times the size of the file
	workBudgetFloor  int64 = 64 << 20
)

// OverBudget is the reason, in Stats.Undecoded, of large fields left out
// because the file asked for more work than a journal should.
const OverBudget = "budget de lecture dépassé : journal anormal"

// ErrNotJournal is returned for a file that does not start with the
// journal signature.
var ErrNotJournal = errors.New("pas un fichier journal systemd")

// ErrUnsupported is returned for a journal whose header announces a format
// this reader does not know, or does not hold together.
var ErrUnsupported = errors.New("format de journal non pris en charge")

// Entry is one journal entry.
type Entry struct {
	Seqnum uint64
	// Realtime is when journald received the entry (UTC, microseconds).
	Realtime  time.Time
	Monotonic time.Duration
	BootID    string
	// Fields holds the first value of each field. Values are valid UTF-8
	// without NUL bytes, cut at MaxValue.
	Fields map[string]string
}

// Stats describes what was read from a file.
type Stats struct {
	// State is "hors ligne", "en ligne" (copied while written, or not
	// closed properly) or "archivé".
	State string
	// Declared is the entry count of the header.
	Declared uint64
	Entries  int
	// BadEntries counts entries dropped because they did not hold together.
	BadEntries int
	// Undecoded counts fields left out, by reason ("xz", "lz4", "zstd",
	// "trop volumineux", "illisible", OverBudget).
	Undecoded map[string]int
	// Truncated counts fields cut at MaxValue.
	Truncated int
	// Stopped tells why reading ended before the last object, if so:
	// entries may be missing.
	Stopped string
}

type field struct {
	name, value string
	truncated   bool
}

type largeField struct {
	off uint64
	fl  field
}

const maxLargeFields = 16

type reader struct {
	f       io.ReaderAt
	size    int64
	compact bool
	win     window
	cache   map[uint64]field
	cached  int
	// large remembers the last large fields, which the cache leaves out.
	large []largeField
	// work counts the bytes read and decompressed for fields; over budget
	// large fields are no longer read.
	work, budget int64
	zr           *zstd.Decoder
	st           *Stats
}

// Read streams the entries of a journal file in the order they were
// written. An error is returned when the file is not a readable journal;
// damage further in the file ends the reading and is reported in
// Stats.Stopped.
func Read(ctx context.Context, path string, fn func(*Entry) error) (Stats, error) {
	f, err := os.Open(path)
	if err != nil {
		return Stats{}, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return Stats{}, err
	}
	return read(ctx, f, fi.Size(), fn)
}

func read(ctx context.Context, f io.ReaderAt, size int64, fn func(*Entry) error) (Stats, error) {
	st := Stats{Undecoded: map[string]int{}}
	head := make([]byte, headerMinSize)
	if size < headerMinSize {
		return st, ErrNotJournal
	}
	if _, err := f.ReadAt(head, 0); err != nil {
		return st, err
	}
	if string(head[:8]) != signature {
		return st, ErrNotJournal
	}
	incompat := binary.LittleEndian.Uint32(head[12:])
	if incompat&^incompatKnown != 0 {
		return st, fmt.Errorf("%w (drapeaux 0x%x)", ErrUnsupported, incompat)
	}
	switch head[16] {
	case 0:
		st.State = "hors ligne"
	case 1:
		st.State = "en ligne"
	case 2:
		st.State = "archivé"
	default:
		st.State = fmt.Sprintf("état %d", head[16])
	}
	headerSize := binary.LittleEndian.Uint64(head[88:])
	tailObject := binary.LittleEndian.Uint64(head[136:])
	st.Declared = binary.LittleEndian.Uint64(head[152:])
	if headerSize < headerMinSize || headerSize > uint64(size) || headerSize%8 != 0 {
		return st, fmt.Errorf("%w (en-tête de %d octets)", ErrUnsupported, headerSize)
	}

	r := &reader{f: f, size: size, compact: incompat&incompatCompact != 0, cache: map[uint64]field{}, st: &st,
		budget: workBudgetFactor*size + workBudgetFloor}
	r.win.r, r.win.size = f, size
	defer func() {
		if r.zr != nil {
			r.zr.Close()
		}
	}()

	off := int64(headerSize)
	for n := 0; off+objectHeaderSize <= size; n++ {
		if n%256 == 0 && ctx.Err() != nil {
			return st, ctx.Err()
		}
		h, err := r.win.bytes(off, objectHeaderSize)
		if err != nil {
			return st, err
		}
		typ, osize := h[0], binary.LittleEndian.Uint64(h[8:])
		if typ == 0 && osize == 0 {
			// Space allocated ahead of the last object, normally. Before
			// the last object the header knows of, it is a hole: a block
			// lost in the copy, or wiped.
			if uint64(off) <= tailObject {
				st.Stopped = fmt.Sprintf("zone vide à l'offset %d, avant le dernier objet (offset %d)", off, tailObject)
			}
			break
		}
		if typ == 0 || typ > objectTypeMax || osize < objectHeaderSize || osize > uint64(size-off) {
			st.Stopped = fmt.Sprintf("objet invalide à l'offset %d", off)
			break
		}
		if typ == objectEntry {
			e, err := r.entry(off, osize)
			if err != nil {
				return st, err
			}
			if e == nil {
				st.BadEntries++
			} else {
				st.Entries++
				if err := fn(e); err != nil {
					return st, err
				}
			}
		}
		off += int64((osize + 7) &^ 7)
	}
	return st, nil
}

// entry decodes the entry object at off; nil when it does not hold together.
func (r *reader) entry(off int64, size uint64) (*Entry, error) {
	itemSize := uint64(16)
	if r.compact {
		itemSize = 4
	}
	if size < entryItemsOffset {
		return nil, nil
	}
	n := (size - entryItemsOffset) / itemSize
	if n == 0 || n > maxEntryItems {
		return nil, nil
	}
	// The window may move while fields are resolved: copy the entry.
	b, err := r.win.bytes(off, int(entryItemsOffset+n*itemSize))
	if err != nil {
		return nil, err
	}
	b = bytes.Clone(b)
	usec := binary.LittleEndian.Uint64(b[24:])
	if usec == 0 || usec > 1<<55 {
		return nil, nil
	}
	e := &Entry{
		Seqnum:    binary.LittleEndian.Uint64(b[16:]),
		Realtime:  time.UnixMicro(int64(usec)).UTC(),
		Monotonic: time.Duration(binary.LittleEndian.Uint64(b[32:])) * time.Microsecond,
		BootID:    hex.EncodeToString(b[40:56]),
		Fields:    make(map[string]string, n),
	}
	for i := uint64(0); i < n; i++ {
		p := b[entryItemsOffset+i*itemSize:]
		var doff uint64
		if r.compact {
			doff = uint64(binary.LittleEndian.Uint32(p))
		} else {
			doff = binary.LittleEndian.Uint64(p)
		}
		fl, ok, err := r.data(doff)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		if _, dup := e.Fields[fl.name]; !dup {
			e.Fields[fl.name] = fl.value
			if fl.truncated {
				r.st.Truncated++
			}
		}
	}
	if len(e.Fields) == 0 {
		return nil, nil
	}
	return e, nil
}

// data resolves the data object at off into a field. ok is false when the
// field is left out; the reason is counted in Stats.Undecoded.
func (r *reader) data(off uint64) (field, bool, error) {
	if fl, hit := r.cache[off]; hit {
		return fl, fl.name != "", nil
	}
	for i := range r.large {
		if r.large[i].off == off {
			return r.large[i].fl, true, nil
		}
	}
	fl, reason, err := r.readData(off)
	if err != nil {
		return field{}, false, err
	}
	if reason != "" {
		r.st.Undecoded[reason]++
		fl = field{}
	}
	if cost := len(fl.name) + len(fl.value); cost <= cacheMaxPerKey {
		if r.cached > cacheBudget {
			r.cache, r.cached = map[uint64]field{}, 0
		}
		r.cache[off] = fl
		r.cached += cost + 48
	} else {
		if len(r.large) >= maxLargeFields {
			r.large = r.large[1:]
		}
		r.large = append(r.large, largeField{off, fl})
	}
	return fl, reason == "", nil
}

func (r *reader) readData(off uint64) (field, string, error) {
	payloadOff := uint64(64)
	if r.compact {
		payloadOff = 72
	}
	if off%8 != 0 || off > uint64(r.size) || uint64(r.size)-off < payloadOff {
		return field{}, "illisible", nil
	}
	h := make([]byte, objectHeaderSize)
	if _, err := r.f.ReadAt(h, int64(off)); err != nil {
		return field{}, "", err
	}
	size := binary.LittleEndian.Uint64(h[8:])
	if h[0] != objectData || size <= payloadOff || size > uint64(r.size)-off {
		return field{}, "illisible", nil
	}
	n := size - payloadOff
	flags := h[1] & (flagXZ | flagLZ4 | flagZSTD)
	if (flags != 0 || n > cacheMaxPerKey) && r.work > r.budget {
		return field{}, OverBudget, nil
	}
	truncated := false
	switch {
	case flags == 0 && n > MaxValue+256:
		n, truncated = MaxValue+256, true
	case flags != 0 && n > maxCompressed:
		return field{}, "trop volumineux", nil
	}
	p := make([]byte, n)
	if _, err := r.f.ReadAt(p, int64(off+payloadOff)); err != nil {
		return field{}, "", err
	}
	r.work += int64(n)
	defer func() { r.work += int64(len(p)) }() // what decompression produced
	switch flags {
	case 0:
	case flagZSTD:
		out, more, err := r.unzstd(p)
		if err != nil {
			return field{}, "zstd", nil
		}
		p, truncated = out, more
	case flagLZ4:
		out, more, err := unlz4(p)
		if err != nil {
			return field{}, "lz4", nil
		}
		p, truncated = out, more
	default:
		return field{}, "xz", nil
	}
	name, value, ok := bytes.Cut(p, []byte{'='})
	if !ok || len(name) == 0 || len(name) > 256 {
		return field{}, "illisible", nil
	}
	if len(value) > MaxValue {
		value, truncated = value[:MaxValue], true
	}
	return field{name: string(name), value: clean(value), truncated: truncated}, "", nil
}

// clean makes a value storable: PostgreSQL text holds neither NUL bytes
// nor invalid UTF-8.
func clean(b []byte) string {
	s := strings.ToValidUTF8(string(b), "?")
	if strings.IndexByte(s, 0) >= 0 {
		s = strings.ReplaceAll(s, "\x00", "")
	}
	return s
}

// unzstd decompresses a zstd frame, at most MaxValue (plus the field name)
// bytes of it; more is true when the value goes on.
func (r *reader) unzstd(src []byte) (out []byte, more bool, err error) {
	if r.zr == nil {
		r.zr, err = zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true),
			zstd.WithDecoderMaxWindow(32<<20))
		if err != nil {
			return nil, false, err
		}
	}
	if err := r.zr.Reset(bytes.NewReader(src)); err != nil {
		return nil, false, err
	}
	return readLimited(r.zr, MaxValue+256)
}

func readLimited(rd io.Reader, limit int) ([]byte, bool, error) {
	out, err := io.ReadAll(io.LimitReader(rd, int64(limit)+1))
	if err != nil {
		return nil, false, err
	}
	if len(out) > limit {
		return out[:limit], true, nil
	}
	return out, false, nil
}

// unlz4 decompresses what journald stores for LZ4: the uncompressed size
// on 8 bytes, then one LZ4 block. At most MaxValue (plus the field name)
// bytes are produced.
func unlz4(src []byte) (out []byte, more bool, err error) {
	if len(src) < 9 {
		return nil, false, errors.New("lz4 : bloc tronqué")
	}
	want := binary.LittleEndian.Uint64(src)
	src = src[8:]
	limit := MaxValue + 256
	bad := errors.New("lz4 : bloc invalide")
	out = make([]byte, 0, min(want, uint64(limit)))
	for i := 0; i < len(src); {
		token := src[i]
		i++
		lit := int(token >> 4)
		if lit == 15 {
			for {
				if i >= len(src) {
					return nil, false, bad
				}
				b := src[i]
				i++
				lit += int(b)
				if b != 255 {
					break
				}
			}
		}
		if lit > len(src)-i {
			return nil, false, bad
		}
		out = append(out, src[i:i+lit]...)
		i += lit
		if len(out) >= limit {
			return out[:limit], true, nil
		}
		if i >= len(src) {
			break // the last sequence holds literals only
		}
		if len(src)-i < 2 {
			return nil, false, bad
		}
		dist := int(binary.LittleEndian.Uint16(src[i:]))
		i += 2
		if dist == 0 || dist > len(out) {
			return nil, false, bad
		}
		match := int(token & 15)
		if match == 15 {
			for {
				if i >= len(src) {
					return nil, false, bad
				}
				b := src[i]
				i++
				match += int(b)
				if b != 255 {
					break
				}
			}
		}
		match += 4
		// Byte by byte: the match may overlap what it produces.
		for ; match > 0; match-- {
			out = append(out, out[len(out)-dist])
			if len(out) >= limit {
				return out, true, nil
			}
		}
	}
	if uint64(len(out)) != want {
		return nil, false, bad
	}
	return out, false, nil
}

// window reads a file through a buffer that follows the position asked
// for, so that walking the objects does not cost a system call each.
type window struct {
	r     io.ReaderAt
	size  int64
	buf   []byte
	start int64
}

const windowSize = 1 << 20

// bytes returns n bytes at off. The slice is valid until the next call.
func (w *window) bytes(off int64, n int) ([]byte, error) {
	if off < 0 || int64(n) > w.size-off {
		return nil, io.ErrUnexpectedEOF
	}
	if off >= w.start && off+int64(n) <= w.start+int64(len(w.buf)) {
		return w.buf[off-w.start : off-w.start+int64(n)], nil
	}
	want := int64(max(n, windowSize))
	if want > w.size-off {
		want = w.size - off
	}
	if int64(cap(w.buf)) < want {
		w.buf = make([]byte, want)
	}
	w.buf = w.buf[:want]
	if _, err := w.r.ReadAt(w.buf, off); err != nil {
		w.buf = w.buf[:0]
		return nil, err
	}
	w.start = off
	return w.buf[:n], nil
}
