package linuxlogs

import (
	"hash/fnv"
	"regexp"
	"strconv"
	"strings"
)

// Twins recognises the journal entries a syslog daemon also wrote to a text
// log: on most distributions rsyslog copies what journald receives into
// auth.log or messages, and reading both would show, and count, every
// message twice.
//
// A journal entry is a twin when a text line has the same program and the
// same message, written from two seconds before to thirty seconds after the
// program logged it: rsyslog stamps a line when it receives it, and at boot
// it starts well after journald (measured on a real machine: most twins in
// the same second, a few thousand up to twelve seconds later). Each text
// line pairs with one entry only, the nearest first, so that counts stay
// right even when identical messages follow each other.
// Text lines carry local time: when the machine's time zone is not in the
// collection the times differ and the pairs are not found.
type Twins struct {
	seen map[uint64]uint8
	// Full is set when the text lines no longer fit: later ones are not
	// remembered and their journal twins are kept.
	Full bool
}

const maxTwins = 5_000_000

// twinGaps are the differences, in seconds, between the time of a text line
// and the time the program logged the entry, nearest first.
var twinGaps = func() []int64 {
	g := []int64{0, 1, -1, 2, -2}
	for d := int64(3); d <= 30; d++ {
		g = append(g, d)
	}
	return g
}()

// "[12345.678901] " that rsyslog keeps in front of kernel messages.
var reKernelStamp = regexp.MustCompile(`^\[ *\d+\.\d+\] `)

func twinKey(sec int64, program, message string) uint64 {
	if program == "kernel" {
		message = reKernelStamp.ReplaceAllString(message, "")
	}
	h := fnv.New64a()
	h.Write(strconv.AppendInt(nil, sec, 10))
	h.Write([]byte{0})
	h.Write([]byte(program))
	h.Write([]byte{0})
	h.Write([]byte(strings.TrimSpace(message)))
	return h.Sum64()
}

// Note remembers a line read from a text log.
func (t *Twins) Note(ev *Event) {
	if !ev.HasTS || (ev.Kind != KindAuth && ev.Kind != KindSyslog && ev.Kind != KindCron) {
		return
	}
	if t.seen == nil {
		t.seen = map[uint64]uint8{}
	}
	if len(t.seen) >= maxTwins {
		t.Full = true
		return
	}
	k := twinKey(ev.TS.Unix(), ev.Program, ev.Fields["message"])
	if t.seen[k] < 255 {
		t.seen[k]++
	}
}

// Take reports whether a journal entry has a text twin, and uses it up.
func (t *Twins) Take(ev *Event) bool {
	if len(t.seen) == 0 {
		return false
	}
	sec := ev.sourceTS.Unix()
	for _, d := range twinGaps {
		k := twinKey(sec+d, ev.Program, ev.Fields["message"])
		if n := t.seen[k]; n > 0 {
			if n == 1 {
				delete(t.seen, k)
			} else {
				t.seen[k] = n - 1
			}
			return true
		}
	}
	return false
}
