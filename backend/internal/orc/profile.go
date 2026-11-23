// Package orc builds configured DFIR-ORC binaries from the upstream capsule
// and a (dynamically updated) configuration source.
package orc

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
)

type Command struct {
	Keyword    string   `json:"keyword"`
	Run        string   `json:"run"`
	Optional   bool     `json:"optional"`
	SystemType string   `json:"systemtype,omitempty"`
	WinVer     string   `json:"winver,omitempty"`
	Tools      []string `json:"tools,omitempty"`   // files required from the embedded Tools archive
	Configs    []string `json:"configs,omitempty"` // res:# configuration files used
	Internal   bool     `json:"internal"`          // e.g. the "capsule" marker command
}

type Archive struct {
	Keyword  string    `json:"keyword"`
	Name     string    `json:"name"`
	Optional bool      `json:"optional"`
	Commands []Command `json:"commands"`
}

type Profile struct {
	Archives []Archive `json:"archives"`
}

var (
	reTool = regexp.MustCompile(`7z:#Tools\|([^"<\s]+)`)
	reRes  = regexp.MustCompile(`res:#([A-Za-z0-9_.\-]+)`)
)

type span struct {
	kind            string // archive | command
	archive, keword string
	start, end      int64
	attrs           map[string]string
}

// scan walks the <wolf> configuration and returns the byte span of every
// archive and command element so they can be cut without reformatting.
func scan(cfg []byte) ([]span, error) {
	dec := xml.NewDecoder(bytes.NewReader(cfg))
	dec.Strict = false
	var (
		spans   []span
		stack   []string
		cur     *span // open archive
		cmd     *span // open command
		archive string
	)
	for {
		off := dec.InputOffset()
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("ORC_config.xml invalide : %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			stack = append(stack, t.Name.Local)
			attrs := map[string]string{}
			for _, a := range t.Attr {
				attrs[a.Name.Local] = a.Value
			}
			switch {
			case t.Name.Local == "archive" && len(stack) == 2:
				archive = attrs["keyword"]
				cur = &span{kind: "archive", archive: archive, start: off, attrs: attrs}
			case t.Name.Local == "command" && cur != nil && len(stack) == 3:
				cmd = &span{kind: "command", archive: archive, keword: attrs["keyword"], start: off, attrs: attrs}
			}
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			end := dec.InputOffset()
			switch {
			case t.Name.Local == "command" && cmd != nil && len(stack) == 2:
				cmd.end = end
				spans = append(spans, *cmd)
				cmd = nil
			case t.Name.Local == "archive" && cur != nil && len(stack) == 1:
				cur.end = end
				spans = append(spans, *cur)
				cur = nil
			}
		}
	}
	return spans, nil
}

// ParseProfile lists archives and commands of an ORC_config.xml.
func ParseProfile(cfg []byte) (*Profile, error) {
	spans, err := scan(cfg)
	if err != nil {
		return nil, err
	}
	p := &Profile{}
	idx := map[string]int{}
	for _, s := range spans {
		if s.kind == "archive" {
			idx[s.archive] = len(p.Archives)
			p.Archives = append(p.Archives, Archive{Keyword: s.archive, Name: s.attrs["name"], Optional: s.attrs["optional"] == "yes"})
		}
	}
	for _, s := range spans {
		if s.kind != "command" {
			continue
		}
		i, ok := idx[s.archive]
		if !ok {
			continue
		}
		body := string(cfg[s.start:s.end])
		c := Command{Keyword: s.keword, Optional: s.attrs["optional"] == "yes", SystemType: s.attrs["systemtype"],
			WinVer: s.attrs["winver"], Internal: s.keword == "capsule"}
		if m := regexp.MustCompile(`run="([^"]*)"`).FindStringSubmatch(body); m != nil {
			c.Run = m[1]
		}
		c.Tools = uniq(reTool.FindAllStringSubmatch(body, -1))
		c.Configs = uniq(reRes.FindAllStringSubmatch(body, -1))
		p.Archives[i].Commands = append(p.Archives[i].Commands, c)
	}
	return p, nil
}

func uniq(m [][]string) []string {
	set := map[string]bool{}
	var out []string
	for _, x := range m {
		if !set[x[1]] {
			set[x[1]] = true
			out = append(out, x[1])
		}
	}
	sort.Strings(out)
	return out
}

// Selection describes which parts of the configuration to keep.
type Selection struct {
	// Archive keywords to keep. Empty means all archives.
	Archives []string `json:"archives"`
	// Commands to drop, as "ArchiveKeyword/CommandKeyword".
	ExcludeCommands []string `json:"exclude_commands"`
}

// Prune removes unselected archives and commands, plus commands that need a
// tool that is not available. It preserves the original formatting.
func Prune(cfg []byte, sel Selection, haveTool func(string) bool) ([]byte, []string, error) {
	spans, err := scan(cfg)
	if err != nil {
		return nil, nil, err
	}
	keepArchive := map[string]bool{}
	for _, a := range sel.Archives {
		keepArchive[a] = true
	}
	exclude := map[string]bool{}
	for _, c := range sel.ExcludeCommands {
		exclude[c] = true
	}
	type cut struct{ start, end int64 }
	var cuts []cut
	var notes []string
	removedArchive := map[string]bool{}
	for _, s := range spans {
		if s.kind == "archive" && len(keepArchive) > 0 && !keepArchive[s.archive] {
			cuts = append(cuts, cut{s.start, s.end})
			removedArchive[s.archive] = true
		}
	}
	for _, s := range spans {
		if s.kind != "command" || removedArchive[s.archive] || s.keword == "capsule" {
			continue
		}
		key := s.archive + "/" + s.keword
		if exclude[key] {
			cuts = append(cuts, cut{s.start, s.end})
			continue
		}
		for _, m := range reTool.FindAllStringSubmatch(string(cfg[s.start:s.end]), -1) {
			if haveTool != nil && !haveTool(m[1]) {
				cuts = append(cuts, cut{s.start, s.end})
				notes = append(notes, fmt.Sprintf("commande %s retirée : outil %s indisponible", key, m[1]))
				break
			}
		}
	}
	sort.Slice(cuts, func(i, j int) bool { return cuts[i].start < cuts[j].start })
	var out bytes.Buffer
	var pos int64
	for _, c := range cuts {
		if c.start < pos {
			continue // nested in an already removed span
		}
		out.Write(cfg[pos:c.start])
		pos = c.end
	}
	out.Write(cfg[pos:])
	return out.Bytes(), notes, nil
}

// EmbedSpec is the parsed toolembed (Embed.xml) definition.
type EmbedSpec struct {
	Files    []EmbedFile    `xml:"file"`
	Pairs    []EmbedPair    `xml:"pair"`
	Archives []EmbedArchive `xml:"archive"`
}

type EmbedFile struct {
	Name string `xml:"name,attr"`
	Path string `xml:"path,attr"`
}

type EmbedPair struct {
	Name  string `xml:"name,attr"`
	Value string `xml:"value,attr"`
}

type EmbedArchive struct {
	Name        string      `xml:"name,attr"`
	Format      string      `xml:"format,attr"`
	Compression string      `xml:"compression,attr"`
	Files       []EmbedFile `xml:"file"`
}

func ParseEmbed(b []byte) (*EmbedSpec, error) {
	var e EmbedSpec
	if err := xml.Unmarshal(b, &e); err != nil {
		return nil, fmt.Errorf("Embed.xml invalide : %w", err)
	}
	return &e, nil
}

// winBase returns the file name of a Windows-style relative path.
func winBase(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[i+1:]
	}
	return p
}
