// Package webconf reads the configuration of an IIS server
// (applicationHost.config, redirection.config, the root web.config of each
// site) and tells where the server really writes its logs and serves its
// pages from. It is shared by the dfirlab-webconf tool, which runs on the
// collected server inside the DFIR-ORC collector and writes a GetThis
// configuration targeting these directories, and by the analysis, which
// checks that what the configuration declares was collected (ADR 0026).
package webconf

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"strings"
)

// node is a minimal XML element tree: IIS configuration files are small and
// their schema is open (modules add their own sections).
type node struct {
	Name string
	Attr map[string]string // attribute names lower-cased
	Kids []*node
	Line int
}

func parseXML(b []byte) (*node, error) {
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	dec := xml.NewDecoder(bytes.NewReader(b))
	dec.Strict = false
	dec.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	root := &node{Name: "#document"}
	stack := []*node{root}
	for {
		off := dec.InputOffset()
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("XML invalide : %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			n := &node{Name: t.Name.Local, Attr: map[string]string{}, Line: 1 + bytes.Count(b[:off], []byte("\n"))}
			for _, a := range t.Attr {
				n.Attr[strings.ToLower(a.Name.Local)] = a.Value
			}
			parent := stack[len(stack)-1]
			parent.Kids = append(parent.Kids, n)
			stack = append(stack, n)
		case xml.EndElement:
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
		}
	}
	return root, nil
}

// child returns the first child element with that name (case-insensitive).
func (n *node) child(name string) *node {
	if n == nil {
		return nil
	}
	for _, k := range n.Kids {
		if strings.EqualFold(k.Name, name) {
			return k
		}
	}
	return nil
}

func (n *node) children(name string) []*node {
	if n == nil {
		return nil
	}
	var out []*node
	for _, k := range n.Kids {
		if strings.EqualFold(k.Name, name) {
			out = append(out, k)
		}
	}
	return out
}

// path follows a slash-separated element path.
func (n *node) path(p string) *node {
	for _, part := range strings.Split(p, "/") {
		n = n.child(part)
	}
	return n
}

func (n *node) attr(name string) (string, bool) {
	if n == nil {
		return "", false
	}
	v, ok := n.Attr[strings.ToLower(name)]
	return v, ok
}

func parseBool(v string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true":
		return true, true
	case "false":
		return false, true
	}
	return false, false
}
