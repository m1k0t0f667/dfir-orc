package orc

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"unicode/utf16"

	"github.com/tc-hib/winres"
)

// Resource types used by DFIR-ORC (see OrcLib/EmbeddedResource).
const (
	resBinary = "BINARY"
	resValues = "VALUES"
)

type Resource struct {
	Type string // BINARY | VALUES
	Name string
	Data []byte
}

func binaryRes(name string, data []byte) Resource {
	return Resource{Type: resBinary, Name: name, Data: data}
}

// valueRes encodes a name/value pair as ORC's ToolEmbed does: the value is
// stored as UTF-16LE without terminator.
func valueRes(name, value string) Resource {
	u := utf16.Encode([]rune(value))
	b := make([]byte, 0, len(u)*2)
	for _, c := range u {
		b = append(b, byte(c), byte(c>>8))
	}
	return Resource{Type: resValues, Name: name, Data: b}
}

// Embed copies the capsule to out, adding the given resources. This is the
// equivalent of `DFIR-ORC.exe ToolEmbed` (which calls UpdateResourceW with
// LANG_NEUTRAL) and works on any OS. Names are upper-cased like
// UpdateResourceW does; resource lookups are case-insensitive.
func Embed(capsule, out string, res []Resource) error {
	src, err := os.ReadFile(capsule)
	if err != nil {
		return err
	}
	rs, err := winres.LoadFromEXE(bytes.NewReader(src))
	if err != nil {
		return fmt.Errorf("lecture des ressources de la capsule : %w", err)
	}
	for _, r := range res {
		if err := rs.Set(winres.Name(r.Type), winres.Name(strings.ToUpper(r.Name)), 0, r.Data); err != nil {
			return fmt.Errorf("ressource %s/%s : %w", r.Type, r.Name, err)
		}
	}
	f, err := os.Create(out)
	if err != nil {
		return err
	}
	// Modifying resources invalidates the Authenticode signature, exactly as
	// the upstream ToolEmbed does; strip it so the PE stays well-formed.
	if err := rs.WriteToEXE(f, bytes.NewReader(src), winres.WithAuthenticode(winres.RemoveSignature)); err != nil {
		f.Close()
		os.Remove(out)
		return fmt.Errorf("écriture du binaire : %w", err)
	}
	return f.Close()
}

// ReadResources lists the BINARY/VALUES resources of a configured binary
// (used for verification and tests).
func ReadResources(path string) (map[string][]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	rs, err := winres.LoadFromEXE(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	out := map[string][]byte{}
	rs.Walk(func(t, r winres.Identifier, _ uint16, data []byte) bool {
		if tn, ok := t.(winres.Name); ok && (tn == resBinary || tn == resValues) {
			out[string(tn)+"/"+fmt.Sprint(r)] = data
		}
		return true
	})
	return out, nil
}
