package orc

import (
	"bytes"
	"encoding/xml"
	"io"
	"os"
	"testing"
)

func TestAddIISSamples(t *testing.T) {
	cfg, err := os.ReadFile("testdata/config/GetThis_Additional.xml")
	if err != nil {
		t.Fatal(err)
	}
	out, err := AddIISSamples(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Still well-formed, samples inside <samples>, original kept.
	dec := xml.NewDecoder(bytes.NewReader(out))
	depth, inSamples, added := 0, false, 0
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("XML invalide : %v", err)
		}
		switch el := tok.(type) {
		case xml.StartElement:
			depth++
			if el.Name.Local == "samples" {
				inSamples = true
			}
			if el.Name.Local == "sample" && inSamples {
				for _, a := range el.Attr {
					if a.Name.Local == "name" && bytes.HasPrefix([]byte(a.Value), []byte("dfirlab_")) {
						added++
					}
				}
			}
		case xml.EndElement:
			depth--
			if el.Name.Local == "samples" {
				inSamples = false
			}
		}
	}
	if added != 5 || !bytes.HasPrefix(out, cfg[:bytes.LastIndex(cfg, []byte("</samples>"))]) {
		t.Fatalf("added %d samples", added)
	}
	if _, err := AddIISSamples([]byte("<getthis/>")); err == nil {
		t.Fatal("missing </samples> accepted")
	}
}
