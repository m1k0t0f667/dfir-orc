package api

import (
	"archive/zip"
	"bytes"
	"fmt"
	"mime/multipart"
	"net/http/httptest"
	"strings"
	"testing"
)

func sigmaUploadRequest(t *testing.T, entries int, size int) *httptest.ResponseRecorder {
	t.Helper()
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	payload := bytes.Repeat([]byte{' '}, size)
	for i := 0; i < entries; i++ {
		fw, _ := zw.Create(fmt.Sprintf("r%05d.yml", i))
		fw.Write(payload)
	}
	zw.Close()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, _ := mw.CreateFormFile("files", "pack.zip")
	fw.Write(zbuf.Bytes())
	mw.Close()
	req := httptest.NewRequest("POST", "/api/sigma-rules/import", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	if _, err := readSigmaUpload(rec, req); err != nil {
		rec.WriteString(err.Error())
	}
	return rec
}

// A small zip must not expand into unbounded memory: the decompressed total
// and the number of entries are capped before everything is read.
func TestSigmaUploadZipBomb(t *testing.T) {
	if got := sigmaUploadRequest(t, 40, 2<<20).Body.String(); !strings.Contains(got, "décompressées") {
		t.Fatalf("expanded budget not enforced: %q", got)
	}
	if got := sigmaUploadRequest(t, maxSigmaImportFiles*4+1, 1).Body.String(); !strings.Contains(got, "trop de fichiers") {
		t.Fatalf("entry count not enforced: %q", got)
	}
	if got := sigmaUploadRequest(t, maxSigmaImportFiles+1, 1).Body.String(); !strings.Contains(got, "trop de fichiers") {
		t.Fatalf("file count not enforced: %q", got)
	}
	if got := sigmaUploadRequest(t, 3, 100).Body.String(); got != "" {
		t.Fatalf("small zip refused: %q", got)
	}
}
