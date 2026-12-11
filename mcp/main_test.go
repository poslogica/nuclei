package main

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func withScanDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	old := scanDir
	scanDir = dir
	t.Cleanup(func() { scanDir = old })
	return dir
}

func TestReadEvidenceReturnsTheRunJSONL(t *testing.T) {
	dir := withScanDir(t)
	line := `{"template-id":"tech-detect","info":{"severity":"info"},"matched-at":"http://nuclei-test/"}`
	if err := os.WriteFile(filepath.Join(dir, "20261210T234550Z-549b35.jsonl"), []byte(line+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got := readEvidence(evidenceArgs{RunID: "20261210T234550Z-549b35"})
	if !strings.Contains(got, "tech-detect") || !strings.Contains(got, "20261210T234550Z-549b35.jsonl") {
		t.Fatalf("evidence = %q", got)
	}
}

func TestReadEvidenceRefusesTraversal(t *testing.T) {
	withScanDir(t)
	for _, id := range []string{"../../etc/passwd", "a/b", "", "..", "x.jsonl"} {
		if got := readEvidence(evidenceArgs{RunID: id}); !strings.Contains(got, "run_id must be") {
			t.Errorf("run_id %q: %q", id, got)
		}
	}
}

func TestReadEvidenceMissingRun(t *testing.T) {
	withScanDir(t)
	got := readEvidence(evidenceArgs{RunID: "nosuchrun"})
	if !strings.Contains(got, "no evidence for run nosuchrun") {
		t.Fatalf("missing run: %q", got)
	}
}

func TestReadEvidenceTruncates(t *testing.T) {
	dir := withScanDir(t)
	if err := os.WriteFile(filepath.Join(dir, "run1.jsonl"), []byte(strings.Repeat("x", 100)), 0o644); err != nil {
		t.Fatal(err)
	}
	got := readEvidence(evidenceArgs{RunID: "run1", MaxBytes: 10})
	if !strings.Contains(got, "truncated at 10 bytes") {
		t.Fatalf("truncation = %q", got)
	}
	if len(got) > 200 {
		t.Fatalf("reply too long: %d", len(got))
	}
}

func TestReadEvidenceBase64PreservesBytes(t *testing.T) {
	dir := withScanDir(t)
	// A JSON string nuclei escapes as \u003c...\u003e; a model re-writing the text
	// form can unescape it, so base64 is the byte-exact option.
	raw := `{"curl-command":"d=_=\u003cscript\u003e"}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "run2.jsonl"), []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
	got := readEvidence(evidenceArgs{RunID: "run2", Encoding: "base64"})
	line := got[strings.IndexByte(got, '\n')+1:]
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(line))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if string(decoded) != raw {
		t.Fatalf("strategy bytes = %q, want %q", decoded, raw)
	}
}

func TestReadEvidenceRejectsUnknownEncoding(t *testing.T) {
	dir := withScanDir(t)
	if err := os.WriteFile(filepath.Join(dir, "x.jsonl"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := readEvidence(evidenceArgs{RunID: "x", Encoding: "hex"}); !strings.Contains(got, "encoding must be") {
		t.Fatalf("got %q", got)
	}
}
