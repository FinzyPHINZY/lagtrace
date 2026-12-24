package report

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadRunRoundTrip(t *testing.T) {
	run := testRun()
	run.Environment = testEnvironment()
	var first bytes.Buffer
	if err := WriteJSON(&first, run, nil); err != nil {
		t.Fatal(err)
	}
	read, err := ReadRun(bytes.NewReader(first.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	var second bytes.Buffer
	if err := WriteJSON(&second, read, nil); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.Bytes(), second.Bytes()) {
		t.Fatalf("round trip differs\n%s\n---\n%s", first.String(), second.String())
	}
}

func TestReadRunOldReport(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "report_1.2.0.json"))
	if err != nil {
		t.Fatal(err)
	}
	run, err := ReadRun(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if run.Environment != nil || run.Target != "https://example.test/path" || len(run.Samples) != 1 {
		t.Fatalf("got %+v", run)
	}
}

func TestReadRunIgnoresUnknownFields(t *testing.T) {
	doc := `{"schema_version":"1","tool":{"name":"lagtrace"},"run":{"id":"run_1","status":"ok","future":1},"samples":[],"aggregates":{},"findings":[],"later":true}`
	if _, err := ReadRun(strings.NewReader(doc)); err != nil {
		t.Fatal(err)
	}
}

func TestReadRunRejects(t *testing.T) {
	for _, tc := range []struct {
		name, doc, want string
	}{
		{"truncated", `{`, "not JSON"},
		{"array", `[]`, "not JSON"},
		{"empty object", `{}`, "not a lagtrace diagnose report"},
		{"dns", `{"kind":"dns","schema_version":"1"}`, "this is a lagtrace dns report; compare needs a diagnose report"},
		{"v2", `{"schema_version":"2","run":{}}`, "unsupported schema version 2"},
		{"too large", strings.Repeat(" ", 64<<20) + "{}", "report is larger than 64 MB"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ReadRun(strings.NewReader(tc.doc))
			var input *InputError
			if !errors.As(err, &input) || input.Reason != tc.want {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}
