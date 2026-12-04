package cli

import (
	"bytes"
	"regexp"
	"strings"
	"testing"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

func TestVersionCommand(t *testing.T) {
	var out, errOut bytes.Buffer
	cmd := NewRootCmd("1.2.3", &out, &errOut)
	cmd.SetArgs([]string{"version"})

	if code := execute(cmd); code != 0 {
		t.Fatalf("version exit code = %d, want 0; stderr = %q", code, errOut.String())
	}
	pattern := regexp.MustCompile(`^lagtrace (\S+) \(commit (\S+), go\S+, \w+/\w+\)\n$`)
	match := pattern.FindStringSubmatch(out.String())
	if match == nil || match[1] != "1.2.3" {
		t.Fatalf("version output = %q, want version 1.2.3 and build metadata", out.String())
	}
	if errOut.Len() != 0 {
		t.Errorf("version stderr = %q, want empty", errOut.String())
	}
}

func TestUnknownCommandExit2(t *testing.T) {
	var out, errOut bytes.Buffer
	cmd := NewRootCmd("1.2.3", &out, &errOut)
	cmd.SetArgs([]string{"bogus"})

	if code := execute(cmd); code != 2 {
		t.Fatalf("unknown command exit code = %d, want 2", code)
	}
	if !strings.HasPrefix(errOut.String(), "error: ") || !strings.Contains(errOut.String(), "unknown command") {
		t.Errorf("unknown command stderr = %q, want an error line mentioning unknown command", errOut.String())
	}
	if out.Len() != 0 || strings.Count(errOut.String(), "\n") != 1 {
		t.Errorf("unknown command output = %q, stderr = %q, want one stderr line", out.String(), errOut.String())
	}
}

func TestEnvBinding(t *testing.T) {
	t.Setenv("LAGTRACE_FORMAT", "json")
	t.Setenv("LAGTRACE_OUTPUT", "report.json")
	t.Setenv("LAGTRACE_VERBOSE", "true")
	t.Setenv("LAGTRACE_QUIET", "true")
	t.Setenv("LAGTRACE_NO_COLOR", "true")
	t.Setenv("NO_COLOR", "")

	tests := []struct {
		name         string
		args         []string
		format       string
		output       string
		verbose      bool
		quiet        bool
		noColor      bool
		forceNoColor bool
	}{
		{name: "environment", format: "json", output: "report.json", verbose: true, quiet: true, noColor: true},
		{name: "flags", args: []string{"--format", "human", "-o", "report.txt", "-v=false", "-q=false", "--no-color=false"}, format: "human", output: "report.txt"},
		{name: "NO_COLOR", args: []string{"--no-color=false"}, format: "json", output: "report.json", verbose: true, quiet: true, noColor: true, forceNoColor: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.forceNoColor {
				t.Setenv("NO_COLOR", "0")
			}
			var out, errOut bytes.Buffer
			cmd := NewRootCmd("1.2.3", &out, &errOut)
			cmd.SetArgs(append([]string{"version"}, tt.args...))
			if code := execute(cmd); code != 0 {
				t.Fatalf("version exit code = %d, want 0; stderr = %q", code, errOut.String())
			}
			flags := cmd.PersistentFlags()
			for name, want := range map[string]string{"format": tt.format, "output": tt.output} {
				if got, err := flags.GetString(name); err != nil || got != want {
					t.Errorf("--%s = %q, err = %v; want %q", name, got, err, want)
				}
			}
			for name, want := range map[string]bool{"verbose": tt.verbose, "quiet": tt.quiet, "no-color": tt.noColor} {
				if got, err := flags.GetBool(name); err != nil || got != want {
					t.Errorf("--%s = %t, err = %v; want %t", name, got, err, want)
				}
			}
		})
	}
}
