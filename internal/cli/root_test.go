package cli

import (
	"bytes"
	"io"
	"regexp"
	"strings"
	"testing"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

func TestVersionCommand(t *testing.T) {
	setDefaultFlagEnv(t)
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

func TestDisplayVersionFromGoInstall(t *testing.T) {
	if got := displayVersion("dev", "v1.2.3"); got != "1.2.3" {
		t.Fatalf("got %q", got)
	}
	if got := displayVersion("1.0.0", "v1.2.3"); got != "1.0.0" {
		t.Fatalf("linked version overridden: %q", got)
	}
	if got := displayVersion("dev", "(devel)"); got != "dev" {
		t.Fatalf("development version: %q", got)
	}
}

func TestUnknownCompletionCommandExit2(t *testing.T) {
	var out, errOut bytes.Buffer
	cmd := NewRootCmd("1.2.3", &out, &errOut)
	cmd.SetArgs([]string{"completion", "bogus"})

	if code := execute(cmd); code != 2 {
		t.Fatalf("unknown completion exit code = %d, want 2; stdout = %q", code, out.String())
	}
	if !strings.HasPrefix(errOut.String(), "error: ") || !strings.Contains(errOut.String(), "unknown command") || out.Len() != 0 {
		t.Errorf("unknown completion stdout = %q, stderr = %q, want an unknown command error on stderr", out.String(), errOut.String())
	}
}

func TestStdoutWriteErrorExit3(t *testing.T) {
	setDefaultFlagEnv(t)
	for _, args := range [][]string{{"version"}, {"completion", "bash"}, {"--help"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			var errOut bytes.Buffer
			cmd := NewRootCmd("1.2.3", io.Discard, &errOut)
			cmd.SetOut(closedWriter{})
			cmd.SetArgs(args)

			if code := execute(cmd); code != 3 {
				t.Fatalf("exit code = %d, want 3; stderr = %q", code, errOut.String())
			}
			if !strings.HasPrefix(errOut.String(), "error: ") || !strings.Contains(errOut.String(), io.ErrClosedPipe.Error()) {
				t.Errorf("stderr = %q, want an output error", errOut.String())
			}
		})
	}
}

type closedWriter struct{}

func (closedWriter) Write([]byte) (int, error) {
	return 0, io.ErrClosedPipe
}

func setDefaultFlagEnv(t *testing.T) {
	t.Helper()
	t.Setenv("LAGTRACE_FORMAT", "human")
	t.Setenv("LAGTRACE_OUTPUT", "")
	t.Setenv("LAGTRACE_VERBOSE", "false")
	t.Setenv("LAGTRACE_QUIET", "false")
	t.Setenv("LAGTRACE_NO_COLOR", "false")
	t.Setenv("NO_COLOR", "")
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
