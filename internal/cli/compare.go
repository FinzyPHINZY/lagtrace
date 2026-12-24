package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/FinzyPHINZY/lagtrace/internal/compare"
	"github.com/FinzyPHINZY/lagtrace/internal/diagnose"
	"github.com/FinzyPHINZY/lagtrace/internal/engine"
	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/report"
	"github.com/FinzyPHINZY/lagtrace/internal/security"
)

func newCompareCmd(version string) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "compare --baseline <report.json|url> --candidate <report.json|url>",
		Short: "Compare two diagnose runs and show what differs",
		Args:  cobra.NoArgs,
	}
	f := cmd.Flags()
	f.String("baseline", "", "saved diagnose JSON report, - for stdin, or an http(s) URL to measure now")
	f.String("candidate", "", "saved diagnose JSON report, - for stdin, or an http(s) URL to measure now")
	addRequestFlags(f, 3)
	cmd.RunE = func(cmd *cobra.Command, _ []string) (err error) {
		defer func() {
			if recovered := recover(); recovered != nil {
				err = exitError{code: 3, message: "internal error"}
			}
		}()
		return runCompare(cmd, version)
	}
	return cmd
}

func classifySide(value string) bool {
	lower := strings.ToLower(value)
	return strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")
}

type compareSide struct {
	name, value string
	live        bool
	spec        engine.RunSpec
	redactor    *security.Redactor
	run         *observe.Run
}

func runCompare(cmd *cobra.Command, version string) error {
	f := cmd.Flags()
	invalid := func(message string) error { return exitError{code: 2, message: message} }
	baseline, _ := f.GetString("baseline")
	candidate, _ := f.GetString("candidate")
	if baseline == "" || candidate == "" {
		return invalid("--baseline and --candidate are required")
	}
	if baseline == "-" && candidate == "-" {
		return invalid("only one side can read from stdin")
	}
	sides := []*compareSide{{name: "baseline", value: baseline, live: classifySide(baseline)}, {name: "candidate", value: candidate, live: classifySide(candidate)}}
	if !sides[0].live && !sides[1].live {
		for _, name := range requestFlagNames {
			if f.Changed(name) {
				return invalid("--" + name + " applies only to live targets; both sides are saved reports")
			}
		}
	}
	for _, side := range sides {
		if side.live {
			target, _, err := ParseTarget(side.value)
			if err != nil {
				return invalid(side.name + ": " + err.Error())
			}
			side.spec, side.redactor, err = buildRunSpec(cmd, f, target, version)
			if err != nil {
				var exit exitError
				if errors.As(err, &exit) {
					return invalid(side.name + ": " + exit.message)
				}
				return err
			}
			continue
		}
		run, err := loadReport(cmd, side.value)
		if err != nil {
			return invalid(side.name + ": " + err.Error())
		}
		side.run, side.redactor = run, security.NewRedactor(nil, nil)
	}
	opts := readOutputOptions(cmd, false)
	ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	showProgress := opts.Format != "json" && !opts.Quiet
	if showProgress {
		showProgress, _ = terminalOptions(cmd.ErrOrStderr())
	}
	for _, side := range sides {
		if !side.live {
			continue
		}
		if err := runSide(ctx, cmd.ErrOrStderr(), side, showProgress); err != nil {
			return err
		}
	}
	comparison, err := buildComparison(sides, version)
	if err != nil {
		return exitError{code: 3, message: "cannot compare reports"}
	}
	err = opts.write(cmd, func(w io.Writer) error {
		switch {
		case opts.Format == "json":
			return report.WriteCompareJSON(w, comparison)
		case opts.Mode == modePlain:
			return report.WriteCompareHuman(w, comparison, opts.human())
		default:
			return report.WriteCompareStyled(w, comparison, opts.styled())
		}
	})
	if err != nil {
		return err
	}
	for _, finding := range comparison.Findings {
		if finding.Severity == "warning" || finding.Severity == "error" {
			return exitError{code: 1}
		}
	}
	return nil
}

func loadReport(cmd *cobra.Command, path string) (*observe.Run, error) {
	var in io.Reader = cmd.InOrStdin()
	if path != "-" {
		file, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("cannot read %s", path)
		}
		defer file.Close()
		in = file
	}
	run, err := report.ReadRun(in)
	if err != nil {
		var input *report.InputError
		if errors.As(err, &input) {
			return nil, errors.New(input.Reason)
		}
		return nil, err
	}
	return run, nil
}

func runSide(ctx context.Context, progress io.Writer, side *compareSide, show bool) error {
	if show {
		name := side.name
		side.spec.Progress = func(e observe.ProgressEvent) {
			if e.Kind == observe.ProgressSampleStarted {
				fmt.Fprintf(progress, "\r\033[K%s %d/%d", name, e.Sample, e.Samples)
			}
		}
	}
	side.run = engine.Run(ctx, side.spec)
	if show {
		fmt.Fprint(progress, "\r\033[K")
	}
	if side.run.Status == "interrupted" || ctx.Err() != nil {
		return exitError{code: 130}
	}
	side.run.Findings = diagnose.Evaluate(side.run, side.run.Target)
	return nil
}

func buildComparison(sides []*compareSide, version string) (*observe.Comparison, error) {
	normalized := make([]*observe.Run, len(sides))
	result := &observe.Comparison{Kind: "compare", SchemaVersion: "1", Tool: observe.ToolInfo{Name: "lagtrace", Version: version, Commit: Commit, Go: runtime.Version()}, Findings: []observe.Finding{}}
	for i, side := range sides {
		var raw bytes.Buffer
		if err := report.WriteJSON(&raw, side.run, side.redactor); err != nil {
			return nil, err
		}
		run, err := report.ReadRun(bytes.NewReader(raw.Bytes()))
		if err != nil {
			return nil, err
		}
		normalized[i] = run
		out := observe.CompareSide{Source: "file", Location: side.value, Report: bytes.TrimSpace(raw.Bytes())}
		if side.value == "-" {
			out.Location = "stdin"
		}
		if side.live {
			out.Source, out.Location = "live", run.Target
		}
		if i == 0 {
			result.Baseline = out
		} else {
			result.Candidate = out
		}
	}
	result.Rows, result.Timing, result.Findings = compare.Compare(normalized[0], normalized[1])
	return result, nil
}
