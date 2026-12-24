package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/FinzyPHINZY/lagtrace/internal/diagnose"
	"github.com/FinzyPHINZY/lagtrace/internal/engine"
	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/report"
	"github.com/FinzyPHINZY/lagtrace/internal/ui"
	"github.com/spf13/cobra"
)

func newDiagnoseCmd(version string) *cobra.Command {
	cmd := &cobra.Command{Use: "diagnose <url>", Short: "Measure an HTTP(S) request and explain where time went", Args: cobra.ExactArgs(1)}
	f := cmd.Flags()
	addRequestFlags(f, 1)
	cmd.RunE = func(cmd *cobra.Command, args []string) (err error) {
		defer func() {
			if recovered := recover(); recovered != nil {
				err = exitError{code: 3, message: "internal error"}
			}
		}()
		return runDiagnose(cmd, args[0], version)
	}
	return cmd
}

func runDiagnose(cmd *cobra.Command, rawTarget, version string) error {
	target, assumed, err := ParseTarget(rawTarget)
	if err != nil {
		return exitError{code: 2, message: err.Error()}
	}
	spec, redactor, err := buildRunSpec(cmd, cmd.Flags(), target, version)
	if err != nil {
		return err
	}
	if assumed {
		fmt.Fprintf(cmd.ErrOrStderr(), "note: no scheme given, using %s\n", redactor.URL(target))
	}
	ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	opts := readOutputOptions(cmd, true)
	evaluate := func(run *observe.Run) { run.Findings = diagnose.Evaluate(run, run.Target) }
	if opts.Mode == modeLive {
		run, _, err := runLive(ctx, cancel, spec, cmd.OutOrStdout(), cmd.InOrStdin(), ui.Options{Color: !opts.NoColor, Width: opts.Width, Verbose: opts.Verbose}, redactor, evaluate)
		if err != nil {
			return exitError{code: 3, message: "cannot write report"}
		}
		return statusError(run.Status)
	}
	run := engine.Run(ctx, spec)
	evaluate(run)
	err = opts.write(cmd, func(w io.Writer) error {
		switch {
		case opts.Format == "json":
			return report.WriteJSON(w, run, redactor)
		case opts.Mode == modePlain:
			return report.WriteHuman(w, run, redactor, opts.human())
		default:
			return report.WriteStyled(w, run, redactor, opts.styled())
		}
	})
	if err != nil {
		return err
	}
	return statusError(run.Status)
}

func parseByteSize(raw string) (int64, error) {
	s := strings.ToUpper(strings.TrimSpace(raw))
	multiplier := int64(1)
	for _, unit := range []struct {
		suffix string
		value  int64
	}{{"GB", 1_000_000_000}, {"MB", 1_000_000}, {"KB", 1_000}} {
		if strings.HasSuffix(s, unit.suffix) {
			s = strings.TrimSpace(strings.TrimSuffix(s, unit.suffix))
			multiplier = unit.value
			break
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 || n > (1<<63-1)/multiplier {
		return 0, errors.New("invalid byte size")
	}
	return n * multiplier, nil
}

func validMethod(s string) bool     { return validToken(s) }
func validHeaderName(s string) bool { return validToken(s) }
func validToken(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r <= 32 || r >= 127 || strings.ContainsRune(`()<>@,;:\"/[]?={}`, r) {
			return false
		}
	}
	return true
}
func sensitiveHeader(name string) bool {
	name = strings.ToLower(name)
	for _, word := range []string{"token", "secret", "key", "auth", "cookie", "session", "password"} {
		if strings.Contains(name, word) {
			return true
		}
	}
	return false
}
