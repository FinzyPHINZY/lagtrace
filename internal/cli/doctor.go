package cli

import (
	"io"
	"runtime"

	"github.com/spf13/cobra"

	"github.com/FinzyPHINZY/lagtrace/internal/doctor"
	"github.com/FinzyPHINZY/lagtrace/internal/envinfo"
	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/report"
)

func newDoctorCmd(version string) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Check this computer's DNS, proxy, route and certificate setup without sending traffic",
		Args:  cobra.NoArgs,
	}
	cmd.RunE = func(cmd *cobra.Command, _ []string) (err error) {
		defer func() {
			if recovered := recover(); recovered != nil {
				err = exitError{code: 3, message: "internal error"}
			}
		}()
		result := doctor.Run(envinfo.Default(), envinfo.SystemPool)
		result.Tool = observe.ToolInfo{Name: "lagtrace", Version: version, Commit: Commit, Go: runtime.Version()}
		opts := readOutputOptions(cmd, false)
		if err := opts.write(cmd, func(w io.Writer) error {
			switch {
			case opts.Format == "json":
				return report.WriteDoctorJSON(w, result)
			case opts.Mode == modePlain:
				return report.WriteDoctorHuman(w, result, opts.human())
			default:
				return report.WriteDoctorStyled(w, result, opts.styled())
			}
		}); err != nil {
			return err
		}
		if doctor.Failed(result) {
			return exitError{code: 1}
		}
		return nil
	}
	return cmd
}
