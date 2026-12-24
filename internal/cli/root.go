package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/debug"
	"strings"

	"github.com/spf13/cobra"
)

// Version and Commit can be set at build time via linker flags.
var (
	Version = "dev"
	Commit  = "unknown"
)

// Execute runs lagtrace with the process arguments and returns its exit code.
func Execute() int {
	return execute(NewRootCmd(Version, os.Stdout, os.Stderr))
}

func execute(cmd *cobra.Command) int {
	out := cmd.OutOrStdout()
	stdout := &outputWriter{Writer: out}
	cmd.SetOut(stdout)
	defer cmd.SetOut(out)

	err := cmd.Execute()
	if stdout.err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "error: write stdout: %v\n", stdout.err)
		return 3
	}
	if err != nil {
		var coded exitError
		if errors.As(err, &coded) {
			if coded.message != "" {
				fmt.Fprintf(cmd.ErrOrStderr(), "error: %s\n", coded.message)
			}
			return coded.code
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "error: %v\n", err)
		return 2
	}
	return 0
}

type outputWriter struct {
	io.Writer
	err error
}

func (w *outputWriter) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	if w.err == nil && err != nil {
		w.err = err
	}
	return n, err
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) {
	return f(p)
}

// NewRootCmd constructs the lagtrace command tree.
func NewRootCmd(version string, out, errOut io.Writer) *cobra.Command {
	version = displayVersion(version, buildModuleVersion())
	root := &cobra.Command{
		Use:           "lagtrace",
		Short:         "Find out where the time goes when an API is slow.",
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE:          showHelp,
	}
	root.SetErr(errOut)

	flags := root.PersistentFlags()
	flags.String("format", "human", "output format (human or json)")
	flags.StringP("output", "o", "", "write the report to a file")
	flags.BoolP("verbose", "v", false, "show diagnostic details")
	flags.BoolP("quiet", "q", false, "show only the summary and findings")
	flags.Bool("no-color", false, "disable color")

	root.PersistentPreRunE = func(_ *cobra.Command, _ []string) error {
		for _, name := range []string{"format", "output", "verbose", "quiet", "no-color"} {
			flag := flags.Lookup(name)
			if flag.Changed {
				continue
			}
			key := "LAGTRACE_" + strings.ToUpper(strings.ReplaceAll(name, "-", "_"))
			if value, ok := os.LookupEnv(key); ok {
				if err := flag.Value.Set(value); err != nil {
					return fmt.Errorf("invalid value for %s", key)
				}
			}
		}
		if os.Getenv("NO_COLOR") != "" {
			if err := flags.Lookup("no-color").Value.Set("true"); err != nil {
				return err
			}
		}
		if format := flags.Lookup("format").Value.String(); format != "human" && format != "json" {
			return errors.New("--format must be human or json")
		}
		return nil
	}

	root.AddCommand(&cobra.Command{
		Use:   "version",
		Short: "Print the lagtrace version",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := fmt.Fprintf(cmd.OutOrStdout(), "lagtrace %s (commit %s, %s, %s/%s)\n",
				version, Commit, runtime.Version(), runtime.GOOS, runtime.GOARCH)
			return err
		},
	})
	root.AddCommand(newDiagnoseCmd(version), newTLSCmd(version), newDNSCmd(version), newCompareCmd(version), newDoctorCmd(version))

	// Cobra captures its completion writer during initialization. Resolve the
	// active writer when a completion script is generated.
	root.SetOut(writerFunc(func(p []byte) (int, error) {
		return root.OutOrStdout().Write(p)
	}))
	root.InitDefaultCompletionCmd()
	root.SetOut(out)
	for _, command := range root.Commands() {
		if command.Name() == "completion" {
			// Cobra only validates positional arguments for runnable commands.
			command.RunE = showHelp
			break
		}
	}

	return root
}

func buildModuleVersion() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	return info.Main.Version
}

func displayVersion(linked, module string) string {
	if linked != "dev" || module == "" || module == "(devel)" {
		return linked
	}
	return strings.TrimPrefix(module, "v")
}

func showHelp(cmd *cobra.Command, _ []string) error {
	return cmd.Help()
}
