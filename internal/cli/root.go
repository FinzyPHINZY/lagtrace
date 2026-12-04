package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/spf13/cobra"
)

// Version and Commit can be set at build time via linker flags.
var (
	Version = "dev"
	Commit  = "unknown"
)

var errWriteVersion = errors.New("write version")

// Execute runs lagtrace with the process arguments and returns its exit code.
func Execute() int {
	return execute(NewRootCmd(Version, os.Stdout, os.Stderr))
}

func execute(cmd *cobra.Command) int {
	if err := cmd.Execute(); err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "error: %v\n", err)
		if errors.Is(err, errWriteVersion) {
			return 3
		}
		return 2
	}
	return 0
}

// NewRootCmd constructs the lagtrace command tree.
func NewRootCmd(version string, out, errOut io.Writer) *cobra.Command {
	root := &cobra.Command{
		Use:           "lagtrace",
		Short:         "Find out where the time goes when an API is slow.",
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}
	root.SetOut(out)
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
			if err != nil {
				return fmt.Errorf("%w: %w", errWriteVersion, err)
			}
			return nil
		},
	})

	return root
}
