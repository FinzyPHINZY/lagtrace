package cli

import (
	"bytes"
	"io"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/FinzyPHINZY/lagtrace/internal/report"
)

type outputOptions struct {
	Format, Path                 string
	Verbose, Quiet, NoColor, TTY bool
	Width                        int
	Mode                         outputMode
}

func readOutputOptions(cmd *cobra.Command, liveEnabled bool) outputOptions {
	flags := cmd.Root().PersistentFlags()
	var o outputOptions
	o.Format, _ = flags.GetString("format")
	o.Path, _ = flags.GetString("output")
	o.Verbose, _ = flags.GetBool("verbose")
	o.Quiet, _ = flags.GetBool("quiet")
	o.NoColor, _ = flags.GetBool("no-color")
	o.TTY, o.Width = terminalOptions(cmd.OutOrStdout())
	o.Mode = chooseMode(modeInput{TTY: o.TTY, Term: os.Getenv("TERM"), NoColor: o.NoColor, Quiet: o.Quiet, Format: o.Format, OutputPath: o.Path, Width: o.Width}, liveEnabled)
	return o
}

func (o outputOptions) human() report.HumanOptions {
	return report.HumanOptions{Color: o.TTY && !o.NoColor, Bars: o.TTY && o.Width >= 70, Verbose: o.Verbose, Quiet: o.Quiet, Width: o.Width}
}

func (o outputOptions) styled() report.StyledOptions {
	return report.StyledOptions{Color: !o.NoColor, Width: o.Width, Verbose: o.Verbose}
}

func (o outputOptions) write(cmd *cobra.Command, render func(io.Writer) error) error {
	var buffer bytes.Buffer
	if err := render(&buffer); err != nil {
		return exitError{code: 3, message: "cannot render report"}
	}
	if o.Path != "" {
		if err := writeAtomic(o.Path, buffer.Bytes()); err != nil {
			return exitError{code: 3, message: "cannot write report file"}
		}
		return nil
	}
	if _, err := cmd.OutOrStdout().Write(buffer.Bytes()); err != nil {
		return exitError{code: 3, message: "cannot write report"}
	}
	return nil
}

func statusError(status string) error {
	if code := exitCodeForStatus(status); code != 0 {
		return exitError{code: code}
	}
	return nil
}

func terminalOptions(w io.Writer) (bool, int) {
	file, ok := w.(*os.File)
	if !ok {
		if wrapped, yes := w.(*outputWriter); yes {
			file, ok = wrapped.Writer.(*os.File)
		}
	}
	if !ok || !term.IsTerminal(int(file.Fd())) {
		return false, 0
	}
	width, _, err := term.GetSize(int(file.Fd()))
	if err != nil {
		width = 80
	}
	return true, width
}

func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".lagtrace-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := f.Chmod(0600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
