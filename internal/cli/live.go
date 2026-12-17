package cli

import (
	"context"
	"io"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/FinzyPHINZY/lagtrace/internal/engine"
	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/report"
	"github.com/FinzyPHINZY/lagtrace/internal/security"
	"github.com/FinzyPHINZY/lagtrace/internal/ui"
)

func runLive(ctx context.Context, cancel context.CancelFunc, spec engine.RunSpec, out io.Writer, in io.Reader, opts ui.Options, redactor *security.Redactor, evaluate func(*observe.Run)) (*observe.Run, bool, error) {
	send, events := ui.NewSink(256)
	spec.Progress = send
	render := func(run *observe.Run) (string, error) {
		return report.RenderStyled(run, redactor, report.StyledOptions{Color: opts.Color, Width: opts.Width, Verbose: opts.Verbose})
	}
	target := spec.Method
	if target == "" {
		target = "GET"
	}
	if spec.Target != nil {
		target += " " + redactor.URL(spec.Target)
	}
	model := ui.NewModel(target, opts, render, cancel)
	program := tea.NewProgram(model, tea.WithOutput(out), tea.WithInput(in), tea.WithoutSignalHandler())

	stop := make(chan struct{})
	forwarded := make(chan struct{})
	go func() {
		defer close(forwarded)
		for {
			select {
			case e := <-events:
				program.Send(ui.EventMsg(e))
			case <-stop:
				for {
					select {
					case e := <-events:
						program.Send(ui.EventMsg(e))
					default:
						return
					}
				}
			}
		}
	}()
	done := make(chan struct{})
	var run *observe.Run
	go func() {
		defer close(done)
		run = engine.Run(ctx, spec)
		evaluate(run)
		close(stop)
		<-forwarded
		program.Send(ui.DoneMsg{Run: run})
	}()

	final, err := program.Run()
	if err != nil {
		cancel()
	}
	<-done
	m, _ := final.(ui.Model)
	text := m.Final()
	if text == "" {
		if text, err = render(run); err != nil {
			return run, false, err
		}
	}
	if _, werr := io.WriteString(out, text); werr != nil && err == nil {
		err = werr
	}
	return run, m.Interrupted() || run.Status == "interrupted", err
}
