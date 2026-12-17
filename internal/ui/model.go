package ui

import (
	"context"
	"time"

	"github.com/charmbracelet/bubbles/spinner"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
)

type Options struct {
	Color   bool
	Width   int
	Verbose bool
}

type EventMsg observe.ProgressEvent

type DoneMsg struct{ Run *observe.Run }

type rowState int

const (
	rowPending rowState = iota
	rowActive
	rowDone
)

type row struct {
	state       rowState
	startedWall time.Time
	startNS     int64
	durationNS  *int64
	unavailable string
	detail      string
	err         string
}

type hopView struct {
	id       string
	url      string
	retry    int
	startNS  int64
	latestNS int64
	rows     map[observe.Phase]*row
}

type Model struct {
	target      string
	opts        Options
	render      func(*observe.Run) (string, error)
	cancel      context.CancelFunc
	spin        spinner.Model
	styles      styles
	sample      int
	samples     int
	hops        []*hopView
	final       string
	done        bool
	interrupted bool
	now         func() time.Time
}

func NewModel(target string, opts Options, render func(*observe.Run) (string, error), cancel context.CancelFunc) Model {
	if opts.Width <= 0 {
		opts.Width = 80
	}
	st := newStyles(opts.Color)
	spin := spinner.New(spinner.WithSpinner(spinner.MiniDot), spinner.WithStyle(st.active))
	return Model{target: target, opts: opts, render: render, cancel: cancel, spin: spin, styles: st, now: time.Now}
}

func (m Model) Interrupted() bool { return m.interrupted }

func (m Model) Final() string { return m.final }

func (m Model) Init() tea.Cmd { return m.spin.Tick }

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.opts.Width = msg.Width
	case tea.KeyMsg:
		if msg.Type == tea.KeyCtrlC && !m.interrupted {
			m.interrupted = true
			if m.cancel != nil {
				m.cancel()
			}
		}
	case spinner.TickMsg:
		if m.done {
			return m, nil
		}
		var cmd tea.Cmd
		m.spin, cmd = m.spin.Update(msg)
		return m, cmd
	case EventMsg:
		m.apply(observe.ProgressEvent(msg))
	case DoneMsg:
		out, err := m.render(msg.Run)
		if err != nil {
			out = "cannot render report: " + err.Error() + "\n"
		}
		m.final, m.done = out, true
		return m, tea.Quit
	}
	return m, nil
}

func (m *Model) hop(id string, at int64) *hopView {
	for _, h := range m.hops {
		if h.id == id {
			return h
		}
	}
	h := &hopView{id: id, startNS: at, latestNS: at, rows: map[observe.Phase]*row{}}
	for _, p := range observe.PhaseOrder {
		h.rows[p] = &row{}
	}
	m.hops = append(m.hops, h)
	return h
}

func (m *Model) apply(e observe.ProgressEvent) {
	switch e.Kind {
	case observe.ProgressRunStarted:
		m.samples = e.Samples
	case observe.ProgressSampleStarted:
		m.sample, m.samples, m.hops = e.Sample, e.Samples, nil
	case observe.ProgressHopStarted:
		h := m.hop(e.HopID, e.AtNS)
		h.url, h.retry = e.URL, e.RetryIndex
	case observe.ProgressPhaseStarted:
		h := m.hop(e.HopID, e.AtNS)
		if r := h.rows[e.Phase]; r != nil && r.state == rowPending {
			r.state, r.startedWall, r.startNS = rowActive, m.now(), e.AtNS
		}
		h.see(e.AtNS)
	case observe.ProgressPhaseFinished:
		h := m.hop(e.HopID, e.AtNS)
		r := h.rows[e.Phase]
		if r == nil {
			return
		}
		r.state, r.durationNS, r.unavailable, r.detail = rowDone, e.DurationNS, e.Unavailable, e.Detail
		if e.DurationNS != nil {
			r.startNS = e.AtNS - *e.DurationNS
		}
		if e.Error != nil {
			r.err = e.Error.Message
		}
		h.see(e.AtNS)
	case observe.ProgressHopFinished:
		m.hop(e.HopID, e.AtNS).see(e.AtNS)
	}
}

func (h *hopView) see(at int64) {
	if at > h.latestNS {
		h.latestNS = at
	}
}
