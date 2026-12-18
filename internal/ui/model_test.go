package ui

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/bubbles/spinner"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
)

func ms(n int64) *int64 { v := n * 1_000_000; return &v }

func newTestModel(opts Options) Model {
	return NewModel("GET https://example.test/", opts, func(*observe.Run) (string, error) { return "FINAL", nil }, func() {})
}

func feed(m Model, msgs ...tea.Msg) Model {
	for _, msg := range msgs {
		next, _ := m.Update(msg)
		m = next.(Model)
	}
	return m
}

func ev(kind observe.ProgressKind, phase observe.Phase) EventMsg {
	return EventMsg(observe.ProgressEvent{Kind: kind, HopID: "hop_1", Phase: phase, Sample: 1, Samples: 1})
}

func started(phase observe.Phase, at int64) EventMsg {
	e := ev(observe.ProgressPhaseStarted, phase)
	e.AtNS = at
	return e
}

func finished(phase observe.Phase, startMS, durMS int64) EventMsg {
	e := ev(observe.ProgressPhaseFinished, phase)
	e.DurationNS = ms(durMS)
	e.AtNS = (startMS + durMS) * 1_000_000
	return e
}

func baseEvents() []tea.Msg {
	hop := ev(observe.ProgressHopStarted, "")
	hop.URL = "https://example.test/"
	return []tea.Msg{ev(observe.ProgressRunStarted, ""), ev(observe.ProgressSampleStarted, ""), hop}
}

func rowOf(view, label string) string {
	for _, line := range strings.Split(view, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), label) {
			return line
		}
	}
	return ""
}

func hasSpinnerFrame(s string) bool {
	for _, f := range spinner.MiniDot.Frames {
		if strings.Contains(s, f) {
			return true
		}
	}
	return false
}

func TestSinkDropsWhenFull(t *testing.T) {
	send, events := NewSink(1)
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		send(observe.ProgressEvent{Kind: observe.ProgressRunStarted})
		send(observe.ProgressEvent{Kind: observe.ProgressRunFinished})
	}()
	select {
	case <-sent:
	case <-time.After(5 * time.Second):
		t.Fatal("send blocked")
	}
	if got := (<-events).Kind; got != observe.ProgressRunStarted || len(events) != 0 {
		t.Fatalf("got %s, %d left", got, len(events))
	}
}

func TestModelPendingAndActiveRows(t *testing.T) {
	m := feed(newTestModel(Options{Width: 100}), append(baseEvents(), started(observe.PhaseDNS, 0))...)
	v := m.View()
	if !hasSpinnerFrame(rowOf(v, "DNS lookup")) || !strings.Contains(rowOf(v, "TCP connect"), "·") {
		t.Fatal(v)
	}
}

func TestModelFinishedRowShowsDuration(t *testing.T) {
	m := feed(newTestModel(Options{Width: 100}), append(baseEvents(), started(observe.PhaseDNS, 0), finished(observe.PhaseDNS, 0, 12))...)
	if row := rowOf(m.View(), "DNS lookup"); !strings.Contains(row, "12 ms") || hasSpinnerFrame(row) {
		t.Fatal(row)
	}
}

func TestModelUnavailableShowsDash(t *testing.T) {
	e := ev(observe.ProgressPhaseFinished, observe.PhaseDNS)
	e.Unavailable = "ip_literal"
	m := feed(newTestModel(Options{Width: 100}), append(baseEvents(), e)...)
	if row := rowOf(m.View(), "DNS lookup"); !strings.Contains(row, "—") {
		t.Fatal(row)
	}
}

func TestModelFailedRowShowsError(t *testing.T) {
	e := ev(observe.ProgressPhaseFinished, observe.PhaseTLS)
	e.DurationNS = ms(3)
	e.Error = &observe.ErrorInfo{Category: observe.ErrorTLSVerify, Phase: observe.PhaseTLS, Message: "bad cert"}
	m := feed(newTestModel(Options{Width: 100}), append(baseEvents(), e)...)
	if row := rowOf(m.View(), "TLS handshake"); !strings.Contains(row, "✗ bad cert") {
		t.Fatal(row)
	}
}

func TestModelSamplesProgress(t *testing.T) {
	s := ev(observe.ProgressSampleStarted, "")
	s.Sample, s.Samples = 3, 10
	m := feed(newTestModel(Options{Width: 100}), ev(observe.ProgressRunStarted, ""), s)
	if v := m.View(); !strings.Contains(v, "sample 3/10") {
		t.Fatal(v)
	}
}

func TestModelRedirectHeader(t *testing.T) {
	second := ev(observe.ProgressHopStarted, "")
	second.HopID, second.URL = "hop_2", "https://example.test/next"
	m := feed(newTestModel(Options{Width: 100}), append(baseEvents(), second)...)
	if v := m.View(); !strings.Contains(v, "hop 2 · https://example.test/next") {
		t.Fatal(v)
	}
}

func TestModelNarrowWidthDropsBars(t *testing.T) {
	msgs := append(baseEvents(), tea.WindowSizeMsg{Width: 60, Height: 20}, finished(observe.PhaseDNS, 0, 10), finished(observe.PhaseTCPConnect, 10, 10))
	if v := feed(newTestModel(Options{Width: 100}), msgs...).View(); strings.Contains(v, "█") {
		t.Fatal(v)
	}
	wide := feed(newTestModel(Options{Width: 100}), append(baseEvents(), finished(observe.PhaseDNS, 0, 10), finished(observe.PhaseTCPConnect, 10, 10))...)
	if !strings.Contains(wide.View(), "█") {
		t.Fatal(wide.View())
	}
}

func TestModelEscapesHostileStrings(t *testing.T) {
	tlsDone := finished(observe.PhaseTLS, 0, 5)
	tlsDone.Detail = "TLS 1.3 · h2\x1b[2J"
	tcp := ev(observe.ProgressPhaseFinished, observe.PhaseTCPConnect)
	tcp.DurationNS = ms(1)
	tcp.Error = &observe.ErrorInfo{Phase: observe.PhaseTCPConnect, Message: "x\x1b]0;t\a"}
	hop := ev(observe.ProgressHopStarted, "")
	hop.HopID, hop.URL = "hop_2", "https://evil/\x1b[31m"
	for _, color := range []bool{false, true} {
		v := feed(newTestModel(Options{Width: 100, Color: color}), append(baseEvents(), tlsDone, tcp, hop)...).View()
		if strings.ContainsAny(v, "\a") || strings.Contains(v, "\x1b[2J") || strings.Contains(v, "\x1b]") || strings.Contains(v, "evil/\x1b") {
			t.Fatalf("color=%v %q", color, v)
		}
	}
}

func TestModelDoneRendersFinalFrame(t *testing.T) {
	m := feed(newTestModel(Options{Width: 100}), baseEvents()...)
	next, cmd := m.Update(DoneMsg{Run: &observe.Run{}})
	done := next.(Model)
	if done.View() != "" || done.Final() != "FINAL" || cmd == nil {
		t.Fatalf("view %q final %q", done.View(), done.Final())
	}
	if _, ok := cmd().(tea.QuitMsg); !ok {
		t.Fatal("not quit")
	}
}

func TestModelCtrlCCancels(t *testing.T) {
	calls := 0
	m := NewModel("GET https://example.test/", Options{Width: 100}, func(*observe.Run) (string, error) { return "FINAL", nil }, context.CancelFunc(func() { calls++ }))
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	m = next.(Model)
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	m = next.(Model)
	if calls != 1 || !m.Interrupted() {
		t.Fatalf("calls %d interrupted %v", calls, m.Interrupted())
	}
	if cmd != nil {
		if _, ok := cmd().(tea.QuitMsg); ok {
			t.Fatal("quit before DoneMsg")
		}
	}
}

func TestModelNoColor(t *testing.T) {
	m := feed(newTestModel(Options{Width: 100, Color: false}), append(baseEvents(), started(observe.PhaseDNS, 0), finished(observe.PhaseDNS, 0, 12), started(observe.PhaseTCPConnect, 12_000_000))...)
	if v := m.View(); strings.Contains(v, "\x1b[") {
		t.Fatalf("%q", v)
	}
}

func TestModelRowsFitWidth(t *testing.T) {
	tlsDone := finished(observe.PhaseTLS, 1, 5)
	tlsDone.Detail = "TLS 1.3 · h2"
	tcp := finished(observe.PhaseTCPConnect, 0, 1)
	ttfb := ev(observe.ProgressPhaseFinished, observe.PhaseTTFBWait)
	ttfb.DurationNS = ms(30)
	ttfb.AtNS = 40_000_000
	ttfb.Error = &observe.ErrorInfo{Phase: observe.PhaseTTFBWait, Message: "read tcp 127.0.0.1:50000->127.0.0.1:443: connection reset by peer"}
	for _, width := range []int{70, 80, 100, 160} {
		m := feed(newTestModel(Options{Width: width, Color: true}), append(baseEvents(), tcp, tlsDone, ttfb)...)
		for _, line := range strings.Split(m.View(), "\n")[1:] {
			if w := lipgloss.Width(line); w > width {
				t.Fatalf("width %d: line is %d wide: %q", width, w, line)
			}
		}
	}
}
