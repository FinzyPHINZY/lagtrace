package tcpprobe

import (
	"context"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/probe/dnsprobe"
	"github.com/FinzyPHINZY/lagtrace/internal/testfix"
	"go.uber.org/goleak"
)

func TestMain(m *testing.M) { goleak.VerifyTestMain(m) }

func TestInterleave(t *testing.T) {
	v4a, v4b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	v6a, v6b := netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")
	got := Interleave([]netip.Addr{v4a, v4b, v6a, v6b}, dnsprobe.FamilyAny)
	want := []netip.Addr{v6a, v4a, v6b, v4b}
	if !equalAddrs(got, want) {
		t.Fatalf("Interleave = %v, want %v", got, want)
	}
	got = Interleave([]netip.Addr{v4a, v4b, v6a, v6b}, dnsprobe.FamilyIPv4)
	want = []netip.Addr{v4a, v4b}
	if !equalAddrs(got, want) {
		t.Fatalf("IPv4 Interleave = %v, want %v", got, want)
	}
}

func TestDialFirstWins(t *testing.T) {
	listener := listen4(t)
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			accepted <- conn
		}
	}()
	addr := listener.Addr().(*net.TCPAddr).AddrPort().Addr()
	conn, attempts, errInfo := Dial(context.Background(), observe.NewClock(), &observe.IDGen{}, []netip.Addr{addr}, uint16(listener.Addr().(*net.TCPAddr).AddrPort().Port()), Options{})
	if errInfo != nil {
		t.Fatalf("Dial error = %#v", errInfo)
	}
	defer conn.Close()
	if len(attempts) != 1 || attempts[0].Outcome != observe.ConnectConnected || attempts[0].LocalAddr == "" {
		t.Fatalf("attempts = %#v, want connected with local address", attempts)
	}
	if _, err := conn.Write([]byte("x")); err != nil {
		t.Fatalf("write on returned connection: %v", err)
	}
	select {
	case peer := <-accepted:
		defer peer.Close()
		b := make([]byte, 1)
		if _, err := io.ReadFull(peer, b); err != nil || b[0] != 'x' {
			t.Fatalf("accepted connection read %q, %v", b, err)
		}
	case <-time.After(time.Second):
		t.Fatal("listener did not accept winner")
	}
}

func TestDialStaggerAndLoser(t *testing.T) {
	requireLoopbackAlias(t)
	var deltas []time.Duration
	for i := 0; i < 3; i++ {
		t.Run("attempt", func(t *testing.T) {
			deltas = append(deltas, testDialStaggerAndLoser(t))
		})
	}
	if len(deltas) != 3 {
		t.Fatalf("got %d measurements, want 3", len(deltas))
	}
	slices.Sort(deltas)
	if median := deltas[len(deltas)/2]; median >= 300*time.Millisecond {
		t.Errorf("median start delta = %s, want under 300ms; all %v", median, deltas)
	}
}

func TestNoLeakedConns(t *testing.T) {
	testDialStaggerAndLoser(t)
}

func testDialStaggerAndLoser(t *testing.T) time.Duration {
	t.Helper()
	requireLoopbackAlias(t)
	blackhole := testfix.BlackholeAddr(t)
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2), Port: int(blackhole.Port())})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	var accepted atomic.Int32
	go func() {
		c, err := listener.Accept()
		if err == nil {
			accepted.Add(1)
			_ = c.Close()
		}
	}()
	clock := observe.NewClock()
	conn, attempts, errInfo := Dial(context.Background(), clock, &observe.IDGen{}, []netip.Addr{blackhole.Addr(), listener.Addr().(*net.TCPAddr).AddrPort().Addr()}, uint16(listener.Addr().(*net.TCPAddr).AddrPort().Port()), Options{Family: dnsprobe.FamilyIPv4})
	if errInfo != nil {
		t.Fatalf("Dial error = %#v", errInfo)
	}
	_ = conn.Close()
	if len(attempts) != 2 {
		t.Fatalf("got %d attempts, want 2: %#v", len(attempts), attempts)
	}
	delta := time.Duration(attempts[1].StartNS - attempts[0].StartNS)
	if delta < 250*time.Millisecond {
		t.Errorf("start delta = %s, want at least 250ms", delta)
	}
	if attempts[0].Outcome != observe.ConnectCancelledLostRace || attempts[1].Outcome != observe.ConnectConnected {
		t.Errorf("attempt outcomes = %q, %q", attempts[0].Outcome, attempts[1].Outcome)
	}
	time.Sleep(100 * time.Millisecond)
	if got := accepted.Load(); got != 1 {
		t.Errorf("accepted %d winner connections, want exactly one", got)
	}
	return delta
}

func TestDialRefusedMovesOnImmediately(t *testing.T) {
	requireLoopbackAlias(t)
	listener := listen4(t)
	peer := make(chan net.Conn, 1)
	go func() {
		c, err := listener.Accept()
		if err == nil {
			peer <- c
		}
	}()
	valid := listener.Addr().(*net.TCPAddr).AddrPort()
	refused := netip.MustParseAddr("127.0.0.2")
	conn, attempts, errInfo := Dial(context.Background(), observe.NewClock(), &observe.IDGen{}, []netip.Addr{refused, valid.Addr()}, uint16(valid.Port()), Options{Family: dnsprobe.FamilyIPv4, Stagger: 250 * time.Millisecond})
	if errInfo != nil {
		t.Fatalf("Dial error = %#v", errInfo)
	}
	defer conn.Close()
	if len(attempts) != 2 || attempts[0].Outcome != observe.ConnectRefused || attempts[1].Outcome != observe.ConnectConnected {
		t.Fatalf("attempts = %#v", attempts)
	}
	if d := attempts[1].StartNS - attempts[0].EndNS; d >= int64(50*time.Millisecond) {
		t.Errorf("next attempt waited %s after refusal", time.Duration(d))
	}
	select {
	case c := <-peer:
		_ = c.Close()
	case <-time.After(time.Second):
		t.Fatal("winner not accepted")
	}
}

func TestDialAllRefused(t *testing.T) {
	requireLoopbackAlias(t)
	first := closedPort(t)
	second := netip.MustParseAddr("127.0.0.2")
	_, attempts, errInfo := Dial(context.Background(), observe.NewClock(), &observe.IDGen{}, []netip.Addr{first.Addr(), second}, uint16(first.Port()), Options{Family: dnsprobe.FamilyIPv4})
	if errInfo == nil || errInfo.Category != observe.ErrorConnectRefused {
		t.Fatalf("error = %#v, want connect_refused", errInfo)
	}
	if len(attempts) != 2 || attempts[0].Outcome != observe.ConnectRefused || attempts[1].Outcome != observe.ConnectRefused {
		t.Fatalf("attempts = %#v", attempts)
	}
}

func TestDialTimeout(t *testing.T) {
	start := time.Now()
	_, attempts, errInfo := dialWith(context.Background(), observe.NewClock(), &observe.IDGen{}, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, 9, Options{Family: dnsprobe.FamilyIPv4, Timeout: 300 * time.Millisecond}, func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	if time.Since(start) >= 600*time.Millisecond {
		t.Errorf("Dial took %s, want <600ms", time.Since(start))
	}
	if errInfo == nil || errInfo.Category != observe.ErrorConnectTimeout {
		t.Fatalf("error = %#v, want connect_timeout", errInfo)
	}
	if len(attempts) != 1 || attempts[0].Outcome != observe.ConnectTimeout {
		t.Fatalf("attempts = %#v", attempts)
	}
}

func requireLoopbackAlias(t *testing.T) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.2:0")
	if err != nil {
		t.Skipf("127.0.0.2 is not a local address (%v); on macOS run: sudo ifconfig lo0 alias 127.0.0.2 up", err)
	}
	_ = l.Close()
}

func listen4(t *testing.T) *net.TCPListener {
	t.Helper()
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func closedPort(t *testing.T) netip.AddrPort {
	t.Helper()
	l := listen4(t)
	ap := l.Addr().(*net.TCPAddr).AddrPort()
	_ = l.Close()
	return ap
}
func equalAddrs(a, b []netip.Addr) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
