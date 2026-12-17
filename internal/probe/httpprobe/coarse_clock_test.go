package httpprobe

import (
	"context"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/testfix"
)

func frozenClock() *observe.Clock {
	at := time.Now()
	return observe.NewClockWith(at, func() time.Time { return at })
}

func TestFrozenClockStillRecordsExchange(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 16}, testfix.PlainHTTP)
	conn, err := net.Dial("tcp", server.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	session, err := NewSession(frozenClock(), conn, "", nil)
	if err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	defer session.Close()
	hook, calls := recordHook()
	req, _ := http.NewRequest(http.MethodGet, "http://"+server.Addr().String()+"/", nil)
	e := session.RoundTrip(WithPhaseHook(context.Background(), hook), req, 1024, 0)
	if e.Err != nil {
		t.Fatalf("exchange error %#v", e.Err)
	}
	if !e.WriteStarted || !e.WriteDone || !e.FirstByteSeen || !e.BodyDone {
		t.Fatalf("exchange flags %#v", e)
	}
	if got := len(calls()); got != 5 {
		t.Fatalf("hook calls %d: %#v", got, calls())
	}
}
