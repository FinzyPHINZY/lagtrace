package httpprobe

import (
	"context"
	"crypto/tls"
	"net/http"
	"strconv"
	"sync"
	"testing"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/testfix"
)

type hookCall struct {
	phase   observe.Phase
	started bool
	at      int64
}

func recordHook() (PhaseHook, func() []hookCall) {
	var mu sync.Mutex
	var calls []hookCall
	return func(p observe.Phase, started bool, at int64) {
			mu.Lock()
			calls = append(calls, hookCall{p, started, at})
			mu.Unlock()
		}, func() []hookCall {
			mu.Lock()
			defer mu.Unlock()
			return append([]hookCall(nil), calls...)
		}
}

func hookedRoundTrip(t *testing.T, session Session, target string) (*Exchange, []hookCall) {
	t.Helper()
	hook, calls := recordHook()
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	e := session.RoundTrip(WithPhaseHook(context.Background(), hook), req, 1024, 0)
	if e.Err != nil {
		t.Fatalf("exchange error %#v", e.Err)
	}
	return e, calls()
}

func assertHookOrder(t *testing.T, e *Exchange, calls []hookCall) {
	t.Helper()
	var want []hookCall
	if e.WriteStarted {
		want = append(want, hookCall{observe.PhaseRequestWrite, true, e.WriteStart})
	}
	want = append(want, []hookCall{
		{observe.PhaseRequestWrite, false, e.WriteEnd},
		{observe.PhaseTTFBWait, true, e.WriteEnd},
		{observe.PhaseTTFBWait, false, e.FirstByte},
		{observe.PhaseBodyDownload, true, e.FirstByte},
	}...)
	if len(calls) != len(want) {
		t.Fatalf("calls %#v, want %#v", calls, want)
	}
	for i := range want {
		if calls[i] != want[i] {
			t.Errorf("call %d = %#v, want %#v", i, calls[i], want[i])
		}
	}
}

func TestPhaseHookOrderH1(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 16}, testfix.PlainHTTP)
	session, url := newH1(t, server)
	defer session.Close()
	e, calls := hookedRoundTrip(t, session, url)
	assertHookOrder(t, e, calls)
}

func TestPhaseHookOrderH2(t *testing.T) {
	ca := testfix.NewCA(t)
	cert := ca.Issue(testfix.CertValid, "localhost")
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 16, Cert: &cert}, testfix.TLSH2)
	conn, err := tls.Dial("tcp", server.Addr().String(), &tls.Config{RootCAs: ca.Pool(), ServerName: "localhost", NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	session, err := NewSession(observe.NewClock(), conn, "h2", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	e, calls := hookedRoundTrip(t, session, "https://localhost:"+strconv.Itoa(int(server.Addr().Port()))+"/")
	assertHookOrder(t, e, calls)
}

func TestPhaseHookAbsentIsNoop(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 16}, testfix.PlainHTTP)
	session, url := newH1(t, server)
	defer session.Close()
	e := roundTrip(t, session, url, 1024, 0)
	if e.Err != nil || !e.WriteStarted || !e.WriteDone || !e.FirstByteSeen || !e.BodyDone {
		t.Fatalf("exchange %#v", e)
	}
}
