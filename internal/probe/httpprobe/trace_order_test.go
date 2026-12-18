package httpprobe

import (
	"net/http/httptrace"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
)

func tracedEvents() (*httptrace.ClientTrace, *timingEvents, *[]hookCall) {
	calls := &[]hookCall{}
	var mu sync.Mutex
	hook := func(phase observe.Phase, started bool, at int64) {
		mu.Lock()
		defer mu.Unlock()
		*calls = append(*calls, hookCall{phase, started, at})
	}
	events := &timingEvents{}
	trace, _ := makeTrace(observe.NewClock(), events, 0, func() {}, new(atomic.Bool), new(atomic.Bool), hook)
	return trace, events, calls
}

func TestFirstByteReportedBeforeWriteEnd(t *testing.T) {
	trace, events, calls := tracedEvents()
	trace.GotConn(httptrace.GotConnInfo{})
	trace.GotFirstResponseByte()
	early := &Exchange{}
	events.copyTo(early)
	assertHookOrder(t, early, *calls)
	if !early.WriteDone || early.WriteEnd != early.FirstByte {
		t.Fatalf("write done %v end %d first byte %d", early.WriteDone, early.WriteEnd, early.FirstByte)
	}
	trace.WroteRequest(httptrace.WroteRequestInfo{})
	late := &Exchange{}
	events.copyTo(late)
	assertHookOrder(t, late, *calls)
	if late.WriteEnd != early.WriteEnd {
		t.Fatalf("write end moved from %d to %d after the first byte", early.WriteEnd, late.WriteEnd)
	}
}

func TestHookOrderWithConcurrentEvents(t *testing.T) {
	for range 2000 {
		trace, events, calls := tracedEvents()
		trace.GotConn(httptrace.GotConnInfo{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); trace.WroteRequest(httptrace.WroteRequestInfo{}) }()
		go func() { defer wg.Done(); trace.GotFirstResponseByte() }()
		wg.Wait()
		e := &Exchange{}
		events.copyTo(e)
		assertHookOrder(t, e, *calls)
		if t.Failed() {
			return
		}
	}
}
