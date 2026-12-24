package tcpprobe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/probe/dnsprobe"
)

type Options struct {
	Stagger     time.Duration
	MaxAttempts int
	Timeout     time.Duration
	Family      dnsprobe.Family
}

type dialResult struct {
	index   int
	conn    net.Conn
	attempt observe.ConnectAttempt
}

func Dial(ctx context.Context, clk *observe.Clock, ids *observe.IDGen, addrs []netip.Addr, port uint16, opts Options) (net.Conn, []observe.ConnectAttempt, *observe.ErrorInfo) {
	return dialWith(ctx, clk, ids, addrs, port, opts, (&net.Dialer{}).DialContext)
}

func dialWith(ctx context.Context, clk *observe.Clock, ids *observe.IDGen, addrs []netip.Addr, port uint16, opts Options, dial func(context.Context, string, string) (net.Conn, error)) (net.Conn, []observe.ConnectAttempt, *observe.ErrorInfo) {
	if ctx == nil {
		ctx = context.Background()
	}
	if clk == nil {
		clk = observe.NewClock()
	}
	if ids == nil {
		ids = &observe.IDGen{}
	}
	stagger := opts.Stagger
	if stagger <= 0 {
		stagger = 250 * time.Millisecond
	}
	maxAttempts := opts.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = 16
	}
	ordered := Interleave(addrs, opts.Family)
	if len(ordered) > maxAttempts {
		ordered = ordered[:maxAttempts]
	}
	if len(ordered) == 0 {
		return nil, []observe.ConnectAttempt{}, &observe.ErrorInfo{Category: observe.ErrorConnectFailure, Phase: observe.PhaseTCPConnect, Message: "no addresses to connect to"}
	}

	var dialCtx context.Context
	var cancel context.CancelFunc
	if opts.Timeout > 0 {
		dialCtx, cancel = context.WithTimeout(ctx, opts.Timeout)
	} else {
		dialCtx, cancel = context.WithCancel(ctx)
	}
	defer cancel()
	results := make(chan dialResult, len(ordered))
	attempts := make([]*observe.ConnectAttempt, len(ordered))
	started, active := 0, 0
	var timer *time.Timer
	var timerC <-chan time.Time
	launch := func() {
		index := started
		started++
		active++
		addr := ordered[index]
		start := clk.Now()
		ap := netip.AddrPortFrom(addr, port)
		record := observe.ConnectAttempt{ID: ids.Next("connect"), Address: ap, Family: familyName(addr), StartNS: start}
		go func() {
			conn, err := dial(dialCtx, "tcp", net.JoinHostPort(addr.String(), strconv.Itoa(int(port))))
			end := clk.Now()
			record.EndNS = end
			if conn != nil {
				record.Outcome = observe.ConnectConnected
				if conn.LocalAddr() != nil {
					record.LocalAddr = conn.LocalAddr().String()
				}
			}
			if err != nil {
				record.Error = err.Error()
				record.Outcome = classifyAttemptError(err, dialCtx.Err())
			}
			results <- dialResult{index: index, conn: conn, attempt: record}
		}()
		if started < len(ordered) {
			if timer != nil {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
			}
			timer = time.NewTimer(stagger)
			timerC = timer.C
		} else {
			timerC = nil
		}
	}
	launch()
	completed := 0
	var winner net.Conn
	ctxDone := dialCtx.Done()
	for winner == nil && (completed < started || started < len(ordered)) {
		select {
		case result := <-results:
			active--
			completed++
			record := result.attempt
			attempts[result.index] = &record
			if result.conn != nil && dialCtx.Err() == nil {
				winner = result.conn
				cancel()
				ctxDone = nil
				if timer != nil {
					timer.Stop()
					timerC = nil
				}
				for active > 0 {
					late := <-results
					active--
					completed++
					record := late.attempt
					record.Outcome = observe.ConnectCancelledLostRace
					if record.Error == "" {
						record.Error = "connection lost the race"
					}
					attempts[late.index] = &record
					if late.conn != nil {
						_ = late.conn.Close()
					}
				}
				break
			}
			if result.conn != nil {
				_ = result.conn.Close()
			}
			if started < len(ordered) && dialCtx.Err() == nil {
				if timer != nil {
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
				}
				timerC = nil
				launch()
			}
		case <-timerC:
			timerC = nil
			if started < len(ordered) {
				launch()
			}
		case <-ctxDone:
			cancel()
			ctxDone = nil
			if timer != nil {
				timer.Stop()
				timerC = nil
			}
			for active > 0 {
				result := <-results
				active--
				completed++
				record := result.attempt
				attempts[result.index] = &record
				if result.conn != nil {
					_ = result.conn.Close()
				}
			}
		}
		if ctxDone == nil && winner == nil && active == 0 {
			break
		}
	}
	if timer != nil {
		timer.Stop()
	}
	report := make([]observe.ConnectAttempt, 0, started)
	for i := 0; i < started; i++ {
		if attempts[i] != nil {
			report = append(report, *attempts[i])
		}
	}
	if winner != nil {
		return winner, report, nil
	}
	if errors.Is(dialCtx.Err(), context.DeadlineExceeded) {
		return nil, report, &observe.ErrorInfo{Category: observe.ErrorConnectTimeout, Phase: observe.PhaseTCPConnect, Message: "TCP connect timed out"}
	}
	if ctx.Err() != nil {
		return nil, report, &observe.ErrorInfo{Category: observe.ErrorCancelled, Phase: observe.PhaseTCPConnect, Message: "TCP connect cancelled"}
	}
	category := aggregateError(report)
	return nil, report, &observe.ErrorInfo{Category: category, Phase: observe.PhaseTCPConnect, Message: fmt.Sprintf("could not connect to any of %d addresses", len(report))}
}

func classifyAttemptError(err, errorCtx error) observe.ConnectOutcome {
	if errors.Is(errorCtx, context.DeadlineExceeded) {
		return observe.ConnectTimeout
	}
	if errors.Is(errorCtx, context.Canceled) {
		return observe.ConnectCancelledLostRace
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return observe.ConnectTimeout
	}
	if isRefused(err) {
		return observe.ConnectRefused
	}
	if isUnreachable(err) {
		return observe.ConnectUnreachable
	}
	return observe.ConnectError
}

func aggregateError(attempts []observe.ConnectAttempt) observe.ErrorCategory {
	if len(attempts) == 0 {
		return observe.ErrorConnectFailure
	}
	allRefused, allUnreachable, allTimeout := true, true, true
	for _, attempt := range attempts {
		allRefused = allRefused && attempt.Outcome == observe.ConnectRefused
		allUnreachable = allUnreachable && attempt.Outcome == observe.ConnectUnreachable
		allTimeout = allTimeout && attempt.Outcome == observe.ConnectTimeout
	}
	if allRefused {
		return observe.ErrorConnectRefused
	}
	if allUnreachable {
		return observe.ErrorConnectUnreachable
	}
	// The dialer can report its deadline before the context does.
	if allTimeout {
		return observe.ErrorConnectTimeout
	}
	return observe.ErrorConnectFailure
}

func familyName(addr netip.Addr) string {
	if addr.Unmap().Is4() {
		return "ipv4"
	}
	return "ipv6"
}
