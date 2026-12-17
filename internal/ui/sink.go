package ui

import "github.com/FinzyPHINZY/lagtrace/internal/observe"

func NewSink(buffer int) (func(observe.ProgressEvent), <-chan observe.ProgressEvent) {
	if buffer < 1 {
		buffer = 1
	}
	ch := make(chan observe.ProgressEvent, buffer)
	send := func(e observe.ProgressEvent) {
		select {
		case ch <- e:
		default:
		}
	}
	return send, ch
}
