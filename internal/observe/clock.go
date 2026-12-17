package observe

import "time"

// Clock measures offsets from the start of a run.
type Clock struct {
	start time.Time
	now   func() time.Time
}

func NewClock() *Clock {
	return &Clock{start: time.Now()}
}

func NewClockWith(start time.Time, now func() time.Time) *Clock {
	return &Clock{start: start, now: now}
}

// Now returns the monotonic elapsed time in nanoseconds.
func (c *Clock) Now() int64 {
	if c.now != nil {
		return c.now().Sub(c.start).Nanoseconds()
	}
	return time.Since(c.start).Nanoseconds()
}

// Start returns the run's wall-clock start in UTC.
func (c *Clock) Start() time.Time {
	return c.start.UTC()
}
