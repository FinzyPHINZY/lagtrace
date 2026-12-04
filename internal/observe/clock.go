package observe

import "time"

// Clock measures offsets from the start of a run.
type Clock struct {
	start time.Time
}

func NewClock() *Clock {
	return &Clock{start: time.Now()}
}

// Now returns the monotonic elapsed time in nanoseconds.
func (c *Clock) Now() int64 {
	return time.Since(c.start).Nanoseconds()
}

// Start returns the run's wall-clock start in UTC.
func (c *Clock) Start() time.Time {
	return c.start.UTC()
}
