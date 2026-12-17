package observe

type ProgressKind string

const (
	ProgressRunStarted     ProgressKind = "run_started"
	ProgressSampleStarted  ProgressKind = "sample_started"
	ProgressHopStarted     ProgressKind = "hop_started"
	ProgressPhaseStarted   ProgressKind = "phase_started"
	ProgressPhaseFinished  ProgressKind = "phase_finished"
	ProgressHopFinished    ProgressKind = "hop_finished"
	ProgressSampleFinished ProgressKind = "sample_finished"
	ProgressRunFinished    ProgressKind = "run_finished"
)

type ProgressEvent struct {
	Kind        ProgressKind
	Sample      int
	Samples     int
	HopID       string
	URL         string
	RetryIndex  int
	Phase       Phase
	AtNS        int64
	DurationNS  *int64
	Unavailable string
	Detail      string
	Error       *ErrorInfo
}
