package observe

import "encoding/json"

type CompareSide struct {
	Source   string          `json:"source"`
	Location string          `json:"location"`
	Report   json.RawMessage `json:"report"`
}

type CompareRow struct {
	ID        string `json:"id"`
	Area      string `json:"area"`
	Field     string `json:"field"`
	Baseline  any    `json:"baseline"`
	Candidate any    `json:"candidate"`
	State     string `json:"state"`
}

type CompareTiming struct {
	Phase             Phase    `json:"phase"`
	BaselineMedianNS  *int64   `json:"baseline_median_ns"`
	CandidateMedianNS *int64   `json:"candidate_median_ns"`
	DeltaNS           *int64   `json:"delta_ns"`
	Ratio             *float64 `json:"ratio"`
	BaselineMinNS     *int64   `json:"baseline_min_ns"`
	BaselineMaxNS     *int64   `json:"baseline_max_ns"`
	CandidateMinNS    *int64   `json:"candidate_min_ns"`
	CandidateMaxNS    *int64   `json:"candidate_max_ns"`
	Notable           bool     `json:"notable"`
	Confidence        string   `json:"confidence"`
}

type Comparison struct {
	Kind          string          `json:"kind"`
	SchemaVersion string          `json:"schema_version"`
	Tool          ToolInfo        `json:"tool"`
	Baseline      CompareSide     `json:"baseline"`
	Candidate     CompareSide     `json:"candidate"`
	Rows          []CompareRow    `json:"rows"`
	Timing        []CompareTiming `json:"timing"`
	Findings      []Finding       `json:"findings"`
}
