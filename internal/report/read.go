package report

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
)

const maxReportBytes = 64 << 20

type InputError struct{ Reason string }

func (e *InputError) Error() string { return e.Reason }

func ReadRun(r io.Reader) (*observe.Run, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxReportBytes+1))
	if err != nil {
		return nil, &InputError{Reason: "cannot read report: " + err.Error()}
	}
	if len(data) > maxReportBytes {
		return nil, &InputError{Reason: "report is larger than 64 MB"}
	}
	var head struct {
		Kind          string          `json:"kind"`
		SchemaVersion *string         `json:"schema_version"`
		Run           json.RawMessage `json:"run"`
	}
	if err := json.Unmarshal(data, &head); err != nil {
		return nil, &InputError{Reason: "not JSON"}
	}
	if head.Kind != "" {
		return nil, &InputError{Reason: fmt.Sprintf("this is a lagtrace %s report; compare needs a diagnose report", head.Kind)}
	}
	if head.SchemaVersion == nil || head.Run == nil {
		return nil, &InputError{Reason: "not a lagtrace diagnose report"}
	}
	if *head.SchemaVersion != "1" {
		return nil, &InputError{Reason: "unsupported schema version " + *head.SchemaVersion}
	}
	var doc jsonReport
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, &InputError{Reason: "not a lagtrace diagnose report: " + err.Error()}
	}
	return &observe.Run{
		SchemaVersion: doc.SchemaVersion, Tool: doc.Tool, ID: doc.Run.ID, StartedAt: doc.Run.StartedAt,
		DurationNS: doc.Run.DurationNS, Target: doc.Run.Target, Method: doc.Run.Method, Status: doc.Run.Status,
		Insecure: doc.Run.Insecure, Vantage: doc.Run.Vantage, Environment: doc.Run.Environment,
		Samples: nonNil(doc.Samples), Aggregates: nonNilMap(doc.Aggregates), Findings: nonNil(doc.Findings),
	}, nil
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func nonNilMap(m map[observe.Phase]observe.Aggregate) map[observe.Phase]observe.Aggregate {
	if m == nil {
		return map[observe.Phase]observe.Aggregate{}
	}
	return m
}
