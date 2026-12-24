package observe

type DoctorCheck struct {
	ID      string `json:"id"`
	Status  string `json:"status"`
	Summary string `json:"summary"`
	Detail  string `json:"detail"`
}

type DoctorReport struct {
	Kind          string        `json:"kind"`
	SchemaVersion string        `json:"schema_version"`
	Tool          ToolInfo      `json:"tool"`
	Vantage       Vantage       `json:"vantage"`
	Environment   Environment   `json:"environment"`
	Checks        []DoctorCheck `json:"checks"`
}
