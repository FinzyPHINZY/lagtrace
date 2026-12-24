package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/probe/httpprobe"
	"github.com/FinzyPHINZY/lagtrace/internal/security"
)

type jsonReport struct {
	SchemaVersion string                              `json:"schema_version"`
	Tool          observe.ToolInfo                    `json:"tool"`
	Run           runMetadata                         `json:"run"`
	Samples       []observe.Sample                    `json:"samples"`
	Aggregates    map[observe.Phase]observe.Aggregate `json:"aggregates"`
	Findings      []observe.Finding                   `json:"findings"`
}

type runMetadata struct {
	ID          string               `json:"id"`
	StartedAt   time.Time            `json:"started_at"`
	DurationNS  int64                `json:"duration_ns"`
	Target      string               `json:"target"`
	Method      string               `json:"method"`
	Status      string               `json:"status"`
	Insecure    bool                 `json:"insecure"`
	Vantage     observe.Vantage      `json:"vantage"`
	Environment *observe.Environment `json:"environment,omitempty"`
}

func WriteJSON(w io.Writer, run *observe.Run, redactor *security.Redactor) error {
	if w == nil {
		return errors.New("JSON output writer is nil")
	}
	if run == nil {
		return errors.New("run is nil")
	}
	if redactor == nil {
		redactor = security.NewRedactor(nil, nil)
	}
	copyRun, err := cloneRun(run)
	if err != nil {
		return err
	}
	redactRun(copyRun, redactor)
	output := jsonReport{
		SchemaVersion: copyRun.SchemaVersion,
		Tool:          copyRun.Tool,
		Run:           runMetadata{ID: copyRun.ID, StartedAt: copyRun.StartedAt, DurationNS: copyRun.DurationNS, Target: copyRun.Target, Method: copyRun.Method, Status: copyRun.Status, Insecure: copyRun.Insecure, Vantage: copyRun.Vantage, Environment: copyRun.Environment},
		Samples:       copyRun.Samples,
		Aggregates:    copyRun.Aggregates,
		Findings:      copyRun.Findings,
	}
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(output)
}

func cloneRun(run *observe.Run) (*observe.Run, error) {
	encoded, err := json.Marshal(run)
	if err != nil {
		return nil, err
	}
	var copy observe.Run
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&copy); err != nil {
		return nil, err
	}
	return &copy, nil
}

func redactRun(run *observe.Run, r *security.Redactor) {
	run.Target = redactURL(r, run.Target, nil)
	for si := range run.Samples {
		for hi := range run.Samples[si].Hops {
			h := &run.Samples[si].Hops[hi]
			redactHop(h, r)
		}
	}
	redactFindings(run.Findings, r)
	redactEnvironment(run.Environment, r)
}

func redactEnvironment(env *observe.Environment, r *security.Redactor) {
	if env == nil {
		return
	}
	for i := range env.ProxyEnv {
		v := &env.ProxyEnv[i]
		if strings.EqualFold(v.Name, "NO_PROXY") {
			v.Value = r.Text(v.Value)
			continue
		}
		v.Value = r.URLString(security.ProxyValue(v.Value))
	}
}

func redactHop(h *observe.Hop, r *security.Redactor) {
	allowedHeaders := map[string]struct{}{}
	for _, name := range strings.Split(httpprobe.AllowedHeaders, ",") {
		allowedHeaders[http.CanonicalHeaderKey(strings.TrimSpace(name))] = struct{}{}
	}
	baseURL, _ := url.Parse(h.URL)
	h.URL = redactURL(r, h.URL, nil)
	if h.Error != nil {
		h.Error.Message = r.URLString(h.Error.Message)
	}
	if h.Proxy != nil {
		h.Proxy.URL = redactURL(r, h.Proxy.URL, nil)
	}
	for i := range h.ConnectAttempts {
		h.ConnectAttempts[i].Error = r.URLString(h.ConnectAttempts[i].Error)
	}
	if h.DNS != nil {
		h.DNS.Server = r.Text(h.DNS.Server)
		for i := range h.DNS.Queries {
			q := &h.DNS.Queries[i]
			q.Server = r.Text(q.Server)
			if q.Error != nil {
				q.Error.Message = r.URLString(q.Error.Message)
			}
		}
	}
	if h.TLS != nil {
		h.TLS.ServerName = r.Text(h.TLS.ServerName)
		for i := range h.TLS.Chain {
			c := &h.TLS.Chain[i]
			c.Subject = r.Text(c.Subject)
			c.Issuer = r.Text(c.Issuer)
			for j := range c.SANs {
				c.SANs[j] = r.Text(c.SANs[j])
			}
		}
		if h.TLS.VerifyError != nil {
			h.TLS.VerifyError.Detail = r.URLString(h.TLS.VerifyError.Detail)
		}
	}
	if h.HTTP != nil {
		h.HTTP.StatusText = r.Text(h.HTTP.StatusText)
		h.HTTP.Location = redactURL(r, h.HTTP.Location, baseURL)
		for name, value := range h.HTTP.Headers {
			canonical := http.CanonicalHeaderKey(name)
			if _, ok := allowedHeaders[canonical]; !ok {
				delete(h.HTTP.Headers, name)
				continue
			}
			if canonical == "Location" {
				h.HTTP.Headers[name] = redactURL(r, value, baseURL)
			} else {
				h.HTTP.Headers[name] = r.Header(canonical, value)
			}
		}
	}
}

func redactFindings(findings []observe.Finding, r *security.Redactor) {
	for i := range findings {
		f := &findings[i]
		f.Summary = r.URLString(f.Summary)
		f.Explanation = r.URLString(f.Explanation)
		for j := range f.Limitations {
			f.Limitations[j] = r.URLString(f.Limitations[j])
		}
		for j := range f.Next {
			f.Next[j] = redactURL(r, f.Next[j], nil)
		}
	}
}

func redactURL(r *security.Redactor, value string, base *url.URL) string {
	if value == "" {
		return ""
	}
	u, err := url.Parse(value)
	if err != nil {
		return r.URLString(value)
	}
	if u.IsAbs() {
		return r.URL(u)
	}
	if base != nil {
		return r.URL(base.ResolveReference(u))
	}
	return r.URLString(value)
}
