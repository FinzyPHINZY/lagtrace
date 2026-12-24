package engine

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/probe/dnsprobe"
	"github.com/FinzyPHINZY/lagtrace/internal/probe/proxyprobe"
	"github.com/FinzyPHINZY/lagtrace/internal/security"
)

type RunSpec struct {
	Target                                                       *url.URL
	Method                                                       string
	Headers                                                      http.Header
	Body                                                         []byte
	AllowUnsafe                                                  bool
	Timeout, ConnectTimeout, TLSTimeout, DNSTimeout, TTFBTimeout time.Duration
	Samples                                                      int
	Interval                                                     time.Duration
	Retries                                                      int
	MaxRedirects                                                 int
	KeepAuthOnRedirect                                           bool
	Family                                                       dnsprobe.Family
	Resolver                                                     string
	ConnectTo                                                    string
	SNI                                                          string
	RootCAs                                                      *x509.CertPool
	ClientCert                                                   *tls.Certificate
	Insecure                                                     bool
	ForceProto                                                   string
	Proxy                                                        proxyprobe.Config
	MaxBody                                                      int64
	ExpectStatus                                                 StatusMatcher
	Redactor                                                     *security.Redactor
	Tool                                                         observe.ToolInfo
	Progress                                                     func(observe.ProgressEvent)
	Environment                                                  *observe.Environment
	resolveDNS                                                   func(context.Context, *observe.Clock, *observe.IDGen, string, dnsprobe.Options) (*observe.DNSResult, *observe.ErrorInfo)
	hopStartNS                                                   *int64
	currentConnectionID                                          string
	currentProxyInfo                                             *observe.ProxyInfo
	reuseUnavailableReason                                       string
	sampleIndex                                                  int
	clock                                                        *observe.Clock
	retryIndex                                                   int
	emitted                                                      *phaseTracker
}

type StatusMatcher interface {
	Match(code int) bool
	String() string
}

type statusMatcher struct{ ranges [][2]int }

func (m statusMatcher) Match(code int) bool {
	for _, r := range m.ranges {
		if code >= r[0] && code <= r[1] {
			return true
		}
	}
	return false
}
func (m statusMatcher) String() string {
	var parts []string
	for _, r := range m.ranges {
		if r[0] == r[1] {
			parts = append(parts, strconv.Itoa(r[0]))
		} else if r[0]%100 == 0 && r[1] == r[0]+99 {
			parts = append(parts, strconv.Itoa(r[0]/100)+"xx")
		} else {
			parts = append(parts, fmt.Sprintf("%d-%d", r[0], r[1]))
		}
	}
	return strings.Join(parts, ",")
}

func ParseStatusMatcher(s string) (StatusMatcher, error) {
	if strings.TrimSpace(s) == "" {
		return nil, errors.New("empty status matcher")
	}
	m := statusMatcher{}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if len(part) == 3 && part[1:] == "xx" && part[0] >= '1' && part[0] <= '5' {
			n := int(part[0]-'0') * 100
			m.ranges = append(m.ranges, [2]int{n, n + 99})
			continue
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < 100 || n > 599 {
			return nil, fmt.Errorf("invalid status matcher %q", part)
		}
		m.ranges = append(m.ranges, [2]int{n, n})
	}
	return m, nil
}
