package security

import (
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// Mask marks sensitive data omitted from diagnostic output.
const Mask = "[REDACTED]"

const defaultQueryParams = "token access_token refresh_token id_token key apikey api_key secret client_secret password passwd pwd sig signature auth authorization session sessionid jwt code"

// Match apostrophes only within a userinfo prefix ending at an @.
const apostropheUserinfo = `[a-zA-Z0-9._~!$&()*+,;=:%@-]*'[a-zA-Z0-9._~!$&'()*+,;=:%@-]*@`

var (
	urlPattern  = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://(?:` + apostropheUserinfo + `[^\s"'<>]*|[^\s"'<>]+)`)
	encodedMask = url.QueryEscape(Mask)
)

// Redactor masks common credential fields and caller-supplied secrets.
type Redactor struct {
	queryParams map[string]struct{}
	secrets     *strings.Replacer
}

func NewRedactor(extraParams []string, secretValues []string) *Redactor {
	params := make(map[string]struct{})
	for _, name := range strings.Fields(defaultQueryParams) {
		params[name] = struct{}{}
	}
	for _, name := range extraParams {
		params[strings.ToLower(name)] = struct{}{}
	}

	values := slices.Clone(secretValues)
	// Prefer longer secrets when one literal is a prefix of another.
	slices.SortFunc(values, func(a, b string) int { return len(b) - len(a) })
	var replacements []string
	for _, value := range values {
		if utf8.RuneCountInString(value) >= 4 {
			replacements = append(replacements, value, Mask)
		}
	}

	return &Redactor{queryParams: params, secrets: strings.NewReplacer(replacements...)}
}

// URL returns a redacted display form without changing u.
func (r *Redactor) URL(u *url.URL) string {
	if u == nil {
		return ""
	}

	redacted := *u
	redacted.Host = r.Text(u.Host)
	if path := r.Text(u.Path); path != u.Path {
		redacted.Path, redacted.RawPath = path, ""
		redacted.RawPath = strings.ReplaceAll(redacted.EscapedPath(), encodedMask, Mask)
	}
	if fragment := r.Text(u.Fragment); fragment != u.Fragment {
		redacted.Fragment, redacted.RawFragment = fragment, ""
		redacted.RawFragment = strings.ReplaceAll(redacted.EscapedFragment(), encodedMask, Mask)
	}
	if u.Opaque != "" {
		decoded, err := url.PathUnescape(u.Opaque)
		if err != nil || r.Text(decoded) != decoded {
			redacted.Opaque = Mask
		}
	}

	query := u.Query()
	var pairs []string
	for _, name := range slices.Sorted(maps.Keys(query)) {
		key := r.escapeQueryComponent(name)
		_, sensitive := r.queryParams[strings.ToLower(name)]
		for _, value := range query[name] {
			if sensitive {
				pairs = append(pairs, key+"="+Mask)
			} else {
				pairs = append(pairs, key+"="+r.escapeQueryComponent(value))
			}
		}
	}
	redacted.RawQuery = strings.Join(pairs, "&")

	if redacted.User != nil && redacted.Opaque == "" {
		redacted.User = url.User(Mask)
		display := strings.Replace(redacted.String(), redacted.User.String()+"@", Mask+"@", 1)
		return r.Text(display)
	}
	return r.Text(redacted.String())
}

func (r *Redactor) escapeQueryComponent(value string) string {
	masked := r.Text(value)
	escaped := url.QueryEscape(masked)
	if masked != value {
		return strings.ReplaceAll(escaped, encodedMask, Mask)
	}
	return escaped
}

// URLString redacts URLs and literal secrets embedded in diagnostic text.
func (r *Redactor) URLString(s string) string {
	s = urlPattern.ReplaceAllStringFunc(s, func(match string) string {
		u, err := url.Parse(match)
		if err != nil {
			return Mask
		}
		return r.URL(u)
	})
	return r.Text(s)
}

// Header redacts sensitive header fields and configured literal secrets.
func (r *Redactor) Header(name, value string) string {
	name = strings.ToLower(name)
	for _, term := range [...]string{"token", "secret", "key", "auth", "cookie", "session", "password"} {
		if strings.Contains(name, term) {
			return Mask
		}
	}
	return r.Text(value)
}

// Text redacts configured literal secrets.
func (r *Redactor) Text(s string) string {
	return r.secrets.Replace(s)
}
