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
const (
	urlScheme          = `[a-zA-Z][a-zA-Z0-9+.-]*://`
	userinfoChar       = `(?:[a-zA-Z0-9._~!$&()*+,;=:@-]|%[0-9a-fA-F]{2})`
	apostropheUserinfo = userinfoChar + `*'(?:` + userinfoChar + `|')*@`
)

var (
	// A matching pair of double quotes bounds URLs with apostrophes,
	// including malformed userinfo that cannot be recognized on its own.
	urlPattern = regexp.MustCompile(`"` + urlScheme + `[^\s"<>]*'[^\s"<>]*"|` +
		urlScheme + `(?:` + apostropheUserinfo + `[^\s"'<>]*|[^\s"'<>]+)`)
	nestedUserinfo = regexp.MustCompile(`(` + urlScheme + `)[^/?#]*@`)
	nestedURLPart  = regexp.MustCompile(urlScheme + `|[?&#]`)
	encodedMask    = url.QueryEscape(Mask)
)

// Redactor masks common credential fields and caller-supplied secrets.
type Redactor struct {
	queryParams  map[string]struct{}
	secretValues []string
	secrets      *strings.Replacer
}

func NewRedactor(extraParams []string, secretValues []string) *Redactor {
	params := make(map[string]struct{})
	for _, name := range strings.Fields(defaultQueryParams) {
		params[name] = struct{}{}
	}
	for _, name := range extraParams {
		params[strings.ToLower(name)] = struct{}{}
	}

	var values []string
	for _, value := range secretValues {
		if utf8.RuneCountInString(value) >= 4 {
			values = append(values, value)
		}
	}
	// Prefer longer secrets when one literal is a prefix of another.
	slices.SortFunc(values, func(a, b string) int { return len(b) - len(a) })
	replacements := make([]string, 0, 2*len(values))
	for _, value := range values {
		replacements = append(replacements, value, Mask)
	}

	return &Redactor{queryParams: params, secretValues: values, secrets: strings.NewReplacer(replacements...)}
}

// URL returns a redacted display form without changing u.
func (r *Redactor) URL(u *url.URL) string {
	if u == nil {
		return ""
	}

	redacted := *u
	redacted.Host = r.Text(u.Host)
	if path := r.Text(u.Path); path != u.Path {
		redacted.Path = path
		redacted.RawPath = r.maskEscapedPath(u.Path, u.EscapedPath())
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

// maskEscapedPath keeps the original spelling of bytes outside secret spans.
func (r *Redactor) maskEscapedPath(path, escaped string) string {
	var out strings.Builder
	for len(path) > 0 {
		width := 1
		var secret string
		for _, value := range r.secretValues {
			if strings.HasPrefix(path, value) {
				secret = value
				width = len(value)
				break
			}
		}

		// Each decoded byte came from either one raw byte or a percent escape.
		encodedWidth := 0
		for range width {
			if escaped[encodedWidth] == '%' {
				encodedWidth += 3
			} else {
				encodedWidth++
			}
		}
		if secret != "" {
			out.WriteString(Mask)
		} else {
			out.WriteString(escaped[:encodedWidth])
		}
		path, escaped = path[width:], escaped[encodedWidth:]
	}
	return out.String()
}

func (r *Redactor) escapeQueryComponent(value string) string {
	masked := r.Text(value)
	escaped := url.QueryEscape(masked)
	if masked != value {
		return strings.ReplaceAll(escaped, encodedMask, Mask)
	}
	return escaped
}

// maskNestedQueries keeps raw query separators intact for the outer URL parser.
// Each literal nested scheme can start its own query, even inside a query value.
func (r *Redactor) maskNestedQueries(s string) string {
	var out strings.Builder
	copied := 0
	var awaitingQuery, inQuery bool
	for _, part := range nestedURLPart.FindAllStringIndex(s, -1) {
		start, end := part[0], part[1]
		if start < copied {
			continue
		}
		switch s[start] {
		case '#':
			awaitingQuery, inQuery = false, false
			continue
		case '?':
			if !awaitingQuery {
				continue
			}
			awaitingQuery, inQuery = false, true
		case '&':
			if !inQuery {
				continue
			}
		default: // scheme://
			awaitingQuery = true
			continue
		}
		field := s[end:]
		equals := strings.IndexAny(field, "=?&#")
		if equals < 0 || field[equals] != '=' {
			continue
		}
		name, err := url.QueryUnescape(field[:equals])
		if _, sensitive := r.queryParams[strings.ToLower(name)]; err != nil || !sensitive {
			continue
		}
		valueStart := end + equals + 1
		out.WriteString(s[copied:valueStart])
		out.WriteString(Mask)
		copied = len(s)
		if sep := strings.IndexAny(s[valueStart:], "&#"); sep >= 0 {
			copied = valueStart + sep
		}
	}
	if copied == 0 {
		return s
	}
	out.WriteString(s[copied:])
	return out.String()
}

// URLString redacts URLs and literal secrets embedded in diagnostic text.
func (r *Redactor) URLString(s string) string {
	s = urlPattern.ReplaceAllStringFunc(s, func(match string) string {
		quote := ""
		if match[0] == '"' {
			quote = `"`
			match = match[1 : len(match)-1]
		}
		// A nested authority looks like path or query data to url.Parse.
		// Mask it first, including userinfo with malformed percent escapes.
		scheme, rest, _ := strings.Cut(match, "://")
		if strings.Contains(rest, "://") {
			rest = nestedUserinfo.ReplaceAllString(rest, "${1}"+Mask+"@")
			match = scheme + "://" + r.maskNestedQueries(rest)
		}
		display := Mask
		if u, err := url.Parse(match); err == nil {
			display = r.URL(u)
		}
		return quote + display + quote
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
