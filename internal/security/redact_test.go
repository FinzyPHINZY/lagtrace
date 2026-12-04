package security

import (
	"net/url"
	"strings"
	"testing"
)

func TestRedactURL(t *testing.T) {
	tests := []struct {
		name  string
		input string
		extra []string
		want  string
	}{
		{
			name:  "userinfo and sorted query",
			input: "https://user:pw@h/p?token=abc&q=1&API_KEY=z",
			want:  "https://[REDACTED]@h/p?API_KEY=[REDACTED]&q=1&token=[REDACTED]",
		},
		{
			name:  "additional parameter",
			input: "https://h/p?TeNaNt=customer",
			extra: []string{"tenant"},
			want:  "https://h/p?TeNaNt=[REDACTED]",
		},
		{
			name:  "repeated and encoded parameter",
			input: "https://h/p?token=first&%74oken=second&message=hello%20world",
			want:  "https://h/p?message=hello+world&token=[REDACTED]&token=[REDACTED]",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u, err := url.Parse(tt.input)
			if err != nil {
				t.Fatal(err)
			}
			r := NewRedactor(tt.extra, nil)
			if got := r.URL(u); got != tt.want {
				t.Errorf("URL() = %q, want %q", got, tt.want)
			}
			if u.String() != tt.input {
				t.Error("URL() modified its input")
			}
		})
	}

	for _, param := range strings.Fields("token access_token refresh_token id_token key apikey api_key secret client_secret password passwd pwd sig signature auth authorization session sessionid jwt code") {
		t.Run(param, func(t *testing.T) {
			key := strings.ToUpper(param)
			u := &url.URL{Scheme: "https", Host: "h", RawQuery: key + "=sensitive"}
			want := "https://h?" + key + "=[REDACTED]"
			if got := NewRedactor(nil, nil).URL(u); got != want {
				t.Errorf("URL() = %q, want %q", got, want)
			}
		})
	}
}

func TestRedactURLMasksDecodedSecrets(t *testing.T) {
	r := NewRedactor(nil, []string{"café + tea", "café.example"})
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "query value",
			input: "https://h/?note=pre-caf%C3%A9+%2B+tea-post",
			want:  "https://h/?note=pre-[REDACTED]-post",
		},
		{
			name:  "query key",
			input: "https://h/?caf%C3%A9%20%2B%20tea=1",
			want:  "https://h/?[REDACTED]=1",
		},
		{
			name:  "path and fragment",
			input: "https://h/pre-caf%C3%A9%20+%20tea-post#caf%C3%A9%20+%20tea",
			want:  "https://h/pre-[REDACTED]-post#[REDACTED]",
		},
		{
			name:  "host",
			input: "https://caf%C3%A9.example/",
			want:  "https://[REDACTED]/",
		},
		{
			name:  "opaque",
			input: "urn:caf%C3%A9%20+%20tea",
			want:  "urn:[REDACTED]",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u, err := url.Parse(tt.input)
			if err != nil {
				t.Fatal(err)
			}
			if got := r.URL(u); got != tt.want {
				t.Errorf("URL() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRedactURLPreservesEscapedPathSegments(t *testing.T) {
	r := NewRedactor(nil, []string{"team secret", "client secret"})
	u, err := url.Parse("https://h/a%2Fb/team%20secret/c%2fd/client%20secret")
	if err != nil {
		t.Fatal(err)
	}
	want := "https://h/a%2Fb/[REDACTED]/c%2fd/[REDACTED]"
	if got := r.URL(u); got != want {
		t.Errorf("URL() = %q, want %q", got, want)
	}
}

func TestRedactHeader(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  string
	}{
		{"Authorization", "Bearer abc", "[REDACTED]"},
		{"Proxy-Authorization", "Basic abc", "[REDACTED]"},
		{"Cookie", "a=b", "[REDACTED]"},
		{"Set-Cookie", "a=b", "[REDACTED]"},
		{"X-Api-Key", "abc", "[REDACTED]"},
		{"X-Auth-Token", "abc", "[REDACTED]"},
		{"x-custom-token", "abc", "[REDACTED]"},
		{"X-Client-Secret", "abc", "[REDACTED]"},
		{"X-Session-Id", "abc", "[REDACTED]"},
		{"X-Password", "abc", "[REDACTED]"},
		{"Content-Type", "text/html", "text/html"},
		{"X-Comment", "key is s3cr3t-canary", "key is [REDACTED]"},
	}
	r := NewRedactor(nil, []string{"s3cr3t-canary"})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := r.Header(tt.name, tt.value); got != tt.want {
				t.Errorf("Header() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRedactTextSecretValues(t *testing.T) {
	tests := []struct {
		name    string
		secrets []string
		input   string
		want    string
	}{
		{"literal", []string{"s3cr3t-canary"}, "dial failed: s3cr3t-canary@x", "dial failed: [REDACTED]@x"},
		{"ignore short values", []string{"", "abc", "ééé"}, "abc ééé", "abc ééé"},
		{"prefer longer match", []string{"s3cr3t", "s3cr3t-canary"}, "s3cr3t-canary s3cr3t", "[REDACTED] [REDACTED]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := NewRedactor(nil, tt.secrets).Text(tt.input); got != tt.want {
				t.Errorf("Text() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestURLStringInError(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"quoted URL", `Get "https://a:b@h/?token=t": EOF`, `Get "https://[REDACTED]@h/?token=[REDACTED]": EOF`},
		{"nested URL in quoted path", `Get "https://first.test/redirect/'https://alice:secret@second.test/": EOF`, `Get "https://first.test/redirect/'https://[REDACTED]@second.test/": EOF`},
		{"credentials in both quoted URLs", `Get "https://outer:password@first.test/redirect/'https://alice:secret@second.test/?token=t": EOF`, `Get "https://[REDACTED]@first.test/redirect/'https://[REDACTED]@second.test/?token=[REDACTED]": EOF`},
		{"malformed nested userinfo", `Get "https://first.test/redirect/'ftp://alice:pass'%zz@second.test/": EOF`, `Get "https://first.test/redirect/'ftp://[REDACTED]@second.test/": EOF`},
		{"nested query with malformed userinfo", `Get "https://first.test/?next='https://alice:pass%zz@second.test/?token=private123": EOF`, `Get "https://first.test/?next=%27https%3A%2F%2F%5BREDACTED%5D%40second.test%2F%3Ftoken%3D%5BREDACTED%5D": EOF`},
		{"nested query in fragment", `Get "https://first.test/#https://second.test/?page=1&%41PI_Key=private": EOF`, `Get "https://first.test/#https://second.test/?page=1&%41PI_Key=[REDACTED]": EOF`},
		{"multiple URLs and literals", `s3cr3t-canary: <ftp://u:p@h/a> 'https://h/b?code=abc'`, `[REDACTED]: <ftp://[REDACTED]@h/a> 'https://h/b?code=[REDACTED]'`},
		{"apostrophe in password", `Get "https://u:pass'word@h/?token=t": EOF`, `Get "https://[REDACTED]@h/?token=[REDACTED]": EOF`},
		{"apostrophe in username with single-quoted URL", `Get 'https://o'brien:p@h/a': EOF`, `Get 'https://[REDACTED]@h/a': EOF`},
		{"apostrophe in userinfo with empty host", `Get "https://o'brien@": EOF`, `Get "https://[REDACTED]@": EOF`},
		{"single-quoted public URL", `Get 'https://h/a': EOF`, `Get 'https://h/a': EOF`},
		{"invalid userinfo escape after closing quote", `Get 'https://h'%zz@example.org`, `Get 'https://h'%zz@example.org`},
		{"apostrophe after URL", `Get 'https://h' from user@example.org`, `Get 'https://h' from user@example.org`},
		{"invalid escape in double-quoted apostrophe credentials", `Get "https://u:443'secret%zz@h/": EOF`, `Get "[REDACTED]": EOF`},
		{"invalid URL with credentials", `Get "https://u:p@h/%zz": EOF`, `Get "[REDACTED]": EOF`},
	}
	r := NewRedactor(nil, []string{"s3cr3t-canary"})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := r.URLString(tt.input); got != tt.want {
				t.Errorf("URLString() = %q, want %q", got, tt.want)
			}
		})
	}
}

func FuzzRedactURL(f *testing.F) {
	for _, seed := range []string{
		"https://user:password@h/p?token=secretvalue",
		"https://user:h@h/",
		"https://user:%21%40@h/",
		"//user:password@h/",
		"https://user:@h/",
		"https://h/path?q=1",
		"https://h/a%2Fb/team%20secret",
		"://",
	} {
		f.Add(seed)
	}
	r := NewRedactor(nil, []string{"team secret"})
	f.Fuzz(func(t *testing.T, input string) {
		u, err := url.Parse(input)
		if err != nil {
			return
		}
		got := r.URL(u)
		password, hasPassword := u.User.Password()
		if !hasPassword {
			return
		}

		prefix := "//"
		if u.Scheme != "" {
			prefix = u.Scheme + ":" + prefix
		}
		prefix += Mask + "@"
		if !strings.HasPrefix(got, prefix) {
			t.Fatalf("userinfo was not fully masked: %q", got)
		}

		// The password may also occur in public URL text or in the mask.
		withoutPassword := *u
		withoutPassword.User = url.User(u.User.Username())
		public := r.URL(&withoutPassword)
		if password != "" && !strings.Contains(public, password) && strings.Contains(got, password) {
			t.Error("password was visible in the redacted URL")
		}
	})
}
