package security

import (
	"strings"
	"unicode/utf8"
)

// EscapeTerminal renders terminal controls and invalid UTF-8 as visible escapes.
func EscapeTerminal(s string) string {
	const hex = "0123456789abcdef"

	var escaped strings.Builder
	escaped.Grow(len(s))
	for len(s) > 0 {
		r, width := utf8.DecodeRuneInString(s)
		switch {
		case r == '\r':
			escaped.WriteString(`\r`)
		case r == '\n':
			escaped.WriteString(`\n`)
		case r == '\t':
			escaped.WriteByte('\t')
		case r < 0x20, r >= 0x7f && r <= 0x9f, r == utf8.RuneError && width == 1:
			value := byte(r)
			if r == utf8.RuneError {
				value = s[0]
			}
			escaped.WriteString(`\x`)
			escaped.WriteByte(hex[value>>4])
			escaped.WriteByte(hex[value&0xf])
		default:
			escaped.WriteString(s[:width])
		}
		s = s[width:]
	}
	return escaped.String()
}
