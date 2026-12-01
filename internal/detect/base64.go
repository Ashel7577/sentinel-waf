package detect

import (
	"encoding/base64"
	"strings"
	"unicode/utf8"
)

// DecodeBase64 returns the decoded text when s is a Base64 (standard or
// URL-safe, padded or not) encoding of mostly printable UTF-8. Attackers and
// test suites such as GoTestWAF wrap payloads in Base64 because many
// applications decode parameters before using them.
func DecodeBase64(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) < 8 || len(s) > 8192 {
		return "", false
	}
	urlSafe, std := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '+' || c == '/':
			std = true
		case c == '-' || c == '_':
			urlSafe = true
		case c == '=' && i >= len(s)-2:
		default:
			return "", false
		}
	}
	if std && urlSafe {
		return "", false
	}
	raw := strings.TrimRight(s, "=")
	if len(raw)%4 == 1 {
		return "", false
	}
	enc := base64.RawStdEncoding
	if urlSafe {
		enc = base64.RawURLEncoding
	}
	b, err := enc.DecodeString(raw)
	if err != nil || len(b) < 4 || !utf8.Valid(b) {
		return "", false
	}
	printable := 0
	for _, r := range string(b) {
		if r >= 0x20 && r != 0x7f || r == '\t' || r == '\n' || r == '\r' {
			printable++
		}
	}
	if printable*100 < utf8.RuneCount(b)*95 {
		return "", false
	}
	return string(b), true
}
