// Package dlp inspects what the protected application sends back. It catches
// the second half of an attack that got past request inspection: a database
// error that confirms SQL injection, a dumped /etc/passwd, leaked keys, card
// numbers, stack traces and directory listings.
//
// It can only log, mask the sensitive values, or replace the whole response.
package dlp

import (
	"bytes"
	"regexp"
)

// Finding is one kind of leak found in a response.
type Finding struct {
	ID       int    `json:"rule_id"`
	Category string `json:"category"`
	Message  string `json:"message"`
	Count    int    `json:"count"`
	Critical bool   `json:"critical"`
}

type detector struct {
	id       int
	cat, msg string
	critical bool
	re       *regexp.Regexp
	mask     bool // replace matches when masking
	check    func([]byte) bool
}

var detectors = []detector{
	{id: 9501, cat: "card-number", msg: "payment card number (Luhn-valid) in response", critical: true, mask: true,
		re: regexp.MustCompile(`\b(?:\d[ -]?){12,18}\d\b`), check: luhnCard},
	{id: 9502, cat: "private-key", msg: "private key in response", critical: true, mask: true,
		re: regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----`)},
	{id: 9503, cat: "cloud-credential", msg: "cloud or API credential in response", critical: true, mask: true,
		re: regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{36}\b|\bxox[abpors]-[A-Za-z0-9-]{10,}\b|\bAIza[0-9A-Za-z_-]{35}\b|\bsk_live_[0-9a-zA-Z]{24,}\b`)},
	{id: 9504, cat: "system-file", msg: "contents of /etc/passwd or /etc/shadow in response", critical: true,
		re: regexp.MustCompile(`(?m)^root:[x*!$][^:\n]*:0:0:|^(?:daemon|bin|sys|nobody):[x*]:\d+:\d+:`)},
	{id: 9505, cat: "sql-error", msg: "database error message in response (confirms injection)",
		re: regexp.MustCompile(`(?i)you have an error in your sql syntax|warning: mysqli?_|unclosed quotation mark after the character string|quoted string not properly terminated|\bORA-\d{5}\b|\bSQLSTATE\[|pg_query\(\)|PSQLException|sqlite3?\.OperationalError|SQLITE_ERROR|syntax error at or near|Microsoft OLE DB Provider for|ODBC SQL Server Driver`)},
	{id: 9506, cat: "stack-trace", msg: "stack trace or debug page in response",
		re: regexp.MustCompile(`Traceback \(most recent call last\)|(?m)^\s+at [\w$.]+\([\w$]+\.java:\d+\)|goroutine \d+ \[running\]|Exception in thread "|<b>(?:Fatal error|Parse error|Warning)</b>:.* on line <b>\d+|Whitelabel Error Page|Werkzeug Debugger|DEBUG = True|at Object\.<anonymous> \(|System\.\w+Exception:`)},
	{id: 9507, cat: "directory-listing", msg: "directory listing in response",
		re: regexp.MustCompile(`<title>Index of /|<h1>Index of /|\[To Parent Directory\]`)},
}

// Scan inspects a response body. When mask is true it also returns a copy of
// the body with card numbers, keys and credentials replaced.
func Scan(body []byte, mask bool) ([]Finding, []byte) {
	var out []Finding
	masked := body
	for _, d := range detectors {
		locs := d.re.FindAllIndex(body, 64)
		n := 0
		for _, l := range locs {
			if d.check == nil || d.check(body[l[0]:l[1]]) {
				n++
			}
		}
		if n == 0 {
			continue
		}
		out = append(out, Finding{ID: d.id, Category: d.cat, Message: d.msg, Count: n, Critical: d.critical})
		if mask && d.mask {
			masked = d.re.ReplaceAllFunc(masked, func(m []byte) []byte {
				if d.check != nil && !d.check(m) {
					return m
				}
				return redact(d.cat, m)
			})
		}
	}
	return out, masked
}

func redact(cat string, m []byte) []byte {
	if cat == "card-number" {
		digits := onlyDigits(m)
		return []byte("****-****-****-" + string(digits[len(digits)-4:]))
	}
	return []byte("[REDACTED " + cat + "]")
}

func onlyDigits(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c >= '0' && c <= '9' {
			out = append(out, c)
		}
	}
	return out
}

// luhnCard accepts 13-19 digit numbers with a valid Luhn checksum and a
// known card prefix, which keeps order ids and timestamps out.
func luhnCard(b []byte) bool {
	d := onlyDigits(b)
	if len(d) < 13 || len(d) > 19 || bytes.Count(d, d[:1]) == len(d) {
		return false
	}
	switch {
	case d[0] == '4', d[0] == '5' && d[1] >= '1' && d[1] <= '5', d[0] == '3' && (d[1] == '4' || d[1] == '7'),
		d[0] == '6' && (d[1] == '0' || d[1] == '5'), d[0] == '2' && d[1] >= '2' && d[1] <= '7':
	default:
		return false
	}
	sum, alt := 0, false
	for i := len(d) - 1; i >= 0; i-- {
		n := int(d[i] - '0')
		if alt {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		alt = !alt
	}
	return sum%10 == 0
}
