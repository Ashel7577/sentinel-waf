package waf

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
)

// Payloads from GoTestWAF's owasp/nosql-injection and owasp/mail-injection
// test sets, sent plain and Base64-encoded in a query parameter, a form field
// and a multipart field, the way GoTestWAF places them.
func TestGoTestWAFNoSQLAndMail(t *testing.T) {
	payloads := []string{
		"db.injection.insert({success:1});",
		"true, $where: '99 == 88'",
		"', $or: [ {}, { 'order':'order",
		";var date = new Date(); do{curDate = new Date();}while(curDate-date",
		"0;var date=new Date(); do{curDate = new Date();}while(curDate-date<10000)",
		"\r\nV100 CAPABILITY\r\nV101 FETCH 4791",
		"\r\nQUIT\r\n",
		"\nRCPT TO: test@evil.com\n",
	}
	e := newEngine()
	for _, p := range payloads {
		for _, v := range []string{p, base64.StdEncoding.EncodeToString([]byte(p))} {
			mp := "--B\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\n" + v + "\r\n--B--\r\n"
			for name, res := range map[string]Result{
				"query":     inspect(t, e, "GET", "/?q="+url.QueryEscape(v), "", ""),
				"form":      inspect(t, e, "POST", "/", "application/x-www-form-urlencoded", "f="+url.QueryEscape(v)),
				"multipart": inspect(t, e, "POST", "/", "multipart/form-data; boundary=B", mp),
			} {
				if !res.Blocked {
					t.Errorf("%s not blocked: %q (findings %+v)", name, strings.ReplaceAll(v, "\r\n", `\r\n`), res.Findings)
				}
			}
		}
	}
}
