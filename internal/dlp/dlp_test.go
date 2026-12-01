package dlp

import (
	"strings"
	"testing"
)

func ids(fs []Finding) map[int]bool {
	m := map[int]bool{}
	for _, f := range fs {
		m[f.ID] = true
	}
	return m
}

func TestLeaks(t *testing.T) {
	cases := map[int]string{
		9501: `{"card":"4111 1111 1111 1111"}`,
		9502: "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----",
		9503: `aws_access_key_id = AKIAIOSFODNN7EXAMPLE`,
		9504: "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin",
		9505: "You have an error in your SQL syntax; check the manual near ''' at line 1",
		9506: "Traceback (most recent call last):\n  File \"app.py\", line 3",
		9507: "<html><title>Index of /backup</title>",
	}
	for id, body := range cases {
		fs, _ := Scan([]byte(body), false)
		if !ids(fs)[id] {
			t.Errorf("rule %d not found in %q: %+v", id, body, fs)
		}
	}
}

func TestMask(t *testing.T) {
	body := `{"name":"Ann","card":"4111-1111-1111-1111","key":"AKIAIOSFODNN7EXAMPLE","order":"1234567890123"}`
	fs, out := Scan([]byte(body), true)
	if len(fs) != 2 {
		t.Fatalf("want 2 findings, got %+v", fs)
	}
	s := string(out)
	if strings.Contains(s, "4111-1111-1111-1111") || strings.Contains(s, "AKIA") {
		t.Errorf("not masked: %s", s)
	}
	if !strings.Contains(s, "****-****-****-1111") || !strings.Contains(s, "1234567890123") {
		t.Errorf("masking went too far or lost the last four digits: %s", s)
	}
}

func TestNoFalseLeaks(t *testing.T) {
	for _, b := range []string{
		`{"order_id":1234567890123456,"ts":1733040000000}`,
		"<html><body><h1>Welcome to NovaGear</h1><p>Call 0800 123 4567</p></body></html>",
		"Index of products: shoes, bags",
		`{"user":"root","home":"/root"}`,
	} {
		if fs, _ := Scan([]byte(b), false); len(fs) > 0 {
			t.Errorf("false leak in %q: %+v", b, fs)
		}
	}
}
