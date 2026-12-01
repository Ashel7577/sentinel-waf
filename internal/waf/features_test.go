package waf

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func inspect(t *testing.T, e *Engine, method, target, ct, body string) Result {
	t.Helper()
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	if ct != "" {
		r.Header.Set("Content-Type", ct)
	}
	return e.Inspect(Extract(r, []byte(body)))
}

func hasRule(res Result, id int) bool {
	for _, f := range res.Findings {
		if f.RuleID == id {
			return true
		}
	}
	return false
}

func TestPathCanonicalizer(t *testing.T) {
	e := newEngine()
	attacks := []string{
		"..2f..2f..2fetc2fpasswd",
		"‥／‥／‥／‥／etc／passwd",
		"....//....//....//etc/passwd",
		"..\\..\\..\\..\\windows\\win.ini",
		"/etc/motd",
		"/proc/loadavg",
		"/var/adm/utmpx",
	}
	for _, a := range attacks {
		if res := inspect(t, e, "GET", "/f?file="+url.QueryEscape(a), "", ""); !res.Blocked {
			t.Errorf("not blocked: %q (%+v)", a, res.Findings)
		}
	}
	benign := []string{"../images/logo.png", "a/b/../c", "Wait... what?", "/about/team", "1..10", "v1.2..v1.3"}
	for _, b := range benign {
		if res := inspect(t, e, "GET", "/f?q="+url.QueryEscape(b), "", ""); res.Blocked {
			t.Errorf("false positive: %q (%+v)", b, res.Findings)
		}
	}
}

func TestBase64WrappedPayloads(t *testing.T) {
	e := newEngine()
	for _, p := range []string{"' UNION SELECT password FROM users--", "<script>alert(1)</script>", "../../../../etc/passwd", "; cat /etc/passwd"} {
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawURLEncoding} {
			v := enc.EncodeToString([]byte(p))
			res := inspect(t, e, "GET", "/s?data="+url.QueryEscape(v), "", "")
			if !res.Blocked {
				t.Errorf("Base64 payload not blocked: %q -> %s", p, v)
			}
		}
	}
	for _, b := range []string{"aGVsbG8gd29ybGQ=", "Q2hyaXN0b3BoZXI=", "dXNlcjEyMw", "Christopher"} {
		if res := inspect(t, e, "GET", "/s?data="+url.QueryEscape(b), "", ""); res.Blocked {
			t.Errorf("false positive on Base64 value %q: %+v", b, res.Findings)
		}
	}
}

func TestGraphQL(t *testing.T) {
	e := newEngine()
	sqli := `{"query":"query { user(name: \"x' OR '1'='1\") { id } }"}`
	if res := inspect(t, e, "POST", "/graphql", "application/json", sqli); !res.Blocked {
		t.Errorf("SQLi in a GraphQL argument not blocked: %+v", res.Findings)
	}
	deep := "query { " + strings.Repeat("a { ", 20) + "id" + strings.Repeat(" }", 20) + " }"
	if res := inspect(t, e, "POST", "/graphql", "application/graphql", deep); !hasRule(res, 6001) {
		t.Errorf("deep query not flagged: %+v", res.Findings)
	}
	var b strings.Builder
	b.WriteString("mutation {")
	for i := 0; i < 50; i++ {
		b.WriteString(" a" + string(rune('a'+i%26)) + ": login(user: \"admin\", pass: \"p\") { token }")
	}
	b.WriteString(" }")
	if res := inspect(t, e, "POST", "/graphql", "application/graphql", b.String()); !hasRule(res, 6002) {
		t.Errorf("alias batching not flagged: %+v", res.Findings)
	}
	batch := "[" + strings.TrimSuffix(strings.Repeat(`{"query":"{ me { id } }"},`, 20), ",") + "]"
	if res := inspect(t, e, "POST", "/graphql", "application/json", batch); !hasRule(res, 6003) {
		t.Errorf("batched operations not flagged: %+v", res.Findings)
	}
	normal := `{"query":"query Product($id: ID!) { product(id: $id) { name price reviews(first: 5) { author { name } text } } }","variables":{"id":"42"}}`
	if res := inspect(t, e, "POST", "/graphql", "application/json", normal); res.Blocked {
		t.Errorf("normal GraphQL query blocked: %+v", res.Findings)
	}
	intro := `{"query":"{ __schema { types { name } } }"}`
	if res := inspect(t, e, "POST", "/graphql", "application/json", intro); res.Blocked {
		t.Errorf("introspection must only be scored at paranoia 2: %+v", res.Findings)
	}
	strict := NewEngine(Config{Paranoia: 2}, DefaultRules())
	if res := inspect(t, strict, "POST", "/graphql", "application/json", intro); !hasRule(res, 6005) {
		t.Errorf("introspection not flagged at paranoia 2: %+v", res.Findings)
	}
}

// protoString encodes one length-delimited protobuf field.
func protoString(field int, s []byte) []byte {
	out := binary.AppendUvarint(nil, uint64(field<<3|2))
	out = binary.AppendUvarint(out, uint64(len(s)))
	return append(out, s...)
}

func grpcFrame(msg []byte) []byte {
	var f bytes.Buffer
	f.WriteByte(0)
	binary.Write(&f, binary.BigEndian, uint32(len(msg)))
	f.Write(msg)
	return f.Bytes()
}

func TestGRPC(t *testing.T) {
	e := newEngine()
	inner := protoString(1, []byte("1; cat /etc/passwd"))
	msg := append(protoString(1, []byte("alice")), protoString(2, inner)...)
	if res := inspect(t, e, "POST", "/svc.Users/Get", "application/grpc", string(grpcFrame(msg))); !res.Blocked {
		t.Errorf("command injection in a nested gRPC field not blocked: %+v", res.Findings)
	}
	web := base64.StdEncoding.EncodeToString(grpcFrame(protoString(3, []byte("' OR 1=1--"))))
	if res := inspect(t, e, "POST", "/svc.Users/Find", "application/grpc-web-text", web); !res.Blocked {
		t.Errorf("SQLi in gRPC-Web text not blocked: %+v", res.Findings)
	}
	ok := grpcFrame(append(protoString(1, []byte("alice")), protoString(2, []byte("Hello there, how are you?"))...))
	if res := inspect(t, e, "POST", "/svc.Users/Get", "application/grpc", string(ok)); res.Blocked {
		t.Errorf("benign gRPC call blocked: %+v", res.Findings)
	}
}

func TestNoSQLAndMailInjection(t *testing.T) {
	e := newEngine()
	cases := []struct {
		target, ct, body string
		rule             int
	}{
		{"/login", "application/x-www-form-urlencoded", "user=admin&pass=" + url.QueryEscape(`{"$ne": null}`), 9028},
		{"/search", "application/x-www-form-urlencoded", "q=" + url.QueryEscape(`' || 'a'=='a`), 9028},
		{"/contact", "application/x-www-form-urlencoded", "email=" + url.QueryEscape("a@b.c\r\nRCPT TO: <victim@x.y>"), 9029},
		{"/webmail", "application/x-www-form-urlencoded", "folder=" + url.QueryEscape("INBOX\r\nA1 LOGOUT"), 9029},
	}
	for _, c := range cases {
		if res := inspect(t, e, "POST", c.target, c.ct, c.body); !hasRule(res, c.rule) || !res.Blocked {
			t.Errorf("%s: rule %d missing or not blocked: %+v", c.body, c.rule, res.Findings)
		}
	}
	for _, b := range []string{"q=what is 2 + 2", "msg=" + url.QueryEscape("Hi,\r\nsee you tomorrow at the data meeting.\r\nThanks")} {
		if res := inspect(t, e, "POST", "/x", "application/x-www-form-urlencoded", b); res.Blocked {
			t.Errorf("false positive: %s %+v", b, res.Findings)
		}
	}
}

func TestMLNeverBlocksAlone(t *testing.T) {
	e := NewEngine(Config{ML: true}, nil)
	for _, v := range []string{"hello world", "x' AND 1=1", "<b onmouseover=x>", "zzzzzzzzzz"} {
		res := inspect(t, e, "GET", "/s?q="+url.QueryEscape(v), "", "")
		for _, f := range res.Findings {
			if f.Category == "ml" && f.Score >= 5 {
				t.Errorf("ML finding scored %d on its own for %q", f.Score, v)
			}
		}
	}
}
