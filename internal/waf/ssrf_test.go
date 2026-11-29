package waf

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// Rule 9021: a URL parameter pointing at loopback, private or file targets.
// Found by the attack lab: http://127.0.0.1:8080/admin reached the shop's
// stock checker because 9007 only covered cloud-metadata hosts.
func TestSSRFLoopbackAndPrivateTargets(t *testing.T) {
	e := NewEngine(Config{}, DefaultRules())
	inspect := func(v string) Result {
		r, _ := http.NewRequest("GET", "http://shop/api/stock?url="+url.QueryEscape(v), nil)
		return e.Inspect(Extract(r, nil))
	}
	for _, bad := range []string{
		"http://127.0.0.1:8080/admin", "http://localhost/server-status", "http://[::1]/", "http://0.0.0.0:6379/",
		"http://2130706433/", "http://0x7f000001/", "http://10.0.0.5/internal", "http://192.168.1.1/",
		"http://172.20.0.3:9200/_cat", "http://169.254.0.1/", "file:///etc/passwd", "http://user@127.0.0.1/",
	} {
		if r := inspect(bad); !r.Blocked {
			t.Errorf("not blocked: %s (score %d)", bad, r.Score)
		}
	}
	for _, good := range []string{
		"https://supplier.example/stock/12", "http://novagear.shop/p/10", "https://cdn.example/10.0.0/img.png",
		"version 10.0.0.1 notes", "https://api.example/v1/172.16-guide", "http://localhost.example.com/",
	} {
		if r := inspect(good); r.Blocked {
			t.Errorf("false positive: %s %+v", good, r.Findings)
		}
	}
}

// A URL typed into a search box is not a server-side fetch.
func TestSSRFRuleIgnoresNonFetchParameters(t *testing.T) {
	e := NewEngine(Config{}, DefaultRules())
	r, _ := http.NewRequest("GET", "http://shop/search?q="+url.QueryEscape("http://localhost:3000/dashboard"), nil)
	if res := e.Inspect(Extract(r, nil)); res.Blocked {
		t.Fatalf("search for a localhost URL blocked: %+v", res.Findings)
	}
	r, _ = http.NewRequest("POST", "http://shop/api/hook", strings.NewReader(`{"webhook":"http://127.0.0.1:8500/v1/agent"}`))
	r.Header.Set("Content-Type", "application/json")
	if res := e.Inspect(Extract(r, []byte(`{"webhook":"http://127.0.0.1:8500/v1/agent"}`))); !res.Blocked {
		t.Fatalf("JSON webhook to loopback not blocked (score %d)", res.Score)
	}
}
