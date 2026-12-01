package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Ashel7577/sentinel-waf/internal/waf"
)

func leakyUpstream() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		switch r.URL.Path {
		case "/passwd":
			io.WriteString(w, "root:x:0:0:root:/root:/bin/bash\n")
		case "/card":
			io.WriteString(w, "card on file: 4111 1111 1111 1111")
		default:
			io.WriteString(w, "hello")
		}
	}))
}

func get(t *testing.T, mode, path string) (int, string) {
	t.Helper()
	up := leakyUpstream()
	defer up.Close()
	u, _ := url.Parse(up.URL)
	s := New(Options{Upstream: u, Response: mode}, waf.NewEngine(waf.Config{}, waf.DefaultRules()))
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
	return rec.Code, rec.Body.String()
}

func TestResponseInspection(t *testing.T) {
	if code, body := get(t, RespBlock, "/passwd"); code != http.StatusBadGateway || strings.Contains(body, "root:x") {
		t.Errorf("block mode: got %d %q", code, body)
	}
	if code, body := get(t, RespMask, "/card"); code != 200 || !strings.Contains(body, "****-****-****-1111") {
		t.Errorf("mask mode: got %d %q", code, body)
	}
	if code, body := get(t, RespLog, "/passwd"); code != 200 || !strings.Contains(body, "root:x") {
		t.Errorf("log mode must not change the response: got %d %q", code, body)
	}
	if code, body := get(t, RespBlock, "/"); code != 200 || body != "hello" {
		t.Errorf("clean response changed: %d %q", code, body)
	}
}
