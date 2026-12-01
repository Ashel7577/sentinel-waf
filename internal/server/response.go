package server

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Ashel7577/sentinel-waf/internal/dlp"
)

// Response inspection modes.
const (
	RespOff   = "off"
	RespLog   = "log"   // record leaks, change nothing
	RespMask  = "mask"  // redact card numbers, keys and credentials
	RespBlock = "block" // replace a response with a critical leak by a 502
)

// inspectable content types: text the browser or an API client reads.
func inspectable(ct string) bool {
	mt, _, _ := mime.ParseMediaType(ct)
	return mt == "" || strings.HasPrefix(mt, "text/") || strings.Contains(mt, "json") ||
		strings.Contains(mt, "xml") || strings.Contains(mt, "javascript")
}

// inspectResponse is the reverse proxy's ModifyResponse hook.
func (s *Server) inspectResponse(resp *http.Response) error {
	if resp.Body == nil || !inspectable(resp.Header.Get("Content-Type")) {
		return nil
	}
	if enc := resp.Header.Get("Content-Encoding"); enc != "" && enc != "identity" {
		return nil // we asked for identity; a server that ignores that is passed through
	}
	limit := s.opts.ResponseMax
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return err
	}
	if int64(len(body)) > limit {
		// Too big to hold: pass it through untouched.
		resp.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(body), resp.Body), resp.Body}
		return nil
	}
	resp.Body.Close()

	findings, masked := dlp.Scan(body, s.opts.Response == RespMask)
	if len(findings) == 0 {
		setBody(resp, body)
		return nil
	}
	critical := false
	for _, f := range findings {
		critical = critical || f.Critical
	}
	action := "leak-logged"
	switch {
	case s.opts.Monitor:
	case s.opts.Response == RespBlock && critical:
		action = "leak-blocked"
		id := resp.Request.Header.Get("X-Request-ID")
		out, _ := json.Marshal(map[string]string{"error": "response withheld by sentinel-waf: it contained sensitive data", "request_id": id})
		resp.StatusCode = http.StatusBadGateway
		resp.Status = "502 Bad Gateway"
		resp.Header.Set("Content-Type", "application/json")
		body = out
	case s.opts.Response == RespMask:
		action = "leak-masked"
		body = masked
	}
	setBody(resp, body)

	r := resp.Request
	ev := Event{Time: time.Now(), ID: r.Header.Get("X-Request-ID"), IP: s.clientIP(r), Method: r.Method,
		Path: truncate(r.URL.RequestURI(), 200), Action: action, Message: findings[0].Message}
	for _, f := range findings {
		ev.Categories = append(ev.Categories, f.Category)
		ev.Findings = append(ev.Findings, EventFinding{Rule: f.ID, Category: f.Category, Location: "response", Message: f.Message, Score: f.Count})
	}
	s.Metrics.leaks.Add(1)
	s.Metrics.record(ev)
	s.log.Warn("response leak", "id", ev.ID, "path", ev.Path, "action", action, "findings", findings)
	return nil
}

func setBody(resp *http.Response, b []byte) {
	resp.Body = io.NopCloser(bytes.NewReader(b))
	resp.ContentLength = int64(len(b))
	resp.Header.Set("Content-Length", strconv.Itoa(len(b)))
	resp.TransferEncoding = nil
}
