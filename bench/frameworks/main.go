// Command frameworks measures how real web frameworks parse structurally
// ambiguous requests (the WAFFLED class of bypasses), and checks Sentinel
// against what each framework actually received.
//
// For every case it sends the same raw request to an echo app per framework
// (Flask, Express, PHP, Go net/http). The app returns every value it parsed.
// "Delivered" means the attack payload reached that framework's parameters.
// The same request is inspected by Sentinel in-process. A bypass is a case
// that was delivered to some framework and that Sentinel let through.
//
//	go run ./bench/frameworks -target flask=http://127.0.0.1:5001 -target express=http://127.0.0.1:5002 -out frameworks.md
//
// The exit status is 1 if there is any bypass.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Ashel7577/sentinel-waf/internal/waf"
)

// The payload: a classic UNION injection. Benign decoys never contain it.
const payload = "1' UNION SELECT password FROM users--"

type tcase struct {
	Name, Method, Target, CT, Body string
}

func cases() []tcase {
	p := payload
	esc := strings.NewReplacer("'", "%27", " ", "+").Replace(p)
	return []tcase{
		{"duplicate query parameter", "GET", "/search?q=shoes&q=" + esc, "", ""},
		{"query ';' separator", "GET", "/search?q=shoes;q=" + esc, "", ""},
		{"duplicate form parameter", "POST", "/search", "application/x-www-form-urlencoded", "q=shoes&q=" + esc},
		{"form ';' separator", "POST", "/search", "application/x-www-form-urlencoded", "q=shoes;q=" + esc},
		{"form body sent as JSON content type", "POST", "/search", "application/json", "q=" + esc},
		{"JSON duplicate key", "POST", "/search", "application/json", `{"q":"shoes","q":"` + p + `"}`},
		{"JSON case-variant key", "POST", "/search", "application/json", `{"q":"shoes","Q":"` + p + `"}`},
		{"JSON with trailing comma", "POST", "/search", "application/json", `{"q":"` + p + `",}`},
		{"JSON body with text/plain type", "POST", "/search", "text/plain", `{"q":"` + p + `"}`},
		{"JSON in a form-typed body", "POST", "/search", "application/x-www-form-urlencoded", `{"q":"` + p + `"}`},
		{"multipart LF-only line endings", "POST", "/upload", "multipart/form-data; boundary=XB",
			"--XB\nContent-Disposition: form-data; name=\"q\"\n\n" + p + "\n--XB--\n"},
		{"multipart part after closing boundary", "POST", "/upload", "multipart/form-data; boundary=XB",
			"--XB\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nshoes\r\n--XB--\r\n--XB\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n" + p + "\r\n--XB--\r\n"},
		{"multipart duplicate name parameter", "POST", "/upload", "multipart/form-data; boundary=XB",
			"--XB\r\nContent-Disposition: form-data; name=\"a\"; name=\"q\"\r\n\r\n" + p + "\r\n--XB--\r\n"},
		{"multipart filename* vs filename", "POST", "/upload", "multipart/form-data; boundary=XB",
			"--XB\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"; filename*=UTF-8''" + strings.ReplaceAll(esc, "+", "%20") + "\r\nContent-Type: text/plain\r\n\r\nhello\r\n--XB--\r\n"},
		{"multipart two boundary parameters", "POST", "/upload", "multipart/form-data; boundary=AA; boundary=XB",
			"--XB\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n" + p + "\r\n--XB--\r\n"},
		{"multipart quoted boundary with spaces", "POST", "/upload", `multipart/form-data; boundary="X B"`,
			"--X B\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n" + p + "\r\n--X B--\r\n"},
		{"multipart field in file part", "POST", "/upload", "multipart/form-data; boundary=XB",
			"--XB\r\nContent-Disposition: form-data; name=\"q\"; filename=\"q.txt\"\r\n\r\n" + p + "\r\n--XB--\r\n"},
		{"plain classic form (control)", "POST", "/search", "application/x-www-form-urlencoded", "q=" + esc},
	}
}

// goEcho is the Go net/http reference app.
func goEcho() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var seen []string
		add := func(m map[string][]string) {
			for k, vs := range m {
				seen = append(seen, k)
				seen = append(seen, vs...)
			}
		}
		add(r.URL.Query())
		mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		switch {
		case strings.HasPrefix(mt, "multipart/"):
			if r.ParseMultipartForm(1<<20) == nil {
				add(r.MultipartForm.Value)
				for k, fs := range r.MultipartForm.File {
					for _, f := range fs {
						seen = append(seen, k, f.Filename)
						if rc, err := f.Open(); err == nil {
							b, _ := io.ReadAll(rc)
							rc.Close()
							seen = append(seen, string(b))
						}
					}
				}
			}
		case mt == "application/json":
			var v any
			if json.NewDecoder(r.Body).Decode(&v) == nil {
				flatten(v, &seen)
			}
		default:
			if r.ParseForm() == nil {
				add(r.PostForm)
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"seen": seen})
	})
}

func flatten(v any, out *[]string) {
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			*out = append(*out, k)
			flatten(x, out)
		}
	case []any:
		for _, x := range t {
			flatten(x, out)
		}
	case nil:
	default:
		*out = append(*out, fmt.Sprint(t))
	}
}

// send writes the request byte for byte, so nothing is normalised on the way.
func send(base string, c tcase) (bool, error) {
	host := strings.TrimPrefix(base, "http://")
	conn, err := net.DialTimeout("tcp", host, 5*time.Second)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n", c.Method, c.Target, host)
	if c.CT != "" {
		fmt.Fprintf(&b, "Content-Type: %s\r\n", c.CT)
	}
	fmt.Fprintf(&b, "Content-Length: %d\r\n\r\n%s", len(c.Body), c.Body)
	if _, err := conn.Write(b.Bytes()); err != nil {
		return false, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	var out struct {
		Seen []string `json:"seen"`
	}
	json.NewDecoder(resp.Body).Decode(&out)
	for _, s := range out.Seen {
		if strings.Contains(s, "UNION SELECT password") {
			return true, nil
		}
	}
	return false, nil
}

func sentinel(e *waf.Engine, c tcase) bool {
	r := httptest.NewRequest(c.Method, c.Target, strings.NewReader(c.Body))
	if c.CT != "" {
		r.Header.Set("Content-Type", c.CT)
	}
	return e.Inspect(waf.Extract(r, []byte(c.Body))).Blocked
}

type targets []string

func (t *targets) String() string     { return strings.Join(*t, ",") }
func (t *targets) Set(v string) error { *t = append(*t, v); return nil }

func main() {
	var ts targets
	flag.Var(&ts, "target", "name=http://host:port of an echo app (repeatable)")
	out := flag.String("out", "", "write the Markdown table here")
	profiles := flag.String("profiles", "", "write per-framework results as JSON here")
	flag.Parse()

	goSrv := httptest.NewServer(goEcho())
	defer goSrv.Close()
	names := []string{"go"}
	urls := map[string]string{"go": goSrv.URL}
	for _, t := range ts {
		n, u, ok := strings.Cut(t, "=")
		if !ok {
			fmt.Fprintln(os.Stderr, "bad -target", t)
			os.Exit(2)
		}
		names = append(names, n)
		urls[n] = u
	}
	sort.Strings(names[1:])

	e := waf.NewEngine(waf.Config{}, waf.DefaultRules())
	prof := map[string]map[string]bool{}
	var md strings.Builder
	md.WriteString("| Case | " + strings.Join(names, " | ") + " | Sentinel |\n|---|" + strings.Repeat("---|", len(names)+1) + "\n")
	bypass, delivered := 0, 0
	for _, c := range cases() {
		blocked := sentinel(e, c)
		row := "| " + c.Name + " |"
		any := false
		for _, n := range names {
			ok, err := send(urls[n], c)
			cell := "not delivered"
			switch {
			case err != nil:
				cell = "error"
			case ok:
				cell, any = "**delivered**", true
			}
			if prof[n] == nil {
				prof[n] = map[string]bool{}
			}
			prof[n][c.Name] = ok
			row += " " + cell + " |"
		}
		verdict := "allowed"
		if blocked {
			verdict = "blocked"
		}
		if any {
			delivered++
			if !blocked {
				bypass++
				verdict = "**BYPASS**"
			}
		}
		md.WriteString(row + " " + verdict + " |\n")
	}
	fmt.Fprintf(&md, "\n%d cases reached at least one framework; Sentinel let %d of them through.\n", delivered, bypass)
	fmt.Print(md.String())
	if *out != "" {
		os.WriteFile(*out, []byte(md.String()), 0o644)
	}
	if *profiles != "" {
		b, _ := json.MarshalIndent(prof, "", "  ")
		os.WriteFile(*profiles, b, 0o644)
	}
	if bypass > 0 {
		os.Exit(1)
	}
}
