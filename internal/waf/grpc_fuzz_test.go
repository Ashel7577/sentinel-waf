package waf

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func FuzzGRPC(f *testing.F) {
	f.Add([]byte{0, 0, 0, 0, 7, 0x0a, 0x05, 'h', 'e', 'l', 'l', 'o'})
	f.Add([]byte{0, 0, 0, 0, 3, 0x12, 0x01, 0x0a})
	f.Add([]byte{0x80, 0, 0, 0, 0})
	f.Add([]byte{0, 0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, body []byte) {
		for _, ct := range []string{"application/grpc", "application/grpc-web-text"} {
			r := httptest.NewRequest("POST", "/svc/M", strings.NewReader(string(body)))
			r.Header.Set("Content-Type", ct)
			if ins := Extract(r, body); len(ins) > maxInputs {
				t.Fatalf("%d inputs", len(ins))
			}
		}
	})
}
