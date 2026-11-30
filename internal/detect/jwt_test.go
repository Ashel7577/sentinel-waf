package detect

import (
	"encoding/base64"
	"testing"
)

func tok(hdr, body, sig string) string {
	e := base64.RawURLEncoding.EncodeToString
	return e([]byte(hdr)) + "." + e([]byte(body)) + "." + sig
}

func TestJWT(t *testing.T) {
	body := `{"sub":"alex@novagear.shop","role":"admin"}`
	cases := []struct {
		v    string
		want int
	}{
		{"Bearer " + tok(`{"alg":"none","typ":"JWT"}`, body, ""), 9101},
		{"Bearer " + tok(`{"alg":"NoNe"}`, body, ""), 9101},
		{"Bearer " + tok(`{"alg":"HS256","kid":"../../../../dev/null"}`, body, "c2ln"), 9102},
		{"Bearer " + tok(`{"alg":"HS256","kid":"key1' UNION SELECT 'x"}`, body, "c2ln"), 9102},
		{"Bearer " + tok(`{"alg":"RS256","jku":"https://203.0.113.9/jwks.json"}`, body, "c2ln"), 9103},
		{"Bearer " + tok(`{"alg":"HS256"}`, body, ""), 9104},
	}
	for _, c := range cases {
		hits := JWT(c.v)
		found := false
		for _, h := range hits {
			found = found || h.ID == c.want
		}
		if !found {
			t.Errorf("%s: want rule %d, got %+v", c.v, c.want, hits)
		}
	}
	// A normal signed token raises nothing.
	if hits := JWT("Bearer " + tok(`{"alg":"HS256","typ":"JWT","kid":"2026-11"}`, body, "dGhpc2lzYXNpZ25hdHVyZQ")); len(hits) != 0 {
		t.Fatalf("benign token flagged: %+v", hits)
	}
	if hits := JWT("not a token eyJ but prose"); len(hits) != 0 {
		t.Fatalf("prose flagged: %+v", hits)
	}
}
