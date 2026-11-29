package detect

import (
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"
)

// JWT inspects JSON Web Tokens carried in a value (an Authorization header,
// a cookie, a token parameter). It decodes the token header, which a
// signature-only WAF never looks at, and flags the forgeries attackers use
// every day against token-based APIs (PortSwigger JWT labs, jwt_tool):
//
//	9101 alg "none": an unsigned token the server may accept (CVE-2015-9235)
//	9102 kid header used for path traversal or injection into the key lookup
//	9103 jku / x5u / embedded jwk: the token names its own verification key (CVE-2018-0114)
//	9104 a signed algorithm with an empty signature
//
// The raw value is used: base64url has no encodings to normalize away.
var reJWT = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*`)
var reKidBad = regexp.MustCompile(`\.\.[/\]|^/|['";|` + "`" + `$]|\x00|/dev/null|\bunion\b|\bselect\b`)

func JWT(raw string) []Hit {
	if !strings.Contains(raw, "eyJ") {
		return nil
	}
	var h hitSet
	for _, tok := range reJWT.FindAllString(raw, 4) {
		parts := strings.SplitN(tok, ".", 3)
		hb, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[0], "="))
		if err != nil {
			continue
		}
		var hdr map[string]any
		if json.Unmarshal(hb, &hdr) != nil {
			continue
		}
		alg, _ := hdr["alg"].(string)
		if strings.EqualFold(strings.TrimSpace(alg), "none") {
			h.add(9101, "jwt", Critical, 1, `JWT with alg "none": unsigned token`)
		}
		if kid, ok := hdr["kid"].(string); ok && reKidBad.MatchString(strings.ToLower(kid)) {
			h.add(9102, "jwt", Critical, 1, "JWT kid header carries a path traversal or injection payload")
		}
		for _, k := range []string{"jku", "x5u", "jwk"} {
			if _, ok := hdr[k]; ok {
				h.add(9103, "jwt", Critical, 1, "JWT names its own verification key ("+k+"): key-confusion forgery")
			}
		}
		if alg != "" && !strings.EqualFold(alg, "none") && len(parts) == 3 && parts[2] == "" {
			h.add(9104, "jwt", Error, 1, "JWT with a signing algorithm but no signature")
		}
	}
	return h.hits
}
