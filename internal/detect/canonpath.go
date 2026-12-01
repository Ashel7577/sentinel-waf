package detect

import (
	"regexp"
	"strings"
)

// Look-alike characters that some file APIs and Unicode-normalising
// frameworks turn back into dots and slashes.
var pathFolder = strings.NewReplacer(
	"‥", "..", // two dot leader
	"…", "...", // ellipsis
	"․", ".", // one dot leader
	"．", ".", // fullwidth full stop
	"∕", "/", "⁄", "/", "／", "/", "⧸", "/",
	"﹨", `\`, "＼", `\`, "⧵", `\`, "∖", `\`,
)

var (
	// "..2f" / "..5c": the percent sign was eaten by one decoder and the
	// rest is decoded by the next one.
	reLostPercent = regexp.MustCompile(`\.\.(?:2f|5c)`)
	reHexSep      = regexp.MustCompile(`2f|5c`)
	// Three or more dots before a separator: "....//" survives filters that
	// strip "../" once.
	reManyDots = regexp.MustCompile(`\.{3,}[/\\]`)
)

// CanonPath resolves a value the way a file API would: it folds Unicode
// look-alikes and half-decoded separators, collapses filter-evasion dot runs,
// then walks the segments from a virtual root. It reports when the result
// climbs out of that root.
func CanonPath(s string) []Hit {
	if !strings.Contains(s, "..") && !strings.ContainsAny(s, "‥…․．") {
		return nil
	}
	folded := pathFolder.Replace(s)
	evasion := folded != s
	if reLostPercent.MatchString(folded) {
		folded = reHexSep.ReplaceAllString(folded, "/")
		evasion = true
	}
	if reManyDots.MatchString(folded) {
		folded = reManyDots.ReplaceAllStringFunc(folded, func(m string) string { return "../" })
		evasion = true
	}
	folded = strings.ReplaceAll(folded, "..;", "..")

	escape, final := resolve(folded)
	if escape == 0 {
		return nil
	}
	var hs hitSet
	sensitive := reSensitive.MatchString(final) || reFileish.MatchString(final) || reSrcExt.MatchString(final)
	switch {
	case sensitive:
		hs.add(4007, "traversal", Critical, 1, "path climbs out of the web root to a sensitive file")
	case escape >= 3:
		hs.add(4007, "traversal", Critical, 1, "path climbs three or more directories above the web root")
	case evasion:
		hs.add(4008, "traversal", Critical, 1, "directory traversal hidden with look-alike or half-decoded separators")
	case escape == 2:
		hs.add(4007, "traversal", Error, 1, "path climbs above the web root")
	}
	return hs.hits
}

// resolve walks the segments of p and returns how many times ".." went above
// the starting directory, plus the resolved remainder.
func resolve(p string) (escape int, final string) {
	segs := strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' })
	stack := make([]string, 0, len(segs))
	for _, s := range segs {
		switch s {
		case ".", "":
		case "..":
			if len(stack) == 0 {
				escape++
			} else {
				stack = stack[:len(stack)-1]
			}
		default:
			stack = append(stack, s)
		}
	}
	return escape, "/" + strings.Join(stack, "/")
}

// Files an attacker asks for by name, even without "../".
var sensitiveNames = map[string]bool{
	".htpasswd": true, ".htaccess": true, ".env": true, "web.config": true, "wp-config.php": true,
	".bash_history": true, ".sh_history": true, ".zsh_history": true, ".cshrc": true, ".bashrc": true,
	".profile": true, ".git/config": true, ".ssh/id_rsa": true, "id_rsa": true, "id_dsa": true,
	"shadow": true, "passwd": true, "boot.ini": true, "win.ini": true, ".mysql_history": true,
	".pgpass": true, ".netrc": true, ".npmrc": true, ".dockercfg": true, ".aws/credentials": true,
}

// System directories whose files are never a legitimate parameter value.
var reSystemDir = regexp.MustCompile(`^(?:/etc/|/proc/|/sys/(?:class|kernel|devices)/|/var/(?:log|adm|spool|run|lib/(?:mysql|mlocate|pgsql))/|/usr/local/etc/|/usr/(?:lib|sbin)/|/root/|/private/etc/|[a-z]:[\\/](?:windows|winnt|inetpub|program files)[\\/])`)

// SensitiveName flags parameter values that are a sensitive file name or an
// absolute path into a system directory (LFI without "../").
func SensitiveName(s string) []Hit {
	t := strings.TrimLeft(s, `/\`)
	if sensitiveNames[t] {
		// A bare word like "passwd" can be an ordinary search, so this is
		// paranoia level 2.
		return []Hit{{ID: 4009, Category: "traversal", Score: Critical, PL: 2, Msg: "request for a sensitive file by name"}}
	}
	if len(s) > 5 && (s[0] == '/' || s[1] == ':') && reSystemDir.MatchString(s) {
		return []Hit{{ID: 4009, Category: "traversal", Score: Critical, PL: 1, Msg: "absolute path into a system directory"}}
	}
	return nil
}
