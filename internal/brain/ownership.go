package brain

import "fmt"

// Object ownership (OWASP API1:2023 Broken Object Level Authorization, the
// most common API flaw). A single IDOR request looks perfectly normal; what
// gives it away is that the session asking for order 1007 was never shown
// order 1007. The sensor tells the brain which object ids each session's own
// listing returned (LearnOwned), and the brain refuses a direct read of an
// object of the same kind that the session does not own (CheckOwned).
// Sessions are identified by a digest of their token, never the token.
const maxOwned = 2000

type owned struct {
	Kinds map[string]map[string]bool `json:"kinds"`
	TS    int64                      `json:"ts"`
}

func (b *Brain) ensureOwn() {
	if b.S.Owned == nil {
		b.S.Owned = map[string]*owned{}
	}
}

// LearnOwned records that session sess was shown objects ids of kind.
func (b *Brain) LearnOwned(sess, kind string, ids []string, now int64) {
	if sess == "" {
		return
	}
	b.ensureOwn()
	o := b.S.Owned[sess]
	if o == nil {
		if len(b.S.Owned) >= maxOwned {
			return
		}
		o = &owned{Kinds: map[string]map[string]bool{}}
		b.S.Owned[sess] = o
	}
	o.TS = now
	m := o.Kinds[kind]
	if m == nil {
		m = map[string]bool{}
		o.Kinds[kind] = m
	}
	for _, id := range ids {
		if len(m) < 500 {
			m[id] = true
		}
	}
}

// CheckOwned returns a reason when sess reads an object of kind it was never
// shown. Sessions with no listing learned are not judged (no false positives
// from missing knowledge); the enumeration detector still watches them.
func (b *Brain) CheckOwned(sess, kind, id string) string {
	if b.S.Monitor || sess == "" {
		return ""
	}
	b.ensureOwn()
	o := b.S.Owned[sess]
	if o == nil || o.Kinds[kind] == nil || o.Kinds[kind][id] {
		return ""
	}
	return fmt.Sprintf("broken object level authorization: this session was shown %d %s object(s) and %s %s is not one of them", len(o.Kinds[kind]), kind, kind, id)
}
