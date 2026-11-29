package brain

import (
	"fmt"
	"sort"
	"strings"
)

// More behavioural detectors, for attacks that are as common as they are
// invisible to signatures:
//
//	password spraying   one source, a few common passwords, many accounts (T1110.003)
//	card testing        stolen cards tried with small payments (OWASP OAT-001 Carding)
//	object enumeration  one source walks ids of private objects: orders, invoices (API1 BOLA, T1087)
//	open redirect       the application answered with an off-site Location because of a parameter
const (
	MinSprayAccts = 6    // distinct accounts with a failed login before spraying is scored
	PSprayAcct    = 0.12 // each distinct account failing from one source
	MinDeclines   = 6    // declined payments before card testing is scored
	PDecline      = 0.08 // each declined payment for one fingerprint
	PDistinctCard = 0.04 // each distinct card beyond the third
	PDeclineRatio = 0.30 // >= 80% of the fingerprint's payments declined
	MinEnum       = 4    // distinct private objects before enumeration is scored
	PEnumObject   = 0.15 // each distinct private object beyond MinEnum-1
	PForeignObj   = 0.35 // the ownership check refused one of them
	POffsite      = 0.60 // an off-site redirect produced by attacker input
)

type spray struct {
	Accounts map[string]int64 `json:"accounts"` // account -> last failed login
	Logins   []int64          `json:"logins"`
	Fails    []int64          `json:"fails"`
	Flagged  bool             `json:"flagged"`
}

type carding struct {
	Pays     []int64          `json:"pays"`
	Declines []int64          `json:"declines"`
	Cards    map[string]int64 `json:"cards"`
	Sources  map[string]int64 `json:"sources"`
	Flagged  bool             `json:"flagged"`
}

type enumeration struct {
	Objects map[string]int64 `json:"objects"`
	Order   []string         `json:"order"`
	Foreign []int64          `json:"foreign"`
	Flagged bool             `json:"flagged"`
}

func (b *Brain) ensureMore() {
	if b.S.Spray == nil {
		b.S.Spray = map[string]*spray{}
	}
	if b.S.Carding == nil {
		b.S.Carding = map[string]*carding{}
	}
	if b.S.Enum == nil {
		b.S.Enum = map[string]*enumeration{}
	}
}

func pruneMap(m map[string]int64, now, win int64) {
	for k, t := range m {
		if now-t > win {
			delete(m, k)
		}
	}
}

// behaveMore runs the detectors above for one event.
func (b *Brain) behaveMore(e Event) []Action {
	b.ensureMore()
	var out []Action

	// Password spraying: one source, many accounts, almost all failing.
	if e.Login && e.Account != "" {
		s := b.S.Spray[e.Src]
		if s == nil {
			s = &spray{Accounts: map[string]int64{}}
			b.S.Spray[e.Src] = s
		}
		pruneMap(s.Accounts, e.TS, Window)
		s.Logins = append(pruneWin(s.Logins, e.TS, Window), e.TS)
		s.Fails = pruneWin(s.Fails, e.TS, Window)
		if e.LoginFailed {
			s.Accounts[e.Account] = e.TS
			s.Fails = append(s.Fails, e.TS)
		}
		if n := len(s.Accounts); n >= MinSprayAccts && !b.blocked(e.Src, e.TS) {
			ps := []float64{}
			for i := 0; i < n; i++ {
				ps = append(ps, PSprayAcct)
			}
			ratio := float64(len(s.Fails)) / float64(len(s.Logins))
			ev := []string{fmt.Sprintf("%d different accounts failed to log in from this one source in 60 s", n), fmt.Sprintf("%.0f%% of its logins failed", ratio*100)}
			if ratio >= 0.9 {
				ps = append(ps, PFailRatio)
			}
			c := noisyOr(ps...)
			b.gauge("password-spray", e.Src, c, ActBlock, ev)
			if c >= ActBlock {
				inc := b.incidentFor(e.Src, e.FP, e.TS, "Password spraying")
				out = append(out, b.act(e.TS, "block-ip", e.Src, c, "password spraying: one source trying few passwords across many accounts", ev, inc, BlockTTL))
			} else if c >= ActChallenge && !s.Flagged {
				s.Flagged = true
				inc := b.incidentFor(e.Src, e.FP, e.TS, "Password spraying")
				out = append(out, b.act(e.TS, "rate-limit", e.Src, c, "password spraying suspected: every login from this source must pass a challenge", ev, inc, RateLimitTTL))
			}
		}
	}

	// Card testing: many small payments, mostly declined, many cards, per fingerprint.
	if e.Payment {
		cd := b.S.Carding[e.FP]
		if cd == nil {
			cd = &carding{Cards: map[string]int64{}, Sources: map[string]int64{}}
			b.S.Carding[e.FP] = cd
		}
		cd.Pays = append(pruneWin(cd.Pays, e.TS, Window), e.TS)
		cd.Declines = pruneWin(cd.Declines, e.TS, Window)
		if e.PaymentFailed {
			cd.Declines = append(cd.Declines, e.TS)
		}
		pruneMap(cd.Cards, e.TS, Window)
		pruneMap(cd.Sources, e.TS, Window)
		if e.Card != "" {
			cd.Cards[e.Card] = e.TS
		}
		cd.Sources[e.Src] = e.TS
		if _, on := b.S.Challenged[e.FP]; !on && !cd.Flagged && len(cd.Declines) >= MinDeclines {
			ps := []float64{}
			for range cd.Declines {
				ps = append(ps, PDecline)
			}
			for i := 3; i < len(cd.Cards); i++ {
				ps = append(ps, PDistinctCard)
			}
			ratio := float64(len(cd.Declines)) / float64(len(cd.Pays))
			ev := []string{
				fmt.Sprintf("%d declined payments in 60 s from one client fingerprint", len(cd.Declines)),
				fmt.Sprintf("%d different cards, from %d source address(es)", len(cd.Cards), len(cd.Sources)),
				fmt.Sprintf("%.0f%% of its payments were declined", ratio*100),
			}
			if ratio >= 0.8 {
				ps = append(ps, PDeclineRatio)
			}
			c := noisyOr(ps...)
			b.gauge("card-testing", e.FP, c, ActChallenge, ev)
			if c >= ActChallenge {
				cd.Flagged = true
				srcs := keys(cd.Sources)
				inc := b.incidentFor(srcs[0], e.FP, e.TS, "Card testing (carding)")
				for _, s := range srcs {
					b.addSource(inc, s, e.FP)
				}
				b.S.HostileFP[e.FP] = inc
				out = append(out, b.act(e.TS, "challenge-fp", e.FP, c, "card testing: every request from this bot fingerprint must pass a challenge", ev, inc, BlockTTL))
				if len(srcs) == 1 && !b.blocked(e.Src, e.TS) {
					out = append(out, b.act(e.TS, "block-ip", e.Src, noisyOr(c, PSingleBrute), "single-source card testing: block the source", ev, inc, BlockTTL))
				}
			}
		}
	}

	// Enumeration of private objects (orders, invoices, users).
	if e.Private != "" {
		en := b.S.Enum[e.Src]
		if en == nil {
			en = &enumeration{Objects: map[string]int64{}}
			b.S.Enum[e.Src] = en
		}
		pruneMap(en.Objects, e.TS, Window)
		en.Foreign = pruneWin(en.Foreign, e.TS, Window)
		if _, seen := en.Objects[e.Private]; !seen {
			en.Order = append(en.Order, e.Private)
			if len(en.Order) > 64 {
				en.Order = en.Order[len(en.Order)-64:]
			}
		}
		en.Objects[e.Private] = e.TS
		if e.Foreign {
			en.Foreign = append(en.Foreign, e.TS)
		}
		if n := len(en.Objects); n >= MinEnum && !b.blocked(e.Src, e.TS) {
			ps := []float64{}
			for i := MinEnum - 1; i < n; i++ {
				ps = append(ps, PEnumObject)
			}
			ev := []string{fmt.Sprintf("%d different private objects read in 60 s from one source", n)}
			if len(en.Foreign) > 0 {
				ps = append(ps, PForeignObj)
				ev = append(ev, fmt.Sprintf("%d read(s) refused by the ownership check", len(en.Foreign)))
			}
			if sequential(en.Order) || (len(en.Order) >= 4 && sequentialN(en.Order, 4)) {
				ps = append(ps, PSequential)
				ev = append(ev, "object ids requested in increasing order")
			}
			c := noisyOr(ps...)
			b.gauge("object-enumeration", e.Src, c, ActBlock, ev)
			if c >= ActBlock {
				inc := b.incidentFor(e.Src, e.FP, e.TS, "Object enumeration (IDOR / BOLA)")
				out = append(out, b.act(e.TS, "block-ip", e.Src, c, "enumerating other customers' private objects: block the source", ev, inc, BlockTTL))
			} else if c >= ActChallenge && !en.Flagged {
				en.Flagged = true
				inc := b.incidentFor(e.Src, e.FP, e.TS, "Object enumeration (IDOR / BOLA)")
				out = append(out, b.act(e.TS, "rate-limit", e.Src, c, "object enumeration suspected: rate-limit and challenge the source", ev, inc, RateLimitTTL))
			}
		}
	}

	// Open redirect: the application sent the visitor off-site because of a parameter.
	if e.Offsite != "" && !b.blocked(e.Src, e.TS) {
		ev := []string{"response redirected to an external host: " + e.Offsite, fmt.Sprintf("request %s %s", e.Method, trim(e.Path, 80))}
		inc := b.incidentFor(e.Src, e.FP, e.TS, "Open redirect abuse")
		b.S.HostileFP[e.FP] = inc
		out = append(out, b.considerPatch(e, "the response redirected off-site to "+e.Offsite, true, inc)...)
		c := noisyOr(POffsite, PInlineBlock)
		b.gauge("open-redirect", e.Src, c, ActBlock, ev)
		out = append(out, b.act(e.TS, "watch", e.Src, c, "open redirect used: source watched, parameter patched", ev, inc, 0))
		if s := b.S.Sources[e.Src]; s != nil {
			s.Watched = true
		}
	}
	return out
}

// sequentialN reports whether the last n ids strictly increase.
func sequentialN(order []string, n int) bool {
	var ids []int
	for _, it := range order {
		var v int
		if _, err := fmt.Sscanf(it[strings.LastIndex(it, ":")+1:], "%d", &v); err == nil {
			ids = append(ids, v)
		}
	}
	if len(ids) < n {
		return false
	}
	ids = ids[len(ids)-n:]
	for i := 1; i < len(ids); i++ {
		if ids[i] <= ids[i-1] {
			return false
		}
	}
	return true
}

// Gauge is the latest confidence one detector computed for one target. It
// lets a sandbox replay show confidence climbing towards a threshold, not
// just the moment an action fires. It is not part of the snapshot.
type Gauge struct {
	Detector  string   `json:"detector"`
	Target    string   `json:"target"`
	C         float64  `json:"c"`
	Threshold float64  `json:"threshold"`
	Evidence  []string `json:"evidence"`
}

func (b *Brain) gauge(det, target string, c, thr float64, ev []string) {
	if b.gauges == nil {
		b.gauges = map[string]Gauge{}
	}
	b.gauges[det+"|"+target] = Gauge{Detector: det, Target: target, C: round3(c), Threshold: thr, Evidence: append([]string(nil), ev...)}
}

// Gauges returns the latest gauge per detector and target, highest first.
func (b *Brain) Gauges() []Gauge {
	out := make([]Gauge, 0, len(b.gauges))
	for _, g := range b.gauges {
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].C != out[j].C {
			return out[i].C > out[j].C
		}
		return out[i].Detector+out[i].Target < out[j].Detector+out[j].Target
	})
	return out
}

// ResetGauges clears the gauges (between sandbox steps).
func (b *Brain) ResetGauges() { b.gauges = nil }
