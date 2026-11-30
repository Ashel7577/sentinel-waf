package brain

import (
	"fmt"
	"strings"
)

// Behavioural detectors: attacks where no single request is malicious, so
// signatures cannot see them. Each one keeps its own sliding window and adds
// named evidence to the same noisy-OR used everywhere else.
//
//	flood        one source sends far more than a person can (OWASP OAT-015, ATT&CK T1499.002)
//	ddos         one client fingerprint floods from many sources
//	brute force  many failed logins against one account (OAT-007, T1110.001)
//	scraping     one source walks the product catalogue (OAT-011, T1213)
//	exploit hit  the application itself reports that an attack succeeded
const (
	FloodWindow   = 10_000 // ms
	FloodFree     = 20     // requests per FloodWindow a person can plausibly make
	PFloodReq     = 0.06   // each request beyond FloodFree
	PSamePath     = 0.30   // >= 80% of the burst hits one path
	DDoSFree      = 40     // requests per FloodWindow for one fingerprint across sources
	PDDoSReq      = 0.03   // each request beyond DDoSFree
	MinDDoSSrc    = 5      // sources before a fingerprint flood counts as distributed
	MinPerSrc     = 5      // and each source must itself be fast (>= 0.5 req/s); real shoppers run at about 0.25
	PAcctFail     = 0.12   // one failed login against the same account
	MinAcctFails  = 5      // failed logins before an account is scored
	ScrapeFree    = 10     // catalogue reads per Window before it is unusual
	PScrapeItem   = 0.05   // each catalogue read beyond ScrapeFree
	MinDistinct   = 6      // and it must cover several different items
	PSequential   = 0.30   // item ids requested in increasing order
	PCompromised  = 0.90   // the application reported a successful exploit
	PSingleBrute  = 0.75   // all failed logins for the account come from one source
	ProtectTTL    = 900_000
	RateLimitTTL  = 600_000
	accountPrefix = "account:"
)

type behaviour struct {
	Reqs      []int64          `json:"reqs"`  // this source's request times (FloodWindow)
	Paths     map[string]int   `json:"paths"` // path counts in the current burst
	Items     map[string]int64 `json:"items"` // catalogue items seen (Window)
	ItemOrder []string         `json:"item_order"`
	Other     []int64          `json:"other"` // non-catalogue requests (Window)
	Reads     []int64          `json:"reads"` // catalogue reads (Window)
	Flagged   map[string]bool  `json:"flagged"`
	Seen      map[string]int64 `json:"seen,omitempty"`
}

type fpFlood struct {
	Reqs    []int64          `json:"reqs"`
	Sources map[string]int64 `json:"sources"`
	Flagged bool             `json:"flagged"`
}

type account struct {
	Fails   []int64          `json:"fails"`
	Sources map[string]int64 `json:"sources"`
	Flagged bool             `json:"flagged"`
}

func (b *Brain) ensureBehaviour() {
	if b.S.Behaviour == nil {
		b.S.Behaviour = map[string]*behaviour{}
	}
	if b.S.FPFlood == nil {
		b.S.FPFlood = map[string]*fpFlood{}
	}
	if b.S.Accounts == nil {
		b.S.Accounts = map[string]*account{}
	}
	if b.S.RateLimited == nil {
		b.S.RateLimited = map[string]int64{}
	}
	if b.S.Protected == nil {
		b.S.Protected = map[string]int64{}
	}
}

func pruneWin(ts []int64, now, win int64) []int64 {
	i := 0
	for i < len(ts) && now-ts[i] > win {
		i++
	}
	return ts[i:]
}

// behave runs the behavioural detectors for one event.
func (b *Brain) behave(e Event) []Action {
	b.ensureBehaviour()
	var out []Action

	// The application itself says the attack worked: the strongest evidence there is.
	if e.Compromised != "" && !b.blocked(e.Src, e.TS) {
		ev := []string{"application reported a successful exploit: " + e.Compromised, fmt.Sprintf("request %s %s", e.Method, trim(e.Path, 80))}
		inc := b.incidentFor(e.Src, e.FP, e.TS, "Exploit reached the application")
		b.S.HostileFP[e.FP] = inc
		why := "WAF miss: an attack reached the application and succeeded; human review of the rule set needed"
		if b.S.Monitor {
			why = "attack reached the application and succeeded while protection was off (decision recorded, not enforced)"
		}
		out = append(out, b.act(e.TS, "escalate", e.Src, PCompromised, why, ev, inc, 0))
		out = append(out, b.considerPatch(e, "the application reported a successful exploit", true, inc)...)
		out = append(out, b.act(e.TS, "block-ip", e.Src, noisyOr(PCompromised, PInlineBlock), "contain the source of a successful exploit", ev, inc, BlockTTL))
	}

	// Flood from one source.
	bh := b.S.Behaviour[e.Src]
	if bh == nil {
		bh = &behaviour{Paths: map[string]int{}, Items: map[string]int64{}, Flagged: map[string]bool{}}
		b.S.Behaviour[e.Src] = bh
	}
	bh.Reqs = append(pruneWin(bh.Reqs, e.TS, FloodWindow), e.TS)
	if len(bh.Reqs) == 1 {
		bh.Paths = map[string]int{}
	}
	p := strings.SplitN(e.Path, "?", 2)[0]
	bh.Paths[p]++
	if n := len(bh.Reqs); n > FloodFree {
		ps := []float64{}
		for i := FloodFree; i < n; i++ {
			ps = append(ps, PFloodReq)
		}
		top, topN := "", 0
		for k, v := range bh.Paths {
			if v > topN {
				top, topN = k, v
			}
		}
		ev := []string{fmt.Sprintf("%d requests in %d s from one source (a person makes at most %d)", n, FloodWindow/1000, FloodFree)}
		if float64(topN) >= 0.8*float64(n) {
			ps = append(ps, PSamePath)
			ev = append(ev, fmt.Sprintf("%d%% of them hit %s", 100*topN/n, top))
		}
		c := noisyOr(ps...)
		b.gauge("http-flood", e.Src, c, ActChallenge, ev)
		if c >= ActBlock && !b.blocked(e.Src, e.TS) {
			inc := b.incidentFor(e.Src, e.FP, e.TS, "HTTP flood (layer 7 DoS)")
			out = append(out, b.act(e.TS, "block-ip", e.Src, c, "HTTP flood from one source", ev, inc, BlockTTL))
		} else if c >= ActChallenge && !bh.Flagged["flood"] && !b.blocked(e.Src, e.TS) {
			bh.Flagged["flood"] = true
			inc := b.incidentFor(e.Src, e.FP, e.TS, "HTTP flood (layer 7 DoS)")
			out = append(out, b.act(e.TS, "rate-limit", e.Src, c, "request rate far above human; rate-limit and challenge the source", ev, inc, RateLimitTTL))
		}
	}

	// Distributed flood: one fingerprint, many sources.
	ff := b.S.FPFlood[e.FP]
	if ff == nil {
		ff = &fpFlood{Sources: map[string]int64{}}
		b.S.FPFlood[e.FP] = ff
	}
	ff.Reqs = append(pruneWin(ff.Reqs, e.TS, FloodWindow), e.TS)
	ff.Sources[e.Src] = e.TS
	for k, t := range ff.Sources {
		if e.TS-t > FloodWindow {
			delete(ff.Sources, k)
		}
	}
	if n := len(ff.Reqs); n > DDoSFree && len(ff.Sources) >= MinDDoSSrc && n >= MinPerSrc*len(ff.Sources) && !ff.Flagged {
		if _, on := b.S.Challenged[e.FP]; !on {
			ps := []float64{}
			for i := DDoSFree; i < n; i++ {
				ps = append(ps, PDDoSReq)
			}
			for i := 1; i < len(ff.Sources); i++ {
				ps = append(ps, PExtraSource)
			}
			c := noisyOr(ps...)
			b.gauge("distributed-flood", e.FP, c, ActChallenge, []string{fmt.Sprintf("%d requests in %d s from one client fingerprint across %d sources", n, FloodWindow/1000, len(ff.Sources))})
			if c >= ActChallenge {
				ff.Flagged = true
				ev := []string{fmt.Sprintf("%d requests in %d s from one client fingerprint", n, FloodWindow/1000), fmt.Sprintf("spread across %d source addresses, %d requests each on average", len(ff.Sources), n/len(ff.Sources))}
				srcs := keys(ff.Sources)
				inc := b.incidentFor(srcs[0], e.FP, e.TS, "Distributed HTTP flood (DDoS)")
				for _, s := range srcs {
					b.addSource(inc, s, e.FP)
				}
				b.S.HostileFP[e.FP] = inc
				out = append(out, b.act(e.TS, "challenge-fp", e.FP, c, "distributed flood: challenge every request with this fingerprint", ev, inc, BlockTTL))
			}
		}
	}

	// Brute force against one account.
	if e.Login && e.Account != "" {
		a := b.S.Accounts[e.Account]
		if a == nil {
			a = &account{Sources: map[string]int64{}}
			b.S.Accounts[e.Account] = a
		}
		a.Fails = pruneWin(a.Fails, e.TS, Window)
		if e.LoginFailed {
			a.Fails = append(a.Fails, e.TS)
			a.Sources[e.Src] = e.TS
		}
		if _, on := b.S.Protected[e.Account]; !on && len(a.Fails) >= MinAcctFails {
			ps := []float64{}
			for range a.Fails {
				ps = append(ps, PAcctFail)
			}
			c := noisyOr(ps...)
			ev := []string{fmt.Sprintf("%d failed logins for %s in 60 s", len(a.Fails), e.Account), fmt.Sprintf("from %d source address(es)", len(a.Sources))}
			b.gauge("brute-force", accountPrefix+e.Account, c, ActChallenge, ev)
			if c >= ActChallenge {
				inc := b.incidentFor(e.Src, e.FP, e.TS, "Password brute force")
				for s := range a.Sources {
					b.addSource(inc, s, e.FP)
				}
				out = append(out, b.act(e.TS, "protect-account", accountPrefix+e.Account, c, "brute force on one account: every login for it must pass a challenge", ev, inc, ProtectTTL))
				if len(a.Sources) == 1 && !b.blocked(e.Src, e.TS) {
					out = append(out, b.act(e.TS, "block-ip", e.Src, noisyOr(c, PSingleBrute), "single-source brute force: block the source", ev, inc, BlockTTL))
				}
			}
		}
	}

	// Scraping the catalogue.
	bh.Other = pruneWin(bh.Other, e.TS, Window)
	bh.Reads = pruneWin(bh.Reads, e.TS, Window)
	for k, t := range bh.Items {
		if e.TS-t > Window {
			delete(bh.Items, k)
		}
	}
	if e.Resource != "" {
		if _, seen := bh.Items[e.Resource]; !seen {
			bh.ItemOrder = append(bh.ItemOrder, e.Resource)
			if len(bh.ItemOrder) > 64 {
				bh.ItemOrder = bh.ItemOrder[len(bh.ItemOrder)-64:]
			}
		}
		bh.Items[e.Resource] = e.TS
		bh.Reads = append(bh.Reads, e.TS)
	} else {
		bh.Other = append(bh.Other, e.TS)
	}
	if n := len(bh.Reads); n > ScrapeFree && len(bh.Items) >= MinDistinct && !bh.Flagged["scrape"] && !b.blocked(e.Src, e.TS) {
		ratio := float64(n) / float64(n+len(bh.Other))
		if ratio >= 0.8 {
			ps := []float64{}
			for i := ScrapeFree; i < n; i++ {
				ps = append(ps, PScrapeItem)
			}
			ev := []string{fmt.Sprintf("%d catalogue reads in 60 s covering %d different items", n, len(bh.Items)), fmt.Sprintf("%.0f%% of its requests are catalogue reads", ratio*100)}
			if sequential(bh.ItemOrder) {
				ps = append(ps, PSequential)
				ev = append(ev, "item ids requested in increasing order")
			}
			c := noisyOr(ps...)
			b.gauge("scraping", e.Src, c, ActChallenge, ev)
			if c >= ActChallenge {
				bh.Flagged["scrape"] = true
				inc := b.incidentFor(e.Src, e.FP, e.TS, "Catalogue scraping")
				out = append(out, b.act(e.TS, "rate-limit", e.Src, c, "scraping bot: rate-limit and challenge the source", ev, inc, RateLimitTTL))
			}
		}
	}
	return out
}

// sequential reports whether the last item ids mostly increase.
func sequential(order []string) bool {
	var ids []int
	for _, it := range order {
		var n int
		if _, err := fmt.Sscanf(it[strings.LastIndex(it, ":")+1:], "%d", &n); err == nil {
			ids = append(ids, n)
		}
	}
	if len(ids) < 8 {
		return false
	}
	up := 0
	for i := 1; i < len(ids); i++ {
		if ids[i] > ids[i-1] {
			up++
		}
	}
	return float64(up) >= 0.8*float64(len(ids)-1)
}

func trim(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}
