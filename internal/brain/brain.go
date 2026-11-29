// Package brain is Sentinel's autonomous response agent.
//
// It reads the verdict stream the sensor produces (one Event per request),
// correlates events into incidents, scores how sure it is that an actor is
// hostile, and takes containment actions without a human: blocking a source,
// challenging a client fingerprint, recommending a network block. Every action
// carries the evidence and the confidence that produced it.
//
// Confidence is a noisy-OR over independent pieces of evidence:
//
//	confidence = 1 - Π (1 - p_i)
//
// so each extra signal raises it, no single weak signal can reach the action
// thresholds alone, and the number shown to the SOC is reproducible by hand
// from the evidence list.
//
// The brain is deterministic: it never reads the wall clock. Time comes from
// event timestamps and from Tick, so the same inputs always produce the same
// actions. State is a plain struct so it can be snapshotted and restored.
package brain

import (
	"fmt"
	"math"
	"net"
	"sort"
	"strings"
)

// Evidence weights (p_i in the noisy-OR) and policy thresholds.
const (
	PInlineBlock   = 0.35 // a request the sensor blocked on signatures
	PExtraFamily   = 0.30 // each attack family beyond the first
	PWatchlisted   = 0.40 // source was already on the watchlist
	PScannerUA     = 0.30 // a known attack tool user agent
	PProbe         = 0.04 // one probe of a sensitive / non-existent path
	PFailedLogin   = 0.03 // one failed login from a fingerprint
	PExtraSource   = 0.04 // each extra source sharing that fingerprint
	PFailRatio     = 0.30 // >= 90% of that fingerprint's logins fail
	PFingerprintOf = 0.60 // shares a fingerprint with a blocked actor

	ActBlock     = 0.90 // block the source
	ActChallenge = 0.70 // challenge / rate-limit
	ActWatch     = 0.40 // watchlist only
	ReconCap     = 0.65 // probing alone never blocks

	Window      = 60_000    // ms, sliding evidence window
	BlockTTL    = 3_600_000 // ms, default action lifetime
	QuietClose  = 45_000    // ms without hostile traffic before an incident is contained
	MinStuffing = 10        // failed logins before stuffing is scored
	MinStuffSrc = 3         // and from at least this many sources
)

// Event is one sensor verdict.
type Event struct {
	Seq         int64    `json:"seq"`
	TS          int64    `json:"ts"` // unix ms
	Src         string   `json:"src"`
	FP          string   `json:"fp"` // client fingerprint (header shape)
	Method      string   `json:"method"`
	Path        string   `json:"path"`
	Status      int      `json:"status"`
	Verdict     string   `json:"verdict"` // allowed | blocked | dropped | challenged
	Score       int      `json:"score"`
	Rules       []int    `json:"rules,omitempty"`
	Cats        []string `json:"cats,omitempty"`
	Login       bool     `json:"login,omitempty"`        // a login attempt
	LoginFailed bool     `json:"login_failed,omitempty"` // and it failed
	Probe       bool     `json:"probe,omitempty"`        // 404 or sensitive-path probe
	Account     string   `json:"account,omitempty"`      // login target account
	Resource    string   `json:"resource,omitempty"`     // catalogue item read, e.g. product:12
	Compromised string   `json:"compromised,omitempty"`  // the application reported a successful exploit

	Payment       bool              `json:"payment,omitempty"`        // a payment attempt
	PaymentFailed bool              `json:"payment_failed,omitempty"` // and it was declined
	Card          string            `json:"card,omitempty"`           // digest of the card tried
	Private       string            `json:"private,omitempty"`        // private object read, e.g. order:1007
	Foreign       bool              `json:"foreign,omitempty"`        // the ownership check refused it
	Offsite       string            `json:"offsite,omitempty"`        // host of an off-site redirect the response produced
	Params        map[string]string `json:"params,omitempty"`         // parameters of an attacked request (for virtual patching)
}

// Action is one decision.
type Action struct {
	ID            int      `json:"id"`
	TS            int64    `json:"ts"`
	Kind          string   `json:"kind"` // watch | block-ip | challenge-fp | recommend-block-net | block-net | verified | escalate | contained | expired | unblock
	Target        string   `json:"target"`
	Confidence    float64  `json:"confidence"`
	Tier          string   `json:"tier"` // P1..P4
	Reason        string   `json:"reason"`
	Evidence      []string `json:"evidence"`
	Incident      string   `json:"incident"`
	NeedsApproval bool     `json:"needs_approval,omitempty"`
	Approved      bool     `json:"approved,omitempty"`
	Expires       int64    `json:"expires,omitempty"`
}

// Incident groups the actions taken against one actor.
type Incident struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Opened      int64    `json:"opened"`
	Updated     int64    `json:"updated"`
	Status      string   `json:"status"` // open | contained
	Tier        string   `json:"tier"`
	Confidence  float64  `json:"confidence"`
	Sources     []string `json:"sources"`
	FPs         []string `json:"fps"`
	Actions     []int    `json:"actions"`
	LastHostile int64    `json:"last_hostile"`
}

type source struct {
	FP        string           `json:"fp"`
	Hits      []int64          `json:"hits"`   // inline-blocked request times
	Probes    []int64          `json:"probes"` // probe times
	Families  map[string]int64 `json:"families"`
	ScannerUA bool             `json:"scanner_ua"`
	Watched   bool             `json:"watched"`
	Incident  string           `json:"incident,omitempty"`
}

type fprint struct {
	Fails   []int64          `json:"fails"`
	Logins  []int64          `json:"logins"`
	Sources map[string]int64 `json:"sources"`
	Scored  bool             `json:"scored"`
}

// State is everything the brain knows. It is exported for snapshots.
type State struct {
	Sources    map[string]*source `json:"sources"`
	FPs        map[string]*fprint `json:"fps"`
	BlockedIP  map[string]int64   `json:"blocked_ip"`  // ip -> expiry
	BlockedNet map[string]int64   `json:"blocked_net"` // cidr -> expiry
	Challenged map[string]int64   `json:"challenged"`  // fp -> expiry
	HostileFP  map[string]string  `json:"hostile_fp"`  // fp -> incident
	Allowlist  []string           `json:"allowlist"`
	Actions    []Action           `json:"actions"`
	Incidents  []*Incident        `json:"incidents"`
	NextAction int                `json:"next_action"`
	NextInc    int                `json:"next_inc"`
	Monitor    bool               `json:"monitor"` // monitor-only: decide, never enforce

	Behaviour   map[string]*behaviour `json:"behaviour,omitempty"`
	FPFlood     map[string]*fpFlood   `json:"fp_flood,omitempty"`
	Accounts    map[string]*account   `json:"accounts,omitempty"`
	RateLimited map[string]int64      `json:"rate_limited"` // ip -> expiry
	Protected   map[string]int64      `json:"protected"`    // account -> expiry

	Spray     map[string]*spray       `json:"spray,omitempty"`
	Carding   map[string]*carding     `json:"carding,omitempty"`
	Enum      map[string]*enumeration `json:"enum,omitempty"`
	Owned     map[string]*owned       `json:"owned,omitempty"`
	Profiles  map[string]*Profile     `json:"profiles,omitempty"`
	PatchHits map[string][]int64      `json:"patch_hits,omitempty"`
	Patches   []Patch                 `json:"patches,omitempty"`
}

// Brain is not safe for concurrent use; the caller serialises access.
type Brain struct {
	S      State
	gauges map[string]Gauge
}

// New returns an empty brain.
func New() *Brain {
	return &Brain{S: State{
		Sources: map[string]*source{}, FPs: map[string]*fprint{},
		BlockedIP: map[string]int64{}, BlockedNet: map[string]int64{},
		Challenged: map[string]int64{}, HostileFP: map[string]string{},
		Behaviour: map[string]*behaviour{}, FPFlood: map[string]*fpFlood{}, Accounts: map[string]*account{},
		RateLimited: map[string]int64{}, Protected: map[string]int64{},
		NextAction: 1, NextInc: 1,
	}}
}

// Enforce is called before inspection. It returns "drop", "challenge" or "".
func (b *Brain) Enforce(src, fp string, now int64) (string, string) {
	return b.EnforceRequest(src, fp, "", now)
}

// EnforceRequest is Enforce with the login account (empty when not a login).
func (b *Brain) EnforceRequest(src, fp, acct string, now int64) (string, string) {
	b.ensureBehaviour()
	if b.S.Monitor || b.allowlisted(src) {
		return "", ""
	}
	if exp, ok := b.S.BlockedIP[src]; ok && now < exp {
		return "drop", "source " + src + " blocked by brain"
	}
	if ip := net.ParseIP(src); ip != nil {
		for cidr, exp := range b.S.BlockedNet {
			if _, n, err := net.ParseCIDR(cidr); err == nil && n.Contains(ip) && now < exp {
				return "drop", "network " + cidr + " blocked"
			}
		}
	}
	if exp, ok := b.S.Challenged[fp]; ok && now < exp {
		return "challenge", "fingerprint " + fp + " must pass a challenge"
	}
	if exp, ok := b.S.RateLimited[src]; ok && now < exp {
		return "challenge", "source " + src + " is rate-limited"
	}
	if acct != "" {
		if exp, ok := b.S.Protected[acct]; ok && now < exp {
			return "challenge", "account " + acct + " is protected after a brute-force attempt"
		}
	}
	return "", ""
}

// Observe feeds one event and returns the actions it caused.
func (b *Brain) Observe(e Event) []Action {
	out := b.observe(e)
	if b.allowlisted(e.Src) || e.Verdict == "dropped" || e.Verdict == "challenged" {
		return out
	}
	out = append(out, b.behave(e)...)
	return append(out, b.behaveMore(e)...)
}

func (b *Brain) observe(e Event) []Action {
	out := b.Tick(e.TS)
	if b.allowlisted(e.Src) {
		return out
	}
	s := b.S.Sources[e.Src]
	if s == nil {
		s = &source{FP: e.FP, Families: map[string]int64{}}
		b.S.Sources[e.Src] = s
	}
	s.Hits = prune(s.Hits, e.TS)
	s.Probes = prune(s.Probes, e.TS)
	for k, t := range s.Families {
		if e.TS-t > Window {
			delete(s.Families, k)
		}
	}
	for _, r := range e.Rules {
		if r == 9011 {
			s.ScannerUA = true
		}
	}
	hostile := false
	if e.Verdict == "blocked" {
		hostile = true
		exploit := false
		for _, c := range e.Cats {
			if c != "scanner" {
				s.Families[c] = e.TS
				exploit = true
			}
		}
		if exploit {
			s.Hits = append(s.Hits, e.TS)
			out = append(out, b.considerPatch(e, fmt.Sprintf("signature blocks (%s)", strings.Join(e.Cats, ", ")), false, s.Incident)...)
		} else {
			// A tool user agent alone is reconnaissance evidence, not an exploit.
			s.Probes = append(s.Probes, e.TS)
		}
	}
	if e.Probe {
		hostile = true
		s.Probes = append(s.Probes, e.TS)
	}
	if e.Verdict == "dropped" || e.Verdict == "challenged" {
		hostile = true
	}
	if e.Verdict == "challenged" {
		if inc, ok := b.S.HostileFP[e.FP]; ok {
			b.addSource(inc, e.Src, e.FP)
		}
	}
	if hostile && s.Incident != "" {
		b.touch(s.Incident, e.TS)
	}
	if e.Verdict == "dropped" {
		return out
	}

	// 2. Exploit attempts from one source.
	if len(s.Hits) > 0 {
		ps := []float64{}
		ev := []string{}
		for range s.Hits {
			ps = append(ps, PInlineBlock)
		}
		ev = append(ev, fmt.Sprintf("%d request(s) blocked inline in the last 60 s", len(s.Hits)))
		fams := keys(s.Families)
		for i := 1; i < len(fams); i++ {
			ps = append(ps, PExtraFamily)
		}
		if len(fams) > 0 {
			ev = append(ev, fmt.Sprintf("%d attack families: %s", len(fams), strings.Join(fams, ", ")))
		}
		if s.Watched {
			ps = append(ps, PWatchlisted)
			ev = append(ev, "source was on the watchlist (recon)")
		}
		if s.ScannerUA {
			ps = append(ps, PScannerUA)
			ev = append(ev, "attack-tool user agent seen")
		}
		if inc, ok := b.S.HostileFP[e.FP]; ok && s.Incident != inc {
			ps = append(ps, PFingerprintOf)
			ev = append(ev, fmt.Sprintf("client fingerprint %s matches an actor already blocked in %s", e.FP, inc))
		}
		c := noisyOr(ps...)
		b.gauge("exploit-attempts", e.Src, c, ActBlock, ev)
		if c >= ActBlock && !b.blocked(e.Src, e.TS) {
			inc := b.incidentFor(e.Src, e.FP, e.TS, titleFor(fams))
			b.S.HostileFP[e.FP] = inc
			out = append(out, b.act(e.TS, "block-ip", e.Src, c, "exploit attempts from one source", ev, inc, BlockTTL))
		}
	}

	// 3. Reconnaissance: many probes, nothing blocked yet.
	if !s.Watched && len(s.Probes) >= 6 {
		ps := make([]float64, 0, len(s.Probes)+1)
		for range s.Probes {
			ps = append(ps, PProbe)
		}
		ev := []string{fmt.Sprintf("%d probes of missing or sensitive paths in 60 s", len(s.Probes))}
		if s.ScannerUA {
			ps = append(ps, PScannerUA)
			ev = append(ev, "attack-tool user agent seen")
		}
		c := math.Min(noisyOr(ps...), ReconCap)
		b.gauge("reconnaissance", e.Src, c, ActWatch, ev)
		if c >= ActWatch {
			s.Watched = true
			inc := b.incidentFor(e.Src, e.FP, e.TS, "Reconnaissance scan")
			out = append(out, b.act(e.TS, "watch", e.Src, c, "reconnaissance: probing for exposed files", ev, inc, 0))
		}
	}

	// 4. Credential stuffing, scored per fingerprint across sources.
	if e.Login {
		f := b.S.FPs[e.FP]
		if f == nil {
			f = &fprint{Sources: map[string]int64{}}
			b.S.FPs[e.FP] = f
		}
		f.Logins = append(prune(f.Logins, e.TS), e.TS)
		f.Fails = prune(f.Fails, e.TS)
		if e.LoginFailed {
			f.Fails = append(f.Fails, e.TS)
		}
		f.Sources[e.Src] = e.TS
		for k, t := range f.Sources {
			if e.TS-t > Window {
				delete(f.Sources, k)
			}
		}
		// Stuffing means many sources; one source guessing is brute force (behaviour.go).
		if _, on := b.S.Challenged[e.FP]; !on && len(f.Fails) >= MinStuffing && len(f.Sources) >= MinStuffSrc {
			ps := []float64{}
			for range f.Fails {
				ps = append(ps, PFailedLogin)
			}
			for i := 1; i < len(f.Sources); i++ {
				ps = append(ps, PExtraSource)
			}
			ratio := float64(len(f.Fails)) / float64(len(f.Logins))
			ev := []string{
				fmt.Sprintf("%d failed logins in 60 s from one client fingerprint", len(f.Fails)),
				fmt.Sprintf("%d different source addresses share that fingerprint", len(f.Sources)),
				fmt.Sprintf("%.0f%% of its logins failed", ratio*100),
			}
			if ratio >= 0.9 {
				ps = append(ps, PFailRatio)
			}
			c := noisyOr(ps...)
			b.gauge("credential-stuffing", e.FP, c, ActChallenge, ev)
			if c >= ActChallenge {
				srcs := keys(f.Sources)
				inc := b.incidentFor(srcs[0], e.FP, e.TS, "Credential stuffing")
				for _, sr := range srcs {
					b.addSource(inc, sr, e.FP)
				}
				b.S.HostileFP[e.FP] = inc
				out = append(out, b.act(e.TS, "challenge-fp", e.FP, c, "credential stuffing: one bot, many addresses", ev, inc, BlockTTL))
				if net, share := commonNet(srcs); share >= 0.7 && len(srcs) >= 5 {
					ev2 := append(ev, fmt.Sprintf("%.0f%% of the sources are in %s", share*100, net))
					a := b.act(e.TS, "recommend-block-net", net, c, "most stuffing sources share one /24; a network block is wider than the brain may apply alone", ev2, inc, 0)
					out = append(out, a)
				}
			}
		}
	}
	return out
}

// Tick expires actions and closes quiet incidents. Call it periodically.
func (b *Brain) Tick(now int64) []Action {
	var out []Action
	for ip, exp := range b.S.BlockedIP {
		if now >= exp {
			delete(b.S.BlockedIP, ip)
			out = append(out, b.act(now, "expired", ip, 0, "block expired", nil, "", 0))
		}
	}
	for fp, exp := range b.S.Challenged {
		if now >= exp {
			delete(b.S.Challenged, fp)
			out = append(out, b.act(now, "expired", fp, 0, "challenge expired", nil, "", 0))
		}
	}
	b.ensureBehaviour()
	for ip, exp := range b.S.RateLimited {
		if now >= exp {
			delete(b.S.RateLimited, ip)
			out = append(out, b.act(now, "expired", ip, 0, "rate limit expired", nil, "", 0))
		}
	}
	for ac, exp := range b.S.Protected {
		if now >= exp {
			delete(b.S.Protected, ac)
			out = append(out, b.act(now, "expired", accountPrefix+ac, 0, "account protection expired", nil, "", 0))
		}
	}
	for _, inc := range b.S.Incidents {
		if inc.Status == "open" && inc.Tier != "P3" && now-inc.LastHostile >= QuietClose {
			inc.Status = "contained"
			ev := []string{fmt.Sprintf("no hostile request from this actor for %d s", (now-inc.LastHostile)/1000)}
			out = append(out, b.act(now, "contained", inc.ID, inc.Confidence, "attack stopped; actions verified against the event log", ev, inc.ID, 0))
		}
	}
	return out
}

// Approve applies a recommendation that needs a human.
func (b *Brain) Approve(id int, now int64, who string) []Action {
	for i := range b.S.Actions {
		a := &b.S.Actions[i]
		if a.ID == id && a.NeedsApproval && !a.Approved {
			a.Approved = true
			ev := []string{"approved by " + who, fmt.Sprintf("recommendation #%d", id)}
			if a.Kind == "recommend-patch" {
				return b.approvePatch(a.ID, now, who)
			}
			return []Action{b.act(now, "block-net", a.Target, a.Confidence, "network block approved by SOC", ev, a.Incident, BlockTTL)}
		}
	}
	return nil
}

// Unblock removes an IP, network or fingerprint action (human override).
func (b *Brain) Unblock(target string, now int64, who string) []Action {
	_, a := b.S.BlockedIP[target]
	_, c := b.S.BlockedNet[target]
	_, d := b.S.Challenged[target]
	b.ensureBehaviour()
	_, r := b.S.RateLimited[target]
	acct := strings.TrimPrefix(target, accountPrefix)
	_, pr := b.S.Protected[acct]
	if !a && !c && !d && !r && !pr {
		return nil
	}
	delete(b.S.BlockedIP, target)
	delete(b.S.BlockedNet, target)
	delete(b.S.Challenged, target)
	delete(b.S.RateLimited, target)
	delete(b.S.Protected, acct)
	return []Action{b.act(now, "unblock", target, 0, "manual rollback by "+who, nil, "", 0)}
}

// --- helpers ---

func (b *Brain) act(ts int64, kind, target string, c float64, reason string, ev []string, inc string, ttl int64) Action {
	a := Action{ID: b.S.NextAction, TS: ts, Kind: kind, Target: target, Confidence: round3(c), Reason: reason, Evidence: ev, Incident: inc}
	b.S.NextAction++
	switch kind {
	case "block-ip":
		a.Tier = "P1"
		if c < ActBlock {
			a.Tier = "P2"
		}
	case "challenge-fp":
		a.Tier = "P2"
	case "recommend-block-net":
		a.Tier = "P2"
		a.NeedsApproval = true
	case "block-net":
		a.Tier = "P2"
	case "watch":
		a.Tier = "P3"
	case "virtual-patch":
		a.Tier = "P2"
	case "recommend-patch":
		a.Tier = "P2"
		a.NeedsApproval = true
	case "rate-limit", "protect-account":
		a.Tier = "P2"
	case "escalate":
		a.Tier = "P1"
	case "contained":
		a.Tier = "P3"
		if in := b.incident(inc); in != nil && in.Tier != "" {
			a.Tier = in.Tier
		}
	default:
		a.Tier = "P4"
	}
	if ttl > 0 {
		a.Expires = ts + ttl
		// Decisions are recorded even in monitor-only mode, so the brain does not
		// re-decide the same thing on every request; Enforce ignores them there.
		{
			switch kind {
			case "block-ip":
				b.S.BlockedIP[target] = a.Expires
			case "challenge-fp":
				b.S.Challenged[target] = a.Expires
			case "block-net":
				b.S.BlockedNet[target] = a.Expires
			case "rate-limit":
				b.ensureBehaviour()
				b.S.RateLimited[target] = a.Expires
			case "protect-account":
				b.ensureBehaviour()
				b.S.Protected[strings.TrimPrefix(target, accountPrefix)] = a.Expires
			}
		}
	}
	if in := b.incident(inc); in != nil {
		in.Actions = append(in.Actions, a.ID)
		in.Updated = ts
		if c > in.Confidence {
			in.Confidence = round3(c)
		}
		if rank(a.Tier) < rank(in.Tier) || in.Tier == "" {
			in.Tier = a.Tier
		}
		if kind != "contained" && kind != "watch" {
			in.Status = "open"
			in.LastHostile = ts
		}
	}
	b.S.Actions = append(b.S.Actions, a)
	return a
}

func (b *Brain) incidentFor(src, fp string, ts int64, title string) string {
	if s := b.S.Sources[src]; s != nil && s.Incident != "" {
		in := b.incident(s.Incident)
		if in != nil && title != "Reconnaissance scan" && in.Title == "Reconnaissance scan" {
			in.Title = title
		}
		return s.Incident
	}
	if id, ok := b.S.HostileFP[fp]; ok {
		b.addSource(id, src, fp)
		if in := b.incident(id); in != nil && in.Title != title && in.Title != "Credential stuffing" {
			in.Title = "Multi-stage attack campaign"
		}
		return id
	}
	in := &Incident{ID: fmt.Sprintf("INC-%04d", b.S.NextInc), Title: title, Opened: ts, Updated: ts, Status: "open", LastHostile: ts}
	b.S.NextInc++
	b.S.Incidents = append(b.S.Incidents, in)
	b.addSource(in.ID, src, fp)
	return in.ID
}

func (b *Brain) addSource(id, src, fp string) {
	in := b.incident(id)
	if in == nil {
		return
	}
	if !contains(in.Sources, src) {
		in.Sources = append(in.Sources, src)
	}
	if fp != "" && !contains(in.FPs, fp) {
		in.FPs = append(in.FPs, fp)
	}
	s := b.S.Sources[src]
	if s == nil {
		s = &source{FP: fp, Families: map[string]int64{}}
		b.S.Sources[src] = s
	}
	s.Incident = id
}

func (b *Brain) touch(id string, ts int64) {
	if in := b.incident(id); in != nil {
		in.LastHostile = ts
		in.Updated = ts
	}
}

func (b *Brain) incident(id string) *Incident {
	for _, in := range b.S.Incidents {
		if in.ID == id {
			return in
		}
	}
	return nil
}

func (b *Brain) blocked(src string, now int64) bool {
	exp, ok := b.S.BlockedIP[src]
	return ok && now < exp
}

func (b *Brain) allowlisted(src string) bool {
	ip := net.ParseIP(src)
	for _, a := range b.S.Allowlist {
		if a == src {
			return true
		}
		if _, n, err := net.ParseCIDR(a); err == nil && ip != nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

func noisyOr(ps ...float64) float64 {
	q := 1.0
	for _, p := range ps {
		q *= 1 - p
	}
	return 1 - q
}

func prune(ts []int64, now int64) []int64 {
	i := 0
	for i < len(ts) && now-ts[i] > Window {
		i++
	}
	return ts[i:]
}

func keys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// commonNet returns the most common IPv4 /24 among srcs and its share.
func commonNet(srcs []string) (string, float64) {
	count := map[string]int{}
	for _, s := range srcs {
		ip := net.ParseIP(s).To4()
		if ip == nil {
			continue
		}
		count[fmt.Sprintf("%d.%d.%d.0/24", ip[0], ip[1], ip[2])]++
	}
	best, n := "", 0
	for _, k := range keys(count) {
		if count[k] > n {
			best, n = k, count[k]
		}
	}
	if len(srcs) == 0 {
		return "", 0
	}
	return best, float64(n) / float64(len(srcs))
}

func titleFor(fams []string) string {
	names := map[string]string{
		"sqli": "SQL injection", "xss": "Cross-site scripting", "cmdi": "Command injection",
		"traversal": "Path traversal", "rce": "Remote code execution", "ssti": "Template injection",
		"ssrf": "SSRF", "lfi": "File inclusion",
	}
	if len(fams) == 0 {
		return "Exploit attempts"
	}
	if len(fams) > 2 {
		return "Multi-vector exploit campaign"
	}
	var parts []string
	for _, f := range fams {
		if n, ok := names[f]; ok {
			parts = append(parts, n)
		} else {
			parts = append(parts, f)
		}
	}
	return strings.Join(parts, " + ") + " attack"
}

func rank(t string) int {
	switch t {
	case "P1":
		return 1
	case "P2":
		return 2
	case "P3":
		return 3
	case "P4":
		return 4
	}
	return 9
}

func round3(f float64) float64 { return math.Round(f*1000) / 1000 }

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}
