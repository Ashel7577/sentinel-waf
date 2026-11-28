package brain

import (
	"fmt"
	"testing"
)

func has(as []Action, kind string) *Action {
	for i := range as {
		if as[i].Kind == kind {
			return &as[i]
		}
	}
	return nil
}

func TestFloodRateLimitedThenBlocked(t *testing.T) {
	b := New()
	var all []Action
	for i := 0; i < 80; i++ { // 80 requests in 8 s from one source
		all = append(all, b.Observe(Event{TS: int64(i * 100), Src: "203.0.113.50", FP: "flood", Method: "GET", Path: "/search?q=x", Status: 200, Verdict: "allowed"})...)
	}
	rl, bl := has(all, "rate-limit"), has(all, "block-ip")
	if rl == nil || bl == nil {
		t.Fatalf("want rate-limit then block, got %v", kinds(all))
	}
	if rl.Confidence < ActChallenge || bl.Confidence < ActBlock || rl.TS > bl.TS {
		t.Fatalf("bad order or confidence: %+v %+v", rl, bl)
	}
	if v, _ := b.Enforce("203.0.113.50", "flood", 9000); v != "drop" {
		t.Fatalf("want drop, got %q", v)
	}
}

func TestBusyHumanIsNotAFlood(t *testing.T) {
	b := New()
	for i := 0; i < 60; i++ { // one request every 600 ms for 36 s
		if as := b.Observe(Event{TS: int64(i * 600), Src: "198.18.0.9", FP: "browser", Path: fmt.Sprintf("/page/%d", i%7), Status: 200, Verdict: "allowed"}); len(as) > 0 {
			t.Fatalf("busy human flagged: %v", kinds(as))
		}
	}
}

func TestDistributedFloodChallengesFingerprint(t *testing.T) {
	b := New()
	var all []Action
	for i := 0; i < 200; i++ { // 10 bots, 20 req/s in total
		all = append(all, b.Observe(Event{TS: int64(i * 50), Src: fmt.Sprintf("198.51.100.%d", 10+i%10), FP: "botnet", Path: "/", Status: 200, Verdict: "allowed"})...)
	}
	if a := has(all, "challenge-fp"); a == nil || a.Target != "botnet" {
		t.Fatalf("want challenge-fp on botnet, got %v", kinds(all))
	}
}

func TestManyRealUsersSharingABrowserAreNotADDoS(t *testing.T) {
	b := New()
	for i := 0; i < 400; i++ { // 40 users, each about one request every 4 s
		if as := b.Observe(Event{TS: int64(i * 100), Src: fmt.Sprintf("198.18.1.%d", i%40), FP: "chrome", Path: "/", Status: 200, Verdict: "allowed"}); len(as) > 0 {
			t.Fatalf("real users flagged: %v", kinds(as))
		}
	}
}

func TestBruteForceProtectsAccountAndBlocksSingleSource(t *testing.T) {
	b := New()
	var all []Action
	for i := 0; i < 20 && has(all, "protect-account") == nil; i++ {
		all = append(all, b.Observe(Event{TS: int64(i * 500), Src: "203.0.113.66", FP: "hydra", Method: "POST", Path: "/login", Status: 401, Verdict: "allowed", Login: true, LoginFailed: true, Account: "admin@novagear.shop"})...)
	}
	pa := has(all, "protect-account")
	if pa == nil || pa.Target != "account:admin@novagear.shop" || has(all, "block-ip") == nil {
		t.Fatalf("got %v", kinds(all))
	}
	// 1 - 0.88^n >= 0.7  =>  n = 10
	if pa.Evidence[0] != "10 failed logins for admin@novagear.shop in 60 s" {
		t.Fatalf("evidence %q", pa.Evidence[0])
	}
	if v, _ := b.EnforceRequest("198.18.0.4", "browser", "admin@novagear.shop", pa.TS+1); v != "challenge" {
		t.Fatalf("protected account login should be challenged, got %q", v)
	}
	if v, _ := b.EnforceRequest("198.18.0.4", "browser", "kim@novagear.shop", pa.TS+1); v != "" {
		t.Fatalf("other accounts must be unaffected, got %q", v)
	}
}

func TestOneTypoIsNotBruteForce(t *testing.T) {
	b := New()
	for i := 0; i < 3; i++ {
		if as := b.Observe(Event{TS: int64(i * 4000), Src: "198.18.0.4", FP: "browser", Method: "POST", Path: "/login", Status: 401, Verdict: "allowed", Login: true, LoginFailed: true, Account: "kim@novagear.shop"}); len(as) > 0 {
			t.Fatalf("typos flagged: %v", kinds(as))
		}
	}
}

func TestScrapingRateLimited(t *testing.T) {
	b := New()
	var all []Action
	for i := 1; i <= 40; i++ {
		all = append(all, b.Observe(Event{TS: int64(i * 700), Src: "203.0.113.80", FP: "scrapy", Path: fmt.Sprintf("/product/%d", i), Status: 200, Verdict: "allowed", Resource: fmt.Sprintf("product:%d", i)})...)
	}
	a := has(all, "rate-limit")
	if a == nil || a.Target != "203.0.113.80" {
		t.Fatalf("got %v", kinds(all))
	}
	if a.Evidence[len(a.Evidence)-1] != "item ids requested in increasing order" {
		t.Fatalf("sequential evidence missing: %v", a.Evidence)
	}
	if v, _ := b.Enforce("203.0.113.80", "scrapy", a.TS+1); v != "challenge" {
		t.Fatalf("want challenge, got %q", v)
	}
}

// The shop has 12 products: a scraper re-reads the whole catalogue (page and API) quickly.
func TestScrapingSmallCatalogue(t *testing.T) {
	b := New()
	var all []Action
	for i := 0; i < 48; i++ {
		id := (i>>1)%12 + 1
		path := fmt.Sprintf("/product/%d", id)
		if i%2 == 1 {
			path = fmt.Sprintf("/api/products?id=%d", id)
		}
		all = append(all, b.Observe(Event{TS: int64(i * 500), Src: "203.0.113.35", FP: "scrapy", Path: path, Status: 200, Verdict: "allowed", Resource: fmt.Sprintf("product:%d", id)})...)
	}
	if has(all, "rate-limit") == nil {
		t.Fatalf("scraper of a 12-item catalogue missed: %v", kinds(all))
	}
}

// Measured on the edge: 24 bots, 186 requests in 10 s (7.75 per bot) slipped under a gate of 8.
func TestDistributedFloodAtMeasuredRate(t *testing.T) {
	b := New()
	var all []Action
	for i := 0; i < 260; i++ { // 260 requests over 14.7 s from 24 sources
		all = append(all, b.Observe(Event{TS: int64(i) * 14700 / 260, Src: fmt.Sprintf("198.51.100.%d", 150+i%24), FP: "botnet", Path: "/", Status: 200, Verdict: "allowed"})...)
	}
	if has(all, "challenge-fp") == nil {
		t.Fatalf("measured botnet rate missed: %v", kinds(all))
	}
}

func TestShopperBrowsingProductsIsNotScraping(t *testing.T) {
	b := New()
	for i := 1; i <= 30; i++ {
		ev := Event{TS: int64(i * 1800), Src: "198.18.0.7", FP: "browser", Path: "/", Status: 200, Verdict: "allowed"}
		if i%3 == 0 {
			ev.Path, ev.Resource = fmt.Sprintf("/product/%d", (i*7)%12), fmt.Sprintf("product:%d", (i*7)%12)
		}
		if as := b.Observe(ev); len(as) > 0 {
			t.Fatalf("shopper flagged: %v", kinds(as))
		}
	}
}

func TestCompromiseEscalatesAndBlocks(t *testing.T) {
	b := New()
	as := b.Observe(Event{TS: 1000, Src: "203.0.113.90", FP: "x", Method: "GET", Path: "/api/products?id=1 AND 1=1", Status: 200, Verdict: "allowed", Compromised: "SQL injection reached the database"})
	if has(as, "escalate") == nil || has(as, "block-ip") == nil || has(as, "escalate").Tier != "P1" {
		t.Fatalf("got %v", kinds(as))
	}
}

func TestRateLimitExpiresAndCanBeRolledBack(t *testing.T) {
	b := New()
	var all []Action
	for i := 0; i < 45; i++ {
		all = append(all, b.Observe(Event{TS: int64(i * 200), Src: "203.0.113.51", FP: "f", Path: "/", Status: 200, Verdict: "allowed"})...)
	}
	rl := has(all, "rate-limit")
	if rl == nil {
		t.Fatalf("got %v", kinds(all))
	}
	if as := b.Unblock("203.0.113.51", rl.TS+1, "analyst"); len(as) != 1 || as[0].Kind != "unblock" {
		t.Fatalf("rollback: %v", kinds(as))
	}
	if v, _ := b.Enforce("203.0.113.51", "f", rl.TS+2); v != "" {
		t.Fatalf("still enforced after rollback: %q", v)
	}
}

// Measured on the edge: in monitor-only mode the brain re-decided the same
// block on every request because decisions were only recorded when enforced.
func TestMonitorModeDecidesOnce(t *testing.T) {
	b := New()
	b.S.Monitor = true
	var all []Action
	for i := 0; i < 60; i++ {
		all = append(all, b.Observe(Event{TS: int64(i * 300), Src: "203.0.113.33", FP: "hydra", Method: "POST", Path: "/login", Status: 401, Verdict: "allowed", Login: true, LoginFailed: true, Account: "admin@novagear.shop"})...)
	}
	n := map[string]int{}
	for _, a := range all {
		n[a.Kind]++
	}
	if n["protect-account"] != 1 || n["block-ip"] != 1 || n["challenge-fp"] != 0 {
		t.Fatalf("want one protect-account, one block-ip, no stuffing; got %v", n)
	}
	if v, _ := b.EnforceRequest("203.0.113.33", "hydra", "admin@novagear.shop", 20000); v != "" {
		t.Fatalf("monitor mode must not enforce, got %q", v)
	}
}
