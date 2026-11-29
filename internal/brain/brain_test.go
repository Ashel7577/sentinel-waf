package brain

import (
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
)

func kinds(as []Action) []string {
	var out []string
	for _, a := range as {
		out = append(out, a.Kind)
	}
	return out
}

func TestNoisyOr(t *testing.T) {
	if got := noisyOr(); got != 0 {
		t.Fatalf("empty = %v", got)
	}
	// three inline blocks: 1 - 0.65^3
	if got := round3(noisyOr(PInlineBlock, PInlineBlock, PInlineBlock)); got != 0.725 {
		t.Fatalf("3 blocks = %v", got)
	}
}

func TestBenignTrafficCausesNothing(t *testing.T) {
	b := New()
	for i := 0; i < 500; i++ {
		as := b.Observe(Event{TS: int64(i * 100), Src: fmt.Sprintf("198.18.0.%d", i%40), FP: "browser", Method: "GET", Path: "/", Status: 200, Verdict: "allowed"})
		if len(as) > 0 {
			t.Fatalf("benign traffic produced %v", kinds(as))
		}
	}
}

func TestReconIsWatchedNotBlocked(t *testing.T) {
	b := New()
	var all []Action
	for i := 0; i < 20; i++ {
		all = append(all, b.Observe(Event{TS: int64(i * 200), Src: "203.0.113.77", FP: "tool", Path: "/.env", Status: 404, Verdict: "allowed", Probe: true, Rules: []int{9011}, Cats: []string{"scanner"}})...)
	}
	if len(all) != 1 || all[0].Kind != "watch" || all[0].Confidence > ReconCap {
		t.Fatalf("want one watch <= cap, got %+v", all)
	}
	if v, _ := b.Enforce("203.0.113.77", "tool", 5000); v != "" {
		t.Fatalf("recon must not be enforced, got %q", v)
	}
}

func TestToolUserAgentAloneIsRecon(t *testing.T) {
	b := New()
	var all []Action
	for i := 0; i < 12; i++ {
		all = append(all, b.Observe(Event{TS: int64(i * 300), Src: "203.0.113.77", FP: "tool", Status: 403, Verdict: "blocked", Rules: []int{9011}, Cats: []string{"scanner"}})...)
	}
	if len(all) != 1 || all[0].Kind != "watch" {
		t.Fatalf("scanner-only hits should watchlist, got %v", kinds(all))
	}
}

func TestExploitSourceBlockedAndEnforced(t *testing.T) {
	b := New()
	var blockAt int
	for i := 0; i < 10; i++ {
		as := b.Observe(Event{TS: int64(i * 300), Src: "203.0.113.77", FP: "tool", Path: "/api/products", Status: 403, Verdict: "blocked", Rules: []int{1001}, Cats: []string{"sqli"}})
		for _, a := range as {
			if a.Kind == "block-ip" {
				blockAt = i + 1
				if a.Confidence < ActBlock || a.Tier != "P1" {
					t.Fatalf("bad block %+v", a)
				}
			}
		}
		if blockAt > 0 {
			break
		}
	}
	// 1 - 0.65^n >= 0.9  =>  n = 6
	if blockAt != 6 {
		t.Fatalf("blocked after %d inline blocks, want 6", blockAt)
	}
	if v, _ := b.Enforce("203.0.113.77", "tool", 3000); v != "drop" {
		t.Fatalf("want drop, got %q", v)
	}
	if v, _ := b.Enforce("203.0.113.78", "other", 3000); v != "" {
		t.Fatalf("neighbour must not be blocked, got %q", v)
	}
}

func TestWatchlistAndToolUAMakeBlockFaster(t *testing.T) {
	b := New()
	for i := 0; i < 8; i++ {
		b.Observe(Event{TS: int64(i * 100), Src: "203.0.113.77", FP: "tool", Status: 404, Verdict: "allowed", Probe: true, Rules: []int{9011}, Cats: []string{"scanner"}})
	}
	n := 0
	for i := 0; i < 10; i++ {
		n++
		as := b.Observe(Event{TS: int64(1000 + i*100), Src: "203.0.113.77", FP: "tool", Status: 403, Verdict: "blocked", Rules: []int{1001, 9011}, Cats: []string{"sqli", "scanner"}})
		if len(as) > 0 && as[len(as)-1].Kind == "block-ip" {
			break
		}
	}
	// watchlist 0.4 + tool 0.3 + one block 0.35 -> 1-0.6*0.7*0.65 = 0.727; two blocks -> 0.823; three -> 0.885; four -> 0.925
	if n != 4 {
		t.Fatalf("blocked after %d, want 4", n)
	}
}

func TestCredentialStuffingChallengedAndNetRecommended(t *testing.T) {
	b := New()
	var got []Action
	for i := 0; i < 200 && len(got) == 0; i++ {
		src := fmt.Sprintf("198.51.100.%d", 10+i%24)
		got = b.Observe(Event{TS: int64(i * 150), Src: src, FP: "bot", Method: "POST", Path: "/login", Status: 401, Verdict: "allowed", Login: true, LoginFailed: true})
	}
	if !reflect.DeepEqual(kinds(got), []string{"challenge-fp", "recommend-block-net"}) {
		t.Fatalf("got %v", kinds(got))
	}
	if !got[1].NeedsApproval || got[1].Target != "198.51.100.0/24" {
		t.Fatalf("bad recommendation %+v", got[1])
	}
	if v, _ := b.Enforce("198.51.100.99", "bot", got[0].TS+1); v != "challenge" {
		t.Fatalf("want challenge, got %q", v)
	}
	if v, _ := b.Enforce("198.51.100.99", "browser", got[0].TS+1); v != "" {
		t.Fatalf("a real browser on that network must pass before approval, got %q", v)
	}
	ap := b.Approve(got[1].ID, got[0].TS+5000, "soc-head")
	if len(ap) != 1 || ap[0].Kind != "block-net" {
		t.Fatalf("approve gave %v", kinds(ap))
	}
	if v, _ := b.Enforce("198.51.100.99", "browser", got[0].TS+6000); v != "drop" {
		t.Fatalf("after approval want drop, got %q", v)
	}
}

func TestReturningAttackerLinkedByFingerprint(t *testing.T) {
	b := New()
	ts := int64(0)
	for i := 0; i < 6; i++ {
		ts += 100
		b.Observe(Event{TS: ts, Src: "203.0.113.77", FP: "tool", Status: 403, Verdict: "blocked", Cats: []string{"sqli"}})
	}
	ts += 5000
	// fingerprint 0.6 + one block 0.35 = 0.74: not enough alone
	if as := b.Observe(Event{TS: ts, Src: "192.0.2.15", FP: "tool", Status: 403, Verdict: "blocked", Cats: []string{"rce"}}); len(as) != 0 {
		t.Fatalf("blocked below threshold: %+v", as)
	}
	// + a second block in a new family: 1 - 0.4*0.65*0.65*0.7 = 0.882; a third: 0.962
	var as []Action
	for _, c := range []string{"ssti", "traversal"} {
		ts += 300
		as = b.Observe(Event{TS: ts, Src: "192.0.2.15", FP: "tool", Status: 403, Verdict: "blocked", Cats: []string{c}})
	}
	if len(as) != 1 || as[0].Kind != "block-ip" || as[0].Target != "192.0.2.15" || as[0].Incident != "INC-0001" || as[0].Confidence < ActBlock {
		t.Fatalf("got %+v", as)
	}
}

func TestContainedAfterQuietPeriod(t *testing.T) {
	b := New()
	for i := 0; i < 6; i++ {
		b.Observe(Event{TS: int64(i * 100), Src: "203.0.113.77", FP: "tool", Status: 403, Verdict: "blocked", Cats: []string{"sqli"}})
	}
	if as := b.Tick(10_000); len(as) != 0 {
		t.Fatalf("too early: %v", kinds(as))
	}
	as := b.Tick(500 + QuietClose)
	if len(as) != 1 || as[0].Kind != "contained" {
		t.Fatalf("got %v", kinds(as))
	}
	if b.S.Incidents[0].Status != "contained" {
		t.Fatal("incident not contained")
	}
}

func TestMonitorModeNeverEnforces(t *testing.T) {
	b := New()
	b.S.Monitor = true
	for i := 0; i < 10; i++ {
		b.Observe(Event{TS: int64(i * 100), Src: "203.0.113.77", FP: "tool", Status: 403, Verdict: "blocked", Cats: []string{"sqli"}})
	}
	if v, _ := b.Enforce("203.0.113.77", "tool", 2000); v != "" {
		t.Fatalf("monitor mode enforced %q", v)
	}
	if len(b.S.Actions) == 0 {
		t.Fatal("monitor mode should still decide")
	}
}

func TestAllowlistNeverActedOn(t *testing.T) {
	b := New()
	b.S.Allowlist = []string{"203.0.113.0/24"}
	for i := 0; i < 20; i++ {
		if as := b.Observe(Event{TS: int64(i * 100), Src: "203.0.113.77", FP: "tool", Status: 403, Verdict: "blocked", Cats: []string{"sqli"}}); len(as) > 0 {
			t.Fatalf("allowlisted source acted on: %v", kinds(as))
		}
	}
}

func TestSnapshotRoundTripIsDeterministic(t *testing.T) {
	run := func(restoreAt int) []Action {
		b := New()
		var out []Action
		for i := 0; i < 40; i++ {
			if i == restoreAt {
				raw, _ := json.Marshal(b.S)
				b = New()
				if err := json.Unmarshal(raw, &b.S); err != nil {
					t.Fatal(err)
				}
			}
			v := "allowed"
			if i%3 == 0 {
				v = "blocked"
			}
			out = append(out, b.Observe(Event{TS: int64(i * 250), Src: fmt.Sprintf("203.0.113.%d", i%3), FP: "tool", Status: 403, Verdict: v, Cats: []string{"sqli", "xss"}})...)
		}
		return out
	}
	a, c := run(-1), run(17)
	if !reflect.DeepEqual(a, c) {
		t.Fatalf("snapshot changed behaviour:\n%v\n%v", kinds(a), kinds(c))
	}
}
