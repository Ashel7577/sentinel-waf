package brain

import (
	"fmt"
	"testing"
)

func TestPasswordSprayBlockedBeforeTheAdminAccount(t *testing.T) {
	b := New()
	var all []Action
	// One source, one password, 40 accounts; the admin account is number 25.
	for i := 0; i < 40; i++ {
		e := Event{TS: int64(i * 400), Src: "203.0.113.44", FP: "spray", Method: "POST", Path: "/login", Status: 401, Verdict: "allowed", Login: true, LoginFailed: true, Account: fmt.Sprintf("user%02d@novagear.shop", i)}
		if v, _ := b.EnforceRequest(e.Src, e.FP, e.Account, e.TS); v != "" {
			if i >= 25 {
				t.Fatalf("source still allowed at attempt %d", i)
			}
			if has(all, "block-ip") == nil && has(all, "rate-limit") == nil {
				t.Fatalf("enforced %q without a decision", v)
			}
			return // the spray is stopped before attempt 25
		}
		all = append(all, b.Observe(e)...)
	}
	t.Fatalf("spray never blocked: %v", kinds(all))
}

func TestOneUserMistypingIsNotASpray(t *testing.T) {
	b := New()
	for i := 0; i < 6; i++ {
		e := Event{TS: int64(i * 3000), Src: "198.18.0.11", FP: "browser", Path: "/login", Status: 401, Verdict: "allowed", Login: true, LoginFailed: i < 5, Account: "alex@novagear.shop"}
		for _, a := range b.Observe(e) {
			if a.Kind == "block-ip" || a.Kind == "rate-limit" {
				t.Fatalf("one user mistyping was treated as spraying: %+v", a)
			}
		}
	}
}

func TestCardTestingChallengesTheBot(t *testing.T) {
	b := New()
	var all []Action
	for i := 0; i < 30; i++ {
		e := Event{TS: int64(i * 500), Src: fmt.Sprintf("203.0.113.%d", 40+i%4), FP: "carder", Method: "POST", Path: "/api/checkout/pay", Status: 402, Verdict: "allowed",
			Payment: true, PaymentFailed: i%8 != 7, Card: fmt.Sprintf("card-%d", i)}
		all = append(all, b.Observe(e)...)
	}
	a := has(all, "challenge-fp")
	if a == nil || a.Target != "carder" {
		t.Fatalf("want challenge-fp on the carding bot, got %v", kinds(all))
	}
	if v, _ := b.Enforce("203.0.113.99", "carder", 20_000); v != "challenge" {
		t.Fatalf("a new address with the same bot fingerprint should be challenged, got %q", v)
	}
}

func TestShopperPayingOnceIsNotCarding(t *testing.T) {
	b := New()
	for i := 0; i < 3; i++ {
		if as := b.Observe(Event{TS: int64(i * 9000), Src: "198.18.0.12", FP: "browser", Path: "/api/checkout/pay", Status: 200, Verdict: "allowed", Payment: true, PaymentFailed: i == 0, Card: "mine"}); len(as) > 0 {
			t.Fatalf("shopper flagged: %v", kinds(as))
		}
	}
}

func TestOwnershipRefusesForeignObjects(t *testing.T) {
	b := New()
	b.LearnOwned("sess-a", "order", []string{"1001", "1004"}, 0)
	if r := b.CheckOwned("sess-a", "order", "1004"); r != "" {
		t.Fatalf("own order refused: %s", r)
	}
	if r := b.CheckOwned("sess-a", "order", "1007"); r == "" {
		t.Fatal("foreign order allowed")
	}
	if r := b.CheckOwned("sess-unknown", "order", "1007"); r != "" {
		t.Fatalf("a session with nothing learned must not be judged: %s", r)
	}
	b.S.Monitor = true
	if r := b.CheckOwned("sess-a", "order", "1007"); r != "" {
		t.Fatal("monitor-only mode must not enforce")
	}
}

func TestEnumerationBlocksTheSource(t *testing.T) {
	b := New()
	var all []Action
	for i := 0; i < 20; i++ {
		e := Event{TS: int64(i * 300), Src: "203.0.113.45", FP: "py", Method: "GET", Path: fmt.Sprintf("/api/orders/%d", 1000+i), Status: 403, Verdict: "blocked", Private: fmt.Sprintf("order:%d", 1000+i), Foreign: true}
		all = append(all, b.Observe(e)...)
	}
	if has(all, "block-ip") == nil {
		t.Fatalf("want the enumerating source blocked, got %v", kinds(all))
	}
}

func learnIDs(b *Brain, n int) {
	for i := 0; i < n; i++ {
		b.Learn("/api/products", map[string]string{"id": fmt.Sprint(1 + i%12)})
	}
}

func TestVirtualPatchFromLearnedClass(t *testing.T) {
	b := New()
	learnIDs(b, 40)
	var all []Action
	for i, p := range []string{"1' OR '1'='1", "1 UNION SELECT 1,2,3"} {
		all = append(all, b.Observe(Event{TS: int64(1000 + i*500), Src: "203.0.113.21", FP: "sqlmap", Method: "GET", Path: "/api/products?id=x", Status: 403, Verdict: "blocked", Cats: []string{"sqli"}, Rules: []int{1001}, Params: map[string]string{"id": p}})...)
	}
	a := has(all, "virtual-patch")
	if a == nil {
		t.Fatalf("want a virtual patch after two signature blocks, got %v", kinds(all))
	}
	// The patch stops a payload no signature knows, from a source never seen.
	if id, _ := b.CheckPatch("/api/products", map[string]string{"id": "3-0"}, 5000); id == "" {
		t.Fatal("patch did not refuse a non-integer id")
	}
	if id, _ := b.CheckPatch("/api/products", map[string]string{"id": "7"}, 5000); id != "" {
		t.Fatal("patch refused a normal id")
	}
	b.S.Monitor = true
	if id, _ := b.CheckPatch("/api/products", map[string]string{"id": "3-0"}, 5000); id != "" {
		t.Fatal("monitor-only mode must not enforce patches")
	}
}

func TestPatchNeedsAHumanWithTooLittleLearning(t *testing.T) {
	b := New()
	learnIDs(b, 4)
	all := b.Observe(Event{TS: 1000, Src: "203.0.113.21", FP: "x", Path: "/api/products?id=x", Status: 200, Verdict: "allowed", Compromised: "SQL injection", Params: map[string]string{"id": "1 OR 1=1"}})
	r := has(all, "recommend-patch")
	if r == nil || !r.NeedsApproval {
		t.Fatalf("want a patch recommendation that needs approval, got %v", kinds(all))
	}
	if id, _ := b.CheckPatch("/api/products", map[string]string{"id": "x"}, 2000); id != "" {
		t.Fatal("an unapproved patch must not be enforced")
	}
	if got := b.Approve(r.ID, 3000, "soc"); has(got, "virtual-patch") == nil {
		t.Fatalf("approval did not activate the patch: %v", kinds(got))
	}
	if id, _ := b.CheckPatch("/api/products", map[string]string{"id": "x"}, 4000); id == "" {
		t.Fatal("approved patch not enforced")
	}
}

func TestOpenRedirectPatchedFromOffsiteResponse(t *testing.T) {
	b := New()
	for i := 0; i < 20; i++ {
		b.Learn("/go", map[string]string{"url": []string{"/shop/", "/shop/cart", "/shop/c/Gear"}[i%3]})
	}
	all := b.Observe(Event{TS: 1000, Src: "203.0.113.32", FP: "c", Method: "GET", Path: "/go?url=x", Status: 302, Verdict: "allowed", Offsite: "evil.example", Params: map[string]string{"url": "https://evil.example/login"}})
	if has(all, "virtual-patch") == nil {
		t.Fatalf("want a virtual patch for the redirect parameter, got %v", kinds(all))
	}
	for _, v := range []string{"//evil.example", "/\\evil.example", "https:evil.example"} {
		if id, _ := b.CheckPatch("/go", map[string]string{"url": v}, 2000); id == "" {
			t.Errorf("patch let %q through", v)
		}
	}
	if id, _ := b.CheckPatch("/go", map[string]string{"url": "/shop/checkout"}, 2000); id != "" {
		t.Error("patch refused a same-site path")
	}
}

func TestEndpointGeneralisesIDs(t *testing.T) {
	if got := Endpoint("/api/orders/1007?x=1"); got != "/api/orders/{n}" {
		t.Fatalf("got %q", got)
	}
	if got := Endpoint("/product/3/review"); got != "/product/{n}/review" {
		t.Fatalf("got %q", got)
	}
}

func TestGaugesTrackConfidence(t *testing.T) {
	b := New()
	for i := 0; i < 3; i++ {
		b.Observe(Event{TS: int64(i * 100), Src: "203.0.113.9", FP: "f", Path: "/x", Status: 403, Verdict: "blocked", Cats: []string{"sqli"}})
	}
	g := b.Gauges()
	if len(g) == 0 || g[0].Detector != "exploit-attempts" || g[0].C <= 0 {
		t.Fatalf("gauges: %+v", g)
	}
}
