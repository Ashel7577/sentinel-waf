//go:build js && wasm

// Command sentinel-wasm exposes the Sentinel inspection engine to JavaScript
// (Cloudflare Workers, browsers). It is the same engine the sensor binary
// runs: request extraction, normalization, analysers and the rule file.
//
// JS API (set on globalThis):
//
//	sentinelInspect(method, url, headersJSON, body) -> JSON string of waf.Result
//	sentinelInfo() -> JSON string {version, rules}
//	brainEnforce(src, fp, nowMs[, account]) -> JSON {verdict, reason}
//	sentinelNormalize(s) -> the engine's decoded/normalised form of s
//	brainObserve(eventJSON) -> JSON []Action
//	brainTick(nowMs) -> JSON []Action
//	brainApprove(actionID, nowMs, who) -> JSON []Action
//	brainUnblock(target, nowMs, who) -> JSON []Action
//	brainSnapshot() -> JSON State;  brainRestore(stateJSON);  brainReset()
//	brainMonitor(bool)
//	sentinelExplain(method, url, headersJSON, body) -> waf.Explanation (per-input decode trace + findings)
//	brainLearn(path, paramsJSON); brainPatch(path, paramsJSON, nowMs) -> {id, msg}   (virtual patching)
//	brainOwnLearn(sess, kind, idsJSON, nowMs); brainOwnCheck(sess, kind, id) -> reason  (BOLA)
//	sim*: the same brain API on an isolated sandbox brain; simReset(monitor), simGauges()
package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"syscall/js"

	"github.com/Ashel7577/sentinel-waf/internal/brain"
	"github.com/Ashel7577/sentinel-waf/internal/normalize"
	"github.com/Ashel7577/sentinel-waf/internal/waf"
)

var (
	engine = waf.NewEngine(waf.Config{}, waf.DefaultRules())
	agent  = brain.New()
)

func j(v any) string {
	b, _ := json.Marshal(v)
	if string(b) == "null" {
		return "[]"
	}
	return string(b)
}

func fn(f func(a []js.Value) any) js.Func {
	return js.FuncOf(func(_ js.Value, a []js.Value) any { return f(a) })
}

func inspect(method, url, headersJSON, body string) string {
	req, err := http.NewRequest(method, url, bytes.NewReader([]byte(body)))
	if err != nil {
		b, _ := json.Marshal(waf.Result{Score: 5, Blocked: true, Findings: []waf.Finding{{RuleID: 7000, Category: "protocol", Message: "unparseable request: " + err.Error(), Score: 5}}})
		return string(b)
	}
	var hs [][2]string
	_ = json.Unmarshal([]byte(headersJSON), &hs)
	for _, h := range hs {
		req.Header.Add(h[0], h[1])
	}
	if h := req.Header.Get("Host"); h != "" {
		req.Host = h
	}
	raw, _ := io.ReadAll(req.Body)
	res := engine.Inspect(waf.Extract(req, raw))
	b, _ := json.Marshal(res)
	return string(b)
}

func main() {
	js.Global().Set("sentinelInspect", js.FuncOf(func(_ js.Value, a []js.Value) any {
		if len(a) < 4 {
			return `{"error":"want method,url,headersJSON,body"}`
		}
		return inspect(a[0].String(), a[1].String(), a[2].String(), a[3].String())
	}))
	js.Global().Set("sentinelInfo", js.FuncOf(func(_ js.Value, _ []js.Value) any {
		b, _ := json.Marshal(map[string]any{"version": waf.Version, "rules": engine.RuleCount()})
		return string(b)
	}))
	g := js.Global()
	g.Set("sentinelExplain", js.FuncOf(func(_ js.Value, a []js.Value) any {
		if len(a) < 4 {
			return `{"error":"want method,url,headersJSON,body"}`
		}
		return explain(a[0].String(), a[1].String(), a[2].String(), a[3].String())
	}))
	g.Set("sentinelNormalize", fn(func(a []js.Value) any { return normalize.Value(a[0].String()) }))
	// Two brains: "brain*" is the live one, "sim*" an isolated sandbox the
	// attack-anatomy replay drives, so a replay never touches live state.
	sim := brain.New()
	for _, pre := range []string{"brain", "sim"} {
		ref := &agent
		if pre == "sim" {
			ref = &sim
		}
		register(g, pre, ref)
	}
	g.Set("simReset", fn(func(a []js.Value) any {
		sim = brain.New()
		sim.S.Monitor = len(a) > 0 && a[0].Bool()
		return ""
	}))
	g.Set("simGauges", fn(func(a []js.Value) any { r := j(sim.Gauges()); sim.ResetGauges(); return r }))
	select {}
}

func register(g js.Value, pre string, ref **brain.Brain) {
	g.Set(pre+"Enforce", fn(func(a []js.Value) any {
		acct := ""
		if len(a) > 3 {
			acct = a[3].String()
		}
		v, r := (*ref).EnforceRequest(a[0].String(), a[1].String(), acct, int64(a[2].Float()))
		return j(map[string]string{"verdict": v, "reason": r})
	}))
	g.Set(pre+"Observe", fn(func(a []js.Value) any {
		var e brain.Event
		if err := json.Unmarshal([]byte(a[0].String()), &e); err != nil {
			return "[]"
		}
		return j((*ref).Observe(e))
	}))
	g.Set(pre+"Tick", fn(func(a []js.Value) any { return j((*ref).Tick(int64(a[0].Float()))) }))
	g.Set(pre+"Approve", fn(func(a []js.Value) any {
		return j((*ref).Approve(a[0].Int(), int64(a[1].Float()), a[2].String()))
	}))
	g.Set(pre+"Unblock", fn(func(a []js.Value) any {
		return j((*ref).Unblock(a[0].String(), int64(a[1].Float()), a[2].String()))
	}))
	g.Set(pre+"Snapshot", fn(func(a []js.Value) any { b, _ := json.Marshal((*ref).S); return string(b) }))
	g.Set(pre+"Restore", fn(func(a []js.Value) any {
		nb := brain.New()
		if err := json.Unmarshal([]byte(a[0].String()), &nb.S); err != nil {
			return err.Error()
		}
		*ref = nb
		return ""
	}))
	g.Set(pre+"Reset", fn(func(a []js.Value) any { *ref = brain.New(); return "" }))
	g.Set(pre+"Monitor", fn(func(a []js.Value) any { (*ref).S.Monitor = a[0].Bool(); return "" }))
	// Virtual patching: learn benign parameters, check a request against patches.
	g.Set(pre+"Learn", fn(func(a []js.Value) any {
		var ps map[string]string
		if json.Unmarshal([]byte(a[1].String()), &ps) == nil {
			(*ref).Learn(a[0].String(), ps)
		}
		return ""
	}))
	g.Set(pre+"Patch", fn(func(a []js.Value) any {
		var ps map[string]string
		if json.Unmarshal([]byte(a[1].String()), &ps) != nil {
			return `{"id":"","msg":""}`
		}
		id, msg := (*ref).CheckPatch(a[0].String(), ps, int64(a[2].Float()))
		return j(map[string]string{"id": id, "msg": msg})
	}))
	g.Set(pre+"LearnMany", fn(func(a []js.Value) any {
		var rows []struct {
			P  string            `json:"p"`
			KV map[string]string `json:"kv"`
		}
		if json.Unmarshal([]byte(a[0].String()), &rows) != nil {
			return 0
		}
		for _, r := range rows {
			(*ref).Learn(r.P, r.KV)
		}
		return len(rows)
	}))
	// Object ownership (BOLA).
	g.Set(pre+"OwnLearn", fn(func(a []js.Value) any {
		var ids []string
		if json.Unmarshal([]byte(a[2].String()), &ids) == nil {
			(*ref).LearnOwned(a[0].String(), a[1].String(), ids, int64(a[3].Float()))
		}
		return ""
	}))
	g.Set(pre+"OwnCheck", fn(func(a []js.Value) any { return (*ref).CheckOwned(a[0].String(), a[1].String(), a[2].String()) }))
}

func explain(method, url, headersJSON, body string) string {
	req, err := http.NewRequest(method, url, bytes.NewReader([]byte(body)))
	if err != nil {
		return `{"error":"unparseable request"}`
	}
	var hs [][2]string
	_ = json.Unmarshal([]byte(headersJSON), &hs)
	for _, h := range hs {
		req.Header.Add(h[0], h[1])
	}
	raw, _ := io.ReadAll(req.Body)
	b, _ := json.Marshal(engine.Explain(waf.Extract(req, raw)))
	return string(b)
}
