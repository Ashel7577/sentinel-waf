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
	g.Set("brainEnforce", fn(func(a []js.Value) any {
		acct := ""
		if len(a) > 3 {
			acct = a[3].String()
		}
		v, r := agent.EnforceRequest(a[0].String(), a[1].String(), acct, int64(a[2].Float()))
		return j(map[string]string{"verdict": v, "reason": r})
	}))
	g.Set("brainObserve", fn(func(a []js.Value) any {
		var e brain.Event
		if err := json.Unmarshal([]byte(a[0].String()), &e); err != nil {
			return "[]"
		}
		return j(agent.Observe(e))
	}))
	g.Set("sentinelNormalize", fn(func(a []js.Value) any { return normalize.Value(a[0].String()) }))
	g.Set("brainTick", fn(func(a []js.Value) any { return j(agent.Tick(int64(a[0].Float()))) }))
	g.Set("brainApprove", fn(func(a []js.Value) any {
		return j(agent.Approve(a[0].Int(), int64(a[1].Float()), a[2].String()))
	}))
	g.Set("brainUnblock", fn(func(a []js.Value) any {
		return j(agent.Unblock(a[0].String(), int64(a[1].Float()), a[2].String()))
	}))
	g.Set("brainSnapshot", fn(func(a []js.Value) any { b, _ := json.Marshal(agent.S); return string(b) }))
	g.Set("brainRestore", fn(func(a []js.Value) any {
		nb := brain.New()
		if err := json.Unmarshal([]byte(a[0].String()), &nb.S); err != nil {
			return err.Error()
		}
		agent = nb
		return ""
	}))
	g.Set("brainReset", fn(func(a []js.Value) any { agent = brain.New(); return "" }))
	g.Set("brainMonitor", fn(func(a []js.Value) any { agent.S.Monitor = a[0].Bool(); return "" }))
	select {}
}
