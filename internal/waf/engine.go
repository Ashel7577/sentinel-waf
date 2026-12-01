// Package waf ties request parsing, normalization, the analysers and the rule
// file together into an anomaly-scoring inspection engine.
package waf

import (
	"strings"
	"sync/atomic"

	"github.com/Ashel7577/sentinel-waf/internal/detect"
	"github.com/Ashel7577/sentinel-waf/internal/ml"
	"github.com/Ashel7577/sentinel-waf/internal/normalize"
)

// Version is the engine version recorded in evidence.
const Version = "0.4.0"

// Config controls blocking decisions.
type Config struct {
	// Threshold is the anomaly score at which a request is blocked. With the
	// default of 5 a single critical finding blocks (CRS-compatible).
	Threshold int
	// Paranoia enables stricter, noisier checks at higher levels (1-4).
	Paranoia int
	// ML adds the character n-gram model (internal/ml) as an extra scorer.
	ML bool
}

// Finding is one match, tied to where in the request it was found.
type Finding struct {
	RuleID   int    `json:"rule_id"`
	Category string `json:"category"`
	Message  string `json:"message"`
	Score    int    `json:"score"`
	Location string `json:"location"`
	Name     string `json:"name,omitempty"`
	Sample   string `json:"sample,omitempty"`
}

// Result is the verdict for a request.
type Result struct {
	Score    int       `json:"score"`
	Blocked  bool      `json:"blocked"`
	Findings []Finding `json:"findings,omitempty"`
}

// Categories returns the distinct finding categories.
func (r Result) Categories() []string {
	var out []string
	seen := map[string]bool{}
	for _, f := range r.Findings {
		if !seen[f.Category] {
			seen[f.Category] = true
			out = append(out, f.Category)
		}
	}
	return out
}

// Engine is safe for concurrent use. Rules can be swapped at runtime.
type Engine struct {
	cfg   Config
	rules atomic.Pointer[RuleSet]
}

// NewEngine builds an engine. A nil rule set means built-in analysers only.
func NewEngine(cfg Config, rs *RuleSet) *Engine {
	if cfg.Threshold <= 0 {
		cfg.Threshold = detect.Critical
	}
	if cfg.Paranoia <= 0 {
		cfg.Paranoia = 1
	}
	e := &Engine{cfg: cfg}
	if rs != nil {
		e.rules.Store(rs)
	}
	return e
}

// SetRules atomically replaces the rule set (hot reload).
func (e *Engine) SetRules(rs *RuleSet) { e.rules.Store(rs) }

// RuleCount returns the number of loaded rule-file rules.
func (e *Engine) RuleCount() int {
	if rs := e.rules.Load(); rs != nil {
		return len(rs.Rules)
	}
	return 0
}

// Config returns the engine configuration.
func (e *Engine) Config() Config { return e.cfg }

// Which analysers run for each input location.
const (
	aSQLi = 1 << iota
	aXSS
	aCmdI
	aTraversal
	aFile
	aGraphQL
)

const param = aSQLi | aXSS | aCmdI | aTraversal | aFile

var analysers = map[string]int{
	locSegment:  aSQLi | aXSS | aCmdI,
	locPath:     aTraversal,
	locQuery:    param,
	locBody:     param,
	locJSON:     param,
	locXML:      param,
	locCookie:   param,
	locHeader:   param,
	locFilename: aXSS | aCmdI | aTraversal,
	locKey:      aSQLi | aXSS,
	locGraphQL:  aGraphQL,
	// header-std, file, body-raw: rule file only
}

// Inspect scores a set of inputs.
func (e *Engine) Inspect(inputs []Input) Result {
	var res Result
	rs := e.rules.Load()
	for _, in := range inputs {
		fs := e.inspectInput(in, rs, normalize.Value(in.Value))
		for _, f := range fs {
			res.Score += f.Score
		}
		res.Findings = append(res.Findings, fs...)
	}
	res.Blocked = res.Score >= e.cfg.Threshold
	return res
}

// inspectInput returns the findings for one input; norm is its normalized value.
func (e *Engine) inspectInput(in Input, rs *RuleSet, norm string) []Finding {
	if in.Location == locParseDiff {
		if in.score > 0 {
			return []Finding{{RuleID: parseDiffID(in.Name), Category: "parser-differential", Message: in.Value, Score: in.score, Location: in.Location, Name: in.Name}}
		}
		return nil
	}
	var hits []detect.Hit
	// Tokens are checked on the raw value: base64url has nothing to decode.
	if jwtLocs[in.Location] && strings.Contains(in.Value, "eyJ") {
		hits = append(hits, detect.JWT(in.Value)...)
	}
	if norm == "" && len(hits) == 0 {
		return nil
	}
	a := analysers[in.Location]
	if a&aGraphQL != 0 {
		hits = append(hits, detect.GraphQL(in.Value)...)
	}
	hits = append(hits, analyse(a, norm, in.Value)...)
	// Payloads wrapped in Base64 get the same analysis once decoded.
	if a&param == param {
		if dec, ok := detect.DecodeBase64(in.Value); ok {
			dnorm := normalize.Value(dec)
			dh := analyse(a, dnorm, dec)
			if rs != nil {
				dh = append(dh, rs.Match(Input{Location: in.Location, Name: in.Name, Value: dec}, dnorm)...)
			}
			for _, h := range dh {
				h.Msg += " (inside Base64)"
				hits = append(hits, h)
			}
		}
	}
	if e.cfg.ML && a&param == param {
		if h, ok := ml.Score(norm); ok {
			hits = append(hits, h)
		}
	}
	if rs != nil {
		hits = append(hits, rs.Match(in, norm)...)
	}
	var out []Finding
	for _, h := range hits {
		if h.PL > e.cfg.Paranoia {
			continue
		}
		out = append(out, Finding{RuleID: h.ID, Category: h.Category, Message: h.Msg, Score: h.Score, Location: in.Location, Name: in.Name, Sample: sample(in.Value)})
	}
	return out
}

// analyse runs the built-in analysers selected by a.
func analyse(a int, norm, raw string) []detect.Hit {
	var hits []detect.Hit
	if a&aSQLi != 0 {
		hits = append(hits, detect.SQLi(norm)...)
	}
	if a&aXSS != 0 {
		hits = append(hits, detect.XSS(norm)...)
	}
	if a&aCmdI != 0 {
		hits = append(hits, detect.CmdI(norm)...)
	}
	if a&aTraversal != 0 {
		hits = append(hits, detect.Traversal(norm)...)
		hits = append(hits, detect.NullByte(raw)...)
	}
	if a&aFile != 0 {
		hits = append(hits, detect.FileAccess(norm)...)
	}
	return hits
}

// Locations where a JSON Web Token can travel.
var jwtLocs = map[string]bool{locStdHdr: true, locHeader: true, locCookie: true, locQuery: true, locBody: true, locJSON: true}

// InputTrace is one input as the engine saw it, for explaining a verdict.
type InputTrace struct {
	Location  string           `json:"location"`
	Name      string           `json:"name,omitempty"`
	Steps     []normalize.Step `json:"steps"`
	Analysers []string         `json:"analysers"`
	Findings  []Finding        `json:"findings,omitempty"`
}

// Explanation is a verdict with the work that produced it: every extracted
// input, how it was decoded, which analysers ran on it and what they found.
type Explanation struct {
	Result    Result       `json:"result"`
	Threshold int          `json:"threshold"`
	Paranoia  int          `json:"paranoia"`
	Inputs    []InputTrace `json:"inputs"`
	Total     int          `json:"total_inputs"`
}

// Explain inspects like Inspect and also returns the per-input trace.
// The verdict is identical to Inspect's for the same inputs.
func (e *Engine) Explain(inputs []Input) Explanation {
	ex := Explanation{Threshold: e.cfg.Threshold, Paranoia: e.cfg.Paranoia, Total: len(inputs)}
	rs := e.rules.Load()
	for _, in := range inputs {
		norm := normalize.Value(in.Value)
		fs := e.inspectInput(in, rs, norm)
		for _, f := range fs {
			ex.Result.Score += f.Score
		}
		ex.Result.Findings = append(ex.Result.Findings, fs...)
		// Keep inputs that matched, plus a bounded sample of the rest.
		if len(fs) == 0 && (len(ex.Inputs) >= 24 || in.Location == locParseDiff || len(in.Value) == 0) {
			continue
		}
		tr := InputTrace{Location: in.Location, Name: in.Name, Findings: fs, Analysers: analyserNames(in)}
		if in.Location == locParseDiff {
			tr.Steps = []normalize.Step{{Stage: "raw", Value: in.Value}}
		} else {
			tr.Steps = normalize.Trace(clip(in.Value, 600))
		}
		ex.Inputs = append(ex.Inputs, tr)
	}
	ex.Result.Blocked = ex.Result.Score >= e.cfg.Threshold
	return ex
}

func analyserNames(in Input) []string {
	if in.Location == locParseDiff {
		return []string{"parser-differential"}
	}
	a := analysers[in.Location]
	var out []string
	if jwtLocs[in.Location] {
		out = append(out, "jwt")
	}
	if a&param == param {
		out = append(out, "base64 unwrap")
	}
	for _, x := range []struct {
		bit  int
		name string
	}{{aSQLi, "sqli tokenizer"}, {aXSS, "xss parser"}, {aCmdI, "shell parser"}, {aTraversal, "traversal"}, {aFile, "file access"}} {
		if a&x.bit != 0 {
			out = append(out, x.name)
		}
	}
	return append(out, "rule file")
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func sample(s string) string {
	const n = 120
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// parseDiffID gives each parser-differential code a stable 7xxx rule id.
var parseDiffIDs = map[string]int{
	"content-type-duplicate": 7001, "content-type-malformed": 7002, "content-type-mismatch": 7003, "body-charset": 7004,
	"body-invalid-utf8": 7005, "json-dup-key": 7101, "json-case-dup-key": 7102, "json-trailing-data": 7103,
	"json-nonstandard": 7104, "json-bom": 7105, "multipart-boundary-ambiguous": 7201, "multipart-boundary-prefix": 7202,
	"multipart-no-boundary": 7203, "multipart-parser-disagree": 7204, "multipart-unterminated": 7205,
	"multipart-lf-line-endings": 7206, "multipart-after-close": 7207, "multipart-dup-param": 7208,
	"multipart-dup-filename": 7209, "multipart-filename-conflict": 7210, "form-semicolon-separator": 7301,
	"form-bad-escape": 7302, "query-semicolon-separator": 7303, "query-bad-escape": 7304,
}

func parseDiffID(code string) int {
	if id, ok := parseDiffIDs[code]; ok {
		return id
	}
	return 7999
}
