package brain

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Virtual patching: the brain's preventive layer.
//
// Signatures recognise known attack shapes; a virtual patch instead pins what
// a parameter is ALLOWED to look like. The brain learns that from benign
// traffic (requests that scored 0, were not hostile and got a 2xx/3xx), one
// value class per (endpoint, parameter): integer, slug, e-mail, relative path.
//
// When a parameter is attacked (signature blocks on it, the application
// reports a compromise through it, or the response redirects off-site
// because of it), the brain derives a patch from the learned class:
//
//	/api/products?id  learned from 214 benign requests, 100% integer
//	-> VP-001: id must be an integer   (every value outside that is refused)
//
// Guardrail: a patch is applied without a human only when it would have
// refused none of the learned benign values (100% conformance over at least
// MinLearn samples). Otherwise it is recorded as a recommendation that needs
// approval. A patch therefore also stops payloads no signature knows, from
// sources the brain has never seen, which is what "prevention" means here.
const (
	MinLearn     = 12 // benign samples before a parameter's class is trusted
	PatchTrigger = 2  // signature blocks on one parameter before patching
	PatchTTL     = 86_400_000
	maxProfiles  = 400
	maxParamLen  = 512
)

var (
	reInt     = regexp.MustCompile(`^\d{1,12}$`)
	reSlug    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$`)
	reEmail   = regexp.MustCompile(`^[^@\s<>"'\\]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$`)
	reRelPath = regexp.MustCompile(`^/(?:[^/\\]|$)[^\s<>"'\\]*$`)
	reNumSeg  = regexp.MustCompile(`/\d+(/|$)`)
)

// Value classes, most specific first.
var classOrder = []string{"integer", "slug", "email", "relative-path"}

// ClassDesc describes each value class for people.
var ClassDesc = map[string]string{
	"integer": "an integer", "slug": "a plain name (letters, digits, . _ -)", "email": "an e-mail address",
	"relative-path": "a same-site relative path (one leading /, no scheme, no //, no ..)",
}

func classesOf(v string) []string {
	var out []string
	if reInt.MatchString(v) {
		out = append(out, "integer")
	}
	if reSlug.MatchString(v) && !strings.Contains(v, "..") {
		out = append(out, "slug")
	}
	if reEmail.MatchString(v) {
		out = append(out, "email")
	}
	if reRelPath.MatchString(v) && !strings.Contains(v, "..") {
		out = append(out, "relative-path")
	}
	return out
}

func fits(class, v string) bool {
	for _, c := range classesOf(v) {
		if c == class {
			return true
		}
	}
	return false
}

// Profile is what the brain learned about one parameter.
type Profile struct {
	N      int            `json:"n"`
	Counts map[string]int `json:"counts"`
	MaxLen int            `json:"max_len"`
	Sample []string       `json:"sample,omitempty"`
}

// Class returns the most specific class every learned value fits, or "".
func (p *Profile) Class() string {
	for _, c := range classOrder {
		if p.N > 0 && p.Counts[c] == p.N {
			return c
		}
	}
	return ""
}

// Patch is one virtual patch.
type Patch struct {
	ID          string `json:"id"`
	Endpoint    string `json:"endpoint"`
	Param       string `json:"param"`
	Class       string `json:"class"`
	Rule        string `json:"rule"`
	LearnedFrom int    `json:"learned_from"`
	MaxLen      int    `json:"max_len"`
	Trigger     string `json:"trigger"`
	Created     int64  `json:"created"`
	Expires     int64  `json:"expires"`
	Active      bool   `json:"active"`
	NeedsHuman  bool   `json:"needs_approval,omitempty"`
	Action      int    `json:"action"`
	Refused     int    `json:"refused"`
	Incident    string `json:"incident,omitempty"`
}

// Endpoint normalises a path for profiling: query dropped, numeric segments generalised.
func Endpoint(path string) string {
	p := strings.SplitN(path, "?", 2)[0]
	for reNumSeg.MatchString(p) {
		p = reNumSeg.ReplaceAllString(p, "/{n}$1")
	}
	return p
}

func (b *Brain) ensurePatch() {
	if b.S.Profiles == nil {
		b.S.Profiles = map[string]*Profile{}
	}
	if b.S.PatchHits == nil {
		b.S.PatchHits = map[string][]int64{}
	}
}

// Learn records the parameters of one benign request.
func (b *Brain) Learn(path string, params map[string]string) {
	b.ensurePatch()
	ep := Endpoint(path)
	for k, v := range params {
		if v == "" || len(v) > maxParamLen {
			continue
		}
		key := ep + "?" + k
		p := b.S.Profiles[key]
		if p == nil {
			if len(b.S.Profiles) >= maxProfiles {
				continue
			}
			p = &Profile{Counts: map[string]int{}}
			b.S.Profiles[key] = p
		}
		p.N++
		for _, c := range classesOf(v) {
			p.Counts[c]++
		}
		if len(v) > p.MaxLen {
			p.MaxLen = len(v)
		}
		if len(p.Sample) < 4 && !contains(p.Sample, v) {
			p.Sample = append(p.Sample, v)
		}
	}
}

// CheckPatch returns the patch a request violates, if any. In monitor-only
// mode patches are recorded but never enforced.
func (b *Brain) CheckPatch(path string, params map[string]string, now int64) (string, string) {
	if b.S.Monitor {
		return "", ""
	}
	ep := Endpoint(path)
	for i := range b.S.Patches {
		pt := &b.S.Patches[i]
		if !pt.Active || pt.Endpoint != ep || now >= pt.Expires {
			continue
		}
		v, ok := params[pt.Param]
		if !ok {
			continue
		}
		if !fits(pt.Class, v) || len(v) > 4*pt.MaxLen+16 {
			pt.Refused++
			return pt.ID, fmt.Sprintf("virtual patch %s: %s must be %s (learned from %d benign requests)", pt.ID, pt.Param, ClassDesc[pt.Class], pt.LearnedFrom)
		}
	}
	return "", ""
}

// considerPatch is called for an attacked request; why names the trigger.
// strong triggers (a reported compromise, an off-site redirect) patch at once.
func (b *Brain) considerPatch(e Event, why string, strong bool, inc string) []Action {
	b.ensurePatch()
	if len(e.Params) == 0 {
		return nil
	}
	ep := Endpoint(e.Path)
	var out []Action
	names := make([]string, 0, len(e.Params))
	for k := range e.Params {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		v := e.Params[k]
		key := ep + "?" + k
		p := b.S.Profiles[key]
		if p == nil || p.Class() == "" || fits(p.Class(), v) {
			continue // nothing learned, or this value looks normal: not the attacked parameter
		}
		if b.patchFor(ep, k) != nil {
			continue
		}
		hits := append(pruneWin(b.S.PatchHits[key], e.TS, Window), e.TS)
		b.S.PatchHits[key] = hits
		if !strong && len(hits) < PatchTrigger {
			continue
		}
		class := p.Class()
		auto := p.N >= MinLearn // Class() == class already means 100% of learned values fit
		id := fmt.Sprintf("VP-%03d", len(b.S.Patches)+1)
		pt := Patch{ID: id, Endpoint: ep, Param: k, Class: class, LearnedFrom: p.N, MaxLen: p.MaxLen, Trigger: why, Created: e.TS, Expires: e.TS + PatchTTL,
			Active: auto, NeedsHuman: !auto, Incident: inc, Rule: fmt.Sprintf("%s ?%s must be %s", ep, k, ClassDesc[class])}
		ev := []string{
			fmt.Sprintf("parameter %q of %s attacked: %s", k, ep, why),
			fmt.Sprintf("learned from %d benign requests: 100%% are %s", p.N, ClassDesc[class]),
			fmt.Sprintf("attack value %q is not", trim(v, 60)),
		}
		kind, reason := "virtual-patch", "positive-security patch applied for every source: values outside the learned class are refused"
		if !auto {
			kind, reason = "recommend-patch", fmt.Sprintf("only %d benign samples learned (need %d): a human must approve the patch", p.N, MinLearn)
		}
		a := b.act(e.TS, kind, id, 0.95, reason, ev, inc, 0)
		pt.Action = a.ID
		b.S.Patches = append(b.S.Patches, pt)
		out = append(out, a)
	}
	return out
}

func (b *Brain) patchFor(ep, param string) *Patch {
	for i := range b.S.Patches {
		if b.S.Patches[i].Endpoint == ep && b.S.Patches[i].Param == param {
			return &b.S.Patches[i]
		}
	}
	return nil
}

// approvePatch activates a recommended patch.
func (b *Brain) approvePatch(actionID int, now int64, who string) []Action {
	for i := range b.S.Patches {
		pt := &b.S.Patches[i]
		if pt.Action == actionID && !pt.Active {
			pt.Active, pt.NeedsHuman, pt.Expires = true, false, now+PatchTTL
			return []Action{b.act(now, "virtual-patch", pt.ID, 0.95, "patch approved by "+who, []string{pt.Rule}, pt.Incident, 0)}
		}
	}
	return nil
}
