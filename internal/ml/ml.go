// Package ml is Sentinel's learned scorer: logistic regression over hashed
// character n-grams of a normalized request value.
//
// It is small on purpose. The weights are quantized to int8 and embedded in
// the binary (64 KiB), inference is a few hundred table lookups, and the
// model is trained offline by cmd/sentinel-train on the CSIC 2010 HTTP
// dataset only. It is evaluated on SecLists and the benign corpus, which it
// never saw, so the numbers in the README are source-disjoint.
//
// The model never blocks a request on its own. It adds evidence (2 or 3
// points against a block line of 5), so it can push a request that the
// analysers already found suspicious over the line, while a value it merely
// dislikes is still let through.
package ml

import (
	_ "embed"
	"encoding/binary"
	"errors"
	"hash/fnv"
	"math"
	"sync"

	"github.com/Ashel7577/sentinel-waf/internal/detect"
)

// Bits is log2 of the number of hashed feature buckets.
const Bits = 16

// Dims is the number of feature buckets.
const Dims = 1 << Bits

const magic = "SNML1"

// Decision thresholds on the attack probability. They were chosen on the
// CSIC 2010 held-out split, never on the evaluation corpora.
const (
	Strong = 0.995 // warning (3 points)
	Weak   = 0.95  // notice (2 points)
)

// Model is a trained logistic-regression model.
type Model struct {
	Bias float32
	W    []float32
}

// Features returns the hashed character 3-, 4- and 5-gram buckets of s.
// The value is wrapped in boundary markers so prefixes and suffixes count.
func Features(s string) []uint32 {
	if len(s) > 2048 {
		s = s[:2048]
	}
	b := make([]byte, 0, len(s)+2)
	b = append(b, 0x02)
	b = append(b, s...)
	b = append(b, 0x03)
	out := make([]uint32, 0, 3*len(b))
	seen := make(map[uint32]struct{}, 3*len(b))
	h := fnv.New32a()
	for n := 3; n <= 5; n++ {
		for i := 0; i+n <= len(b); i++ {
			h.Reset()
			h.Write([]byte{byte(n)})
			h.Write(b[i : i+n])
			k := h.Sum32() & (Dims - 1)
			if _, ok := seen[k]; !ok {
				seen[k] = struct{}{}
				out = append(out, k)
			}
		}
	}
	return out
}

// Prob returns the model's probability that s is an attack.
func (m *Model) Prob(s string) float64 {
	f := Features(s)
	z := float64(m.Bias)
	for _, k := range f {
		z += float64(m.W[k])
	}
	return 1 / (1 + math.Exp(-z))
}

// Marshal encodes the model with int8 weights.
func (m *Model) Marshal() []byte {
	var max float32
	for _, w := range m.W {
		if a := float32(math.Abs(float64(w))); a > max {
			max = a
		}
	}
	scale := max / 127
	if scale == 0 {
		scale = 1
	}
	out := make([]byte, 0, len(magic)+12+Dims)
	out = append(out, magic...)
	out = binary.LittleEndian.AppendUint32(out, Dims)
	out = binary.LittleEndian.AppendUint32(out, math.Float32bits(scale))
	out = binary.LittleEndian.AppendUint32(out, math.Float32bits(m.Bias))
	for _, w := range m.W {
		q := math.Round(float64(w / scale))
		out = append(out, byte(int8(math.Max(-127, math.Min(127, q)))))
	}
	return out
}

// Unmarshal decodes a model written by Marshal.
func Unmarshal(b []byte) (*Model, error) {
	if len(b) < len(magic)+12 || string(b[:len(magic)]) != magic {
		return nil, errors.New("ml: not a Sentinel model")
	}
	b = b[len(magic):]
	dims := binary.LittleEndian.Uint32(b)
	scale := math.Float32frombits(binary.LittleEndian.Uint32(b[4:]))
	bias := math.Float32frombits(binary.LittleEndian.Uint32(b[8:]))
	b = b[12:]
	if dims != Dims || len(b) != Dims {
		return nil, errors.New("ml: model size mismatch")
	}
	m := &Model{Bias: bias, W: make([]float32, Dims)}
	for i, q := range b {
		m.W[i] = float32(int8(q)) * scale
	}
	return m, nil
}

//go:embed model.bin
var embedded []byte

var (
	once  sync.Once
	model *Model
)

// Default returns the embedded model, or nil if none is built in.
func Default() *Model {
	once.Do(func() { model, _ = Unmarshal(embedded) })
	return model
}

// Score turns the embedded model's probability into a detector hit.
func Score(norm string) (detect.Hit, bool) {
	m := Default()
	if m == nil || len(norm) < 4 {
		return detect.Hit{}, false
	}
	p := m.Prob(norm)
	switch {
	case p >= Strong:
		return detect.Hit{ID: 8001, Category: "ml", Score: detect.Warning, PL: 1, Msg: "learned model: value looks like an attack (p≥0.995)"}, true
	case p >= Weak:
		return detect.Hit{ID: 8002, Category: "ml", Score: detect.Notice, PL: 1, Msg: "learned model: value looks suspicious (p≥0.95)"}, true
	}
	return detect.Hit{}, false
}
