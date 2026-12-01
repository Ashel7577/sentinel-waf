package ml

import (
	"math"
	"math/rand"
)

// Sample is one labelled training value.
type Sample struct {
	Value  string
	Attack bool
}

// TrainOptions controls Train.
type TrainOptions struct {
	Epochs int
	Rate   float64
	L2     float64
	Seed   int64
}

// Train fits a logistic-regression model with SGD. Classes are reweighted so
// a large benign set does not drown out the attacks.
func Train(samples []Sample, o TrainOptions) *Model {
	if o.Epochs <= 0 {
		o.Epochs = 6
	}
	if o.Rate <= 0 {
		o.Rate = 0.2
	}
	if o.L2 <= 0 {
		o.L2 = 1e-6
	}
	feats := make([][]uint32, len(samples))
	pos := 0
	for i, s := range samples {
		feats[i] = Features(s.Value)
		if s.Attack {
			pos++
		}
	}
	neg := len(samples) - pos
	wPos, wNeg := 1.0, 1.0
	if pos > 0 && neg > 0 {
		wPos = float64(len(samples)) / (2 * float64(pos))
		wNeg = float64(len(samples)) / (2 * float64(neg))
	}
	w := make([]float64, Dims)
	var bias float64
	r := rand.New(rand.NewSource(o.Seed))
	order := r.Perm(len(samples))
	for ep := 0; ep < o.Epochs; ep++ {
		lr := o.Rate / (1 + float64(ep))
		r.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
		for _, i := range order {
			f := feats[i]
			z := bias
			for _, k := range f {
				z += w[k]
			}
			p := 1 / (1 + math.Exp(-z))
			y, cw := 0.0, wNeg
			if samples[i].Attack {
				y, cw = 1, wPos
			}
			g := cw * (p - y) * lr
			bias -= g
			for _, k := range f {
				w[k] -= g + lr*o.L2*w[k]
			}
		}
	}
	m := &Model{Bias: float32(bias), W: make([]float32, Dims)}
	for i, v := range w {
		m.W[i] = float32(v)
	}
	return m
}
