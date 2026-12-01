// Command sentinel-train trains the learned scorer (internal/ml) on the CSIC
// 2010 HTTP dataset and writes internal/ml/model.bin.
//
//	bash scripts/fetch-csic.sh
//	go run ./cmd/sentinel-train -csic eval/csic2010
//
// Labels are per value. Every value of a normal request is benign. A value
// of an anomalous request is an attack only when that exact value never
// appears in normal traffic, because CSIC's anomalous requests keep most of
// their parameters untouched and change one or two.
//
// CSIC also marks plain tampering (random letters, out-of-range numbers) as
// anomalous. Those are not injection payloads, so an anomalous value is only
// labelled an attack when it contains injection syntax (injectionChars).
//
// 80% of the anomalous requests, all of normalTrafficTraining and four
// public-domain novels (prose-train.txt) are used for training. The held-out 20% plus normalTrafficTest are only used to
// report the numbers below. The SecLists and prose corpora used in the
// README are never seen here.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Ashel7577/sentinel-waf/internal/ml"
	"github.com/Ashel7577/sentinel-waf/internal/normalize"
)

func main() {
	dir := flag.String("csic", "eval/csic2010", "directory with the three CSIC 2010 text files")
	out := flag.String("out", "internal/ml/model.bin", "model output path")
	epochs := flag.Int("epochs", 15, "SGD epochs")
	flag.Parse()

	normTrain := mustRead(filepath.Join(*dir, "normalTrafficTraining.txt"))
	normTest := mustRead(filepath.Join(*dir, "normalTrafficTest.txt"))
	anom := mustRead(filepath.Join(*dir, "anomalousTrafficTest.txt"))

	normal := map[string]bool{}
	for _, r := range append(append([][]string{}, normTrain...), normTest...) {
		for _, v := range r {
			normal[v] = true
		}
	}
	r := rand.New(rand.NewSource(2010))
	r.Shuffle(len(anom), func(i, j int) { anom[i], anom[j] = anom[j], anom[i] })
	cut := len(anom) * 8 / 10

	var train, test []ml.Sample
	add := func(dst *[]ml.Sample, reqs [][]string, attack bool) {
		seen := map[string]bool{}
		for _, req := range reqs {
			for _, v := range req {
				if attack && (normal[v] || !strings.ContainsAny(v, injectionChars)) {
					continue
				}
				n := normalize.Value(v)
				if len(n) < 2 || seen[n] {
					continue
				}
				seen[n] = true
				*dst = append(*dst, ml.Sample{Value: n, Attack: attack})
			}
		}
	}
	add(&train, normTrain, false)
	// Extra benign English text (four novels that are not in eval/external),
	// so ordinary prose with apostrophes and punctuation is not mistaken for
	// an attack.
	if b, err := os.ReadFile(filepath.Join(*dir, "prose-train.txt")); err == nil {
		var lines [][]string
		for _, l := range strings.Split(string(b), "\n") {
			if l != "" {
				lines = append(lines, []string{l})
			}
		}
		add(&train, lines, false)
	}
	add(&train, anom[:cut], true)
	add(&test, normTest, false)
	add(&test, anom[cut:], true)

	m := ml.Train(train, ml.TrainOptions{Epochs: *epochs, Seed: 1})
	b := m.Marshal()
	q, err := ml.Unmarshal(b)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.WriteFile(*out, b, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("trained on %d values, wrote %s (%d bytes)\n\n", len(train), *out, len(b))
	fmt.Println("CSIC 2010 held-out split (quantized model):")
	fmt.Println("| threshold | attacks caught | benign flagged |")
	fmt.Println("|---|---|---|")
	for _, t := range []float64{0.5, 0.9, ml.Weak, 0.99, ml.Strong} {
		tp, pos, fp, neg := 0, 0, 0, 0
		for _, s := range test {
			hit := q.Prob(s.Value) >= t
			if s.Attack {
				pos++
				if hit {
					tp++
				}
			} else {
				neg++
				if hit {
					fp++
				}
			}
		}
		fmt.Printf("| %.3f | %.1f%% (%d/%d) | %.2f%% (%d/%d) |\n", t, 100*float64(tp)/float64(pos), tp, pos, 100*float64(fp)/float64(neg), fp, neg)
	}
}

// mustRead returns the parameter values of every request in a CSIC file.
func mustRead(path string) [][]string {
	f, err := os.Open(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\nrun scripts/fetch-csic.sh first\n", err)
		os.Exit(1)
	}
	defer f.Close()
	var reqs [][]string
	var cur []string
	inBody := false
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		switch {
		case strings.HasPrefix(line, "GET ") || strings.HasPrefix(line, "POST ") || strings.HasPrefix(line, "PUT "):
			if cur != nil {
				reqs = append(reqs, cur)
			}
			cur, inBody = []string{}, false
			target := strings.Fields(line)[1]
			if i := strings.IndexByte(target, '?'); i >= 0 {
				cur = append(cur, params(target[i+1:])...)
			}
		case line == "":
			inBody = cur != nil
		case inBody:
			cur = append(cur, params(line)...)
			inBody = false
		}
	}
	if cur != nil {
		reqs = append(reqs, cur)
	}
	return reqs
}

const injectionChars = "'\"<>;()|&$`{}\\/=*%#"

func params(q string) []string {
	var out []string
	for _, kv := range strings.Split(q, "&") {
		_, v, _ := strings.Cut(kv, "=")
		if v = latin1Unescape(v); v != "" {
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}

// latin1Unescape decodes form encoding where %XX bytes are ISO-8859-1, as in
// the CSIC captures.
func latin1Unescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '+':
			b.WriteByte(' ')
		case c == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]):
			b.WriteRune(rune(unhex(s[i+1])<<4 | unhex(s[i+2])))
			i += 2
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c >= 'a':
		return c - 'a' + 10
	case c >= 'A':
		return c - 'A' + 10
	}
	return c - '0'
}
