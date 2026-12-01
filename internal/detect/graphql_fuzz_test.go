package detect

import "testing"

func FuzzGraphQL(f *testing.F) {
	for _, s := range []string{
		`query { user(id: "1") { name } }`,
		`mutation { a: login(u: "x", p: """y""") { t } }`,
		`{ __schema { types { name } } }`,
		`query Q($a: Int) @dir { x(a: $a) { ...F } } fragment F on X { y }`,
		`{"`, `"""`, `{{{{`, `(((`,
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		g := ParseGraphQL(s)
		if g.Depth < 0 || g.Aliases < 0 || len(g.Args) > 256 {
			t.Fatalf("bad shape %+v", g)
		}
		GraphQL(s)
	})
}
