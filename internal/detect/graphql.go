package detect

import "strings"

// GraphQLArg is a string literal passed as a GraphQL argument.
type GraphQLArg struct {
	Name  string
	Value string
}

// GraphQLShape is what a single pass over a GraphQL document finds.
type GraphQLShape struct {
	Depth         int
	Aliases       int
	Operations    int
	Directives    int
	Introspection bool
	Args          []GraphQLArg
}

// LooksLikeGraphQL reports whether s is plausibly a GraphQL document.
func LooksLikeGraphQL(s string) bool {
	t := strings.TrimSpace(s)
	if t == "" {
		return false
	}
	for _, p := range []string{"query", "mutation", "subscription", "fragment", "{"} {
		if strings.HasPrefix(t, p) {
			return strings.Contains(t, "{")
		}
	}
	return false
}

// ParseGraphQL scans a GraphQL document without building a tree. It tracks
// selection-set depth, aliases, operations, directives and introspection, and
// returns every string argument so the injection analysers can inspect it.
func ParseGraphQL(s string) GraphQLShape {
	var g GraphQLShape
	depth, parens := 0, 0
	lastName, prevName := "", ""
	i := 0
	for i < len(s) && len(g.Args) < 256 {
		c := s[i]
		switch {
		case c == '#':
			for i < len(s) && s[i] != '\n' {
				i++
			}
			continue
		case c == '{':
			if parens == 0 {
				if depth == 0 {
					g.Operations++
				}
				depth++
				if depth > g.Depth {
					g.Depth = depth
				}
			}
		case c == '}':
			if parens == 0 && depth > 0 {
				depth--
			}
		case c == '(':
			parens++
		case c == ')':
			if parens > 0 {
				parens--
			}
		case c == '@':
			g.Directives++
		case c == ':' && parens == 0 && depth > 0:
			g.Aliases++
		case c == '"':
			val, n := graphQLString(s[i:])
			name := lastName
			if name == "" {
				name = prevName
			}
			g.Args = append(g.Args, GraphQLArg{Name: name, Value: val})
			i += n
			continue
		case isNameStart(c):
			j := i
			for j < len(s) && isNameChar(s[j]) {
				j++
			}
			w := s[i:j]
			if w == "__schema" || w == "__type" {
				g.Introspection = true
			}
			prevName, lastName = lastName, w
			i = j
			continue
		}
		if c != ' ' && c != '\t' && c != '\n' && c != '\r' && c != ':' && c != ',' {
			lastName = ""
		}
		i++
	}
	return g
}

// graphQLString reads a "..." or """...""" literal at the start of s and
// returns its value and the number of bytes consumed.
func graphQLString(s string) (string, int) {
	if strings.HasPrefix(s, `"""`) {
		end := strings.Index(s[3:], `"""`)
		if end < 0 {
			return s[3:], len(s)
		}
		return s[3 : 3+end], end + 6
	}
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if i+1 < len(s) {
				i++
				switch s[i] {
				case 'n':
					b.WriteByte('\n')
				case 't':
					b.WriteByte('\t')
				default:
					b.WriteByte(s[i])
				}
			}
		case '"':
			return b.String(), i + 1
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String(), len(s)
}

func isNameStart(c byte) bool { return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
func isNameChar(c byte) bool  { return isNameStart(c) || c >= '0' && c <= '9' }

// GraphQL limits. Real clients stay far below these; query-cost and
// batching attacks go far above them.
const (
	GraphQLMaxDepth      = 12
	GraphQLMaxAliases    = 30
	GraphQLMaxOperations = 10
	GraphQLMaxDirectives = 50
)

// GraphQL scores the structure of a GraphQL document.
func GraphQL(s string) []Hit {
	g := ParseGraphQL(s)
	var hs hitSet
	if g.Depth > GraphQLMaxDepth {
		hs.add(6001, "graphql", Critical, 1, "GraphQL query nested deeper than 12 levels (resource exhaustion)")
	}
	if g.Aliases > GraphQLMaxAliases {
		hs.add(6002, "graphql", Critical, 1, "GraphQL alias batching (brute force / resource exhaustion)")
	}
	if g.Operations > GraphQLMaxOperations {
		hs.add(6003, "graphql", Critical, 1, "too many GraphQL operations in one document")
	}
	if g.Directives > GraphQLMaxDirectives {
		hs.add(6004, "graphql", Critical, 1, "GraphQL directive overloading")
	}
	if g.Introspection {
		hs.add(6005, "graphql", Critical, 2, "GraphQL introspection query (schema discovery)")
	}
	return hs.hits
}
