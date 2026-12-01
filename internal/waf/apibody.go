package waf

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Ashel7577/sentinel-waf/internal/detect"
)

// addGraphQL adds a GraphQL document as a structural input, plus every
// string argument as an ordinary value for the injection analysers.
func addGraphQL(c *collector, name, doc string) {
	if !detect.LooksLikeGraphQL(doc) {
		return
	}
	c.add(locGraphQL, name, doc)
	for _, a := range detect.ParseGraphQL(doc).Args {
		c.add(locJSON, "graphql:"+a.Name, a.Value)
	}
}

// addGraphQLBody handles application/graphql bodies and JSON bodies that
// carry a "query" member (single operations and batched arrays).
func addGraphQLBody(c *collector, ct string, body []byte) {
	if strings.Contains(ct, "graphql") && !strings.Contains(ct, "json") {
		addGraphQL(c, "graphql", string(body))
		return
	}
	if !strings.Contains(string(body), `"query"`) {
		return
	}
	var one struct {
		Query string `json:"query"`
	}
	if json.Unmarshal(body, &one) == nil && one.Query != "" {
		addGraphQL(c, "graphql", one.Query)
		return
	}
	var many []struct {
		Query string `json:"query"`
	}
	if json.Unmarshal(body, &many) == nil {
		if len(many) > detect.GraphQLMaxOperations {
			c.add(locGraphQL, "graphql-batch", strings.Repeat("{a}", len(many)))
		}
		for i, op := range many {
			if i >= 64 {
				break
			}
			addGraphQL(c, "graphql["+strconv.Itoa(i)+"]", op.Query)
		}
	}
}

// addGRPC unwraps gRPC and gRPC-Web frames and pulls every printable string
// out of the protobuf messages, so payloads in gRPC calls get the same
// inspection as JSON fields.
func addGRPC(c *collector, ct string, body []byte) {
	if strings.Contains(ct, "grpc-web-text") {
		dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(body)))
		if err != nil {
			return
		}
		body = dec
	}
	for frames := 0; len(body) >= 5 && frames < 64; frames++ {
		flags, n := body[0], binary.BigEndian.Uint32(body[1:5])
		if uint64(n) > uint64(len(body)-5) {
			n = uint32(len(body) - 5)
		}
		msg := body[5 : 5+n]
		body = body[5+n:]
		if flags&0x80 != 0 || flags&0x01 != 0 {
			continue // gRPC-Web trailers, or a compressed message we do not inflate
		}
		walkProto(c, msg, "grpc", 0)
	}
}

// walkProto decodes protobuf wire format without a schema. Length-delimited
// fields are tried as nested messages first and kept as strings when they
// are printable text.
func walkProto(c *collector, b []byte, path string, depth int) bool {
	if depth > 8 {
		return false
	}
	fields := 0
	for len(b) > 0 {
		key, n := binary.Uvarint(b)
		if n <= 0 || key>>3 == 0 {
			return false
		}
		b = b[n:]
		name := path + "." + strconv.FormatUint(key>>3, 10)
		switch key & 7 {
		case 0:
			_, m := binary.Uvarint(b)
			if m <= 0 {
				return false
			}
			b = b[m:]
		case 1:
			if len(b) < 8 {
				return false
			}
			b = b[8:]
		case 5:
			if len(b) < 4 {
				return false
			}
			b = b[4:]
		case 2:
			l, m := binary.Uvarint(b)
			if m <= 0 || l > uint64(len(b)-m) {
				return false
			}
			v := b[m : m+int(l)]
			b = b[m+int(l):]
			if isText(v) {
				c.add(locJSON, name, string(v))
			} else {
				walkProto(c, v, name, depth+1)
			}
		default:
			return false
		}
		fields++
	}
	return fields > 0
}

func isText(b []byte) bool {
	if len(b) == 0 || !utf8.Valid(b) {
		return false
	}
	for _, r := range string(b) {
		if r < 0x20 && r != '\t' && r != '\n' && r != '\r' {
			return false
		}
	}
	return true
}
