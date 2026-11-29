package normalize

import "testing"

func TestTraceEndsAtValue(t *testing.T) {
	for _, s := range []string{"..%252f..%252fetc%252fpasswd", "1%27%20OR%20%271%27%3D%271", "plain", "&lt;ScRiPt&gt;", "%c0%ae%c0%ae/etc"} {
		tr := Trace(s)
		if tr[0].Value != s {
			t.Fatalf("trace of %q does not start at the raw value", s)
		}
		if got := tr[len(tr)-1].Value; got != Value(s) && !(len(tr) == 1 && Value(s) == s) {
			t.Fatalf("trace of %q ends at %q, Value gives %q", s, got, Value(s))
		}
	}
	if n := len(Trace("..%252f..%252fetc")); n < 3 {
		t.Fatalf("double-encoded input should take two decode passes, got %d steps", n)
	}
}
