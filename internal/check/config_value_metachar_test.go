package check

import (
	"context"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// TestConfigValueRegexMetacharKey guards the fix for keys that contain regex
// metacharacters. Before the fix, config_value spliced the key raw into the
// grep -E pattern, so "$FileCreateMode" ($ = end-anchor) and "* hard core"
// (* = quantifier) matched nothing — the check reported a present, compliant
// line as non-compliant, which under the post-apply re-check is a spurious
// rollback of a correct change. The key is now regexp.QuoteMeta'd, and the
// whitespace-delimited value extraction strips the (possibly multi-word) key
// prefix rather than assuming fields[1].
func TestConfigValueRegexMetacharKey(t *testing.T) {
	cases := []struct {
		name    string
		key     string
		line    string
		want    string
		wantOK  bool
		comment string
	}{
		{
			name:   "rsyslog dollar-prefixed key, space-delimited",
			key:    "$FileCreateMode",
			line:   "$FileCreateMode 0640",
			want:   "0640",
			wantOK: true,
		},
		{
			name:   "limits.conf multi-word key with star, space-delimited",
			key:    "* hard core",
			line:   "* hard core 0",
			want:   "0",
			wantOK: true,
		},
		{
			name:   "dotted key matches literally, not as any-char",
			key:    "net.ipv4.tcp_syncookies",
			line:   "net.ipv4.tcp_syncookies 1",
			want:   "1",
			wantOK: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			chk := api.Check{Method: "config_value", Params: oneFile(t, tc.line, api.Params{
				"key": tc.key, "expected": tc.want, "delimiter": " ",
			})}
			passed, detail, err := runForTest(context.Background(), &shellTransport{}, chk)
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if passed != tc.wantOK {
				t.Errorf("key %q against %q: passed=%v want %v; detail=%q", tc.key, tc.line, passed, tc.wantOK, detail)
			}
		})
	}

	// Negative control: a dotted key must NOT match a line where the dot
	// stands in for a different character (proving the key is matched
	// literally, not as a regex wildcard).
	chk := api.Check{Method: "config_value", Params: oneFile(t, "abc 1", api.Params{
		"key": "a.c", "expected": "1", "delimiter": " ",
	})}
	passed, _, err := runForTest(context.Background(), &shellTransport{}, chk)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if passed {
		t.Error("key \"a.c\" must not match line \"abc 1\" — the dot must be escaped, not treated as any-char")
	}
}
