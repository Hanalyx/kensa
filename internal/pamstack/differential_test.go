package pamstack

import (
	"context"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var genKeys = []string{"success", "auth_err", "module_unknown", "perm_denied", "ignore", "abort", "new_authtok_reqd", "default"}
var genDebug = []string{"success", "auth_err", "ignore", "abort", "new_authtok_reqd"}
var genActs = []string{"ok", "done", "bad", "die", "ignore", "reset", "1", "2", "3"}

func genControl(rng *rand.Rand) string {
	switch rng.Intn(6) {
	case 0:
		return "required"
	case 1:
		return "requisite"
	case 2:
		return "sufficient"
	case 3:
		return "optional"
	}
	n := 1 + rng.Intn(3)
	parts := make([]string, n)
	for i := range parts {
		parts[i] = genKeys[rng.Intn(len(genKeys))] + "=" + genActs[rng.Intn(len(genActs))]
	}
	return "[" + strings.Join(parts, " ") + "]"
}

func genModule(rng *rand.Rand) string {
	switch r := rng.Intn(20); {
	case r < 7:
		return "pam_permit.so"
	case r < 14:
		return "pam_deny.so"
	case r < 18:
		return "pam_debug.so auth=" + genDebug[rng.Intn(len(genDebug))]
	case r == 18:
		return "pam_nonexistent_kd.so"
	}
	return "/usr/lib64/security/pam_permit.so"
}

// genStack returns a service file named name and the files it includes.
func genStack(rng *rand.Rand, name string) map[string]string {
	files := map[string]string{}
	var gen func(file string, depth int)
	gen = func(file string, depth int) {
		var b strings.Builder
		b.WriteString("#%PAM-1.0\n")
		n := 1 + rng.Intn(5)
		for i := 0; i < n; i++ {
			if depth < 2 && rng.Intn(6) == 0 {
				sub := fmt.Sprintf("%s-%d", file, i)
				kw := "include"
				if rng.Intn(2) == 0 {
					kw = "substack"
				}
				fmt.Fprintf(&b, "auth %s %s\n", kw, sub)
				gen(sub, depth+1)
				continue
			}
			dash := ""
			if rng.Intn(10) == 0 {
				dash = "-"
			}
			fmt.Fprintf(&b, "%sauth %s %s\n", dash, genControl(rng), genModule(rng))
		}
		files[file] = b.String()
	}
	gen(name, 0)
	return files
}

// TestRecordedLinuxPAMResults replays recorded differential runs without
// root or pamtester. Each file under testdata/linuxpam holds the seed and
// Linux-PAM's result for every stack the differential test compared. The
// stacks are generated again from the seed; the evaluator must build the
// same stacks and give the same result for each.
// @spec pam-stack
// @ac AC-07
func TestRecordedLinuxPAMResults(t *testing.T) {
	t.Run("pam-stack/AC-07", func(t *testing.T) {
		files, _ := filepath.Glob("testdata/linuxpam/*.txt")
		if len(files) != 4 {
			t.Fatal("expected four recorded runs under testdata/linuxpam")
		}
		for _, f := range files {
			data, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(strings.TrimSpace(string(data)), "\n")
			var seed int64
			var want int
			if _, err := fmt.Sscanf(lines[0], "# seed %d stacks %d", &seed, &want); err != nil {
				t.Fatalf("%s: header %q: %v", f, lines[0], err)
			}
			recorded := lines[1:]
			if len(recorded) != want {
				t.Fatalf("%s: %d results for %d stacks", f, len(recorded), want)
			}
			rng := rand.New(rand.NewSource(seed))
			k, disagree := 0, 0
			for n := 0; k < want; n++ {
				if n > want*10 {
					t.Fatalf("%s: replay stalled after %d usable stacks", f, k)
				}
				name := fmt.Sprintf("kd-%04d", n)
				m := mem{}
				for fn, c := range genStack(rng, name) {
					m[fn] = c
				}
				st, err := Build(context.Background(), m.read, name, "auth")
				if err != nil {
					continue
				}
				var gotName string
				var actual bool
				if _, err := fmt.Sscanf(recorded[k], "%s %t", &gotName, &actual); err != nil || gotName != name {
					t.Fatalf("%s: line %d is %q, the evaluator built %s next", f, k+2, recorded[k], name)
				}
				k++
				if predicted := st.Run(ConcreteOutcome); predicted != actual {
					disagree++
					t.Errorf("%s: %s: evaluator success=%v, Linux-PAM success=%v", f, name, predicted, actual)
				}
			}
			t.Logf("%s: %d stacks replayed, %d disagree", f, want, disagree)
		}
	})
}
