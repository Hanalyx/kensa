package auditruleset_test

import (
	"context"
	"errors"
	"github.com/Hanalyx/kensa/internal/targetenv"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/handlers/auditruleset"
)

// uutilsLabel is what uutils coreutils' stat -c %C prints, with exit 0, on
// a host without SELinux (Ubuntu 26.04).
const uutilsLabel = "unsupported for this operating system"

// labelStat puts on PATH a stat that answers "stat -c %C FILE" with out and
// exit status code, and passes everything else to the real stat.
func labelStat(t *testing.T, out string, code int) {
	t.Helper()
	real, err := exec.LookPath("stat")
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "label"), []byte(out+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	body := "#!/bin/sh\nif [ \"$1\" = -c ] && [ \"$2\" = %C ]; then cat '" + filepath.Join(bin, "label") + "'; exit " + strconv.Itoa(code) + "; fi\nexec " + real + " \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "stat"), []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	targetenv.UseTestPath(t, os.Getenv("PATH"))
}

// labelRoot is an /etc/audit with both outputs, and a file that stands for
// /sys/fs/selinux/enforce when selinux is true.
func labelRoot(t *testing.T, selinux bool) auditRooted {
	t.Helper()
	base := t.TempDir()
	root := filepath.Join(base, "auditroot")
	if err := os.MkdirAll(filepath.Join(root, "rules.d"), 0o750); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"audit.rules", "audit.rules.prev"} {
		if err := os.WriteFile(filepath.Join(root, f), []byte("-D\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tr := auditRooted{Transport: local.New(), to: root}
	if selinux {
		tr.selinux = filepath.Join(base, "selinux-enforce")
		if err := os.WriteFile(tr.selinux, []byte("1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return tr
}

func recordedLabels(t *testing.T, pre *api.PreState) []string {
	t.Helper()
	rec, ok := pre.Data["augenrules_outputs"].([]interface{})
	if !ok || len(rec) != 2 {
		t.Fatalf("no outputs record: %#v", pre.Data["augenrules_outputs"])
	}
	var out []string
	for _, e := range rec {
		out = append(out, e.(map[string]interface{})["label"].(string))
	}
	return out
}

var labelParams = api.Params{"rule": "-w /etc/kensa-label -p wa -k kensa_label", "persist_file": "/etc/audit/rules.d/50-kensa-label.rules"}

// On a host where SELinux is not active the label is "-", whatever stat -c
// %C prints: uutils stat prints a sentence and exits 0 there, which an
// earlier read took for the label and then refused.
//
// @spec handler-audit-rule-set
// @ac AC-10
func TestCapture_NoSELinuxRecordsNoLabelWhateverStatPrints(t *testing.T) {
	t.Run("handler-audit-rule-set/AC-10", func(t *testing.T) {})
	for _, c := range []struct {
		name, out string
		code      int
	}{{"uutils", uutilsLabel, 0}, {"one word", "unsupported", 0}, {"a context", "system_u:object_r:etc_t:s0", 0}, {"GNU, failing", "", 1}} {
		t.Run(c.name, func(t *testing.T) {
			stubAudit(t)
			labelStat(t, c.out, c.code)
			pre, err := auditruleset.New().Capture(context.Background(), labelRoot(t, false), labelParams)
			if err != nil {
				t.Fatalf("Capture: %v", err)
			}
			if got := recordedLabels(t, pre); got[0] != "-" || got[1] != "-" {
				t.Errorf("labels %q, want - for both", got)
			}
		})
	}
}

// labelCases are what stat -c %C can print where SELinux is active, and
// whether it is an SELinux context.
var labelCases = []struct {
	out   string
	code  int
	valid bool
}{
	{"system_u:object_r:auditd_etc_t:s0", 0, true},
	{"system_u:object_r:auditd_etc_t", 0, true},
	{"system_u:object_r:auditd_etc_t:s0-s0:c0.c1023", 0, true},
	{"unconfined_u:object_r:etc_t:s0:c1,c2", 0, true},
	{uutilsLabel, 0, false},
	{"unsupported", 0, false},
	{"?", 0, false},
	{"system_u:object_r", 0, false},
	{"system_u::etc_t:s0", 0, false},
	{":object_r:etc_t:s0", 0, false},
	{"system_u:object_r:etc_t:", 0, false},
	{"system_u:object_r:etc t:s0", 0, false},
	{"system_u:object_r:etc_t:s0'x", 0, false},
	{"", 0, false},
	{"system_u:object_r:etc_t:s0", 1, false},
}

// Where SELinux is active, Capture records the label only when stat -c %C
// prints an SELinux context; anything else refuses before any change.
//
// @spec handler-audit-rule-set
// @ac AC-10
func TestCapture_SELinuxLabelMustBeAContext(t *testing.T) {
	t.Run("handler-audit-rule-set/AC-10", func(t *testing.T) {})
	for _, c := range labelCases {
		t.Run(c.out, func(t *testing.T) {
			stubAudit(t)
			labelStat(t, c.out, c.code)
			pre, err := auditruleset.New().Capture(context.Background(), labelRoot(t, true), labelParams)
			if !c.valid {
				if !errors.Is(err, api.ErrCaptureIncomplete) || !strings.Contains(err.Error(), "SELinux") {
					t.Errorf("Capture = %v, want a refusal naming the SELinux label", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Capture: %v", err)
			}
			if got := recordedLabels(t, pre); got[0] != c.out || got[1] != c.out {
				t.Errorf("labels %q, want %q", got, c.out)
			}
		})
	}
}

// kensa_label, which the capture read and the rollback script share, and
// the Go grammar that checks a recorded label accept the same labels.
//
// @spec handler-audit-rule-set
// @ac AC-10
func TestLabelRead_ShellAndGoAgree(t *testing.T) {
	t.Run("handler-audit-rule-set/AC-10", func(t *testing.T) {})
	for _, c := range labelCases {
		for _, selinux := range []bool{false, true} {
			labelStat(t, c.out, c.code)
			dir := t.TempDir()
			file := filepath.Join(dir, "f")
			if err := os.WriteFile(file, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			enforce := filepath.Join(dir, "enforce")
			if selinux {
				if err := os.WriteFile(enforce, nil, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			script := strings.ReplaceAll(auditruleset.LabelFunc, "/sys/fs/selinux/enforce", enforce) + "kensa_label \"$1\""
			out, err := exec.Command("sh", "-c", script, "sh", file).Output()
			want, wantOK := "-", true
			if selinux {
				want, wantOK = c.out, c.valid
			}
			if (err == nil) != wantOK || (wantOK && string(out) != want) {
				t.Errorf("selinux=%v stat %q exit %d: kensa_label printed %q, err %v; want %q ok=%v", selinux, c.out, c.code, out, err, want, wantOK)
			}
			if c.code == 0 && auditruleset.ValidLabel(c.out) != c.valid {
				t.Errorf("ValidLabel(%q) = %v, want %v", c.out, !c.valid, c.valid)
			}
		}
	}
	if !auditruleset.ValidLabel("-") {
		t.Error("ValidLabel(-) = false")
	}
}

// Over the installed augenrules: with uutils' stat on a host without
// SELinux a remediation and its rollback are clean and exact; with SELinux
// active, a label stat cannot give as a context at rollback refuses before
// any change; and a captured label that the installs replaced is given back.
//
// @spec handler-audit-rule-set
// @ac AC-10
func TestShellRollback_SELinuxLabelRead(t *testing.T) {
	t.Run("handler-audit-rule-set/AC-10", func(t *testing.T) {})
	t.Run("uutils stat, SELinux not active", func(t *testing.T) {
		h := newAuditHost(t, 0o640)
		labelStat(t, uutilsLabel, 0)
		pre := h.remediate("a")
		rb := h.rollback("a", pre)
		if !rb.Success || rb.PartialRestore {
			t.Errorf("rollback: %+v", rb)
		}
		h.noFalseSuccess("a", rb, h.pristine)
	})
	t.Run("SELinux active, label unreadable at rollback", func(t *testing.T) {
		h := newAuditHost(t, 0o640)
		fakeLabels(t, h)
		pre := h.remediate("a")
		dropin := filepath.Join(h.root, "rules.d", "50-kensa-a.rules")
		before := stateOf(t, dropin)
		mid := h.outputs()
		labelStat(t, uutilsLabel, 0)
		rb := h.rollback("a", pre)
		if rb.Success || rb.PartialRestore || !strings.Contains(rb.Detail, "refusing: cannot read the mode, owner and label of") {
			t.Errorf("rollback: %+v, want a refusal before any change", rb)
		}
		if got := stateOf(t, dropin); !got.sameAs(before) {
			t.Errorf("drop-in changed by a refused rollback: %+v, was %+v", got, before)
		}
		if got := h.outputs(); !got[0].sameAs(mid[0]) || !got[1].sameAs(mid[1]) {
			t.Errorf("outputs changed by a refused rollback: %+v, was %+v", got, mid)
		}
	})
	t.Run("SELinux active, captured label given back", func(t *testing.T) {
		const captured = "unconfined_u:object_r:etc_t:s0"
		h := newAuditHost(t, 0o640)
		fakeLabels(t, h)
		rules := filepath.Join(h.root, "audit.rules")
		if err := os.WriteFile(rules+".kensa-label", []byte(captured), 0o600); err != nil {
			t.Fatal(err)
		}
		pre := h.remediate("a")
		if got, _ := os.ReadFile(rules + ".kensa-label"); string(got) != defaultLabel {
			t.Fatalf("setup: the Apply's install left label %q, want %q", got, defaultLabel)
		}
		rb := h.rollback("a", pre)
		if !rb.Success || rb.PartialRestore {
			t.Errorf("rollback: %+v", rb)
		}
		if got, _ := os.ReadFile(rules + ".kensa-label"); string(got) != captured {
			t.Errorf("audit.rules label %q after the rollback, want the captured %q", got, captured)
		}
		h.noFalseSuccess("a", rb, h.pristine)
	})
}
