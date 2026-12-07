package rules

import (
	"bytes"
	"encoding/xml"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/check"
	"github.com/Hanalyx/kensa/internal/rule"
)

// stigAuditLineItems names STIG items whose fix text lists audit rule lines,
// each with the vendored XCCDF that holds it. Every line the fix text lists
// must be required by the check of every implementation of the rule that
// cites the item for that OS. A check that requires only some of the lines
// passes a host the STIG fails.
var stigAuditLineItems = []struct {
	os, vulnID, xccdf string
}{
	{"rhel8", "V-230413", "U_RHEL_8_STIG_V2R7_Manual-xccdf.xml"},
	{"rhel9", "V-258179", "U_RHEL_9_STIG_V2R8_Manual-xccdf.xml"},
	{"rhel10", "V-281117", "U_RHEL_10_STIG_V1R1_Manual-xccdf.xml"},
	{"ubuntu22", "V-260638", "U_CAN_Ubuntu_22-04_LTS_STIG_V2R8_Manual-xccdf.xml"},
	{"ubuntu24", "V-270784", "U_CAN_Ubuntu_24-04_LTS_STIG_V1R5_Manual-xccdf.xml"},
}

type xccdfBenchmark struct {
	Groups []struct {
		ID   string `xml:"id,attr"`
		Rule struct {
			FixText string `xml:"fixtext"`
		} `xml:"Rule"`
	} `xml:"Group"`
}

// stigFixAuditLines returns the audit rule lines in a STIG item's fix text.
func stigFixAuditLines(t *testing.T, xccdf, vulnID string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "catalog", "sources", "stig", xccdf))
	if err != nil {
		t.Fatal(err)
	}
	var bm xccdfBenchmark
	if err := xml.Unmarshal(b, &bm); err != nil {
		t.Fatalf("%s: %v", xccdf, err)
	}
	for _, g := range bm.Groups {
		if g.ID != vulnID {
			continue
		}
		var lines []string
		for _, l := range strings.Split(g.Rule.FixText, "\n") {
			if l = strings.TrimSpace(l); strings.HasPrefix(l, "-a ") || strings.HasPrefix(l, "-w ") {
				lines = append(lines, l)
			}
		}
		return lines
	}
	t.Fatalf("%s: no group %s", xccdf, vulnID)
	return nil
}

// stigVulnID returns the vuln_id a rule cites for one OS, or "".
func stigVulnID(r *api.Rule, osKey string) string {
	stig, _ := r.References["stig"].(map[string]interface{})
	entry, _ := stig[osKey].(map[string]interface{})
	id, _ := entry["vuln_id"].(string)
	return id
}

// sameOnMeasuredTargets reports whether two lines build one kernel rule on
// every measured target (auditIdentityTargets, shared with the drop-in
// guard test).
func sameOnMeasuredTargets(a, b string) bool {
	for _, t := range auditIdentityTargets {
		if id, _ := check.AuditRuleIdentity(a, b, t); id != check.AuditSame {
			return false
		}
	}
	return true
}

// ruleBodyLines returns the non-empty lines of a rule's "rule" parameter.
func ruleBodyLines(params api.Params) []string {
	body, _ := params["rule"].(string)
	var lines []string
	for _, l := range strings.Split(body, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	return lines
}

// remediationAuditLines returns the lines an implementation's audit_rule_set
// remediation writes, from a single remediation or its steps, and whether it
// has one.
func remediationAuditLines(rem api.Remediation) ([]string, bool) {
	if rem.Mechanism == "audit_rule_set" {
		return ruleBodyLines(rem.Params), true
	}
	var lines []string
	found := false
	for _, st := range rem.Steps {
		if st.Mechanism == "audit_rule_set" {
			lines = append(lines, ruleBodyLines(st.Params)...)
			found = true
		}
	}
	return lines, found
}

// matchesALine reports whether w builds the same kernel rule as one of have.
func matchesALine(w string, have []string) bool {
	for _, h := range have {
		if sameOnMeasuredTargets(w, h) {
			return true
		}
	}
	return false
}

// TestSTIGAuditFixLinesAreChecked binds each STIG item above to the rule that
// cites it: every audit line the item's fix text lists must match, as the
// same kernel rule, a line of that rule's audit_rule_exists check and a line
// its audit_rule_set remediation writes, so the remediation converges under
// the check.
func TestSTIGAuditFixLinesAreChecked(t *testing.T) {
	var corpus []*api.Rule
	err := fs.WalkDir(FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".yml") {
			return err
		}
		b, err := fs.ReadFile(FS(), p)
		if err != nil {
			return err
		}
		r, err := rule.Parse(bytes.NewReader(b))
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		corpus = append(corpus, r)
		return nil
	})
	if err != nil {
		t.Fatalf("walk corpus: %v", err)
	}
	for _, item := range stigAuditLineItems {
		t.Run(item.os+"/"+item.vulnID, func(t *testing.T) {
			want := stigFixAuditLines(t, item.xccdf, item.vulnID)
			if len(want) == 0 {
				t.Fatalf("%s lists no audit lines in its fix text", item.vulnID)
			}
			var citing []*api.Rule
			for _, r := range corpus {
				if stigVulnID(r, item.os) == item.vulnID {
					citing = append(citing, r)
				}
			}
			if len(citing) == 0 {
				t.Fatalf("no rule cites %s for %s", item.vulnID, item.os)
			}
			for _, r := range citing {
				for i, impl := range r.Implementations {
					if impl.Check.Method != "audit_rule_exists" {
						t.Errorf("%s implementation %d checks with %q, not audit_rule_exists", r.ID, i, impl.Check.Method)
						continue
					}
					have := ruleBodyLines(impl.Check.Params)
					writes, ok := remediationAuditLines(impl.Remediation)
					if !ok {
						t.Errorf("%s implementation %d has no audit_rule_set remediation", r.ID, i)
					}
					for _, w := range want {
						if !matchesALine(w, have) {
							t.Errorf("%s implementation %d does not check %s's line %q", r.ID, i, item.vulnID, w)
						}
						if ok && !matchesALine(w, writes) {
							t.Errorf("%s implementation %d does not write %s's line %q", r.ID, i, item.vulnID, w)
						}
					}
				}
			}
		})
	}
}
