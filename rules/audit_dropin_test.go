package rules

import (
	"bytes"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/auditnl"
	"github.com/Hanalyx/kensa/internal/check"
	"github.com/Hanalyx/kensa/internal/rule"
)

// auditDefaultPersistFile mirrors the audit_rule_set handler's default
// drop-in, used when a rule names no persist_file.
const auditDefaultPersistFile = "/etc/audit/rules.d/99-kensa.rules"

// auditWrite is one line an audit_rule_set remediation writes, and where.
// The impl field is the index of the implementation that writes it.
type auditWrite struct {
	ruleID string
	impl   int
	line   string
	file   string
}

// auditIdentityTargets are the hosts the identity pass compares lines on:
// x86_64 with each audit userspace version whose auditctl behavior was
// measured. Two lines in different drop-ins must be provably distinct
// kernel rules on both.
var auditIdentityTargets = []*check.AuditTarget{
	{Machine: "x86_64", AuditctlVersion: "4.0.3"},
	{Machine: "x86_64", AuditctlVersion: "3.1.5"},
}

// TestAuditRuleLinesHaveOneDropin checks that no two corpus rules that apply
// to the same OS, and no two implementations of one rule, write the same
// kernel audit rule to different drop-ins. The augenrules loader would read
// it twice, the kernel would answer "Rule exists", and the load would abort
// at boot. The audit_rule_set guard refuses the second write for that
// reason, so such a pair can never both remediate. When two rules need one
// line, they name the same drop-in with the same text: the handler adds only
// lines the file lacks, by exact text, so the second apply changes nothing.
//
// Implementations of one rule count, because the one a host runs is chosen
// by capability on each run, and that choice can change between runs.
func TestAuditRuleLinesHaveOneDropin(t *testing.T) {
	problems, n, err := auditDropinProblems(FS())
	if err != nil {
		t.Fatalf("walk corpus: %v", err)
	}
	if n == 0 {
		t.Fatal("found no audit_rule_set rules; the corpus walk is broken")
	}
	for _, p := range problems {
		t.Error(p)
	}
}

// TestAuditDropinProblems_Fixtures exercises the parts of the check the
// corpus does not reach today.
func TestAuditDropinProblems_Fixtures(t *testing.T) {
	const line = "-w /etc/kensa-fixture -p wa -k fixture"
	rhel8 := "platforms:\n  - family: rhel\n    min_version: 8\n"
	top := func(id, platforms, rule, file string) string {
		return "id: " + id + "\n" + platforms + "implementations:\n  - default: true\n    remediation:\n" +
			"      mechanism: audit_rule_set\n      rule: \"" + rule + "\"\n      persist_file: " + file + "\n"
	}
	cases := []struct {
		name  string
		rules map[string]string
		want  int
	}{
		{"same line, different drop-ins", map[string]string{
			"a": top("a", rhel8, line, "/etc/audit/rules.d/50-a.rules"),
			"b": top("b", rhel8, line, "/etc/audit/rules.d/50-b.rules"),
		}, 1},
		{"same line, same drop-in", map[string]string{
			"a": top("a", rhel8, line, "/etc/audit/rules.d/50-a.rules"),
			"b": top("b", rhel8, line, "/etc/audit/rules.d/50-a.rules"),
		}, 0},
		{"surrounding whitespace is trimmed", map[string]string{
			"a": top("a", rhel8, "  "+line+"  ", "/etc/audit/rules.d/50-a.rules"),
			"b": top("b", rhel8, line, "/etc/audit/rules.d/50-b.rules"),
		}, 1},
		{"different families never overlap", map[string]string{
			"a": top("a", rhel8, line, "/etc/audit/rules.d/50-a.rules"),
			"b": top("b", "platforms:\n  - family: ubuntu\n    min_version: 22\n", line, "/etc/audit/rules.d/50-b.rules"),
		}, 0},
		{"disjoint versions never overlap", map[string]string{
			"a": top("a", "platforms:\n  - family: rhel\n    min_version: 8\n    max_version: 8\n", line, "/etc/audit/rules.d/50-a.rules"),
			"b": top("b", "platforms:\n  - family: rhel\n    min_version: 9\n", line, "/etc/audit/rules.d/50-b.rules"),
		}, 0},
		{"duplicate written through a step", map[string]string{
			"a": top("a", rhel8, line, "/etc/audit/rules.d/50-a.rules"),
			"b": "id: b\n" + rhel8 + "implementations:\n  - default: true\n    remediation:\n      steps:\n" +
				"        - mechanism: audit_rule_set\n          rule: \"" + line + "\"\n" +
				"          persist_file: /etc/audit/rules.d/50-b.rules\n",
		}, 1},
		{"same kernel rule with its syscalls reordered", map[string]string{
			"a": top("a", rhel8, "-a always,exit -F arch=b64 -S chmod,fchmod -F auid>=1000 -F auid!=unset -k perm", "/etc/audit/rules.d/50-a.rules"),
			"b": top("b", rhel8, "-a always,exit -F arch=b64 -S fchmod,chmod -F auid>=1000 -F auid!=unset -k perm", "/etc/audit/rules.d/50-b.rules"),
		}, 1},
		{"different syscalls are different kernel rules", map[string]string{
			"a": top("a", rhel8, "-a always,exit -F arch=b64 -S chmod,fchmod -F auid>=1000 -F auid!=unset -k perm", "/etc/audit/rules.d/50-a.rules"),
			"b": top("b", rhel8, "-a always,exit -F arch=b64 -S chown,fchown -F auid>=1000 -F auid!=unset -k perm", "/etc/audit/rules.d/50-b.rules"),
		}, 0},
		{"one rule's implementations write one kernel rule to two drop-ins", map[string]string{
			"a": "id: a\n" + rhel8 + "implementations:\n  - when: apt\n    remediation:\n" +
				"      mechanism: audit_rule_set\n" +
				"      rule: \"-a always,exit -F arch=b64 -S chmod,fchmod -F auid>=1000 -F auid!=unset -k perm\"\n" +
				"      persist_file: /etc/audit/rules.d/50-a.rules\n" +
				"  - default: true\n    remediation:\n      mechanism: audit_rule_set\n" +
				"      rule: \"-a always,exit -F arch=b64 -S fchmod,chmod -F auid>=1000 -F auid!=unset -k perm\"\n" +
				"      persist_file: /etc/audit/rules.d/50-b.rules\n",
		}, 1},
		{"one rule's implementations write the same line to two drop-ins", map[string]string{
			"a": "id: a\n" + rhel8 + "implementations:\n  - when: apt\n    remediation:\n" +
				"      mechanism: audit_rule_set\n      rule: \"" + line + "\"\n" +
				"      persist_file: /etc/audit/rules.d/50-a.rules\n" +
				"  - default: true\n    remediation:\n      mechanism: audit_rule_set\n" +
				"      rule: \"" + line + "\"\n      persist_file: /etc/audit/rules.d/50-b.rules\n",
		}, 1},
		{"a user name and a uid not shown to be different users", map[string]string{
			"a": top("a", rhel8, "-a always,exit -F arch=b64 -S open -F uid=kensa-fixture -k fixture", "/etc/audit/rules.d/50-a.rules"),
			"b": top("b", rhel8, "-a always,exit -F arch=b64 -S open -F uid=1001 -k fixture", "/etc/audit/rules.d/50-b.rules"),
		}, 1},
		{"duplicate in a non-default implementation", map[string]string{
			"a": top("a", rhel8, line, "/etc/audit/rules.d/50-a.rules"),
			"b": "id: b\n" + rhel8 + "implementations:\n  - when: apt\n    remediation:\n" +
				"      mechanism: audit_rule_set\n      rule: \"" + line + "\"\n" +
				"      persist_file: /etc/audit/rules.d/50-b.rules\n" +
				"  - default: true\n    remediation:\n      mechanism: file_absent\n      path: /tmp/kensa-fixture\n",
		}, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fsys := fstest.MapFS{}
			for id, body := range tc.rules {
				fsys["audit/"+id+".yml"] = &fstest.MapFile{Data: []byte(body)}
			}
			problems, n, err := auditDropinProblems(fsys)
			if err != nil {
				t.Fatal(err)
			}
			if n != len(tc.rules) {
				t.Fatalf("parsed %d audit_rule_set rules, want %d", n, len(tc.rules))
			}
			if len(problems) != tc.want {
				t.Errorf("got %d problems, want %d: %v", len(problems), tc.want, problems)
			}
		})
	}
}

// auditDropinProblems reports each audit line that rules applying to the same
// OS, or implementations of one rule, write to more than one drop-in, and how
// many rules write audit lines. It reports two kinds: the same text, compared
// as the handler compares it (trimmed, blank and comment lines dropped), and
// different text that builds the same kernel rule, compared with
// check.AuditRuleIdentity as the audit_rule_set guard compares it.
func auditDropinProblems(fsys fs.FS) ([]string, int, error) {
	type ruleInfo struct {
		id        string
		platforms []api.Platform
		writes    []auditWrite
	}
	var all []ruleInfo
	breakpoints := map[string]map[int]bool{} // family -> versions where applicability can change

	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".yml") {
			return err
		}
		b, err := fs.ReadFile(fsys, p)
		if err != nil {
			return err
		}
		r, err := rule.Parse(bytes.NewReader(b))
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		info := ruleInfo{id: r.ID, platforms: r.Platforms}
		for implIdx, impl := range r.Implementations {
			for _, rem := range remediationsOf(impl.Remediation) {
				if rem.mechanism != "audit_rule_set" {
					continue
				}
				file := auditDefaultPersistFile
				if f, ok := rem.params["persist_file"].(string); ok && f != "" {
					file = f
				}
				body, _ := rem.params["rule"].(string)
				for _, line := range auditnl.RuleLines(body) {
					info.writes = append(info.writes, auditWrite{ruleID: r.ID, impl: implIdx, line: line, file: file})
				}
			}
		}
		if len(info.writes) == 0 {
			return nil
		}
		all = append(all, info)
		for _, pl := range r.Platforms {
			if breakpoints[pl.Family] == nil {
				breakpoints[pl.Family] = map[int]bool{}
			}
			breakpoints[pl.Family][pl.MinVersion] = true
			if pl.MaxVersion > 0 {
				breakpoints[pl.Family][pl.MaxVersion] = true
				breakpoints[pl.Family][pl.MaxVersion+1] = true
			}
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}

	// Applicability changes only at a platform bound, so checking each bound
	// covers every version from it up to the next one.
	var problems []string
	for family, set := range breakpoints {
		versions := make([]int, 0, len(set))
		for v := range set {
			versions = append(versions, v)
		}
		sort.Ints(versions)
		for i, version := range versions {
			span := fmt.Sprintf("%s %d and later", family, version)
			if i+1 < len(versions) {
				span = fmt.Sprintf("%s %d to %d", family, version, versions[i+1]-1)
			}
			byLine := map[string][]auditWrite{}
			var writes []auditWrite
			for _, ri := range all {
				if !appliesTo(ri.platforms, family, version) {
					continue
				}
				for _, wr := range ri.writes {
					byLine[wr.line] = append(byLine[wr.line], wr)
					writes = append(writes, wr)
				}
			}
			for line, ws := range byLine {
				files := map[string]bool{}
				for _, w := range ws {
					files[w.file] = true
				}
				if len(files) < 2 {
					continue
				}
				sort.Slice(ws, func(i, j int) bool {
					if ws[i].ruleID != ws[j].ruleID {
						return ws[i].ruleID < ws[j].ruleID
					}
					return ws[i].impl < ws[j].impl
				})
				var parts []string
				for _, w := range ws {
					parts = append(parts, fmt.Sprintf("%s[%d] -> %s", w.ruleID, w.impl, w.file))
				}
				problems = append(problems, fmt.Sprintf("%s: %q is written to %d drop-ins: %s",
					span, line, len(files), strings.Join(parts, ", ")))
			}
			// Lines with different text can still build one kernel rule, as
			// the guard judges it: a reordered -S list, an alias, a field
			// spelled another way. Exact-text pairs were reported above.
			for i, a := range writes {
				for _, b := range writes[i+1:] {
					if a.file == b.file || a.line == b.line {
						continue
					}
					if verdict := auditIdentityProblem(a.line, b.line); verdict != "" {
						x, y := a, b
						if y.ruleID < x.ruleID || (y.ruleID == x.ruleID && y.impl < x.impl) {
							x, y = y, x
						}
						problems = append(problems, fmt.Sprintf("%s: %s[%d] -> %s writes %q and %s[%d] -> %s writes %q: %s",
							span, x.ruleID, x.impl, x.file, x.line, y.ruleID, y.impl, y.file, y.line, verdict))
					}
				}
			}
		}
	}
	sort.Strings(problems)
	return problems, len(all), nil
}

// auditIdentityProblem reports why two lines in different drop-ins could be
// one kernel rule on a measured target, or "" when they are distinct on all
// of them. Unresolved counts, as it does for the guard: a pair that cannot be
// shown distinct is refused there.
func auditIdentityProblem(a, b string) string {
	for _, t := range auditIdentityTargets {
		switch id, why := check.AuditRuleIdentity(a, b, t); id {
		case check.AuditSame:
			return fmt.Sprintf("the same kernel rule on %s with auditctl %s (%s)", t.Machine, t.AuditctlVersion, why)
		case check.AuditUnresolved:
			return fmt.Sprintf("not shown to be distinct on %s with auditctl %s (%s)", t.Machine, t.AuditctlVersion, why)
		}
	}
	return ""
}

type auditRemediation struct {
	mechanism string
	params    api.Params
}

// remediationsOf flattens a remediation and its steps.
func remediationsOf(r api.Remediation) []auditRemediation {
	out := []auditRemediation{{mechanism: r.Mechanism, params: r.Params}}
	for _, s := range r.Steps {
		out = append(out, auditRemediation{mechanism: s.Mechanism, params: s.Params})
	}
	return out
}

// appliesTo reports whether any platform entry covers family at version.
func appliesTo(platforms []api.Platform, family string, version int) bool {
	for _, p := range platforms {
		if p.Family != family || version < p.MinVersion {
			continue
		}
		if p.MaxVersion > 0 && version > p.MaxVersion {
			continue
		}
		return true
	}
	return false
}
