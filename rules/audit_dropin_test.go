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
	"github.com/Hanalyx/kensa/internal/rule"
)

// auditDefaultPersistFile mirrors the audit_rule_set handler's default
// drop-in, used when a rule names no persist_file.
const auditDefaultPersistFile = "/etc/audit/rules.d/99-kensa.rules"

// auditWrite is one line an audit_rule_set remediation writes, and where.
type auditWrite struct {
	ruleID string
	file   string
}

// TestAuditRuleLinesHaveOneDropin checks that no two corpus rules that apply
// to the same OS write the same audit line to different drop-ins. The
// augenrules loader would read the line twice, the kernel would answer "Rule exists", and the
// load would abort at boot. The audit_rule_set guard refuses the second rule
// for that reason, so such a pair can never both remediate. When two rules
// need one line, they name the same drop-in: the handler adds only lines the
// file lacks, so the second apply changes nothing.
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
// OS write to more than one drop-in, and how many rules write audit lines.
// Lines are compared as the handler compares them: trimmed, with blank and
// comment lines dropped. The guard's kernel-identity check is wider; this
// catches the exact-text case.
func auditDropinProblems(fsys fs.FS) ([]string, int, error) {
	type ruleInfo struct {
		id        string
		platforms []api.Platform
		writes    map[string]string // line -> drop-in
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
		info := ruleInfo{id: r.ID, platforms: r.Platforms, writes: map[string]string{}}
		for _, impl := range r.Implementations {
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
					info.writes[line] = file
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
			for _, ri := range all {
				if !appliesTo(ri.platforms, family, version) {
					continue
				}
				for line, file := range ri.writes {
					byLine[line] = append(byLine[line], auditWrite{ruleID: ri.id, file: file})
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
				sort.Slice(ws, func(i, j int) bool { return ws[i].ruleID < ws[j].ruleID })
				var parts []string
				for _, w := range ws {
					parts = append(parts, w.ruleID+" -> "+w.file)
				}
				problems = append(problems, fmt.Sprintf("%s: %q is written to %d drop-ins: %s",
					span, line, len(files), strings.Join(parts, ", ")))
			}
		}
	}
	sort.Strings(problems)
	return problems, len(all), nil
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
