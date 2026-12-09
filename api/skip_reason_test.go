package api_test

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// The declared reasons are exactly these, and a reason Kensa does not
// declare survives a round trip as itself, equal to no declared reason.
//
// @spec scan-compliance-outcome
// @ac AC-16
func TestSkipReasonIsAnOpenStringSet(t *testing.T) {
	t.Run("scan-compliance-outcome/AC-16", func(t *testing.T) {
		declaredNames := map[string]bool{
			"SkipUnspecified": true, "SkipPlatformNotApplicable": true,
			"SkipImplementationUnavailable": true, "SkipConfigurationRequired": true,
			"SkipEvidenceUnavailable": true, "SkipAmbiguousEvidence": true,
		}
		declared := map[api.SkipReason]string{
			api.SkipUnspecified:               "",
			api.SkipPlatformNotApplicable:     "platform_not_applicable",
			api.SkipImplementationUnavailable: "implementation_unavailable",
			api.SkipConfigurationRequired:     "configuration_required",
			api.SkipEvidenceUnavailable:       "evidence_unavailable",
			api.SkipAmbiguousEvidence:         "ambiguous_evidence",
		}
		// Every SkipReason constant the package declares is in the table
		// above, so a reason added to api/ without being listed here fails.
		for _, name := range declaredSkipReasons(t) {
			if _, ok := declaredNames[name]; !ok {
				t.Errorf("api declares %s, which this test does not list", name)
			}
		}
		if n := len(declaredSkipReasons(t)); n != len(declaredNames) {
			t.Errorf("api declares %d SkipReason constants, this test lists %d", n, len(declaredNames))
		}
		for reason, want := range declared {
			if string(reason) != want {
				t.Errorf("reason %q, want %q", reason, want)
			}
		}

		in := api.RuleOutcome{RuleID: "r", Status: api.ComplianceSkipped, SkipReason: api.SkipReason("a_future_reason")}
		raw, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		var out api.RuleOutcome
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		if out.SkipReason != "a_future_reason" {
			t.Errorf("round trip gave %q", out.SkipReason)
		}
		if _, ok := declared[out.SkipReason]; ok {
			t.Errorf("an undeclared reason equals a declared one: %q", out.SkipReason)
		}
	})
}

// declaredSkipReasons lists the names of the constants of type SkipReason
// declared in the api package's non-test source.
func declaredSkipReasons(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range file.Decls {
			g, ok := d.(*ast.GenDecl)
			if !ok || g.Tok != token.CONST {
				continue
			}
			for _, spec := range g.Specs {
				v := spec.(*ast.ValueSpec)
				if id, ok := v.Type.(*ast.Ident); ok && id.Name == "SkipReason" {
					for _, n := range v.Names {
						names = append(names, n.Name)
					}
				}
			}
		}
	}
	if len(names) == 0 {
		t.Fatal("found no SkipReason constants in the api source")
	}
	return names
}
