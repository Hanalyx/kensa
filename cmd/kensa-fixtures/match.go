package main

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Outcome is one rule's result from `kensa check -o json`.
type Outcome struct {
	RuleID string `json:"RuleID"`
	Status string `json:"Status"`
	Detail string `json:"Detail"`
}

// Row is one compared cell: a case, an identity and a rule.
type Row struct {
	Case, User, Rule string
	Want, Got        string
	Detail           string
}

// OK reports whether the observed status is the expected one.
func (r Row) OK() bool { return r.Want == r.Got }

// parseOutcomes reads the outcomes of a single-host check result.
func parseOutcomes(raw []byte) ([]Outcome, error) {
	var doc struct {
		Outcomes *[]Outcome `json:"Outcomes"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("unparseable check result: %w", err)
	}
	if doc.Outcomes == nil {
		return nil, fmt.Errorf("check result has no Outcomes")
	}
	return *doc.Outcomes, nil
}

// compare matches observed outcomes against the expected status of each
// rule. A rule with no outcome, or with more than one, or an outcome for a
// rule the case does not expect, is a mismatch.
func compare(caseID, user string, want map[string]string, got []Outcome) []Row {
	byRule := map[string][]Outcome{}
	for _, o := range got {
		byRule[o.RuleID] = append(byRule[o.RuleID], o)
	}
	ids := make([]string, 0, len(want)+len(byRule))
	for id := range want {
		ids = append(ids, id)
	}
	for id := range byRule {
		if _, ok := want[id]; !ok {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	rows := make([]Row, 0, len(ids))
	for _, id := range ids {
		r := Row{Case: caseID, User: user, Rule: id, Want: want[id]}
		os := byRule[id]
		switch {
		case r.Want == "":
			r.Want = "(none)"
			r.Got = strings.ToUpper(os[0].Status)
			r.Detail = "outcome for a rule the case does not expect"
		case len(os) == 0:
			r.Got = "(missing)"
		case len(os) > 1:
			r.Got = fmt.Sprintf("(%d outcomes)", len(os))
		default:
			r.Got = strings.ToUpper(os[0].Status)
			r.Detail = os[0].Detail
		}
		rows = append(rows, r)
	}
	return rows
}
