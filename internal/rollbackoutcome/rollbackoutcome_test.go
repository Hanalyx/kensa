package rollbackoutcome

import (
	"context"
	"testing"
)

// order lists the classes from the best outcome to the worst.
var order = []Class{Restored, RuntimePending, Partial, NotSent, Failed, Unknown}

// Worst ranks unknown over failed over not sent over partial over runtime
// pending over restored, whatever the order the classes come in. No
// classes give restored, and a class it does not know outranks every one
// it does, so an unrecognized outcome is never read as restored.
//
// @spec engine-transaction
// @ac AC-58
func TestWorstRanksTheClassesAndPutsAnUnknownOneFirst(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-58")
	if got := Worst(); got != Restored {
		t.Errorf("Worst() = %q, want restored", got)
	}
	for i, better := range order {
		if got := Worst(better); got != better {
			t.Errorf("Worst(%q) = %q", better, got)
		}
		for _, worse := range order[i+1:] {
			if got := Worst(better, worse); got != worse {
				t.Errorf("Worst(%q, %q) = %q, want %q", better, worse, got, worse)
			}
			if got := Worst(worse, better); got != worse {
				t.Errorf("Worst(%q, %q) = %q, want %q", worse, better, got, worse)
			}
		}
	}
	if got := Worst(Restored, Unknown, Partial, NotSent); got != Unknown {
		t.Errorf("Worst over several classes = %q, want unknown", got)
	}
	strange := Class("from_a_later_release")
	for _, known := range order {
		if got := Worst(known, strange); got != strange {
			t.Errorf("Worst(%q, %q) = %q, want the unrecognized class", known, strange, got)
		}
		if got := Worst(strange, known); got != strange {
			t.Errorf("Worst(%q, %q) = %q, want the unrecognized class", strange, known, got)
		}
	}
}

// Each class has its own words, and only restored reads as restored.
//
// @spec engine-transaction
// @ac AC-58
func TestEachClassHasItsOwnWords(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-58")
	seen := map[string]Class{}
	for _, c := range order {
		w := c.Words()
		if w == "" || w == string(c) && c != Restored {
			t.Errorf("%q has no words of its own: %q", c, w)
		}
		if other, dup := seen[w]; dup {
			t.Errorf("%q and %q share the words %q", c, other, w)
		}
		seen[w] = c
		if c != Restored && w == Restored.Words() {
			t.Errorf("%q reads as restored", c)
		}
	}
	if got := Class("from_a_later_release").Words(); got != "from_a_later_release" {
		t.Errorf("an unrecognized class reads %q, want its own name", got)
	}
}

// A report collects the steps recorded under its ctx in order, and hands
// out a copy; recording under a ctx with no report does nothing.
//
// @spec engine-transaction
// @ac AC-58
func TestAReportKeepsItsStepsInOrder(t *testing.T) {
	t.Log("// @spec engine-transaction\n// @ac AC-58")
	Record(context.Background(), Step{Index: 9})
	var none *Report
	if got := none.Steps(); got != nil {
		t.Errorf("a nil report has steps: %+v", got)
	}
	ctx, r := Begin(context.Background())
	Record(ctx, Step{Index: 1, Class: Failed})
	Record(ctx, Step{Index: 0, Class: Restored}, Step{Index: 2, Class: NotSent})
	got := r.Steps()
	if len(got) != 3 || got[0].Index != 1 || got[1].Index != 0 || got[2].Index != 2 {
		t.Fatalf("steps out of order: %+v", got)
	}
	got[0].Class = Restored
	if r.Steps()[0].Class != Failed {
		t.Error("Steps hands out the report's own slice")
	}
}
