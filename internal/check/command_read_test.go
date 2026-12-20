package check

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

func TestCommandReadError(t *testing.T) {
	for _, tc := range []struct {
		name   string
		code   int
		params api.Params
		want   string
	}{
		{"incomplete", 2, api.Params{"error_exit": 2}, "error"},
		{"float", 2, api.Params{"error_exit": float64(2)}, "error"},
		{"complete", 0, api.Params{"error_exit": 2}, "pass"},
		{"finding", 1, api.Params{"error_exit": 2}, "fail"},
		{"legacy", 2, api.Params{}, "fail"},
		{"skip", 3, api.Params{"error_exit": 2, "not_assessable_exit": 3}, "skip"},
		{"overlap", 0, api.Params{"error_exit": 0}, "error"},
		{"skip overlap", 2, api.Params{"error_exit": 2, "not_assessable_exit": 2}, "error"},
		{"fraction", 0, api.Params{"error_exit": 2.5}, "error"},
		{"invalid", 0, api.Params{"error_exit": "2"}, "error"},
		{"range", 0, api.Params{"error_exit": 256}, "error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.params["run"] = "probe"
			ft := &fakeTransport{cmdResult: map[string]api.CommandResult{"probe": result(tc.code, "partial-evidence")}}
			pass, _, err := runForTest(context.Background(), ft, api.Check{Method: "command", Params: tc.params})
			got := "fail"
			switch {
			case errors.Is(err, ErrNotAssessable):
				got = "skip"
			case err != nil:
				got = "error"
			case pass:
				got = "pass"
			}
			if got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
			if got == "error" && strings.Contains(err.Error(), "partial-evidence") {
				t.Fatal("error includes partial output")
			}
		})
	}
}
