package selinuxbooleanset_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/wirev1"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handlers/selinuxbooleanset"
)

const seobjectCapabilityProbe = `import seobject,sys; r=seobject.booleanRecords(); g=getattr(r,"get_all",None); d=getattr(r,"delete",None); sys.exit(0 if callable(g) and callable(d) and isinstance(g(True),dict) else 1)`

func expectedSeobjectProbe(path string) string {
	return "LC_ALL=C '" + path + "' -I -c '" + seobjectCapabilityProbe + "'"
}

// @spec handler-selinux-boolean-set
// @ac AC-01
func TestApply_AC01_RunsSetseboolPersistent(t *testing.T) {
	t.Log("// @spec handler-selinux-boolean-set")
	t.Log("// @ac AC-01")
	tp := engine.NewFakeTransport()
	h := selinuxbooleanset.New()
	res, err := h.Apply(context.Background(), tp, api.Params{
		"boolean": "httpd_can_network_connect",
		"value":   "on",
	}, nil)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !res.Success {
		t.Errorf("Success=false: %s", res.Detail)
	}
	if len(tp.Runs) != 1 {
		t.Fatalf("got %d Run calls, want 1", len(tp.Runs))
	}
	if !strings.Contains(tp.Runs[0], "setsebool -P") {
		t.Errorf("expected setsebool -P; got %q", tp.Runs[0])
	}
	if !strings.Contains(tp.Runs[0], "httpd_can_network_connect") {
		t.Errorf("expected boolean name in cmd; got %q", tp.Runs[0])
	}
	if !strings.Contains(tp.Runs[0], " on") {
		t.Errorf("expected value 'on' in cmd; got %q", tp.Runs[0])
	}
}

// @spec handler-selinux-boolean-set
// @ac AC-02
func TestApply_AC02_IsIdempotent(t *testing.T) {
	t.Log("// @spec handler-selinux-boolean-set")
	t.Log("// @ac AC-02")
	tp := engine.NewFakeTransport()
	h := selinuxbooleanset.New()
	for i := 0; i < 3; i++ {
		res, err := h.Apply(context.Background(), tp, api.Params{
			"boolean": "httpd_can_network_connect",
			"value":   "on",
		}, nil)
		if err != nil || !res.Success {
			t.Fatalf("invocation %d: err=%v success=%v", i+1, err, res.Success)
		}
	}
}

// @spec handler-selinux-boolean-set
// @ac AC-03
func TestCapture_AC03_RecordsPriorValue(t *testing.T) {
	t.Log("// @spec handler-selinux-boolean-set")
	t.Log("// @ac AC-03")
	tp := engine.NewFakeTransport()
	tp.Results["getsebool 'httpd_can_network_connect'"] = &api.CommandResult{
		Stdout: "httpd_can_network_connect --> off\n",
	}
	h := selinuxbooleanset.New()
	pre, err := h.Capture(context.Background(), tp, api.Params{
		"boolean": "httpd_can_network_connect",
		"value":   "on",
	})
	if err != nil {
		t.Fatalf("Capture: %v", err)
	}
	if pre.Data["prior_value"] != "off" {
		t.Errorf("prior_value=%v, want off", pre.Data["prior_value"])
	}
}

// @spec handler-selinux-boolean-set
// @ac AC-03
func TestCapture_RecordsAbsentLocalCustomization(t *testing.T) {
	tp := engine.NewFakeTransport()
	tp.Results["getsebool 'httpd_can_network_connect'"] = &api.CommandResult{
		Stdout: "httpd_can_network_connect --> off\n",
	}
	tp.Results["LC_ALL=C semanage boolean -l -C -n"] = &api.CommandResult{
		Stdout: "other_boolean                 (on   ,   on)  another setting\n",
	}

	pre, err := selinuxbooleanset.New().Capture(context.Background(), tp, api.Params{
		"boolean": "httpd_can_network_connect",
		"value":   "on",
	})
	if err != nil {
		t.Fatalf("Capture: %v", err)
	}
	if got := pre.Data["prior_local_customized"]; got != false {
		t.Fatalf("prior_local_customized=%v, want false", got)
	}
	if got := pre.Data["prior_local_value"]; got != "" {
		t.Fatalf("prior_local_value=%v, want empty", got)
	}
	if got := pre.Data["applied_value"]; got != "on" {
		t.Fatalf("applied_value=%v, want on", got)
	}
	if got := pre.Data["seobject_python"]; got != "/usr/bin/python3" {
		t.Fatalf("seobject_python=%v, want trusted preferred interpreter", got)
	}
}

// @spec handler-selinux-boolean-set
// @ac AC-03
func TestCapture_RecordsLocalCustomizationValue(t *testing.T) {
	tp := engine.NewFakeTransport()
	tp.Results["getsebool 'httpd_can_network_connect'"] = &api.CommandResult{
		Stdout: "httpd_can_network_connect --> off\n",
	}
	tp.Results["LC_ALL=C semanage boolean -l -C -n"] = &api.CommandResult{
		Stdout: "httpd_can_network_connect      (off  ,   on)  allow network connections\n",
	}

	pre, err := selinuxbooleanset.New().Capture(context.Background(), tp, api.Params{
		"boolean": "httpd_can_network_connect",
		"value":   "on",
	})
	if err != nil {
		t.Fatalf("Capture: %v", err)
	}
	if got := pre.Data["prior_local_customized"]; got != true {
		t.Fatalf("prior_local_customized=%v, want true", got)
	}
	if got := pre.Data["prior_local_value"]; got != "on" {
		t.Fatalf("prior_local_value=%v, want on", got)
	}
	if got := pre.Data["seobject_python"]; got != "" {
		t.Fatalf("seobject_python=%v, want empty when target deletion is unnecessary", got)
	}
}

// @spec handler-selinux-boolean-set
// @ac AC-04
func TestCapture_RejectsUnreadableLocalCustomization(t *testing.T) {
	tp := engine.NewFakeTransport()
	tp.Results["getsebool 'httpd_can_network_connect'"] = &api.CommandResult{
		Stdout: "httpd_can_network_connect --> off\n",
	}
	tp.Results["LC_ALL=C semanage boolean -l -C -n"] = &api.CommandResult{
		ExitCode: 127,
		Stderr:   "semanage: command not found",
	}

	_, err := selinuxbooleanset.New().Capture(context.Background(), tp, api.Params{
		"boolean": "httpd_can_network_connect",
		"value":   "on",
	})
	if err == nil || !errors.Is(err, api.ErrCaptureIncomplete) {
		t.Fatalf("Capture error=%v, want ErrCaptureIncomplete", err)
	}
}

func TestCapture_RejectsMalformedTargetCustomization(t *testing.T) {
	tp := engine.NewFakeTransport()
	tp.Results["getsebool 'httpd_can_network_connect'"] = &api.CommandResult{
		Stdout: "httpd_can_network_connect --> off\n",
	}
	tp.Results["LC_ALL=C semanage boolean -l -C -n"] = &api.CommandResult{
		Stdout: "httpd_can_network_connect malformed\n",
	}

	_, err := selinuxbooleanset.New().Capture(context.Background(), tp, api.Params{
		"boolean": "httpd_can_network_connect",
		"value":   "on",
	})
	if err == nil || !errors.Is(err, api.ErrCaptureIncomplete) {
		t.Fatalf("Capture error=%v, want ErrCaptureIncomplete", err)
	}
}

func TestCapture_RejectsDuplicateTargetCustomization(t *testing.T) {
	tp := engine.NewFakeTransport()
	tp.Results["getsebool 'httpd_can_network_connect'"] = &api.CommandResult{
		Stdout: "httpd_can_network_connect --> off\n",
	}
	tp.Results["LC_ALL=C semanage boolean -l -C -n"] = &api.CommandResult{
		Stdout: strings.Repeat("httpd_can_network_connect (off, on) duplicate\n", 2),
	}

	_, err := selinuxbooleanset.New().Capture(context.Background(), tp, api.Params{
		"boolean": "httpd_can_network_connect",
		"value":   "on",
	})
	if err == nil || !errors.Is(err, api.ErrCaptureIncomplete) {
		t.Fatalf("Capture error=%v, want ErrCaptureIncomplete", err)
	}
}

func TestCapture_RejectsOversizedCustomizationOutput(t *testing.T) {
	tp := engine.NewFakeTransport()
	tp.Results["getsebool 'httpd_can_network_connect'"] = &api.CommandResult{
		Stdout: "httpd_can_network_connect --> off\n",
	}
	tp.Results["LC_ALL=C semanage boolean -l -C -n"] = &api.CommandResult{
		Stdout: strings.Repeat("x", (1<<20)+1),
	}

	_, err := selinuxbooleanset.New().Capture(context.Background(), tp, api.Params{
		"boolean": "httpd_can_network_connect",
		"value":   "on",
	})
	if err == nil || !errors.Is(err, api.ErrCaptureIncomplete) {
		t.Fatalf("Capture error=%v, want ErrCaptureIncomplete", err)
	}
}

// @spec handler-selinux-boolean-set
// @ac AC-07
func TestCapture_RejectsMissingTargetDeleteBindingWhenRecordAbsent(t *testing.T) {
	t.Log("// @spec handler-selinux-boolean-set\n// @ac AC-07")
	tp := engine.NewFakeTransport()
	tp.Results["getsebool 'httpd_can_network_connect'"] = &api.CommandResult{
		Stdout: "httpd_can_network_connect --> off\n",
	}
	tp.Results[expectedSeobjectProbe("/usr/bin/python3")] = &api.CommandResult{
		ExitCode: 1,
		Stderr:   "ModuleNotFoundError: No module named 'seobject'",
	}
	tp.Results[expectedSeobjectProbe("/usr/libexec/platform-python")] = &api.CommandResult{
		ExitCode: 127,
		Stderr:   "/usr/libexec/platform-python: not found",
	}

	_, err := selinuxbooleanset.New().Capture(context.Background(), tp, api.Params{
		"boolean": "httpd_can_network_connect",
		"value":   "on",
	})
	if err == nil || !errors.Is(err, api.ErrCaptureIncomplete) {
		t.Fatalf("Capture error=%v, want ErrCaptureIncomplete", err)
	}
	if len(tp.Runs) != 4 {
		t.Fatalf("capture runs=%q, want runtime/local/binding pre-mutation checks", tp.Runs)
	}
}

// @spec handler-selinux-boolean-set
// @ac AC-07
func TestCapture_FallsBackToTrustedEL8PlatformPython(t *testing.T) {
	tp := engine.NewFakeTransport()
	tp.Results["getsebool 'httpd_can_network_connect'"] = &api.CommandResult{
		Stdout: "httpd_can_network_connect --> off\n",
	}
	tp.Results[expectedSeobjectProbe("/usr/bin/python3")] = &api.CommandResult{
		ExitCode: 127,
		Stderr:   "/usr/bin/python3: not found",
	}

	pre, err := selinuxbooleanset.New().Capture(context.Background(), tp, api.Params{
		"boolean": "httpd_can_network_connect",
		"value":   "on",
	})
	if err != nil {
		t.Fatalf("Capture: %v", err)
	}
	if got := pre.Data["seobject_python"]; got != "/usr/libexec/platform-python" {
		t.Fatalf("seobject_python=%v, want EL8 trusted fallback", got)
	}
	if len(tp.Runs) != 4 || tp.Runs[2] != expectedSeobjectProbe("/usr/bin/python3") ||
		tp.Runs[3] != expectedSeobjectProbe("/usr/libexec/platform-python") {
		t.Fatalf("probe order=%q, want preferred then EL8 fallback", tp.Runs)
	}
}

// @spec handler-selinux-boolean-set
// @ac AC-07
func TestCapture_FallsBackWhenPreferredBindingAPIIsIncompatible(t *testing.T) {
	tp := engine.NewFakeTransport()
	tp.Results["getsebool 'httpd_can_network_connect'"] = &api.CommandResult{
		Stdout: "httpd_can_network_connect --> off\n",
	}
	tp.Results[expectedSeobjectProbe("/usr/bin/python3")] = &api.CommandResult{
		ExitCode: 1,
		Stderr:   "AttributeError: booleanRecords has no attribute delete",
	}

	pre, err := selinuxbooleanset.New().Capture(context.Background(), tp, api.Params{
		"boolean": "httpd_can_network_connect",
		"value":   "on",
	})
	if err != nil {
		t.Fatalf("Capture: %v", err)
	}
	if got := pre.Data["seobject_python"]; got != "/usr/libexec/platform-python" {
		t.Fatalf("seobject_python=%v, want fallback after incompatible preferred API", got)
	}
}

// @spec handler-selinux-boolean-set
// @ac AC-07
func TestCapture_RejectsIncompatibleFallbackBindingAPI(t *testing.T) {
	tp := engine.NewFakeTransport()
	tp.Results["getsebool 'httpd_can_network_connect'"] = &api.CommandResult{
		Stdout: "httpd_can_network_connect --> off\n",
	}
	for _, path := range []string{"/usr/bin/python3", "/usr/libexec/platform-python"} {
		tp.Results[expectedSeobjectProbe(path)] = &api.CommandResult{
			ExitCode: 1,
			Stderr:   "incompatible booleanRecords API",
		}
	}

	_, err := selinuxbooleanset.New().Capture(context.Background(), tp, api.Params{
		"boolean": "httpd_can_network_connect",
		"value":   "on",
	})
	if err == nil || !errors.Is(err, api.ErrCaptureIncomplete) {
		t.Fatalf("Capture error=%v, want ErrCaptureIncomplete", err)
	}
	if len(tp.Runs) != 4 {
		t.Fatalf("capture runs=%q, want both trusted capability probes", tp.Runs)
	}
}

// @spec handler-selinux-boolean-set
// @ac AC-04
func TestCapture_AC04_ReturnsErrCaptureIncompleteOnFailure(t *testing.T) {
	t.Log("// @spec handler-selinux-boolean-set")
	t.Log("// @ac AC-04")
	tp := engine.NewFakeTransport()
	tp.Results["getsebool 'unknown_boolean'"] = &api.CommandResult{
		ExitCode: 1,
		Stderr:   "getsebool: error getting active value for unknown_boolean",
	}
	h := selinuxbooleanset.New()
	_, err := h.Capture(context.Background(), tp, api.Params{
		"boolean": "unknown_boolean",
		"value":   "on",
	})
	if err == nil {
		t.Fatal("expected error for unknown boolean")
	}
	if !errors.Is(err, api.ErrCaptureIncomplete) {
		t.Errorf("got err=%v, want chain to ErrCaptureIncomplete", err)
	}
}

// @spec handler-selinux-boolean-set
// @ac AC-05
func TestRollback_AC05_RestoresPriorValue(t *testing.T) {
	t.Log("// @spec handler-selinux-boolean-set")
	t.Log("// @ac AC-05")
	tp := rollbackTransport(
		[]string{
			"httpd_can_network_connect (on, on) current\n",
			"httpd_can_network_connect (off, off) persistent restored\n",
			"httpd_can_network_connect (off, off) restored\n",
		},
		[]string{"on", "off"},
	)
	h := selinuxbooleanset.New()
	pre := &api.PreState{
		Data: map[string]interface{}{
			"boolean":                "httpd_can_network_connect",
			"prior_value":            "off",
			"prior_local_customized": true,
			"prior_local_value":      "off",
			"applied_value":          "on",
			"seobject_python":        "",
		},
	}
	res, err := h.Rollback(context.Background(), tp, pre)
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if !res.Success {
		t.Errorf("Success=false: %s", res.Detail)
	}
	if len(tp.Runs) != 7 {
		t.Fatalf("got %d Run calls, want inspect + persistent restore + readback: %q", len(tp.Runs), tp.Runs)
	}
	cmd := tp.Runs[2]
	if !strings.Contains(cmd, "setsebool -P") {
		t.Errorf("expected setsebool -P; got %q", cmd)
	}
	if !strings.Contains(cmd, " off") {
		t.Errorf("expected prior value 'off'; got %q", cmd)
	}
}

// @spec handler-selinux-boolean-set
// @ac AC-08
func TestRollback_RemovesNewLocalCustomizationAndRestoresRuntime(t *testing.T) {
	t.Log("// @spec handler-selinux-boolean-set\n// @ac AC-08")
	tp := rollbackTransport(
		[]string{"httpd_can_network_connect (on, on) current\n", "", ""},
		[]string{"on", "off"},
	)
	pre := completePreState(false, "", "off", "on")

	res, err := selinuxbooleanset.New().Rollback(context.Background(), tp, pre)
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if !res.Success {
		t.Fatalf("Success=false: %s", res.Detail)
	}
	if len(tp.Runs) != 7 {
		t.Fatalf("got %d Run calls, want inspect + delete + runtime + readback: %q", len(tp.Runs), tp.Runs)
	}
	if !strings.Contains(tp.Runs[2], "r.delete(sys.argv[1])") ||
		!strings.HasSuffix(tp.Runs[2], " 'httpd_can_network_connect' 'on'") {
		t.Fatalf("target-local deletion command=%q", tp.Runs[2])
	}
	if strings.Contains(tp.Runs[4], " -P ") || !strings.Contains(tp.Runs[4], "setsebool") ||
		!strings.Contains(tp.Runs[4], " off") {
		t.Fatalf("runtime restoration command=%q", tp.Runs[4])
	}
	if strings.Contains(strings.Join(tp.Runs, "\n"), "semanage boolean -D") {
		t.Fatalf("rollback used global customization deletion: %q", tp.Runs)
	}
}

func TestRollback_AbsentCustomizationReplaySkipsDeletion(t *testing.T) {
	tp := rollbackTransport([]string{""}, []string{"off"})
	pre := completePreState(false, "", "off", "on")

	res, err := selinuxbooleanset.New().Rollback(context.Background(), tp, pre)
	if err != nil {
		t.Fatalf("Rollback replay: %v", err)
	}
	if !res.Success {
		t.Fatalf("Success=false: %s", res.Detail)
	}
	if len(tp.Runs) != 2 {
		t.Fatalf("got %d Run calls, want inspection-only replay: %q", len(tp.Runs), tp.Runs)
	}
	if strings.Contains(strings.Join(tp.Runs, "\n"), "delete") {
		t.Fatalf("replay attempted deletion: %q", tp.Runs)
	}
}

// @spec handler-selinux-boolean-set
// @ac AC-05
func TestRollback_RestoresPersistentThenDistinctRuntimeValue(t *testing.T) {
	tp := rollbackTransport(
		[]string{
			"httpd_can_network_connect (on, on) current\n",
			"httpd_can_network_connect (off, off) persistent restored\n",
			"httpd_can_network_connect (on, off) restored\n",
		},
		[]string{"on", "on"},
	)
	pre := completePreState(true, "off", "on", "on")

	res, err := selinuxbooleanset.New().Rollback(context.Background(), tp, pre)
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if !res.Success {
		t.Fatalf("Success=false: %s", res.Detail)
	}
	if len(tp.Runs) != 7 {
		t.Fatalf("got %d Run calls, want inspect + persistent + runtime + readback: %q", len(tp.Runs), tp.Runs)
	}
	if !strings.Contains(tp.Runs[2], "setsebool -P") || !strings.Contains(tp.Runs[2], " off") {
		t.Fatalf("persistent restoration command=%q", tp.Runs[2])
	}
	if strings.Contains(tp.Runs[4], " -P ") || !strings.Contains(tp.Runs[4], " on") {
		t.Fatalf("runtime restoration command=%q", tp.Runs[4])
	}
}

// @spec handler-selinux-boolean-set
// @ac AC-09
func TestRollback_RefusesUnexpectedCurrentCustomizationBeforeMutation(t *testing.T) {
	t.Log("// @spec handler-selinux-boolean-set\n// @ac AC-09")
	tp := engine.NewFakeTransport()
	tp.Results["LC_ALL=C semanage boolean -l -C -n"] = &api.CommandResult{
		Stdout: "httpd_can_network_connect      (off  ,   off)  concurrent change\n",
	}
	pre := completePreState(false, "", "off", "on")

	res, err := selinuxbooleanset.New().Rollback(context.Background(), tp, pre)
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if res.Success || !strings.Contains(res.Detail, "changed since apply") {
		t.Fatalf("result=%+v, want refusal for concurrent customization", res)
	}
	if len(tp.Runs) != 1 {
		t.Fatalf("rollback mutated before refusal: %q", tp.Runs)
	}
}

func TestRollback_RefusesLegacyPreStateBeforeMutation(t *testing.T) {
	tp := engine.NewFakeTransport()
	pre := &api.PreState{Data: map[string]interface{}{
		"boolean":     "httpd_can_network_connect",
		"prior_value": "off",
	}}

	_, err := selinuxbooleanset.New().Rollback(context.Background(), tp, pre)
	if err == nil || !strings.Contains(err.Error(), "prior_local_customized") {
		t.Fatalf("Rollback error=%v, want missing local-customization state", err)
	}
	if len(tp.Runs) != 0 {
		t.Fatalf("legacy rollback mutated host: %q", tp.Runs)
	}
}

// @spec handler-selinux-boolean-set
// @ac AC-10
func TestRollback_RuntimeFailureAfterPersistentRestoreIsPartialAndReplayConverges(t *testing.T) {
	tp := rollbackTransport(
		[]string{
			"httpd_can_network_connect (on, on) current\n",
			"httpd_can_network_connect (off, off) persistent restored\n",
		},
		[]string{"on"},
	)
	tp.Results["setsebool 'httpd_can_network_connect' on"] = &api.CommandResult{
		ExitCode: 1,
		Stderr:   "runtime write refused",
	}
	pre := completePreState(true, "off", "on", "on")

	res, err := selinuxbooleanset.New().Rollback(context.Background(), tp, pre)
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if res.Success || !res.PartialRestore || !strings.Contains(res.Detail, "persistent local customization restored") {
		t.Fatalf("result=%+v, want persistent-restored/runtime-only partial", res)
	}

	replay := rollbackTransport(
		[]string{"httpd_can_network_connect (off, off) persistent restored\n", "httpd_can_network_connect (on, off) restored\n"},
		[]string{"off", "on"},
	)
	res, err = selinuxbooleanset.New().Rollback(context.Background(), replay, pre)
	if err != nil || !res.Success {
		t.Fatalf("Rollback replay: result=%+v err=%v", res, err)
	}
	if len(replay.Runs) != 5 || strings.Contains(replay.Runs[2], " -P ") {
		t.Fatalf("replay should restore only runtime then read back: %q", replay.Runs)
	}
}

// @spec handler-selinux-boolean-set
// @ac AC-10
func TestRollback_PersistentWriteExitZeroWithoutEffectStopsBeforeRuntime(t *testing.T) {
	tp := rollbackTransport(
		[]string{
			"httpd_can_network_connect (on, on) current\n",
			"httpd_can_network_connect (on, on) unchanged\n",
		},
		[]string{"on"},
	)
	tp.Results["setsebool 'httpd_can_network_connect' on"] = &api.CommandResult{
		ExitCode: 1,
		Stderr:   "runtime write refused",
	}
	res, err := selinuxbooleanset.New().Rollback(
		context.Background(), tp, completePreState(true, "off", "on", "on"),
	)
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if res.Success || res.PartialRestore || !strings.Contains(res.Detail, "persistent local customization not restored") {
		t.Fatalf("result=%+v, want unconfirmed-persistence failure without partial classification", res)
	}
	if len(tp.Runs) != 4 || tp.Runs[2] != "setsebool -P 'httpd_can_network_connect' off" {
		t.Fatalf("runs=%q, want inspect, persistent attempt, local readback only", tp.Runs)
	}
}

// @spec handler-selinux-boolean-set
// @ac AC-10
func TestRollback_TargetDeleteExitZeroWithoutEffectStopsBeforeRuntime(t *testing.T) {
	tp := rollbackTransport(
		[]string{
			"httpd_can_network_connect (on, on) current\n",
			"httpd_can_network_connect (on, on) unchanged\n",
		},
		[]string{"on"},
	)
	tp.Results["setsebool 'httpd_can_network_connect' off"] = &api.CommandResult{
		ExitCode: 1,
		Stderr:   "runtime write refused",
	}
	res, err := selinuxbooleanset.New().Rollback(
		context.Background(), tp, completePreState(false, "", "off", "on"),
	)
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if res.Success || res.PartialRestore || !strings.Contains(res.Detail, "persistent local customization not restored") {
		t.Fatalf("result=%+v, want unconfirmed-delete failure without partial classification", res)
	}
	if len(tp.Runs) != 4 || !strings.Contains(tp.Runs[2], "r.delete(sys.argv[1])") {
		t.Fatalf("runs=%q, want inspect, target delete, local readback only", tp.Runs)
	}
}

// @spec handler-selinux-boolean-set
// @ac AC-10
func TestRollback_PersistentMutationReadbackErrorStopsBeforeRuntime(t *testing.T) {
	tp := engine.NewFakeTransport()
	localReads := 0
	tp.Respond = func(cmd string) (*api.CommandResult, bool) {
		switch cmd {
		case "LC_ALL=C semanage boolean -l -C -n":
			localReads++
			if localReads == 1 {
				return &api.CommandResult{Stdout: "httpd_can_network_connect (on, on) current\n"}, true
			}
			return &api.CommandResult{ExitCode: 1, Stderr: "policy store unavailable"}, true
		case "getsebool 'httpd_can_network_connect'":
			return &api.CommandResult{Stdout: "httpd_can_network_connect --> on\n"}, true
		default:
			return nil, false
		}
	}
	res, err := selinuxbooleanset.New().Rollback(
		context.Background(), tp, completePreState(true, "off", "on", "on"),
	)
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if res.Success || res.PartialRestore || !strings.Contains(res.Detail, "could not be read back") {
		t.Fatalf("result=%+v, want unreadable-persistence failure without partial classification", res)
	}
	if len(tp.Runs) != 4 {
		t.Fatalf("runs=%q, want inspect, persistent attempt, failed local readback only", tp.Runs)
	}
}

func TestRollback_DeleteSucceededRuntimeLostReplayConverges(t *testing.T) {
	pre := completePreState(false, "", "off", "on")
	first := rollbackTransport(
		[]string{"httpd_can_network_connect (on, on) current\n", ""},
		[]string{"on"},
	)
	first.Results["setsebool 'httpd_can_network_connect' off"] = &api.CommandResult{
		ExitCode: 1,
		Stderr:   "runtime write lost",
	}
	partial, err := selinuxbooleanset.New().Rollback(context.Background(), first, pre)
	if err != nil {
		t.Fatalf("first Rollback: %v", err)
	}
	if partial.Success || !partial.PartialRestore || !strings.Contains(partial.Detail, "persistent local customization restored") {
		t.Fatalf("first result=%+v, want delete-complete/runtime-only partial", partial)
	}
	if len(first.Runs) != 5 || !strings.Contains(first.Runs[2], "r.delete(sys.argv[1])") {
		t.Fatalf("first rollback did not complete target delete before runtime loss: %q", first.Runs)
	}

	tp := rollbackTransport([]string{"", ""}, []string{"on", "off"})

	res, err := selinuxbooleanset.New().Rollback(context.Background(), tp, pre)
	if err != nil || !res.Success {
		t.Fatalf("Rollback replay after delete: result=%+v err=%v", res, err)
	}
	if len(tp.Runs) != 5 {
		t.Fatalf("got %d runs, want local/runtime inspect + runtime-only restore + readback: %q", len(tp.Runs), tp.Runs)
	}
	if strings.Contains(strings.Join(tp.Runs, "\n"), "r.delete") {
		t.Fatalf("replay repeated target deletion: %q", tp.Runs)
	}
}

func TestRollback_ActiveAlreadyRestoredStillRemovesNewCustomization(t *testing.T) {
	tp := rollbackTransport(
		[]string{"httpd_can_network_connect (off, on) current\n", "", ""},
		[]string{"off", "off"},
	)
	res, err := selinuxbooleanset.New().Rollback(context.Background(), tp, completePreState(false, "", "off", "on"))
	if err != nil || !res.Success {
		t.Fatalf("Rollback: result=%+v err=%v", res, err)
	}
	if len(tp.Runs) != 7 || !strings.Contains(tp.Runs[2], "r.delete(sys.argv[1])") ||
		tp.Runs[4] != "setsebool 'httpd_can_network_connect' off" {
		t.Fatalf("active-before-delete must not skip local and post-delete runtime restoration: %q", tp.Runs)
	}
}

func TestRollback_AlreadyRestoredIsInspectionOnly(t *testing.T) {
	tp := rollbackTransport(
		[]string{"httpd_can_network_connect (off, off) restored\n"},
		[]string{"off"},
	)
	res, err := selinuxbooleanset.New().Rollback(context.Background(), tp, completePreState(true, "off", "off", "on"))
	if err != nil || !res.Success {
		t.Fatalf("Rollback: result=%+v err=%v", res, err)
	}
	if len(tp.Runs) != 2 {
		t.Fatalf("already-restored rollback mutated host: %q", tp.Runs)
	}
}

// @spec handler-selinux-boolean-set
// @ac AC-11
func TestRollback_TargetArgumentIsNotInterpolatedIntoPython(t *testing.T) {
	t.Log("// @spec handler-selinux-boolean-set\n// @ac AC-11")
	const hostile = "target;touch${IFS}/tmp/pwned"
	tp := rollbackTransportFor(hostile,
		[]string{hostile + " (on, on) current\n", "", ""},
		[]string{"on", "off"},
	)
	pre := completePreState(false, "", "off", "on")
	pre.Data["boolean"] = hostile

	res, err := selinuxbooleanset.New().Rollback(context.Background(), tp, pre)
	if err != nil || !res.Success {
		t.Fatalf("Rollback: result=%+v err=%v", res, err)
	}
	deleteCmd := tp.Runs[2]
	pythonEnd := strings.Index(deleteCmd, " '"+hostile+"'")
	if pythonEnd < 0 {
		t.Fatalf("hostile target is not a separate quoted argv: %q", deleteCmd)
	}
	if strings.Contains(deleteCmd[:pythonEnd], hostile) {
		t.Fatalf("hostile target interpolated into Python source: %q", deleteCmd)
	}
}

// @spec handler-selinux-boolean-set
// @ac AC-08
func TestRollback_UsesCapturedTrustedEL8Interpreter(t *testing.T) {
	tp := rollbackTransport(
		[]string{"httpd_can_network_connect (on, on) current\n", "", ""},
		[]string{"on", "off"},
	)
	pre := completePreState(false, "", "off", "on")
	pre.Data["seobject_python"] = "/usr/libexec/platform-python"

	res, err := selinuxbooleanset.New().Rollback(context.Background(), tp, pre)
	if err != nil || !res.Success {
		t.Fatalf("Rollback: result=%+v err=%v", res, err)
	}
	if !strings.HasPrefix(tp.Runs[2], "LC_ALL=C '/usr/libexec/platform-python' -I -c ") {
		t.Fatalf("delete did not use captured trusted interpreter: %q", tp.Runs[2])
	}
}

// @spec handler-selinux-boolean-set
// @ac AC-09
func TestRollback_RejectsTamperedInterpreterBeforeTransport(t *testing.T) {
	tp := engine.NewFakeTransport()
	pre := completePreState(false, "", "off", "on")
	pre.Data["seobject_python"] = "/tmp/attacker-python"

	_, err := selinuxbooleanset.New().Rollback(context.Background(), tp, pre)
	if err == nil || !strings.Contains(err.Error(), "seobject_python") {
		t.Fatalf("Rollback error=%v, want untrusted interpreter refusal", err)
	}
	if len(tp.Runs) != 0 {
		t.Fatalf("tampered interpreter reached transport: %q", tp.Runs)
	}
}

func TestRollback_AgentWireAndDirectUseIdenticalPreMutationChecks(t *testing.T) {
	pre := completePreState(false, "", "off", "on")
	wire, err := wirev1.APIPreStateToWire(*pre)
	if err != nil {
		t.Fatalf("APIPreStateToWire: %v", err)
	}
	agentPre, err := wirev1.WirePreStateToAPI(wire)
	if err != nil {
		t.Fatalf("WirePreStateToAPI: %v", err)
	}
	if present, ok := agentPre.Data["prior_local_customized"].(bool); !ok || present {
		t.Fatalf("agent wire prior_local_customized=%v (%T), want bool(false)",
			agentPre.Data["prior_local_customized"], agentPre.Data["prior_local_customized"])
	}

	direct := rollbackTransport([]string{"", ""}, []string{"on", "off"})
	agent := rollbackTransport([]string{"", ""}, []string{"on", "off"})
	directResult, directErr := selinuxbooleanset.New().Rollback(context.Background(), direct, pre)
	agentResult, agentErr := selinuxbooleanset.New().Rollback(context.Background(), agent, &agentPre)
	if directErr != nil || agentErr != nil || !directResult.Success || !agentResult.Success {
		t.Fatalf("direct=(%+v,%v) agent=(%+v,%v)", directResult, directErr, agentResult, agentErr)
	}
	if !reflect.DeepEqual(direct.Runs, agent.Runs) {
		t.Fatalf("direct commands=%q, agent-wire commands=%q", direct.Runs, agent.Runs)
	}
	if len(direct.Runs) < 2 || direct.Runs[0] != "LC_ALL=C semanage boolean -l -C -n" ||
		direct.Runs[1] != "getsebool 'httpd_can_network_connect'" {
		t.Fatalf("pre-mutation checks are not local-count/value then active value: %q", direct.Runs)
	}
}

func completePreState(customized bool, localValue, runtimeValue, appliedValue string) *api.PreState {
	python := ""
	if !customized {
		python = "/usr/bin/python3"
	}
	return &api.PreState{Data: map[string]interface{}{
		"boolean":                "httpd_can_network_connect",
		"prior_value":            runtimeValue,
		"prior_local_customized": customized,
		"prior_local_value":      localValue,
		"applied_value":          appliedValue,
		"seobject_python":        python,
	}}
}

func rollbackTransport(localOutputs, runtimeOutputs []string) *engine.FakeTransport {
	return rollbackTransportFor("httpd_can_network_connect", localOutputs, runtimeOutputs)
}

func rollbackTransportFor(boolean string, localOutputs, runtimeOutputs []string) *engine.FakeTransport {
	tp := engine.NewFakeTransport()
	localIndex := 0
	runtimeIndex := 0
	tp.Respond = func(cmd string) (*api.CommandResult, bool) {
		switch {
		case cmd == "LC_ALL=C semanage boolean -l -C -n":
			if localIndex >= len(localOutputs) {
				return &api.CommandResult{ExitCode: 1, Stderr: "unexpected local read"}, true
			}
			out := localOutputs[localIndex]
			localIndex++
			return &api.CommandResult{Stdout: out}, true
		case cmd == fmt.Sprintf("getsebool '%s'", boolean):
			if runtimeIndex >= len(runtimeOutputs) {
				return &api.CommandResult{ExitCode: 1, Stderr: "unexpected runtime read"}, true
			}
			out := runtimeOutputs[runtimeIndex]
			runtimeIndex++
			return &api.CommandResult{Stdout: fmt.Sprintf("%s --> %s\n", boolean, out)}, true
		default:
			return nil, false
		}
	}
	return tp
}

// @spec handler-selinux-boolean-set
// @ac AC-06
func TestApply_AC06_InvalidValueReturnsParamsError(t *testing.T) {
	t.Log("// @spec handler-selinux-boolean-set")
	t.Log("// @ac AC-06")
	h := selinuxbooleanset.New()
	_, err := h.Apply(context.Background(), nil, api.Params{
		"boolean": "httpd_can_network_connect",
		"value":   "yes",
	}, nil)
	if err == nil {
		t.Fatal("expected error for invalid value")
	}
	if !strings.Contains(err.Error(), "on") || !strings.Contains(err.Error(), "off") {
		t.Errorf("error should mention valid values; got %q", err.Error())
	}
}

func TestHandler_SatisfiesCombinedHandler(t *testing.T) {
	var _ api.CombinedHandler = selinuxbooleanset.New()
}
