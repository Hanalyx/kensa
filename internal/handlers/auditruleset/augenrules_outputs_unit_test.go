package auditruleset_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/auditnl"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handlers/auditruleset"
)

// outFile is one augenrules output as the read command reports it; a nil
// *outFile is an absent file.
type outFile struct {
	content, mode, uid, gid, label string
}

func (f *outFile) identity() string {
	if f == nil {
		return "absent"
	}
	return strings.Join([]string{f.mode, f.uid, f.gid, f.label}, " ")
}

func (f *outFile) digest() string {
	if f == nil {
		return "absent"
	}
	return auditruleset.Sum(f.content)
}

func outputsStdout(rules, prev *outFile) string {
	var b strings.Builder
	for _, f := range []*outFile{rules, prev} {
		if f == nil {
			b.WriteString("KENSA_ABSENT\n")
			continue
		}
		fmt.Fprintf(&b, "KENSA_PRESENT %s %s %s %s\n%s\nKENSA_END\n", f.mode, f.uid, f.gid, f.label,
			base64.StdEncoding.EncodeToString([]byte(f.content)))
	}
	return strings.TrimRight(b.String(), "\n")
}

// outputsRecord is the pre-state record of rules and prev: the digest and
// identity of audit.rules, and the content and identity of audit.rules.prev.
func outputsRecord(rules, prev *outFile) []interface{} {
	var out []interface{}
	for i, f := range []*outFile{rules, prev} {
		path := []string{"/etc/audit/audit.rules", "/etc/audit/audit.rules.prev"}[i]
		if f == nil {
			out = append(out, map[string]interface{}{"path": path, "existed": false})
			continue
		}
		m := map[string]interface{}{"path": path, "existed": true, "sha256": auditruleset.Sum(f.content),
			"mode": f.mode, "uid": f.uid, "gid": f.gid, "label": f.label}
		if i == 1 {
			m["content"] = f.content
		}
		out = append(out, m)
	}
	return out
}

// rollbackHost is a fake shell host. The rollback script prints mark, and
// the read of the augenrules outputs after it gives read.
func rollbackHost(mark string, read *api.CommandResult) *engine.FakeTransport {
	tp := engine.NewFakeTransport()
	tp.Results["auditctl -s 2>/dev/null"] = &api.CommandResult{Stdout: "enabled 1\n"}
	tp.Results["auditctl -l"] = &api.CommandResult{Stdout: "No rules\n"}
	tp.Results[auditruleset.OutputsReadCmd] = read
	tp.Respond = func(cmd string) (*api.CommandResult, bool) {
		if auditruleset.IsRollbackScript(cmd) {
			return &api.CommandResult{Stdout: "augenrules: No change\n" + mark}, true
		}
		return nil, false
	}
	return tp
}

// mark is what the rollback script prints: KENSA_OUT with the identity of
// audit.rules before and after the reload, the digest of audit.rules.prev
// before it, the digest of audit.rules before and after it, the identity of
// audit.rules.prev before it and whether augenrules --check found no
// change; a KENSA_KEPT line for each field it kept; and KENSA_DONE.
func mark(rulesPre, rulesPost, prevPre, rulesSumPre, rulesSumPost, prevIDPre, checked string, kept ...string) string {
	out := "KENSA_OUT " + strings.Join([]string{rulesPre, rulesPost, prevPre, rulesSumPre, rulesSumPost, prevIDPre, checked}, "|") + "\n"
	for _, k := range kept {
		out += "KENSA_KEPT " + k + "\n"
	}
	return out + "KENSA_DONE"
}

// mutating reports the commands in runs that write, remove or load anything.
func mutating(runs []string) []string {
	var out []string
	for _, r := range runs {
		if r == auditruleset.OutputsReadCmd {
			continue
		}
		for _, w := range []string{"> '", "rm -f", "augenrules --load", "chmod ", "chown ", "chcon "} {
			if strings.Contains(r, w) {
				out = append(out, r)
				break
			}
		}
	}
	return out
}

// script returns the rollback script among runs.
func script(runs []string) string {
	for _, r := range runs {
		if auditruleset.IsRollbackScript(r) {
			return r
		}
	}
	return ""
}

var (
	compiled0 = &outFile{content: "## generated\n-D\n", mode: "640", uid: "0", gid: "0", label: "system_u:object_r:auditd_etc_t:s0"}
	compiled1 = &outFile{content: "## generated\n-D\n-w /etc/x -p wa -k x\n", mode: "640", uid: "0", gid: "0", label: "system_u:object_r:auditd_etc_t:s0"}
	etcT0     = &outFile{content: compiled0.content, mode: "600", uid: "0", gid: "0", label: "system_u:object_r:etc_t:s0"}
	prevOld   = &outFile{content: "## earlier\n", mode: "600", uid: "0", gid: "0", label: "system_u:object_r:auditd_etc_t:s0"}
	prevNew   = &outFile{content: compiled1.content, mode: "600", uid: "0", gid: "0", label: "unconfined_u:object_r:auditd_etc_t:s0"}
)

func shellRulePre(record []interface{}) *api.PreState {
	data := map[string]interface{}{
		"path": "/etc/audit/rules.d/50-x.rules", "file_existed": false, "prior_content": "",
		"file_added_lines": []string{"-w /etc/x -p wa -k x"}, "persist_only": false,
	}
	if record != nil {
		data["augenrules_outputs"] = record
	}
	return &api.PreState{Mechanism: "audit_rule_set", Data: data}
}

// A shell Capture records the digest, mode, owner and label of audit.rules
// (not its content) and the content, mode, owner and label of
// audit.rules.prev, or their absence, and refuses when it cannot read them:
// a guard refusal, a failed read, or output it cannot parse. A persist_only
// capture, whose Apply and rollback run no augenrules, does not read them.
//
// @spec handler-audit-rule-set
// @ac AC-10
func TestShellCapture_RecordsOrRefusesAugenrulesOutputs(t *testing.T) {
	t.Run("handler-audit-rule-set/AC-10", func(t *testing.T) {})
	ctx := context.Background()
	params := api.Params{"rule": "-w /etc/x -p wa -k x", "persist_file": "/etc/audit/rules.d/50-x.rules"}

	tp := engine.NewFakeTransport()
	tp.Results[auditruleset.OutputsReadCmd] = &api.CommandResult{Stdout: outputsStdout(compiled0, prevOld)}
	pre, err := auditruleset.New().Capture(ctx, tp, params)
	if err != nil {
		t.Fatal(err)
	}
	rec, ok := pre.Data["augenrules_outputs"].([]interface{})
	if !ok || len(rec) != 2 {
		t.Fatalf("augenrules_outputs = %#v", pre.Data["augenrules_outputs"])
	}
	if want := outputsRecord(compiled0, prevOld); fmt.Sprint(rec) != fmt.Sprint(want) {
		t.Errorf("record = %v, want %v", rec, want)
	}
	if _, has := rec[0].(map[string]interface{})["content"]; has {
		t.Error("the record keeps the content of audit.rules, which a rollback never writes back")
	}

	for name, r := range map[string]*api.CommandResult{
		"guard refusal":  {ExitCode: 97, Stderr: "kensa: refusing: /etc/audit/audit.rules.prev is a symbolic link"},
		"read failure":   {ExitCode: 1},
		"empty output":   {Stdout: ""},
		"one file only":  {Stdout: "KENSA_ABSENT"},
		"cut short":      {Stdout: "KENSA_PRESENT 640 0 0 -\nLUQK"},
		"bad mode":       {Stdout: "KENSA_PRESENT rw- 0 0 -\nLUQK\nKENSA_END\nKENSA_ABSENT"},
		"trailing lines": {Stdout: "KENSA_ABSENT\nKENSA_ABSENT\nKENSA_ABSENT"},
	} {
		tp := engine.NewFakeTransport()
		tp.Results[auditruleset.OutputsReadCmd] = r
		if _, err := auditruleset.New().Capture(ctx, tp, params); !errors.Is(err, api.ErrCaptureIncomplete) {
			t.Errorf("%s: Capture err = %v, want ErrCaptureIncomplete", name, err)
		}
	}

	po := api.Params{"rule": "-e 2", "persist_file": "/etc/audit/rules.d/99-finalize.rules", "persist_only": true}
	tp = engine.NewFakeTransport()
	tp.Results[auditruleset.OutputsReadCmd] = &api.CommandResult{ExitCode: 1}
	pre, err = auditruleset.New().Capture(ctx, tp, po)
	if err != nil {
		t.Fatalf("persist_only Capture: %v", err)
	}
	if _, ok := pre.Data["augenrules_outputs"]; ok {
		t.Error("persist_only Capture recorded the augenrules outputs")
	}
	for _, r := range tp.Runs {
		if r == auditruleset.OutputsReadCmd {
			t.Error("persist_only Capture read the augenrules outputs")
		}
	}
}

// The rollback script never writes audit.rules content or its owner, and
// never writes the mode, owner or label of audit.rules.prev. Every field it
// writes goes through one rule: the mode and label of audit.rules are given
// their captured value only when the value before the reload is the
// captured one or the one this rollback's installing reload set; the bytes
// of audit.rules.prev (or its removal when it was absent) only when its
// digest before the reload is one this transaction's Apply could have left
// and, when the reload installed, augenrules --check found audit.rules as
// rules.d compiled it before the reload. The identity of audit.rules.prev
// before the reload is checked against the capture. Its guards come first,
// its reads and the check run before the reload, and it ends with the
// reload's status through a subshell, not exit.
//
// @spec handler-audit-rule-set
// @ac AC-10
func TestShellRollback_ScriptShape(t *testing.T) {
	t.Run("handler-audit-rule-set/AC-10", func(t *testing.T) {})
	ctx := context.Background()
	tp := rollbackHost(mark(compiled0.identity(), compiled0.identity(), compiled0.digest(), compiled1.digest(), compiled0.digest(), prevOld.identity(), "yes"),
		&api.CommandResult{Stdout: outputsStdout(compiled0, prevOld)})
	if _, err := auditruleset.New().Rollback(ctx, tp, shellRulePre(outputsRecord(compiled0, prevOld))); err != nil {
		t.Fatal(err)
	}
	s := script(tp.Runs)
	start := strings.Index(s, "kensa_oid() {")
	if start < 0 {
		t.Fatalf("no rollback script in %q", tp.Runs)
	}
	body := s[start:]
	const reload = "\nif rm -f '/etc/audit/rules.d/50-x.rules' && augenrules --load; then _krc=0; else _krc=$?; fi\n"
	for _, want := range []string{
		`_kr_pre=$(kensa_oid '/etc/audit/audit.rules') || kensa_refuse`,
		`_krs_pre=$(kensa_osum '/etc/audit/audit.rules') || kensa_refuse`,
		`_kp_pre=$(kensa_osum '/etc/audit/audit.rules.prev') || kensa_refuse`,
		`_kpi_pre=$(kensa_oid '/etc/audit/audit.rules.prev') || kensa_refuse`,
		"_kac=$(augenrules --check 2>&1) || _kac=failed\n",
		reload,
		`if [ "$_krs_pre" != "$_krs_post" ]; then _kim=$_kqm; _kil=$_kql; else _kim=none; _kil=none; fi`,
		"case \"$_kpm\" in\n  '640'|\"$_kim\") { [ \"$_kqm\" = '640' ] || chmod '640' '/etc/audit/audit.rules'; } || : ;;\n" +
			"  *) { [ \"$_kqm\" = \"$_kpm\" ] || chmod \"$_kpm\" '/etc/audit/audit.rules'; } || :; printf 'KENSA_KEPT %s\\n' mode ;;",
		"case \"$_kpl\" in\n  'system_u:object_r:auditd_etc_t:s0'|\"$_kil\") {",
		`if [ "$_krs_pre" != "$_krs_post" ] && [ "$_kas" != yes ]; then _kpf=unchecked; fi`,
		"case \"$_kpf\" in\n  '" + prevOld.digest() + "'|'" + compiled0.digest() + "') { (umask 077 && printf '%s' '## earlier\n' > '/etc/audit/audit.rules.prev'); } || : ;;\n" +
			"  *) { :; } || :; printf 'KENSA_KEPT %s\\n' prev-content ;;",
		"case \"$_kpi_pre\" in\n  '600 0 0 system_u:object_r:auditd_etc_t:s0') { :; } || : ;;\n" +
			"  *) { :; } || :; printf 'KENSA_KEPT %s\\n' prev-identity ;;",
		"printf 'KENSA_DONE\\n'\n(exit \"$_krc\")",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("script lacks %q:\n%s", want, body)
		}
	}
	if c, r := strings.Index(body, "augenrules --check"), strings.Index(body, reload); c < 0 || r < 0 || c > r {
		t.Errorf("augenrules --check does not run before the reload:\n%s", body)
	}
	if strings.Contains(body, "> '/etc/audit/audit.rules'") || strings.Contains(body, compiled0.content) {
		t.Errorf("the script writes audit.rules content:\n%s", body)
	}
	if regexp.MustCompile(`chown [^\n;&|]*'/etc/audit/audit\.rules'([^.]|$)`).MatchString(body) {
		t.Errorf("the script changes the owner of audit.rules, which augenrules never changes:\n%s", body)
	}
	if regexp.MustCompile(`(chown|chmod|chcon) [^\n;&|]*'/etc/audit/audit\.rules\.prev'`).MatchString(body) {
		t.Errorf("the script writes the mode, owner or label of audit.rules.prev:\n%s", body)
	}
	if strings.Contains(strings.ReplaceAll(body, `(exit "$_krc")`, ""), "exit") {
		t.Errorf("the script calls exit outside its guards:\n%s", body)
	}
	g := strings.Index(s, `do if [ -e "$_kg_f" ] && [ ! -f "$_kg_f" ]; then kensa_refuse`)
	if g < 0 || g > strings.Index(s, "kensa_oid() {") || !strings.Contains(s[:g], "for _kg_f in '/etc/audit/audit.rules' '/etc/audit/audit.rules.prev'; do kensa_guard_leaf") {
		t.Error("the script does not refuse a link or a non-regular file at either output first")
	}

	// No label recorded: the identity is still checked, with no chcon.
	// Absent: rm, and no identity check.
	noLabel := &outFile{content: "x\n", mode: "640", uid: "0", gid: "4", label: "-"}
	for _, c := range []struct {
		prev *outFile
		want string
		not  string
	}{
		{noLabel, "case \"$_kpi_pre\" in\n  '640 0 4 -')", "chcon --no-dereference '-'"},
		{nil, "  'absent'|'" + compiled0.digest() + "') { rm -f -- '/etc/audit/audit.rules.prev'; } || : ;;", "\"$_kpi_pre\" in"},
	} {
		tp := rollbackHost("", &api.CommandResult{ExitCode: 1})
		if _, err := auditruleset.New().Rollback(ctx, tp, shellRulePre(outputsRecord(compiled0, c.prev))); err != nil {
			t.Fatal(err)
		}
		s := script(tp.Runs)
		if !strings.Contains(s, c.want) || strings.Contains(s, c.not) {
			t.Errorf("prev %v: script\n%s\nwant %q, not %q", c.prev, s, c.want, c.not)
		}
	}
}

// judgeOutputs decides the verdict from what the script printed and a read
// afterwards. Clean only when audit.rules has its captured sha256, mode,
// owner and label and audit.rules.prev its captured state. Partial when
// audit.rules.prev was not as this transaction's Apply left it; when
// audit.rules holds other bytes than at capture, whether the reload
// rewrote it or not; when its owner differs; when its mode or label, just
// before the reload, was neither the captured one nor the one an install
// gave it, so it was kept; when it was not given back; when audit.rules did
// not exist before; when the script stopped before the outputs; and when the
// read fails. Partial when the mode, owner or label of audit.rules.prev
// changed since the Apply, when augenrules --check did not confirm audit.rules
// before an installing reload, and when the script did not finish.
//
// @spec handler-audit-rule-set
// @ac AC-10
func TestShellRollback_JudgesTheOutputs(t *testing.T) {
	t.Run("handler-audit-rule-set/AC-10", func(t *testing.T) {})
	ctx := context.Background()
	d640 := compiled0.identity()
	s0, s1 := compiled0.digest(), compiled1.digest()
	gid5 := &outFile{content: compiled0.content, mode: "640", uid: "0", gid: "5", label: compiled0.label}
	m600 := &outFile{content: compiled0.content, mode: "600", uid: "0", gid: "0", label: compiled0.label}
	prev644 := &outFile{content: prevOld.content, mode: "644", uid: "0", gid: "4", label: prevOld.label}
	edited := &outFile{content: compiled1.content + "-w /etc/hand -p wa\n", mode: prevOld.mode, uid: prevOld.uid, gid: prevOld.gid, label: prevOld.label}
	cases := []struct {
		name        string
		rules, prev *outFile // captured
		mark        string
		read        *api.CommandResult
		clean       bool
		detail      string
	}{
		{"single transaction", etcT0, nil, mark(d640, d640, etcT0.digest(), s1, s0, "absent", "yes"),
			&api.CommandResult{Stdout: outputsStdout(etcT0, nil)}, true, "/etc/audit/audit.rules with its captured sha256, mode, owner and label, /etc/audit/audit.rules.prev as captured (verified)"},
		{"netlink capture, reload finds no change", etcT0, prevOld, mark(etcT0.identity(), etcT0.identity(), prevOld.digest(), s0, s0, "absent", "yes"),
			&api.CommandResult{Stdout: outputsStdout(etcT0, prevOld)}, true, "(verified)"},
		{"prev changed since Apply", compiled0, nil, mark(d640, d640, prevNew.digest(), s1, s0, "absent", "yes", "prev-content"),
			&api.CommandResult{Stdout: outputsStdout(compiled0, prevNew)}, false, "was not as this transaction's Apply left it"},
		{"audit.rules mode and label changed since Apply", compiled0, nil, mark(etcT0.identity(), d640, compiled0.digest(), s1, s0, "absent", "yes", "mode", "label"),
			&api.CommandResult{Stdout: outputsStdout(etcT0, nil)}, false, "the mode of /etc/audit/audit.rules was 600 just before the reload, which neither its capture (640) nor an augenrules install accounts for, so it was kept"},
		{"audit.rules mode changed since Apply, reload finds no change", compiled0, nil, mark(m600.identity(), m600.identity(), "absent", s0, s0, "absent", "yes", "mode"),
			&api.CommandResult{Stdout: outputsStdout(m600, nil)}, false, "so it was kept"},
		{"audit.rules owner changed since Apply", compiled0, nil, mark(gid5.identity(), gid5.identity(), compiled0.digest(), s1, s0, "absent", "yes"),
			&api.CommandResult{Stdout: outputsStdout(gid5, nil)}, false, "the owner of /etc/audit/audit.rules is 0:5, not its captured 0:0"},
		{"audit.rules holds other bytes", compiled0, nil, mark(d640, d640, compiled0.digest(), s1, s1, "absent", "yes"),
			&api.CommandResult{Stdout: outputsStdout(compiled1, nil)}, false, "holds sha256 " + s1[:12] + ", not its captured " + s0[:12] + " (the rollback's reload did not rewrite it)"},
		{"audit.rules recompiled to other bytes", compiled1, nil, mark(d640, d640, compiled1.digest(), s0, s0[:63]+"0", "absent", "yes"),
			&api.CommandResult{Stdout: outputsStdout(compiled0, nil)}, false, "(the reload compiled it from the restored rules.d)"},
		{"audit.rules absent before", nil, nil, mark("absent", d640, "absent", "absent", s0, "absent", "yes"),
			&api.CommandResult{Stdout: outputsStdout(compiled0, nil)}, false, "did not exist before this transaction"},
		{"prev not restored", compiled0, nil, mark(d640, d640, compiled0.digest(), s1, s0, "absent", "yes"),
			&api.CommandResult{Stdout: outputsStdout(compiled0, prevNew)}, false, "/etc/audit/audit.rules.prev is "},
		// The script writes the captured bytes as { write; } || :, so a
		// write that failed leaves nothing kept; the read-back still
		// finds other bytes, or another mode, owner or label.
		{"prev bytes not given back, nothing kept", compiled0, prevOld, mark(d640, d640, compiled0.digest(), s1, s0, prevOld.identity(), "yes"),
			&api.CommandResult{Stdout: outputsStdout(compiled0, &outFile{content: compiled0.content, mode: prevOld.mode, uid: prevOld.uid, gid: prevOld.gid, label: prevOld.label})}, false, "/etc/audit/audit.rules.prev is "},
		{"prev identity differs at read-back, nothing kept", compiled0, prevOld, mark(d640, d640, compiled0.digest(), s1, s0, prevOld.identity(), "yes"),
			&api.CommandResult{Stdout: outputsStdout(compiled0, &outFile{content: prevOld.content, mode: "644", uid: prevOld.uid, gid: prevOld.gid, label: prevOld.label})}, false, "/etc/audit/audit.rules.prev is "},
		{"mode not given back", etcT0, nil, mark(d640, d640, etcT0.digest(), s1, s0, "absent", "yes"),
			&api.CommandResult{Stdout: outputsStdout(compiled0, nil)}, false, "the mode of /etc/audit/audit.rules is 640, want its captured 600"},
		{"prev mode, owner or label changed since Apply", compiled0, prevOld, mark(d640, d640, compiled0.digest(), s1, s0, prev644.identity(), "yes", "prev-identity"),
			&api.CommandResult{Stdout: outputsStdout(compiled0, prev644)}, false, "the mode, owner and label of /etc/audit/audit.rules.prev were 644 0 4 system_u:object_r:auditd_etc_t:s0 just before the reload, not its captured 600 0 0 system_u:object_r:auditd_etc_t:s0"},
		{"audit.rules edited since Apply, reload installs", compiled0, prevOld, mark(d640, d640, compiled0.digest(), s1, s0, prevOld.identity(), "no", "prev-content"),
			&api.CommandResult{Stdout: outputsStdout(compiled0, edited)}, false, "augenrules --check did not confirm that /etc/audit/audit.rules was what rules.d compiles to"},
		{"script did not finish", compiled0, nil, strings.TrimSuffix(mark(d640, d640, compiled0.digest(), s1, s0, "absent", "yes"), "\nKENSA_DONE"),
			&api.CommandResult{Stdout: outputsStdout(compiled0, nil)}, false, "stopped before it finished"},
		{"script stopped first", compiled0, nil, "",
			&api.CommandResult{Stdout: outputsStdout(compiled0, nil)}, false, "stopped before it handled"},
		{"read-back fails", compiled0, nil, mark(d640, d640, compiled0.digest(), s1, s0, "absent", "yes"),
			&api.CommandResult{ExitCode: 1}, false, "could not be read back"},
	}
	for _, c := range cases {
		tp := rollbackHost(c.mark, c.read)
		rb, err := auditruleset.New().Rollback(ctx, tp, shellRulePre(outputsRecord(c.rules, c.prev)))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if rb.Success != c.clean || rb.PartialRestore == c.clean || !strings.Contains(rb.Detail, c.detail) {
			t.Errorf("%s: Success=%v Partial=%v detail=%q, want clean=%v containing %q", c.name, rb.Success, rb.PartialRestore, rb.Detail, c.clean, c.detail)
		}
	}

	// A JSON round trip of the record (the store's form) judges the same.
	b, err := json.Marshal(shellRulePre(outputsRecord(etcT0, nil)).Data)
	if err != nil {
		t.Fatal(err)
	}
	var data map[string]interface{}
	if err := json.Unmarshal(b, &data); err != nil {
		t.Fatal(err)
	}
	tp := rollbackHost(mark(d640, d640, etcT0.digest(), s1, s0, "absent", "yes"), &api.CommandResult{Stdout: outputsStdout(etcT0, nil)})
	if rb, err := auditruleset.New().Rollback(ctx, tp, &api.PreState{Mechanism: "audit_rule_set", Data: data}); err != nil || !rb.Success {
		t.Errorf("round trip: %v %+v", err, rb)
	}
}

// A malformed record refuses before any change. A pre-state from before the
// record runs the reload as before, writes neither output, and is partial,
// naming what was not recorded and claiming no restore.
//
// @spec handler-audit-rule-set
// @ac AC-10
func TestShellRollback_MalformedOrMissingRecord(t *testing.T) {
	t.Run("handler-audit-rule-set/AC-10", func(t *testing.T) {})
	ctx := context.Background()
	bad := outputsRecord(compiled0, prevOld)
	bad[1].(map[string]interface{})["content"] = "tampered\n"
	for name, rec := range map[string][]interface{}{
		"entry incomplete":       {map[string]interface{}{"path": "/etc/audit/audit.rules", "existed": true}, map[string]interface{}{"path": "/etc/audit/audit.rules.prev", "existed": false}},
		"wrong type":             {"x", "y"},
		"quoted label":           outputsRecord(compiled0, &outFile{content: "", mode: "600", uid: "0", gid: "0", label: "a' b"}),
		"second file missing":    outputsRecord(compiled0, nil)[:1],
		"files swapped":          {outputsRecord(compiled0, nil)[1], outputsRecord(compiled0, nil)[0]},
		"content does not match": bad,
	} {
		tp := rollbackHost(mark("", "", "", "", "", "absent", "yes"), &api.CommandResult{Stdout: outputsStdout(compiled0, nil)})
		rb, err := auditruleset.New().Rollback(ctx, tp, shellRulePre(rec))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if rb.Success || rb.PartialRestore || !strings.Contains(rb.Detail, "refused before any change") {
			t.Errorf("%s: %+v", name, rb)
		}
		if m := mutating(tp.Runs); len(m) != 0 {
			t.Errorf("%s: changed the host before refusing: %q", name, m)
		}
	}

	tp := rollbackHost("", &api.CommandResult{Stdout: outputsStdout(compiled0, prevNew)})
	rb, err := auditruleset.New().Rollback(ctx, tp, shellRulePre(nil))
	if err != nil {
		t.Fatal(err)
	}
	if rb.Success || !rb.PartialRestore || !strings.Contains(rb.Detail, "predates that record") || strings.Contains(rb.Detail, "verified") {
		t.Errorf("earlier release: %+v", rb)
	}
	if script(tp.Runs) != "" {
		t.Error("an earlier release's pre-state ran the outputs script")
	}
	for _, r := range tp.Runs {
		if strings.Contains(r, "> '/etc/audit/audit.rules") || strings.Contains(r, "rm -f -- '/etc/audit/audit.rules") {
			t.Errorf("an earlier release's pre-state wrote an output: %q", r)
		}
	}
	if got := restoreCmd(t, tp.Runs); got != "rm -f '/etc/audit/rules.d/50-x.rules' && augenrules --load" {
		t.Errorf("earlier release: reload = %q", got)
	}
}

// Both captures record the augenrules outputs, the netlink one too, since
// its rollback falls back to the shell when netlink cannot be opened. A shell
// Apply runs augenrules --load, so it refuses before any change a pre-state
// that does not record them. persist_only runs no load and is not refused.
//
// @spec handler-audit-rule-set
// @ac AC-10
func TestShellApply_RefusesPreStateWithoutOutputs(t *testing.T) {
	t.Run("handler-audit-rule-set/AC-10", func(t *testing.T) {})
	ctx := context.Background()
	f := fakeAudit()
	f.Enabled = 1
	params := api.Params{"rule": "-w /etc/x -p wa -k x", "persist_file": "/etc/audit/rules.d/50-x.rules"}
	pre, err := auditruleset.New().Capture(ctx, f, params)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := pre.Data["augenrules_outputs"]; !ok {
		t.Fatal("a netlink capture does not record the augenrules outputs")
	}
	bare := auditnl.NewFakeAudit()
	bare.Enabled = 1
	if _, err := auditruleset.New().Capture(ctx, bare, params); !errors.Is(err, api.ErrCaptureIncomplete) {
		t.Errorf("a netlink capture that cannot read the augenrules outputs: err = %v, want ErrCaptureIncomplete", err)
	}

	delete(pre.Data, "augenrules_outputs")
	f.OpenErr = auditnl.ErrAuditUnavailable
	res, err := auditruleset.New().Apply(ctx, f, params, pre)
	if err != nil {
		t.Fatal(err)
	}
	if res.Success || !strings.Contains(res.Detail, "not applied") {
		t.Errorf("Apply = %+v", res)
	}
	if m := mutating(f.Runs); len(m) != 0 {
		t.Errorf("Apply changed the host before refusing: %q", m)
	}
	if _, ok := f.Files["/etc/audit/rules.d/50-x.rules"]; ok {
		t.Error("Apply wrote the drop-in")
	}

	tp := engine.NewFakeTransport()
	po := api.Params{"rule": "-e 2", "persist_file": "/etc/audit/rules.d/99-finalize.rules", "persist_only": true}
	res, err = auditruleset.New().Apply(ctx, tp, po, shellRulePre(nil))
	if err != nil || !res.Success {
		t.Errorf("persist_only Apply: %v %+v", err, res)
	}
}

// fakeAudit is a netlink fake whose augenrules outputs read the same on
// every read (see shellFake).
func fakeAudit() *auditnl.FakeAuditTransport {
	f := auditnl.NewFakeAudit()
	if f.RunResults == nil {
		f.RunResults = map[string]*api.CommandResult{}
	}
	auditruleset.StubSteadyOutputs(f.RunResults)
	return f
}

// The agent deadman dry-runs Rollback over a transport that answers every
// command with exit 0 and no output, and runs each recorded command in its
// own sh -c. The rollback reads nothing it must parse before the reload, so
// the dry run records the whole script, reload and outputs handling in one
// command, rather than refusing.
//
// @spec handler-audit-rule-set
// @ac AC-10
func TestShellRollback_DeadmanDryRunRecordsTheScript(t *testing.T) {
	t.Run("handler-audit-rule-set/AC-10", func(t *testing.T) {})
	tp := engine.NewFakeTransport()
	rb, err := auditruleset.New().Rollback(context.Background(), tp, shellRulePre(outputsRecord(compiled0, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if rb.Success {
		t.Errorf("a rollback whose script printed nothing reported success: %+v", rb)
	}
	s := script(tp.Runs)
	if !strings.Contains(s, "augenrules --load; then _krc=0") || !strings.Contains(s, "rm -f -- '/etc/audit/audit.rules.prev'") {
		t.Fatalf("the dry run did not record the script with the reload and the outputs: %q", tp.Runs)
	}
}
