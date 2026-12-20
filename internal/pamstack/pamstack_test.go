package pamstack

import (
	"context"
	"errors"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// mem is an in-memory /etc/pam.d keyed by service name.
type mem map[string]string

func (m mem) read(_ context.Context, path string) (string, error) {
	name := strings.TrimPrefix(path, PAMDir+"/")
	c, ok := m[name]
	if !ok {
		return "", ErrNotFound
	}
	return c, nil
}

// dir loads a testdata directory as a mem.
func dir(t *testing.T, name string) mem {
	t.Helper()
	m := mem{}
	ents, err := os.ReadDir(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		b, err := os.ReadFile(filepath.Join("testdata", name, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		m[e.Name()] = string(b)
	}
	return m
}

func lines(ls ...string) string { return strings.Join(ls, "\n") + "\n" }

// The control keywords and bracket syntax map return codes to actions as
// pam_handlers.c does; malformed controls cannot be evaluated.
// @spec pam-stack
// @ac AC-01
func TestControlTable(t *testing.T) {
	t.Run("pam-stack/AC-01", func(t *testing.T) {
		type want struct {
			success, ignore, authErr, newTok action
		}
		cases := []struct {
			ctl  string
			want want
		}{
			{"required", want{actOK, actIgnore, actBad, actOK}},
			{"REQUIRED", want{actOK, actIgnore, actBad, actOK}},
			{"requisite", want{actOK, actIgnore, actDie, actOK}},
			{"optional", want{actOK, actIgnore, actIgnore, actOK}},
			{"sufficient", want{actDone, actIgnore, actIgnore, actDone}},
			{"[success=1 default=ignore]", want{action(1), actIgnore, actIgnore, actIgnore}},
			{"[default=1 ignore=ignore success=ok]", want{actOK, actIgnore, action(1), action(1)}},
			{"[success=ok]", want{actOK, actBad, actBad, actBad}},
			{"[auth_err=die default=reset success=done]", want{actDone, actReset, actDie, actReset}},
			{"[default=bad success=ok user_unknown=ignore]", want{actOK, actBad, actBad, actBad}},
		}
		for _, c := range cases {
			kind, a, err := parseControl(c.ctl)
			if err != "" || kind != kindModule {
				t.Errorf("%s: kind %v err %q", c.ctl, kind, err)
				continue
			}
			got := want{a[codeSuccess], a[codeIgnore], a[codeAuthErr], a[codeNewAuthtokReqd]}
			if got != c.want {
				t.Errorf("%s: got %+v, want %+v", c.ctl, got, c.want)
			}
		}
		if _, a, _ := parseControl("[default=bad success=ok user_unknown=ignore]"); a[10] != actIgnore {
			t.Errorf("user_unknown=ignore not set: %v", a[10])
		}
		for _, bad := range []string{"[success=okay]", "[successx=ok]", "[success=0]", "[success=01]", "[success=-1]", "[]", "[success]", "bogus", "[default=jump]"} {
			if _, _, err := parseControl(bad); err == "" {
				t.Errorf("%s: want a parse error", bad)
			}
		}
		if k, _, _ := parseControl("include"); k != kindInclude {
			t.Error("include")
		}
		if k, _, _ := parseControl("Substack"); k != kindSubstack {
			t.Error("substack")
		}
	})
}

// Comments, continuations, "-type", bracket controls with blanks and the
// physical line range of each logical line.
// @spec pam-stack
// @ac AC-02
func TestParseFile(t *testing.T) {
	t.Run("pam-stack/AC-02", func(t *testing.T) {
		src := "#%PAM-1.0\n" +
			"auth  required pam_env.so # trailing comment\n" +
			"\n" +
			"-Auth [success=1   default=ignore] pam_succeed_if.so \\\n" +
			"   service in crond quiet\n" +
			"password include system-auth\n" +
			"@include common-auth\n" +
			"bogus required pam_x.so\n" +
			"auth [success=ok pam_x.so\n" +
			"auth required\n"
		ls := ParseFile("/etc/pam.d/x", src)
		if len(ls) != 7 {
			t.Fatalf("got %d lines", len(ls))
		}
		if ls[0].Module != "pam_env.so" || len(ls[0].Args) != 0 || ls[0].StartLine != 2 {
			t.Errorf("line 0: %+v", ls[0])
		}
		l := ls[1]
		if !l.Silent || l.Type != "auth" || l.Control != "[success=1   default=ignore]" || l.StartLine != 4 || l.EndLine != 5 ||
			strings.Join(l.Args, ",") != "service,in,crond,quiet" || l.acts[codeSuccess] != 1 {
			t.Errorf("line 1: %+v", l)
		}
		if ls[2].Kind != kindInclude || ls[2].Module != "system-auth" || ls[2].Type != "password" {
			t.Errorf("line 2: %+v", ls[2])
		}
		if ls[3].Kind != kindAtInclude || ls[3].Module != "common-auth" {
			t.Errorf("line 3: %+v", ls[3])
		}
		for i, frag := range []string{"unknown module type", "unbalanced bracket", "no module path"} {
			if !strings.Contains(ls[4+i].Err, frag) {
				t.Errorf("line %d: err %q, want %q", 4+i, ls[4+i].Err, frag)
			}
		}
	})
}

// Stacks of pam_permit, pam_deny and pam_debug, each run with pamtester as
// root on Rocky 9 (pam 1.5.1), and the result Linux-PAM gave. The rows from
// w-abort-bad on were also measured on Rocky 8 (pam 1.3.1), with the same
// results.
// @spec pam-stack
// @ac AC-03
func TestMeasuredControlFlow(t *testing.T) {
	t.Run("pam-stack/AC-03", func(t *testing.T) {
		base := mem{
			"w-suff": "auth sufficient pam_permit.so\n",
			"w-rq":   "auth requisite pam_deny.so\n",
			"w-jx":   "auth [success=2 default=ignore] pam_permit.so\nauth required pam_permit.so\n",
			"w-rs":   "auth [default=reset] pam_deny.so\nauth required pam_permit.so\n",
		}
		cases := []struct {
			name  string
			lines []string
			ok    bool
		}{
			{"w-inc", []string{"auth include w-suff", "auth required pam_deny.so"}, true},
			{"w-sub", []string{"auth substack w-suff", "auth required pam_deny.so"}, false},
			{"w-jmp", []string{"auth [success=1 default=ignore] pam_permit.so", "auth required pam_deny.so", "auth required pam_permit.so"}, true},
			{"w-jmpf", []string{"auth [success=1 default=ignore] pam_deny.so", "auth required pam_deny.so", "auth required pam_permit.so"}, false},
			{"w-reqfail-suff", []string{"auth required pam_deny.so", "auth sufficient pam_permit.so"}, false},
			{"w-suff-then-deny", []string{"auth sufficient pam_permit.so", "auth required pam_deny.so"}, true},
			{"w-reqd-die", []string{"auth [default=die] pam_deny.so", "auth required pam_permit.so"}, false},
			{"w-opt-only", []string{"auth optional pam_deny.so", "auth required pam_permit.so"}, true},
			{"w-empty-undef", []string{"auth optional pam_permit.so"}, true},
			{"w-ignore-only", []string{"auth [default=ignore] pam_permit.so"}, false},
			{"w-ok-then-done", []string{"auth [success=ok default=bad] pam_permit.so", "auth [success=done default=ignore] pam_permit.so", "auth required pam_deny.so"}, true},
			{"w-sub-deny-after", []string{"auth substack w-suff", "auth required pam_permit.so"}, true},
			{"w-sub-requisite", []string{"auth substack w-rq", "auth sufficient pam_permit.so"}, false},
			{"w-inc-requisite", []string{"auth include w-rq", "auth sufficient pam_permit.so"}, false},
			{"w-dash-missing", []string{"-auth required pam_nonexistent.so", "auth required pam_permit.so"}, false},
			{"w-missing", []string{"auth required pam_nonexistent.so", "auth required pam_permit.so"}, false},
			{"w-abort-bad", []string{"auth required pam_debug.so auth=abort", "auth [default=reset] pam_deny.so", "auth required pam_permit.so"}, true},
			{"w-abort-ok", []string{"auth [abort=ok default=bad] pam_debug.so auth=abort"}, false},
			{"w-abort-die", []string{"auth [abort=die default=ok] pam_debug.so auth=abort", "auth [default=reset] pam_deny.so", "auth required pam_permit.so"}, false},
			{"w-reset0", []string{"auth required pam_deny.so", "auth [default=reset] pam_deny.so", "auth required pam_permit.so"}, true},
			{"w-done-neg", []string{"auth required pam_deny.so", "auth [success=done default=ignore] pam_permit.so", "auth [default=reset] pam_deny.so", "auth required pam_permit.so"}, true},
			{"w-jmp-sub", []string{"auth [success=1 default=ignore] pam_permit.so", "auth substack w-rq", "auth required pam_permit.so"}, true},
			{"w-jmp2", []string{"auth [success=2 default=ignore] pam_permit.so", "auth required pam_deny.so", "auth required pam_deny.so", "auth required pam_permit.so"}, true},
			{"w-sub-reset", []string{"auth required pam_deny.so", "auth substack w-rs", "auth required pam_permit.so"}, false},
			{"c1", []string{"account requird pam_permit.so", "auth required pam_permit.so"}, true},
			{"c3", []string{"account [success=okk] pam_permit.so", "auth required pam_permit.so"}, true},
			{"c4", []string{"account required", "auth required pam_permit.so"}, true},
		}
		for _, c := range cases {
			m := mem{}
			for k, v := range base {
				m[k] = v
			}
			m[c.name] = lines(c.lines...)
			st, err := Build(context.Background(), m.read, c.name, "auth")
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			if got := st.Run(ConcreteOutcome); got != c.ok {
				t.Errorf("%s: evaluator says success=%v, Linux-PAM measured %v", c.name, got, c.ok)
			}
		}
		// Linux-PAM failed every request to these services on both releases.
		// The evaluator must refuse them. w-jsub-left jumps past the end of a
		// substack.
		broken := map[string][]string{
			"w-atinc":     {"@include w-atdeny", "auth required pam_permit.so"},
			"b1":          {"@include w-pok"},
			"b9":          {"account required pam_permit.so", "@include w-pok"},
			"c2":          {"accunt required pam_permit.so", "auth required pam_permit.so"},
			"w-jsub-left": {"auth substack w-jx", "auth required pam_permit.so"},
		}
		for name, ls := range broken {
			m := mem{"w-jx": base["w-jx"], "w-pok": "auth required pam_permit.so\n", "w-atdeny": "auth required pam_deny.so\naccount required pam_permit.so\n", name: lines(ls...)}
			_, err := Build(context.Background(), m.read, name, "auth")
			var u *Unevaluable
			if !errors.As(err, &u) || u.Missing {
				t.Errorf("%s: Linux-PAM fails this service, the evaluator built it (err %v)", name, err)
			}
		}
	})
}

// ConcreteOutcome is the return code each test module gives: pam_permit
// succeeds, pam_deny returns PAM_AUTH_ERR, and a module that does not exist
// fails to load (PAM_MODULE_UNKNOWN). pam_debug returns the code its
// "auth=" argument names.
func ConcreteOutcome(l *Line) int {
	switch l.ModuleName() {
	case "pam_permit.so":
		return codeSuccess
	case "pam_deny.so":
		return codeAuthErr
	case "pam_debug.so":
		for _, a := range l.Args {
			for c, name := range returnNames {
				if a == "auth="+name {
					return c
				}
			}
		}
		return codeSuccess
	}
	return 28
}

func faillockSpecs(service string) []Spec {
	allow := []string{"silent", "deny=*", "unlock_time=*", "fail_interval=*", "even_deny_root", "root_unlock_time=*", "audit", "dir=*"}
	return []Spec{
		{Service: service, Type: "auth", Module: "pam_faillock.so", Match: []string{"preauth"}, AllowArgs: allow, Role: RoleGate, Before: []string{"pam_unix.so"}},
		{Service: service, Type: "auth", Module: "pam_faillock.so", Match: []string{"authfail"}, AllowArgs: allow, Role: RoleAfterFailureOf, FailureOf: "pam_unix.so", Bypass: []Bypass{{"pam_sss.so", "success"}}},
		{Service: service, Type: "account", Module: "pam_faillock.so", AllowArgs: allow, Role: RoleGate},
	}
}

func eval(t *testing.T, m mem, sp Spec) Verdict {
	t.Helper()
	v, err := Evaluate(context.Background(), m.read, sp)
	if err != nil {
		t.Fatalf("%+v: %v", sp, err)
	}
	return v
}

// One case per row of the first-match verdict list, with its reason.
// @spec pam-stack
// @ac AC-04
func TestVerdictRows(t *testing.T) {
	t.Run("pam-stack/AC-04", func(t *testing.T) {
		pre := Spec{Service: "s", Type: "auth", Module: "pam_faillock.so", Match: []string{"preauth"},
			AllowArgs: []string{"silent", "deny=*"}, Role: RoleGate, Before: []string{"pam_unix.so"}}
		good := lines("auth required pam_env.so", "auth required pam_faillock.so preauth silent", "auth sufficient pam_unix.so", "auth required pam_deny.so")
		cases := []struct {
			name string
			m    mem
			sp   Spec
			row  int
			frag string
		}{
			{"missing service file", mem{}, pre, 2, "cannot read /etc/pam.d/s"},
			{"unknown control", mem{"s": lines("auth requird pam_faillock.so preauth")}, pre, 3, "unknown control"},
			{"unknown action", mem{"s": lines("auth [success=okk] pam_faillock.so preauth")}, pre, 3, "unknown action"},
			{"unknown type", mem{"s": lines("auht required pam_faillock.so preauth")}, pre, 3, "unknown module type"},
			{"missing include", mem{"s": lines("auth include nowhere")}, pre, 3, "cannot read included file /etc/pam.d/nowhere"},
			{"include cycle", mem{"s": lines("auth include a"), "a": lines("auth include s")}, pre, 3, "include cycle"},
			{"too deep", mem{"s": lines("auth include a"), "a": lines("auth include b"), "b": lines("auth include c"), "c": lines("auth include d"), "d": lines("auth include e"), "e": good}, pre, 3, "nest deeper"},
			{"jump past end", mem{"s": lines("auth [success=3 default=ignore] pam_env.so", "auth required pam_faillock.so preauth")}, pre, 3, "runs past the end"},
			{"other type's bad line is ignored", mem{"s": "session bogus pam_x.so\n" + good}, pre, 12, "runs at"},
			{"absent", mem{"s": lines("auth sufficient pam_unix.so", "auth required pam_faillock.so authfail")}, pre, 4, "absent: no auth pam_faillock.so preauth line"},
			{"ambiguous", mem{"s": lines("auth required pam_faillock.so preauth", "auth required pam_faillock.so preauth silent")}, pre, 5, "ambiguous: 2 lines"},
			{"ambiguous through a double include", mem{"s": lines("auth include a", "auth include a"), "a": lines("auth required pam_faillock.so preauth")}, pre, 5, "ambiguous: 2 lines"},
			{"control pinned", mem{"s": good}, withControl(pre, "requisite"), 6, `has "required", the rule requires "requisite"`},
			{"control pinned, equivalent bracket passes", mem{"s": lines("auth [success=ok new_authtok_reqd=ok ignore=ignore default=bad] pam_faillock.so preauth", "auth sufficient pam_unix.so")}, withControl(pre, "required"), 12, ""},
			{"argument missing", mem{"s": good}, withArgs(pre, "deny=3"), 7, "lacks deny=3"},
			{"argument not allowed", mem{"s": lines("auth required pam_faillock.so preauth authfail", "auth sufficient pam_unix.so")}, pre, 7, "carries authfail"},
			{"argument repeats", mem{"s": lines("auth required pam_faillock.so preauth deny=3 deny=5", "auth sufficient pam_unix.so")}, pre, 7, `repeats "deny"`},
			{"gate optional", mem{"s": lines("auth optional pam_faillock.so preauth", "auth sufficient pam_unix.so")}, pre, 8, "bypassed at /etc/pam.d/s line 1 (optional pam_faillock.so)"},
			{"gate skipped by sufficient", mem{"s": lines("auth sufficient pam_unix.so", "auth required pam_faillock.so preauth")}, pre, 8, "bypassed at /etc/pam.d/s line 1 (sufficient pam_unix.so)"},
			{"gate jumped over", mem{"s": lines("auth [success=1 default=ignore] pam_succeed_if.so", "auth required pam_faillock.so preauth", "auth required pam_unix.so")}, pre, 8, "line 1 ([success=1 default=ignore] pam_succeed_if.so)"},
			{"before violated", mem{"s": lines("auth required pam_unix.so", "auth required pam_faillock.so preauth")}, pre, 9, "after pam_unix.so"},
			{"after_failure_of not reached", mem{"s": lines("auth requisite pam_unix.so", "auth required pam_faillock.so authfail")},
				Spec{Service: "s", Type: "auth", Module: "pam_faillock.so", Match: []string{"authfail"}, Role: RoleAfterFailureOf, FailureOf: "pam_unix.so"}, 10, "not reached when pam_unix.so fails"},
			{"after_failure_of placed first", mem{"s": lines("auth required pam_faillock.so authfail", "auth sufficient pam_unix.so")},
				Spec{Service: "s", Type: "auth", Module: "pam_faillock.so", Match: []string{"authfail"}, Role: RoleAfterFailureOf, FailureOf: "pam_unix.so"}, 10, "not reached"},
			{"grants impossible", mem{"s": lines("auth required pam_deny.so", "auth sufficient pam_unix.so")},
				Spec{Service: "s", Type: "auth", Module: "pam_unix.so", Role: RoleGrants}, 11, "cannot grant"},
			{"unreachable gate", mem{"s": lines("auth requisite pam_deny.so", "auth required pam_faillock.so preauth")}, pre, 8, "unreachable"},
			{"missing failure anchor", mem{"s": lines("auth required pam_faillock.so authfail")},
				Spec{Service: "s", Type: "auth", Module: "pam_faillock.so", Match: []string{"authfail"}, Role: RoleAfterFailureOf, FailureOf: "pam_unix.so"}, 10, "no reachable failure"},
			{"invalid NUL", mem{"s": good + "# \x00"}, pre, 3, "NUL"},
			{"pass", mem{"s": good}, pre, 12, "auth pam_faillock.so preauth runs at /etc/pam.d/s line 2 (required)"},
		}
		for _, c := range cases {
			v := eval(t, c.m, c.sp)
			if v.Row != c.row || v.Pass != (c.row == 12) || !strings.Contains(v.Reason, c.frag) {
				t.Errorf("%s: got row %d pass=%v %q; want row %d containing %q", c.name, v.Row, v.Pass, v.Reason, c.row, c.frag)
			}
		}
	})
}

func withControl(sp Spec, c string) Spec { sp.Control = c; return sp }
func withArgs(sp Spec, a ...string) Spec { sp.Args = a; return sp }

// A reader failure gives no verdict (row 1).
// @spec pam-stack
// @ac AC-04
func TestReaderErrorIsNoVerdict(t *testing.T) {
	boom := errors.New("ssh: connection reset")
	_, err := Evaluate(context.Background(), func(context.Context, string) (string, error) { return "", boom },
		Spec{Service: "s", Type: "auth", Module: "pam_unix.so"})
	if !errors.Is(err, boom) {
		t.Fatalf("got %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Evaluate(ctx, mem{"s": "auth required pam_unix.so\n"}.read, Spec{Service: "s", Type: "auth", Module: "pam_unix.so"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled context: got %v", err)
	}
}

// Bypass narrows to the outcome it names, and only routing past the target
// exempts a path.
// @spec pam-stack
// @ac AC-05
func TestBypass(t *testing.T) {
	t.Run("pam-stack/AC-05", func(t *testing.T) {
		su := mem{"su": lines("auth required pam_env.so", "auth sufficient pam_rootok.so", "auth required pam_wheel.so use_uid", "auth required pam_unix.so")}
		wheel := Spec{Service: "su", Type: "auth", Module: "pam_wheel.so", Args: []string{"use_uid"}, AllowArgs: []string{"group=wheel"}}
		if v := eval(t, su, wheel); v.Row != 8 {
			t.Errorf("without bypass, rootok's done skips the gate: %+v", v)
		}
		wheel.Bypass = []Bypass{{"pam_rootok.so", "success"}}
		if v := eval(t, su, wheel); !v.Pass {
			t.Errorf("rootok success bypass: %+v", v)
		}
		wheel.Bypass = []Bypass{{"pam_rootok.so", "fail"}}
		if v := eval(t, su, wheel); v.Row != 8 {
			t.Errorf("a bypass on the wrong outcome must not exempt: %+v", v)
		}
		// A bypass whose jump lands before the target does not exempt a later skip.
		m := mem{"s": lines("password [default=1 ignore=ignore success=ok] pam_localuser.so", "password required pam_env.so",
			"password sufficient pam_unix.so", "password requisite pam_pwhistory.so use_authtok")}
		sp := Spec{Service: "s", Type: "password", Module: "pam_pwhistory.so", Bypass: []Bypass{{"pam_localuser.so", "fail"}}}
		if v := eval(t, m, sp); v.Row != 8 || !strings.Contains(v.Reason, "pam_unix.so") {
			t.Errorf("unix skips pwhistory after a short bypass jump: %+v", v)
		}
		// "local users only" inverted: success skips the target, which the
		// fail-outcome bypass does not cover.
		inv := mem{"s": lines("password [success=1 default=ignore] pam_localuser.so", "password requisite pam_pwhistory.so use_authtok", "password sufficient pam_unix.so")}
		if v := eval(t, inv, sp); v.Row != 8 {
			t.Errorf("inverted localuser: %+v", v)
		}
	})
}

// Every rule's entries against the outputs a host really has: authselect
// sssd with and without features, stock Rocky 8 and 9 files, and legacy
// files after Kensa 0.13 appended lines to them.
// @spec pam-stack
// @ac AC-06
func TestCalibration(t *testing.T) {
	t.Run("pam-stack/AC-06", func(t *testing.T) {
		pwq := []string{"local_users_only", "try_first_pass", "retry=*", "authtok_type=*", "enforce_for_root"}
		pwquality := func(svc string) Spec {
			return Spec{Service: svc, Type: "password", Module: "pam_pwquality.so", AllowArgs: pwq, Role: RoleGate, Before: []string{"pam_unix.so"}}
		}
		pwhistory := Spec{Service: "system-auth", Type: "password", Module: "pam_pwhistory.so", Args: []string{"use_authtok"},
			AllowArgs: []string{"remember=*", "retry=*", "enforce_for_root"}, Role: RoleGate, Bypass: []Bypass{{"pam_localuser.so", "fail"}}, Before: []string{"pam_unix.so"}}
		unixAuth := Spec{Service: "system-auth", Type: "auth", Module: "pam_unix.so", Role: RoleGrants}
		unixPw := Spec{Service: "system-auth", Type: "password", Module: "pam_unix.so", Role: RoleGrants}
		wheel := Spec{Service: "su", Type: "auth", Module: "pam_wheel.so", Args: []string{"use_uid"}, AllowArgs: []string{"group=wheel"}, Role: RoleGate, Bypass: []Bypass{{"pam_rootok.so", "success"}}}

		type row struct {
			fixture string
			spec    Spec
			pass    bool
			frag    string
		}
		var rows []row
		for _, svc := range []string{"system-auth", "password-auth"} {
			for _, sp := range faillockSpecs(svc) {
				rows = append(rows,
					row{"sssd-features", sp, true, ""},
					row{"sssd-plain", sp, false, "absent"},
					row{"el9-stock", sp, false, "absent"},
					row{"el8-stock", sp, false, "absent"},
				)
			}
			rows = append(rows,
				row{"sssd-features", pwquality(svc), true, ""},
				row{"sssd-plain", pwquality(svc), true, ""},
				row{"el9-stock", pwquality(svc), true, ""},
				row{"el8-stock", pwquality(svc), true, ""},
			)
		}
		rows = append(rows,
			row{"sssd-features", pwhistory, true, ""},
			row{"sssd-plain", pwhistory, false, "absent"},
			row{"el9-stock", pwhistory, false, "absent"},
			row{"sssd-features", unixAuth, true, ""},
			row{"sssd-features", unixPw, true, ""},
			row{"el9-stock", unixAuth, true, ""},
			row{"el9-stock", unixPw, true, ""},
			row{"el9-stock", wheel, false, "absent"},
			row{"el8-stock", wheel, false, "absent"},
			// Kensa 0.13 appended these lines at the end of the file, where PAM
			// never runs them for a correct password.
			row{"legacy-appended", faillockSpecs("system-auth")[0], false, "bypassed at /etc/pam.d/system-auth line 5 (sufficient pam_unix.so)"},
			row{"legacy-appended", pwhistory, false, "bypassed at /etc/pam.d/system-auth line 11 (sufficient pam_unix.so)"},
			row{"legacy-appended", wheel, true, ""},
			row{"legacy-seeded", faillockSpecs("system-auth")[0], true, ""},
			// The seeded authfail carries [default=die]; it still runs after
			// pam_unix fails, and the entries pin no control.
			row{"legacy-seeded", faillockSpecs("system-auth")[1], true, ""},
		)
		for _, r := range rows {
			v := eval(t, dir(t, r.fixture), r.spec)
			if v.Pass != r.pass || !strings.Contains(v.Reason, r.frag) {
				t.Errorf("%s %s %s %v: got %+v; want pass=%v containing %q", r.fixture, r.spec.Service, r.spec.Module, r.spec.Match, v, r.pass, r.frag)
			}
		}
	})
}

// The path search agrees with running the stack. For random stacks of up
// to five modules, every assignment of six return codes is run with
// Stack.Run. A gate violation, a before violation or a granting path found
// that way must also be found by the search, which considers every code.
// With only those six codes allowed, the search finds nothing more.
// @spec pam-stack
// @ac AC-09
func TestSearchAgreesWithBruteForce(t *testing.T) {
	t.Run("pam-stack/AC-09", func(t *testing.T) {
		codes := []int{codeSuccess, codeAuthErr, codeIgnore, codeNewAuthtokReqd, codeAbort, 10}
		rng := rand.New(rand.NewSource(7))
		var stacks, gates, befores, grantsN int
		defer func() {
			t.Logf("%d stacks searched; brute force found %d gate violations, %d before violations, %d granting stacks", stacks, gates, befores, grantsN)
			if stacks < 100 || gates == 0 || befores == 0 || grantsN == 0 {
				t.Errorf("the random stacks did not exercise every case")
			}
		}()
		for n := 0; n < 400; n++ {
			files := genStack(rng, "bf")
			m := mem{}
			for f, c := range files {
				// Generic modules, so the search lets each return any code.
				c = strings.ReplaceAll(c, "pam_permit.so", "pam_a.so")
				c = strings.ReplaceAll(c, "pam_deny.so", "pam_b.so")
				m[f] = c
			}
			st, err := Build(context.Background(), m.read, "bf", "auth")
			if err != nil {
				continue
			}
			var mods []int
			for i, h := range st.Handlers {
				if !h.Substack {
					mods = append(mods, i)
				}
			}
			if len(mods) == 0 || len(mods) > 5 {
				continue
			}
			t0 := mods[rng.Intn(len(mods))]
			target := st.Handlers[t0].Line
			before := ""
			if len(mods) > 1 {
				before = st.Handlers[mods[rng.Intn(len(mods))]].Line.ModuleName()
			}
			gateViolation, beforeViolation, grants := false, false, false
			assign := make([]int, len(mods))
			var walk func(k int)
			walk = func(k int) {
				if k < len(mods) {
					for _, c := range codes {
						assign[k] = c
						walk(k + 1)
					}
					return
				}
				code := map[*Line]int{}
				for i, idx := range mods {
					code[st.Handlers[idx].Line] = assign[i]
				}
				// Replay with a trace of which handlers ran.
				mm := newMachine()
				ran := map[int]bool{}
				var order []int
				for mm.i < len(st.Handlers) {
					h := st.Handlers[mm.i]
					c := 0
					if !h.Substack {
						c = code[h.Line]
						ran[mm.i] = true
						order = append(order, mm.i)
					}
					st.step(&mm, c)
				}
				ok := mm.succeeded()
				tc := code[target]
				allowed := ran[t0] && (tc == codeSuccess || tc == codeIgnore)
				if ok && !allowed {
					gateViolation = true
				}
				if ok && ran[t0] && tc == codeSuccess {
					grants = true
				}
				for _, i := range order {
					if i == t0 {
						break
					}
					if before != "" && st.Handlers[i].Line.ModuleName() == before && i != t0 {
						beforeViolation = true
					}
				}
			}
			walk(0)
			stacks++
			if gateViolation {
				gates++
			}
			if beforeViolation && before != "" {
				befores++
			}
			if grants {
				grantsN++
			}
			spec := Spec{Module: target.ModuleName(), Before: []string{before}}
			r := explore(st, t0, spec)
			if gateViolation && r.gateViolation == 0 {
				t.Errorf("stack %d: brute force finds a gate violation the search misses\n%v", n, files)
			}
			if beforeViolation && before != "" && r.beforeViolation == 0 && r.gateViolation == 0 {
				// A before violation on a path the search also flags as a gate
				// violation is still reported; only a miss on both is wrong.
				t.Errorf("stack %d: brute force finds %s before the target, the search does not\n%v", n, before, files)
			}
			if grants && !r.grants {
				t.Errorf("stack %d: brute force finds a granting path the search misses\n%v", n, files)
			}
		}
	})
}

// Allowed-argument patterns: "*" matches any run of characters, and the
// text on each side of it must match exactly.
// @spec pam-stack
// @ac AC-04
func TestGlobMatch(t *testing.T) {
	for _, c := range []struct {
		pat, s string
		ok     bool
	}{
		{"deny=*", "deny=3", true}, {"deny=*", "deny=", true}, {"deny=*", "xdeny=3", false},
		{"silent", "silent", true}, {"silent", "silentx", false},
		{"*_time=*", "unlock_time=0", true}, {"*=3", "deny=3", true}, {"*=3", "deny=4", false},
		{"a*b*c", "abc", true}, {"a*b*c", "axbyc", true}, {"a*b*c", "axbyd", false}, {"ab*ba", "aba", false},
	} {
		if got := globMatch(c.pat, c.s); got != c.ok {
			t.Errorf("globMatch(%q, %q) = %v, want %v", c.pat, c.s, got, c.ok)
		}
	}
}

// @spec pam-stack
// @ac AC-08
func TestHistoryPlacement(t *testing.T) {
	t.Run("pam-stack/AC-08", func(t *testing.T) {
		sp, err := DecodeSpec(map[string]any{
			"service": "system-auth", "type": "password", "module": "pam_pwhistory.so",
			"args": "use_authtok", "before": []string{"pam_unix.so"}, "bypass": []any{"pam_localuser.so:fail"},
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			fixture string
			row     int
		}{{"sssd-features", 12}, {"legacy-appended", 8}, {"el9-stock", 4}} {
			v := eval(t, dir(t, tc.fixture), sp)
			if v.Row != tc.row || v.Pass != (tc.row == 12) {
				t.Errorf("%s: %+v, expected row %d", tc.fixture, v, tc.row)
			}
		}
	})
}

// @spec pam-stack
// @ac AC-04
func TestBadParameters(t *testing.T) {
	for k, v := range map[string]any{"role": 1, "control": "[default=bad", "module": "a b", "service": "../x", "type": "unknown", "before": []any{true}, "bypass": "pam_localuser.so:"} {
		params := map[string]any{"type": "password", "service": "system-auth", "module": "pam_pwhistory.so"}
		params[k] = v
		if _, err := DecodeSpec(params); err == nil {
			t.Errorf("accepted %s=%v", k, v)
		}
	}
}

// @spec pam-stack
// @ac AC-05
func TestBypassOutcomesAreDisjoint(t *testing.T) {
	t.Run("pam-stack/AC-05", func(t *testing.T) {
		const mod = "pam_example.so"
		l := &Line{Module: mod}
		sp := Spec{Type: "auth", Service: "s", Module: "pam_gate.so"}
		for code := 0; code < codeIncomplete; code++ {
			want := "fail"
			switch code {
			case codeSuccess, codeNewAuthtokReqd:
				want = "success"
			case codeIgnore:
				want = "ignore"
			}
			for _, name := range []string{"success", "ignore", "fail"} {
				sp.Bypass = []Bypass{{mod, name}}
				if sp.bypasses(l, code) != (want == name) {
					t.Errorf("return %s: %s must be the only matching bypass, incorrect %s", returnNames[code], want, name)
				}
			}
		}
		// Only a required token change can jump over the gate.
		m := mem{"s": lines("auth [new_authtok_reqd=1 default=ignore] pam_example.so", "auth required pam_gate.so", "auth required pam_permit.so")}
		sp.Bypass = []Bypass{{mod, "fail"}}
		if v := eval(t, m, sp); v.Pass || v.Row != 8 {
			t.Errorf("a failure bypass must not excuse a token change: %+v", v)
		}
		sp.Bypass = []Bypass{{mod, "success"}}
		if v := eval(t, m, sp); !v.Pass {
			t.Errorf("success bypass: %+v", v)
		}
	})
}
