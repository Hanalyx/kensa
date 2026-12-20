package pamstack

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// Roles a target line can play.
const (
	RoleGate           = "gate"             // nothing may succeed past it unless it allows
	RoleAfterFailureOf = "after_failure_of" // it must run whenever FailureOf fails
	RoleGrants         = "grants"           // its success can make the stack succeed
)

// Bypass names a module whose routing may take a path around the target.
// Outcome narrows it to the module returning success (PAM_SUCCESS or
// PAM_NEW_AUTHTOK_REQD), ignore (PAM_IGNORE) or fail (any other
// completed return code). An empty outcome matches all three.
type Bypass struct {
	Module  string
	Outcome string
}

// Spec says which line a rule is about and where it must sit.
type Spec struct {
	Service   string
	Type      string
	Module    string
	Match     []string // arguments that pick the line out, e.g. "preauth"
	Args      []string // arguments the line must carry
	AllowArgs []string // other permitted arguments as "*" patterns; nil = any
	Control   string   // when set, the line's control must act the same way
	Role      string
	FailureOf string // the module for RoleAfterFailureOf
	Bypass    []Bypass
	Before    []string // modules the target must run before
}

// Verdict is the outcome of Evaluate. Row is the row of the first-match
// list in specs/check/pam-stack.spec.yaml that decided it.
type Verdict struct {
	Pass   bool
	Row    int
	Reason string
}

func fail(row int, format string, a ...interface{}) Verdict {
	return Verdict{Row: row, Reason: fmt.Sprintf(format, a...)}
}

// Evaluate reads the service's stack through read and decides the spec.
// A returned error means no verdict (row 1): the reader failed or ctx ended.
func Evaluate(ctx context.Context, read Reader, spec Spec) (Verdict, error) {
	stack, err := Build(ctx, read, spec.Service, spec.Type)
	if err != nil {
		var u *Unevaluable
		if !errors.As(err, &u) {
			return Verdict{}, err
		}
		if u.Missing {
			return fail(2, "%s", u.Reason), nil
		}
		return fail(3, "%s", u.Reason), nil
	}
	return Decide(stack, spec), nil
}

// matches reports whether line l is the spec's target line.
func (sp *Spec) matches(l *Line) bool {
	if l.Kind != kindModule || moduleName(l.Module) != moduleName(sp.Module) {
		return false
	}
	for _, m := range sp.Match {
		if !hasArg(l.Args, m) {
			return false
		}
	}
	return true
}

func moduleName(m string) string {
	if i := strings.LastIndexByte(m, '/'); i >= 0 {
		return m[i+1:]
	}
	return m
}

func hasArg(args []string, a string) bool {
	for _, x := range args {
		if x == a {
			return true
		}
	}
	return false
}

func argKey(a string) string {
	k, _, _ := strings.Cut(a, "=")
	return k
}

// globMatch matches s against a pattern in which "*" stands for any run of
// characters, slashes included.
func globMatch(pat, s string) bool {
	parts := strings.Split(pat, "*")
	if len(parts) == 1 {
		return pat == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for _, p := range parts[1 : len(parts)-1] {
		i := strings.Index(s, p)
		if i < 0 {
			return false
		}
		s = s[i+len(p):]
	}
	return strings.HasSuffix(s, parts[len(parts)-1])
}

// Decide applies rows 4 to 12 of the verdict list to a built stack.
func Decide(stack *Stack, spec Spec) Verdict {
	var at []int
	for i, h := range stack.Handlers {
		if !h.Substack && spec.matches(h.Line) {
			at = append(at, i)
		}
	}
	what := spec.Type + " " + moduleName(spec.Module)
	if len(spec.Match) > 0 {
		what += " " + strings.Join(spec.Match, " ")
	}
	switch {
	case len(at) == 0:
		return fail(4, "absent: no %s line in the %s stack", what, spec.Service)
	case len(at) > 1:
		where := make([]string, len(at))
		for k, i := range at {
			where[k] = stack.Handlers[i].Line.Where()
		}
		return fail(5, "ambiguous: %d lines match %s (%s)", len(at), what, strings.Join(where, ", "))
	}
	t := at[0]
	line := stack.Handlers[t].Line
	if spec.Control != "" {
		kind, want, perr := parseControl(spec.Control)
		if perr != "" || kind != kindModule || want != line.acts {
			return fail(6, "control: %s has %q, the rule requires %q", line.Where(), line.Control, spec.Control)
		}
	}
	if reason := checkArgs(line, spec); reason != "" {
		return fail(7, "arguments: %s %s", line.Where(), reason)
	}
	r := explore(stack, t, spec)
	role := spec.Role
	if role == "" {
		role = RoleGate
	}
	switch role {
	case RoleGate:
		if !r.reached {
			return fail(8, "unreachable: no path runs %s at %s", what, line.Where())
		}
		if r.gateViolation != 0 {
			cul := stack.Handlers[r.gateViolation-1].Line
			return fail(8, "bypassed at %s (%s %s): a path reaches success without %s allowing it", cul.Where(), cul.Control, cul.ModuleName(), what)
		}
		if r.beforeViolation != 0 {
			b := stack.Handlers[r.beforeViolation-1].Line
			return fail(9, "after %s: %s runs at %s before %s", b.ModuleName(), b.ModuleName(), b.Where(), line.Where())
		}
	case RoleAfterFailureOf:
		if !r.anchorFailed {
			return fail(10, "no reachable failure of %s before %s", spec.FailureOf, what)
		}
		if r.afterViolation != 0 {
			x := stack.Handlers[r.afterViolation-1].Line
			return fail(10, "not reached when %s fails: after %s fails, a path ends without running %s", moduleName(spec.FailureOf), x.Where(), line.Where())
		}
	case RoleGrants:
		if !r.grants {
			return fail(11, "cannot grant: no path succeeds through %s at %s", what, line.Where())
		}
	}
	return Verdict{Pass: true, Row: 12, Reason: fmt.Sprintf("%s runs at %s (%s)", what, line.Where(), line.Control)}
}

// checkArgs returns why the line's arguments do not satisfy the spec, or "".
func checkArgs(line *Line, spec Spec) string {
	seen := map[string]bool{}
	for _, a := range line.Args {
		k := argKey(a)
		if seen[k] {
			return fmt.Sprintf("repeats %q", k)
		}
		seen[k] = true
	}
	var missing []string
	for _, a := range spec.Args {
		if !hasArg(line.Args, a) {
			missing = append(missing, a)
		}
	}
	if len(missing) > 0 {
		return "lacks " + strings.Join(missing, " ")
	}
	if spec.AllowArgs == nil {
		return ""
	}
	var extra []string
	for _, a := range line.Args {
		if hasArg(spec.Args, a) || hasArg(spec.Match, a) {
			continue
		}
		ok := false
		for _, p := range spec.AllowArgs {
			if globMatch(p, a) {
				ok = true
				break
			}
		}
		if !ok {
			extra = append(extra, a)
		}
	}
	if len(extra) > 0 {
		sort.Strings(extra)
		return "carries " + strings.Join(extra, " ") + ", which the rule does not allow"
	}
	return ""
}

// pathState is a point on one dispatch path plus what the path has shown.
// Indexes are stored plus one so that zero means "none".
type pathState struct {
	m         machine
	target    outcomeClass
	exempt    bool // a bypass module routed this path past the target
	skipper   int  // the first handler that routed this path past the target
	beforeRun int  // a Before module that ran before the target
	xFailedAt int  // FailureOf failed here and the target has not run since
}

type exploreResult struct {
	reached         bool
	anchorFailed    bool
	gateViolation   int // handler blamed for a success the target did not allow
	beforeViolation int
	afterViolation  int
	grants          bool
}

// A required token change routes like success for bypass and failure
// anchors. It does not itself grant access or make the stack succeed.
func routingOutcome(code int) string {
	switch code {
	case codeSuccess, codeNewAuthtokReqd:
		return "success"
	case codeIgnore:
		return "ignore"
	default:
		return "fail"
	}
}

func (sp *Spec) bypasses(l *Line, code int) bool {
	for _, b := range sp.Bypass {
		if moduleName(b.Module) == l.ModuleName() && (b.Outcome == "" || b.Outcome == routingOutcome(code)) {
			return true
		}
	}
	return false
}

func inList(list []string, l *Line) bool {
	for _, m := range list {
		if moduleName(m) == l.ModuleName() {
			return true
		}
	}
	return false
}

// explore follows every path through the stack, letting each module return
// every code it can, with target t as the line under test. States repeat
// across paths, so each is visited once.
func explore(stack *Stack, t int, spec Spec) exploreResult {
	var res exploreResult
	n := len(stack.Handlers)
	seen := map[pathState]bool{}
	work := []pathState{{m: newMachine()}}
	for len(work) > 0 {
		st := work[len(work)-1]
		work = work[:len(work)-1]
		if seen[st] {
			continue
		}
		seen[st] = true
		if st.m.i >= n {
			finish(&res, st, t)
			continue
		}
		h := stack.Handlers[st.m.i]
		if h.Substack {
			nx := st
			stack.step(&nx.m, 0)
			work = append(work, nx)
			continue
		}
		for _, code := range codesFor(h.Line) {
			nx := st
			i := nx.m.i
			r := stack.step(&nx.m, code)
			switch {
			case i == t:
				res.reached = true
				nx.target = classOf(code)
				nx.xFailedAt = 0
			case spec.FailureOf != "" && h.Line.ModuleName() == moduleName(spec.FailureOf) &&
				routingOutcome(code) == "fail":
				res.anchorFailed = true
				nx.xFailedAt = i + 1
			}
			if i != t && nx.target == classNone && nx.beforeRun == 0 && inList(spec.Before, h.Line) {
				nx.beforeRun = i + 1
			}
			if i < t && nx.target == classNone && r.next > t {
				routed := r.act == actDone || r.act > 0
				if routed && spec.bypasses(h.Line, code) {
					nx.exempt = true
				} else if nx.skipper == 0 {
					nx.skipper = i + 1
				}
			}
			work = append(work, nx)
		}
	}
	return res
}

func finish(res *exploreResult, st pathState, t int) {
	ok := st.m.succeeded()
	if ok && st.target == classSuccess {
		res.grants = true
	}
	if st.exempt {
		return
	}
	if ok && (st.target == classNone || st.target == classFail) && res.gateViolation == 0 {
		if st.target == classFail || st.skipper == 0 {
			res.gateViolation = t + 1
		} else {
			res.gateViolation = st.skipper
		}
	}
	if st.beforeRun != 0 && res.beforeViolation == 0 {
		res.beforeViolation = st.beforeRun
	}
	if st.xFailedAt != 0 && res.afterViolation == 0 {
		res.afterViolation = st.xFailedAt
	}
}
