package pamstack

// This file mirrors Linux-PAM's _pam_dispatch_aux (libpam/pam_dispatch.c,
// 1.5.x) for a first pass through a chain, the case for auth, account,
// session and the password stack's first pass.
//
// Two values carry the result: the impression (undecided, positive or
// negative) and whether the status so far is PAM_SUCCESS. The stack succeeds
// only when it ends with a positive impression and a successful status.
// Entering a substack saves both, so that "reset" inside it restores them.

type impression int8

const (
	impUndef impression = iota
	impPositive
	impNegative
)

// frame is the impression and status at one point of the dispatch.
type frame struct {
	imp impression
	ok  bool // status == PAM_SUCCESS
}

// maxLevel bounds the substack depth a machine tracks. Build refuses deeper
// nesting, so MaxIncludeDepth+1 levels are enough.
const maxLevel = MaxIncludeDepth + 1

// machine is the dispatch loop's state before handler i runs.
type machine struct {
	i         int
	prevLevel int
	cur       frame
	saved     [maxLevel + 1]frame
}

func newMachine() machine { return machine{} }

// enter records the state on entry to a deeper level, as the loop does
// before it calls each handler.
func (s *Stack) enter(m *machine) {
	level := s.Handlers[m.i].Level
	if m.prevLevel < level {
		m.saved[level] = m.cur
	}
}

// stepResult is what one handler did.
type stepResult struct {
	act  action
	next int // index of the next handler to run
}

// step runs handler m.i, which returns code, and moves m to the next
// handler. A substack entry runs nothing and code is ignored.
func (s *Stack) step(m *machine, code int) stepResult {
	s.enter(m)
	h := s.Handlers[m.i]
	level := h.Level
	m.prevLevel = level
	if h.Substack {
		m.i++
		return stepResult{act: actIgnore, next: m.i}
	}
	act := h.Line.acts[code]
	decide := func() stepResult {
		m.i = s.endOfLevel(m.i)
		return stepResult{act: act, next: m.i}
	}
	switch act {
	case actReset:
		m.cur = m.saved[level]
	case actOK, actDone:
		if m.cur.imp == impUndef || (m.cur.imp == impPositive && m.cur.ok) {
			m.cur = frame{imp: impPositive, ok: code == codeSuccess}
		}
		if m.cur.imp != impNegative && act == actDone {
			return decide()
		}
	case actBad, actDie:
		// PAM_ABORT gets no special case: measured with pam_debug on
		// pam 1.3.1 and 1.5.1, "required" returning PAM_ABORT followed by
		// "[default=reset]" and pam_permit succeeds.
		if m.cur.imp != impNegative {
			m.cur = frame{imp: impNegative, ok: code == codeSuccess}
		}
		if act == actDie {
			return decide()
		}
	case actIgnore:
	default:
		last, left := s.jump(m.i, int(act))
		if left > 0 {
			m.cur = frame{imp: impNegative}
		}
		m.i = last + 1
		return stepResult{act: act, next: m.i}
	}
	m.i++
	return stepResult{act: act, next: m.i}
}

// succeeded reports the stack's result once every handler has run.
func (m *machine) succeeded() bool { return m.cur.imp == impPositive && m.cur.ok }

// Run dispatches the stack with each module returning the code outcome
// gives it, and reports whether the stack succeeds. It is the concrete
// counterpart of the path search, used to compare against real Linux-PAM.
func (s *Stack) Run(outcome func(*Line) int) bool {
	m := newMachine()
	for m.i < len(s.Handlers) {
		code := 0
		if h := s.Handlers[m.i]; !h.Substack {
			code = outcome(h.Line)
		}
		s.step(&m, code)
	}
	return m.succeeded()
}

// codesFor lists the return codes a module may give. pam_permit only ever
// succeeds and pam_deny only ever fails. We exclude PAM_INCOMPLETE
// because it suspends dispatch until the conversation resumes.
func codesFor(l *Line) []int {
	switch l.ModuleName() {
	case "pam_permit.so":
		return []int{codeSuccess}
	case "pam_deny.so":
		out := make([]int, 0, numCodes)
		for c := 0; c < codeIncomplete; c++ {
			if c != codeSuccess && c != codeIgnore && c != codeNewAuthtokReqd {
				out = append(out, c)
			}
		}
		return out
	}
	// pam_localuser(8) checks account membership, never password age.
	// Keep the other outcomes conservative across supported PAM versions.
	localUser := l.ModuleName() == "pam_localuser.so"
	out := make([]int, 0, numCodes)
	for c := 0; c < codeIncomplete; c++ {
		if localUser && c == codeNewAuthtokReqd {
			continue
		}
		out = append(out, c)
	}
	return out
}

// outcomeClass tracks target results. Bypass routing uses routingOutcome.
type outcomeClass int8

const (
	classNone outcomeClass = iota // the module has not run
	classSuccess
	classIgnore
	classFail
)

func classOf(code int) outcomeClass {
	switch code {
	case codeSuccess:
		return classSuccess
	case codeIgnore:
		return classIgnore
	}
	return classFail
}
