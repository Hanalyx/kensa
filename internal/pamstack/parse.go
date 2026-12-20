// Package pamstack reads a PAM service file the way Linux-PAM does and decides
// where a module line sits in the stack PAM runs.
//
// A presence grep cannot tell whether PAM runs a line: a line appended after
// "auth sufficient pam_unix.so" never runs for a user whose password is
// correct, and an "optional" lockout line never denies anyone. This package
// parses the file, inlines include and substack files, and evaluates one
// type's stack by abstract interpretation of Linux-PAM's dispatch loop
// (_pam_dispatch_aux in libpam/pam_dispatch.c). Each module may return any
// return code, so every path through the stack is considered, and every case
// the package cannot evaluate is a failure, never a pass.
//
// Spec: specs/check/pam-stack.spec.yaml.
package pamstack

import (
	"fmt"
	"strconv"
	"strings"
)

// Linux-PAM return codes, in the order of _pam_token_returns. The index is
// the return code; the name is the key a bracket control uses.
var returnNames = [numCodes]string{
	"success", "open_err", "symbol_err", "service_err", "system_err",
	"buf_err", "perm_denied", "auth_err", "cred_insufficient",
	"authinfo_unavail", "user_unknown", "maxtries", "new_authtok_reqd",
	"acct_expired", "session_err", "cred_unavail", "cred_expired",
	"cred_err", "no_module_data", "conv_err", "authtok_err",
	"authtok_recover_err", "authtok_lock_busy", "authtok_disable_aging",
	"try_again", "ignore", "abort", "authtok_expired", "module_unknown",
	"bad_item", "conv_again", "incomplete",
}

const (
	numCodes           = 32
	codeSuccess        = 0
	codeAuthErr        = 7
	codeNewAuthtokReqd = 12
	codeIgnore         = 25
	codeAbort          = 26
	codeIncomplete     = 31
)

// action is what a control does with one return code. The values follow
// Linux-PAM's _PAM_ACTION_* constants: a positive value is a jump over that
// many following modules.
type action int

const (
	actIgnore action = 0
	actOK     action = -1
	actDone   action = -2
	actBad    action = -3
	actDie    action = -4
	actReset  action = -5
	actUndef  action = -6
)

// actions maps every return code to an action.
type actions [numCodes]action

// lineKind says what a parsed line asks PAM to do.
type lineKind int

const (
	kindModule    lineKind = iota // run a module
	kindInclude                   // "include": inline the file's lines of this type
	kindSubstack                  // "substack": inline them in a scoped frame
	kindAtInclude                 // Debian "@include": inline the file, every type
)

// Line is one logical line of a PAM service file.
type Line struct {
	File      string // path the line was read from
	StartLine int    // first physical line, 1-based
	EndLine   int    // last physical line (differs when "\" continues the line)
	Type      string // auth, account, password or session; "" for @include
	Silent    bool   // the type carried a "-" prefix
	Control   string // the control as written
	Kind      lineKind
	Module    string // module path, or the included file's name
	Args      []string
	acts      actions
	// Err is set when the line cannot be evaluated: an unknown type, control
	// or action, an unbalanced bracket, or a missing module path.
	Err string
}

// ModuleName returns the module's file name without its directory, the form
// rules compare against ("pam_unix.so" for "/usr/lib64/security/pam_unix.so").
func (l *Line) ModuleName() string {
	if i := strings.LastIndexByte(l.Module, '/'); i >= 0 {
		return l.Module[i+1:]
	}
	return l.Module
}

// Where names the line for a message: "/etc/pam.d/su line 4".
func (l *Line) Where() string { return fmt.Sprintf("%s line %d", l.File, l.StartLine) }

var validTypes = map[string]bool{"auth": true, "account": true, "password": true, "session": true}

// ParseFile splits content into logical lines the way Linux-PAM assembles
// them: everything from the first "#" to the end of the physical line is a
// comment, and a line whose last non-blank character is "\" continues on the
// next physical line. Blank and comment-only lines are dropped.
func ParseFile(path, content string) []*Line {
	phys := strings.Split(content, "\n")
	var out []*Line
	for i := 0; i < len(phys); i++ {
		start := i
		var buf strings.Builder
		for {
			s := phys[i]
			if h := strings.IndexByte(s, '#'); h >= 0 {
				buf.WriteString(s[:h])
				break
			}
			t := strings.TrimRight(s, " \t\r")
			if strings.HasSuffix(t, `\`) && i+1 < len(phys) {
				buf.WriteString(t[:len(t)-1])
				buf.WriteByte(' ')
				i++
				continue
			}
			buf.WriteString(s)
			break
		}
		text := strings.TrimSpace(buf.String())
		if text == "" {
			continue
		}
		l := parseLine(text)
		l.File, l.StartLine, l.EndLine = path, start+1, i+1
		out = append(out, l)
	}
	return out
}

// tokens splits s on blanks. A token that starts with "[" runs to the next
// unescaped "]" and is returned without its brackets, as Linux-PAM's
// _pam_StrTok does. unbalanced reports a "[" with no closing "]".
func tokens(s string) (out []string, unbalanced bool) {
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r') {
			i++
		}
		if i >= len(s) {
			break
		}
		if s[i] == '[' {
			j := i + 1
			for j < len(s) && s[j] != ']' {
				if s[j] == '\\' && j+1 < len(s) && s[j+1] == ']' {
					j++
				}
				j++
			}
			if j >= len(s) {
				return append(out, "["+s[i+1:]), true
			}
			out = append(out, "["+s[i+1:j]+"]")
			i = j + 1
			continue
		}
		j := i
		for j < len(s) && s[j] != ' ' && s[j] != '\t' && s[j] != '\r' {
			j++
		}
		out = append(out, s[i:j])
		i = j
	}
	return out, false
}

func parseLine(text string) *Line {
	l := &Line{}
	toks, unbalanced := tokens(text)
	if len(toks) == 0 {
		l.Err = "empty line"
		return l
	}
	if toks[0] == "@include" {
		l.Kind = kindAtInclude
		if len(toks) < 2 {
			l.Err = "@include names no file"
			return l
		}
		l.Module = toks[1]
		return l
	}
	typ := strings.ToLower(toks[0])
	if strings.HasPrefix(typ, "-") {
		l.Silent = true
		typ = typ[1:]
	}
	if !validTypes[typ] {
		l.Err = fmt.Sprintf("unknown module type %q", toks[0])
		return l
	}
	l.Type = typ
	if unbalanced {
		l.Err = "unbalanced bracket"
		return l
	}
	if len(toks) < 2 {
		l.Err = "no control"
		return l
	}
	l.Control = toks[1]
	if len(toks) < 3 {
		l.Err = "no module path"
		return l
	}
	l.Module = toks[2]
	l.Args = toks[3:]
	kind, acts, err := parseControl(l.Control)
	if err != "" {
		l.Err = err
		return l
	}
	l.Kind, l.acts = kind, acts
	if strings.HasPrefix(l.Module, "[") {
		l.Err = "bracketed module path"
	}
	return l
}

func fill(a *actions, act action) {
	for i := range a {
		if a[i] == actUndef {
			a[i] = act
		}
	}
}

// parseControl turns a control into its action table, as pam_handlers.c
// does. Keywords are matched without regard to case. A bracket control
// sets each named code; "default" fills the codes still unset when it is
// read, and any code still unset at the end becomes "bad".
func parseControl(ctl string) (lineKind, actions, string) {
	var a actions
	for i := range a {
		a[i] = actUndef
	}
	if strings.HasPrefix(ctl, "[") {
		if !strings.HasSuffix(ctl, "]") {
			return 0, a, "unclosed bracket control"
		}
		inner := strings.TrimSuffix(strings.TrimPrefix(ctl, "["), "]")
		fields := strings.Fields(inner)
		if len(fields) == 0 {
			return 0, a, "empty bracket control"
		}
		for _, f := range fields {
			key, val, ok := strings.Cut(f, "=")
			if !ok {
				return 0, a, fmt.Sprintf("control %q: expecting return value=action", f)
			}
			code := -1
			if key == "default" {
				code = numCodes
			} else {
				for c, name := range returnNames {
					if name == key {
						code = c
						break
					}
				}
			}
			if code < 0 {
				return 0, a, fmt.Sprintf("control %q: unknown return value %q", f, key)
			}
			var act action
			switch val {
			case "ignore":
				act = actIgnore
			case "ok":
				act = actOK
			case "done":
				act = actDone
			case "bad":
				act = actBad
			case "die":
				act = actDie
			case "reset":
				act = actReset
			default:
				n, err := strconv.Atoi(val)
				if err != nil || n <= 0 || strconv.Itoa(n) != val {
					return 0, a, fmt.Sprintf("control %q: unknown action %q", f, val)
				}
				act = action(n)
			}
			if code == numCodes {
				fill(&a, act)
			} else {
				a[code] = act
			}
		}
		fill(&a, actBad)
		return kindModule, a, ""
	}
	switch strings.ToLower(ctl) {
	case "required":
		a[codeSuccess], a[codeNewAuthtokReqd], a[codeIgnore] = actOK, actOK, actIgnore
		fill(&a, actBad)
	case "requisite":
		a[codeSuccess], a[codeNewAuthtokReqd], a[codeIgnore] = actOK, actOK, actIgnore
		fill(&a, actDie)
	case "optional":
		a[codeSuccess], a[codeNewAuthtokReqd] = actOK, actOK
		fill(&a, actIgnore)
	case "sufficient":
		a[codeSuccess], a[codeNewAuthtokReqd] = actDone, actDone
		fill(&a, actIgnore)
	case "include":
		return kindInclude, a, ""
	case "substack":
		return kindSubstack, a, ""
	default:
		return 0, a, fmt.Sprintf("unknown control %q", ctl)
	}
	return kindModule, a, ""
}
