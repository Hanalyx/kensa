package pamstack

import (
	"errors"
	"fmt"
	"strings"

	"github.com/Hanalyx/kensa/internal/valueguard"
)

// stringList reads a parameter given either as a YAML list of strings or as
// one string of blank-separated words. A missing parameter yields nil.
func stringList(params map[string]interface{}, key string) ([]string, error) {
	v, ok := params[key]
	if !ok || v == nil {
		return nil, nil
	}
	switch val := v.(type) {
	case string:
		return strings.Fields(val), nil
	case []string:
		return append([]string(nil), val...), nil
	case []interface{}:
		out := make([]string, 0, len(val))
		for _, item := range val {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("param %q: elements must be strings, got %T", key, item)
			}
			out = append(out, s)
		}
		return out, nil
	}
	return nil, fmt.Errorf("param %q must be a string or a list of strings, got %T", key, v)
}

// DecodeSpec validates the PAM check parameters before reading the service.
func DecodeSpec(params map[string]interface{}) (Spec, error) {
	var sp Spec
	for _, key := range []string{"service", "type", "module", "role", "failure_of", "control"} {
		if raw, ok := params[key]; ok {
			if v, valid := raw.(string); !valid || strings.TrimSpace(v) == "" {
				return sp, fmt.Errorf("param %q must be a nonempty string", key)
			}
		}
	}
	str := func(key string) string { s, _ := params[key].(string); return s }
	sp.Service, sp.Type, sp.Module = str("service"), strings.ToLower(str("type")), str("module")
	sp.Control, sp.Role, sp.FailureOf = str("control"), str("role"), str("failure_of")
	switch {
	case sp.Service == "":
		return sp, errors.New("missing required param 'service'")
	case sp.Module == "":
		return sp, errors.New("missing required param 'module'")
	case !validTypes[sp.Type]:
		return sp, fmt.Errorf("param 'type' must be auth, account, password or session, got %q", str("type"))
	case strings.Contains(sp.Service, "/") || sp.Service == "." || sp.Service == "..":
		return sp, fmt.Errorf("param 'service' must name a file in %s, got %q", PAMDir, sp.Service)
	}
	var err error
	lists := map[string]*[]string{"match": &sp.Match, "args": &sp.Args, "allow_args": &sp.AllowArgs, "before": &sp.Before}
	for key, dst := range lists {
		if *dst, err = stringList(params, key); err != nil {
			return sp, err
		}
	}
	if _, ok := params["allow_args"]; ok && sp.AllowArgs == nil {
		sp.AllowArgs = []string{}
	}
	bypass, err := stringList(params, "bypass")
	if err != nil {
		return sp, err
	}
	for _, b := range bypass {
		mod, outcome, qualified := strings.Cut(b, ":")
		if mod == "" || (qualified && outcome == "") {
			return sp, fmt.Errorf("param bypass: invalid routing %q", b)
		}
		switch outcome {
		case "", "success", "fail", "ignore":
		default:
			return sp, fmt.Errorf("param 'bypass': %q: outcome must be success, fail or ignore", b)
		}
		sp.Bypass = append(sp.Bypass, Bypass{Module: mod, Outcome: outcome})
	}
	switch sp.Role {
	case "", RoleGate, RoleGrants:
		if sp.FailureOf != "" {
			return sp, errors.New("param 'failure_of' needs role after_failure_of")
		}
	case RoleAfterFailureOf:
		if sp.FailureOf == "" {
			return sp, errors.New("role after_failure_of needs param 'failure_of'")
		}
	default:
		return sp, fmt.Errorf("param 'role' must be gate, after_failure_of or grants, got %q", sp.Role)
	}
	if sp.Control != "" {
		if kind, _, perr := parseControl(sp.Control); perr != "" || kind != kindModule {
			return sp, fmt.Errorf("param 'control': %q is not a module control", sp.Control)
		}
	}
	fields := map[string]string{"service": sp.Service, "type": sp.Type, "module": sp.Module, "control": sp.Control, "failure_of": sp.FailureOf}
	for name, words := range map[string][]string{"match": sp.Match, "args": sp.Args, "allow_args": sp.AllowArgs, "before": sp.Before, "bypass": bypass} {
		for i, w := range words {
			fields[fmt.Sprintf("%s[%d]", name, i)] = w
			if w == "" || strings.ContainsAny(w, " \t") {
				return sp, fmt.Errorf("param %q: %q must be one word", name, w)
			}
		}
	}
	if err := valueguard.NoControlCharsIn(fields); err != nil {
		return sp, err
	}
	for _, w := range []string{sp.Module, sp.FailureOf} {
		if strings.ContainsAny(w, " \t") {
			return sp, fmt.Errorf("module %q must be one word", w)
		}
	}
	return sp, nil
}
