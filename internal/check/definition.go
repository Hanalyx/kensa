package check

import (
	"fmt"
	"strings"

	"github.com/Hanalyx/kensa/api"
)

// DefinitionProblems reports why a single check's definition is invalid in
// ways its parameter contract cannot express: a definition that asks for
// nothing to be checked, a parameter value of the wrong type that would
// otherwise read as a requirement, and a value that must never reach a
// shell command. An empty result means none was found.
//
// The same function runs at rule load (internal/rule) and before a check
// sends any command, so an invalid definition reports ERROR without reading
// the host (check-outcome-contract C-01, first row). Without it, these
// definitions passed: a service_state check with neither enabled nor active
// checked nothing and passed, a mount_option check with no options passed on
// any mounted file system, and an audit_rule_exists rule of comment lines
// only passed on any readable ruleset.
func DefinitionProblems(method string, params api.Params) []string {
	var out []string
	switch method {
	case "service_state":
		_, hasEnabled := params["enabled"]
		_, hasActive := params["active"]
		if !hasEnabled && !hasActive {
			out = append(out, "service_state asks for nothing: set 'enabled', 'active' or both")
		}
		for _, k := range []string{"enabled", "active"} {
			if v, ok := params[k]; ok {
				if _, isBool := v.(bool); !isBool {
					out = append(out, fmt.Sprintf("service_state param '%s' must be true or false, got %T %v", k, v, v))
				}
			}
		}
	case "mount_option":
		if v, ok := params["options"]; ok {
			if opts, err := stringSliceParam(params, "options"); err == nil && len(opts) == 0 {
				out = append(out, "mount_option asks for nothing: 'options' is empty")
			} else if err != nil {
				out = append(out, fmt.Sprintf("mount_option param 'options' must be a list of strings, got %T", v))
			}
		}
	case "audit_rule_exists":
		if v, ok := params["rule"]; ok {
			if s, isString := v.(string); isString && len(auditRequirementLines(s)) == 0 {
				out = append(out, "audit_rule_exists asks for nothing: 'rule' holds no rule line, only blank or comment lines")
			}
		}
	case "kernel_module_state":
		if v, ok := params["name"]; ok {
			if s, isString := v.(string); isString && !moduleName.MatchString(s) {
				out = append(out, fmt.Sprintf("kernel_module_state param 'name' %q is not a module name (letters, digits, '_' and '-' only)", s))
			}
		}
	}
	return out
}

// definitionError is the check error for an invalid definition.
func definitionError(method string, problems []string) error {
	return fmt.Errorf("check %s: invalid definition: %s", method, strings.Join(problems, "; "))
}

// auditRequirementLines returns the rule lines of an audit_rule_exists rule
// parameter: every line that is neither blank nor a comment.
func auditRequirementLines(rule string) []string {
	var reqs []string
	for _, line := range strings.Split(rule, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			reqs = append(reqs, line)
		}
	}
	return reqs
}
