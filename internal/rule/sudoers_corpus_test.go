package rule

import (
	"path"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// sudoersLegacyDropins are the only files a rule may remove from
// /etc/sudoers.d: the two Kensa wrote with mode 0644 in earlier versions.
var sudoersLegacyDropins = map[string]string{
	"/etc/sudoers.d/00-kensa-use-pty": "# Managed by Kensa.\nDefaults use_pty\n",
	"/etc/sudoers.d/00-kensa-logfile": "# Managed by Kensa.\nDefaults logfile=\"/var/log/sudo.log\"\n",
}

// sudoDefaultsRules pins the check each sudoers Defaults rule must use.
var sudoDefaultsRules = map[string]api.Params{
	"sudo-timestamp-timeout":   {"option": "timestamp_timeout", "max": 0},
	"sudo-timeout":             {"option": "timestamp_timeout", "max": 5},
	"sudo-use-pty":             {"option": "use_pty"},
	"sudo-logfile":             {"option": "logfile"},
	"sudo-reauth-not-disabled": {"option": "timestamp_timeout", "require_explicit": false},
}

// sudoersOptionRE finds a command check reading a sudoers Defaults option
// judged by sudo_defaults: through sudo -V, or by matching a Defaults line.
var sudoersOptionRE = regexp.MustCompile(`sudo -V|Defaults[^\n]*(timestamp_timeout|use_pty|logfile|authenticate)`)

func flatChecks(c api.Check) []api.Check {
	if len(c.Checks) == 0 {
		return []api.Check{c}
	}
	var out []api.Check
	for _, s := range c.Checks {
		out = append(out, flatChecks(s)...)
	}
	return out
}

func remediationSteps(r api.Remediation) []api.RemediationStep {
	if len(r.Steps) > 0 {
		return r.Steps
	}
	if r.Mechanism == "" {
		return nil
	}
	return []api.RemediationStep{{Mechanism: r.Mechanism, Params: r.Params}}
}

// stepPath is the file a remediation step writes or removes.
func stepPath(s api.RemediationStep) string {
	if p, ok := s.Params["path"].(string); ok {
		return p
	}
	dir, _ := s.Params["dir"].(string)
	file, _ := s.Params["file"].(string)
	if dir != "" || file != "" {
		return path.Join(dir, file)
	}
	return ""
}

// TestSudoersCorpusPairing pins how sudoers rules judge and write values:
// every Defaults rule reads through sudo_defaults, every write under
// /etc/sudoers.d is a 0440 root:root file_content that sudo reads last
// (zz-kensa-*, no '.' and no trailing '~', which #includedir skips), and the
// only removal is of Kensa's own two legacy names.
//
// @spec check-sudo-defaults
// @ac AC-12
func TestSudoersCorpusPairing(t *testing.T) {
	t.Run("check-sudo-defaults/AC-12", func(t *testing.T) {})
	corpus := loadCorpus(t)
	for id, want := range sudoDefaultsRules {
		r, ok := corpus[id]
		if !ok {
			t.Errorf("%s: missing from the corpus", id)
			continue
		}
		for i, impl := range r.Implementations {
			found := false
			for _, c := range flatChecks(impl.Check) {
				if c.Method != "sudo_defaults" {
					continue
				}
				found = true
				if id == "sudo-reauth-not-disabled" && c.Params["option"] == "authenticate" {
					// TestSudoReauthPolicy pins both halves of this compound check.
					continue
				}
				for k, v := range want {
					if c.Params[k] != v {
						t.Errorf("%s impl %d: sudo_defaults %s = %v, want %v", id, i, k, c.Params[k], v)
					}
				}
				for k := range c.Params {
					if _, ok := want[k]; !ok {
						t.Errorf("%s impl %d: unexpected sudo_defaults param %s", id, i, k)
					}
				}
			}
			if !found {
				t.Errorf("%s impl %d: check does not use sudo_defaults", id, i)
			}
		}
	}

	var writers []string
	for id, r := range corpus {
		for i, impl := range r.Implementations {
			for _, c := range flatChecks(impl.Check) {
				run, _ := c.Params["run"].(string)
				if c.Method == "command" && sudoersOptionRE.MatchString(run) {
					t.Errorf("%s impl %d: a command check reads a sudoers Defaults option; use sudo_defaults", id, i)
				}
			}
			for _, s := range remediationSteps(impl.Remediation) {
				p := stepPath(s)
				if !strings.HasPrefix(p, "/etc/sudoers.d/") {
					continue
				}
				base := path.Base(p)
				switch s.Mechanism {
				case "file_absent":
					if expected, known := sudoersLegacyDropins[p]; !known {
						t.Errorf("%s impl %d: removes %s, which is not one of Kensa's legacy drop-ins", id, i, p)
					} else if s.Params["expected_content"] != expected {
						t.Errorf("%s impl %d: %s must match the original managed file before removal", id, i, p)
					}
				case "file_content":
					writers = append(writers, id)
					if !strings.HasPrefix(base, "zz-kensa-") || strings.Contains(base, ".") || strings.HasSuffix(base, "~") {
						t.Errorf("%s impl %d: %s must be named zz-kensa-* with no '.' or trailing '~'", id, i, p)
					}
					if s.Params["mode"] != "0440" || s.Params["owner"] != "root" || s.Params["group"] != "root" {
						t.Errorf("%s impl %d: %s must be mode 0440 root:root, got %v %v:%v", id, i, p, s.Params["mode"], s.Params["owner"], s.Params["group"])
					}
					content, _ := s.Params["content"].(string)
					for _, l := range strings.Split(strings.TrimSuffix(content, "\n"), "\n") {
						if !strings.HasPrefix(l, "Defaults ") {
							t.Errorf("%s impl %d: %s line %q is not a Defaults entry", id, i, p, l)
						}
					}
				default:
					t.Errorf("%s impl %d: writes %s with %s; only file_content sets and captures the 0440 mode", id, i, p, s.Mechanism)
				}
			}
		}
	}
	sort.Strings(writers)
	if got := strings.Join(writers, ","); got != "sudo-logfile,sudo-timeout,sudo-timestamp-timeout,sudo-use-pty" {
		t.Errorf("rules writing /etc/sudoers.d = %s", got)
	}
}
