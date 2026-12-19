package pkgstate

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Hanalyx/kensa/api"
)

// An install can add more than the package it names: dependencies, weak
// dependencies or recommends, and on RPM hosts the repository signing key
// rpm imports in the same transaction. Removing only the named package
// leaves the rest behind. The functions below let package_present and
// apt_present learn, before the install, exactly which packages it will add
// (its plan), record the whole package database, check after the install
// that it added exactly the plan, and remove exactly what it added and
// nothing that was installed before.

const (
	setExit     = "kensa-set-exit "
	planExit    = "kensa-plan-exit "
	planInstall = "kensa-plan-install "
	planRemove  = "kensa-plan-remove "
	planError   = "kensa-plan-error "
)

// RPMSetQuery lists every package in the rpm database, one
// "INSTALLTID NAME-EPOCH:VERSION-RELEASE.ARCH" line each (the identity
// format the install plan uses), then the exit marker.
const RPMSetQuery = "LC_ALL=C; export LC_ALL; " +
	"rpm -qa --qf '%{INSTALLTID} %{NAME}-%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\\n'; echo \"" + setExit + "$?\""

// DpkgSetQuery lists every package dpkg knows, one
// "STATUS-ABBREV|NAME:ARCH|VERSION" line each, then the exit marker.
const DpkgSetQuery = "LC_ALL=C; export LC_ALL; " +
	"dpkg-query -W -f='${db:Status-Abbrev}|${Package}:${Architecture}|${Version}\\n'; echo \"" + setExit + "$?\""

// rpmIdent is NAME-EPOCH:VERSION-RELEASE.ARCH; rpm names hold no colon.
var rpmIdent = regexp.MustCompile(`^([^\s:]+)-([0-9]+):([^\s:]+)$`)

// rpmSetLine is one RPMSetQuery line.
var rpmSetLine = regexp.MustCompile(`^([0-9]+) (\S+)$`)

// dpkgKey is NAME:ARCH.
var dpkgKey = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]*:[a-z0-9-]+$`)

// Set is a package database listing. For rpm it maps each identity to its
// INSTALLTID (empty when read back from a record); for dpkg it maps each
// NAME:ARCH to "STATUS VERSION", STATUS being the trimmed db:Status-Abbrev.
// A dpkg package whose status is not-installed is left out, so a package
// dpkg has forgotten and one it lists as not installed read the same.
type Set struct {
	RPM     bool
	Entries map[string]string
}

// Record is the Set as a pre-state value: its sorted lines, an rpm identity
// or a dpkg "NAME:ARCH STATUS VERSION" each. The rpm INSTALLTID is left
// out: it identifies a transaction, not a state.
func (s Set) Record() []interface{} {
	lines := make([]string, 0, len(s.Entries))
	for k, v := range s.Entries {
		if s.RPM {
			lines = append(lines, k)
		} else {
			lines = append(lines, k+" "+v)
		}
	}
	sort.Strings(lines)
	out := make([]interface{}, len(lines))
	for i, l := range lines {
		out[i] = l
	}
	return out
}

// SetFromRecord reads a Set back from its Record. It reports false for
// anything Record could not have written.
func SetFromRecord(rpm bool, v interface{}) (Set, bool) {
	list, ok := v.([]interface{})
	if !ok || len(list) == 0 {
		return Set{}, false
	}
	s := Set{RPM: rpm, Entries: make(map[string]string, len(list))}
	for _, item := range list {
		line, ok := item.(string)
		if !ok {
			return Set{}, false
		}
		key, val := line, ""
		if rpm {
			if !rpmIdent.MatchString(line) {
				return Set{}, false
			}
		} else {
			var found bool
			key, val, found = strings.Cut(line, " ")
			if !found || !dpkgKey.MatchString(key) || val == "" {
				return Set{}, false
			}
		}
		if _, dup := s.Entries[key]; dup {
			return Set{}, false
		}
		s.Entries[key] = val
	}
	return s, true
}

// markedLines splits stdout at its last line, which must be marker followed
// by the exit code; nothing may follow it.
func markedLines(marker string, res *api.CommandResult) (lines []string, code int, ok bool) {
	out := strings.TrimSuffix(res.Stdout, "\n")
	all := strings.Split(out, "\n")
	last := all[len(all)-1]
	if !strings.HasPrefix(last, marker) {
		return nil, 0, false
	}
	code, err := strconv.Atoi(strings.TrimPrefix(last, marker))
	if err != nil {
		return nil, 0, false
	}
	return all[:len(all)-1], code, true
}

// ParseRPMSet reads RPMSetQuery's answer. Anything but a non-empty list of
// well-formed, distinct lines with exit 0 is an error.
func ParseRPMSet(res *api.CommandResult) (Set, error) {
	lines, code, ok := markedLines(setExit, res)
	if !ok || code != 0 || len(lines) == 0 {
		return Set{}, incomplete("rpm could not list the installed packages (exit %d): %s", code, brief(append(lines, res.Stderr)))
	}
	s := Set{RPM: true, Entries: make(map[string]string, len(lines))}
	for _, l := range lines {
		m := rpmSetLine.FindStringSubmatch(l)
		if m == nil || !rpmIdent.MatchString(m[2]) {
			return Set{}, incomplete("rpm listed an installed package as %q", l)
		}
		if _, dup := s.Entries[m[2]]; dup {
			return Set{}, incomplete("rpm listed %s twice", m[2])
		}
		s.Entries[m[2]] = m[1]
	}
	return s, nil
}

// ParseDpkgSet reads DpkgSetQuery's answer, as ParseRPMSet does.
func ParseDpkgSet(res *api.CommandResult) (Set, error) {
	lines, code, ok := markedLines(setExit, res)
	if !ok || code != 0 || len(lines) == 0 {
		return Set{}, incomplete("dpkg-query could not list the installed packages (exit %d): %s", code, brief(append(lines, res.Stderr)))
	}
	s := Set{Entries: make(map[string]string, len(lines))}
	for _, l := range lines {
		f := strings.Split(l, "|")
		if len(f) != 3 || len(f[0]) != 3 || !dpkgKey.MatchString(f[1]) || strings.ContainsAny(f[2], " \t") {
			return Set{}, incomplete("dpkg-query listed a package as %q", l)
		}
		if f[0][1] == 'n' {
			continue
		}
		if f[2] == "" {
			return Set{}, incomplete("dpkg-query listed %s with no version", f[1])
		}
		if _, dup := s.Entries[f[1]]; dup {
			return Set{}, incomplete("dpkg-query listed %s twice", f[1])
		}
		s.Entries[f[1]] = strings.TrimSpace(f[0]) + " " + f[2]
	}
	if len(s.Entries) == 0 {
		return Set{}, incomplete("dpkg-query listed no installed package")
	}
	return s, nil
}

// rpmPlanScript resolves installing argv[1] with dnf's own resolver, as
// `dnf install` would on this host, and prints every package the
// transaction would install and every package it would remove or replace.
// It holds no single quote, so it can be shell-quoted as is.
const rpmPlanScript = `import sys
def ident(p):
    return "%s-%s:%s-%s.%s" % (p.name, p.epoch, p.version, p.release, p.arch)
try:
    import dnf
    b = dnf.Base()
    b.conf.read()
    b.conf.substitutions.update_from_etc(b.conf.installroot)
    b.read_all_repos()
    b.fill_sack(load_system_repo=True, load_available_repos=True)
    b.install(sys.argv[1])
    b.resolve()
    ins = sorted(ident(p) for p in b.transaction.install_set)
    rem = sorted(ident(p) for p in b.transaction.remove_set)
except Exception as e:
    print("` + planError + `%s: %s" % (type(e).__name__, " ".join(str(e).split())))
    sys.exit(3)
for p in ins:
    print("` + planInstall + `" + p)
for p in rem:
    print("` + planRemove + `" + p)
`

// RPMInstallPlan returns the command that resolves installing name with
// dnf's resolver, without changing the host (see pyPrefix).
func RPMInstallPlan(name string) (string, error) {
	if !rpmName.MatchString(name) {
		return "", fmt.Errorf("package name %q is not a plain package name", name)
	}
	return pyPrefix + "\"$_kpy\" -I -c '" + rpmPlanScript + "' '" + name + "'; echo \"" + planExit + "$?\"", nil
}

// Plan is the packages an install will add: rpm identities, or dpkg
// "NAME:ARCH VERSION" lines, sorted.
type Plan []string

// Record is the Plan as a pre-state value.
func (p Plan) Record() []interface{} {
	out := make([]interface{}, len(p))
	for i, s := range p {
		out[i] = s
	}
	return out
}

// PlanFromRecord reads a Plan back from its Record.
func PlanFromRecord(rpm bool, v interface{}) (Plan, bool) {
	list, ok := v.([]interface{})
	if !ok || len(list) == 0 {
		return nil, false
	}
	p := make(Plan, 0, len(list))
	seen := map[string]bool{}
	for _, item := range list {
		s, ok := item.(string)
		if !ok || seen[s] {
			return nil, false
		}
		if rpm && !rpmIdent.MatchString(s) {
			return nil, false
		}
		if !rpm {
			k, v, found := strings.Cut(s, " ")
			if !found || !dpkgKey.MatchString(k) || !version.MatchString(v) {
				return nil, false
			}
		}
		seen[s] = true
		p = append(p, s)
	}
	return p, true
}

// rpmIdentName is the package name in an rpm identity.
func rpmIdentName(ident string) string {
	m := rpmIdent.FindStringSubmatch(ident)
	if m == nil {
		return ""
	}
	return m[1]
}

// ParseRPMInstallPlan reads RPMInstallPlan's answer. It returns the plan,
// or a reason the install could not be planned exactly: the resolver failed
// or did not run, its output is not the expected list, the list does not
// install name, or the install would also remove or replace an installed
// package (an upgrade, an obsolete or a conflict), which removing packages
// could not undo.
func ParseRPMInstallPlan(name string, res *api.CommandResult) (Plan, string) {
	lines, code, ok := markedLines(planExit, res)
	if !ok {
		return nil, fmt.Sprintf("the dependency resolution did not complete: %s", brief(append(strings.Split(strings.TrimSpace(res.Stdout), "\n"), res.Stderr)))
	}
	if code != 0 {
		return nil, fmt.Sprintf("the dependency resolution failed (exit %d): %s", code, brief(append(lines, res.Stderr)))
	}
	var plan, removed []string
	for _, l := range lines {
		switch {
		case strings.HasPrefix(l, planInstall) && rpmIdent.MatchString(strings.TrimPrefix(l, planInstall)):
			plan = append(plan, strings.TrimPrefix(l, planInstall))
		case strings.HasPrefix(l, planRemove) && rpmIdent.MatchString(strings.TrimPrefix(l, planRemove)):
			removed = append(removed, strings.TrimPrefix(l, planRemove))
		default:
			return nil, fmt.Sprintf("the dependency resolution printed %q", l)
		}
	}
	if len(removed) > 0 {
		return nil, "installing it would also remove or replace installed packages: " + strings.Join(removed, ", ")
	}
	return checkPlan(name, plan, rpmIdentName)
}

// checkPlan requires a sorted plan of distinct entries that installs name.
func checkPlan(name string, plan []string, nameOf func(string) string) (Plan, string) {
	sort.Strings(plan)
	target := false
	for i, p := range plan {
		if i > 0 && plan[i-1] == p {
			return nil, "the dependency resolution listed " + p + " twice"
		}
		target = target || nameOf(p) == name
	}
	if !target {
		return nil, "the dependency resolution does not install " + name
	}
	return Plan(plan), ""
}

// DpkgInstallPlan returns the command that simulates installing name with
// apt-get, without changing the host.
func DpkgInstallPlan(name string) (string, error) {
	if !debName.MatchString(name) {
		return "", fmt.Errorf("package name %q is not a Debian package name", name)
	}
	return "LC_ALL=C; export LC_ALL; apt-get -s install '" + name + "'; echo \"" + planExit + "$?\"", nil
}

var (
	aptInst    = regexp.MustCompile(`^Inst (\S+) \((\S+) .*\[([a-z0-9-]+)\]\)$`)
	aptUpgrade = regexp.MustCompile(`^Inst (\S+) \[[^\]]*\] \(`)
	aptConf    = regexp.MustCompile(`^Conf (\S+) \((\S+) .*\[([a-z0-9-]+)\]\)$`)
)

// dpkgPlanEntry is "NAME:ARCH VERSION" for an apt-get -s line's name,
// version and architecture; apt writes a foreign package as NAME:ARCH.
func dpkgPlanEntry(name, ver, arch string) (string, bool) {
	base, _, _ := strings.Cut(name, ":")
	key := base + ":" + arch
	if !dpkgKey.MatchString(key) || !version.MatchString(ver) {
		return "", false
	}
	return key + " " + ver, true
}

// dpkgEntryName is the package name in a dpkg plan entry.
func dpkgEntryName(entry string) string {
	name, _, _ := strings.Cut(entry, ":")
	return name
}

// ParseDpkgInstallPlan reads DpkgInstallPlan's answer, as
// ParseRPMInstallPlan does. Every Inst line must install a package that is
// not installed, every one must be configured, and there must be no Remv or
// Purg line.
func ParseDpkgInstallPlan(name string, res *api.CommandResult) (Plan, string) {
	lines, code, ok := markedLines(planExit, res)
	if !ok {
		return nil, fmt.Sprintf("apt could not plan the install: %s", brief(append(strings.Split(strings.TrimSpace(res.Stdout), "\n"), res.Stderr)))
	}
	if code != 0 {
		return nil, fmt.Sprintf("apt could not plan the install (exit %d): %s", code, brief([]string{res.Stderr}))
	}
	var inst, conf, other []string
	for _, l := range lines {
		switch {
		case aptUpgrade.MatchString(l):
			other = append(other, "upgrades "+aptUpgrade.FindStringSubmatch(l)[1])
		case strings.HasPrefix(l, "Inst "):
			m := aptInst.FindStringSubmatch(l)
			e, ok := "", m != nil
			if ok {
				e, ok = dpkgPlanEntry(m[1], m[2], m[3])
			}
			if !ok {
				return nil, fmt.Sprintf("apt-get -s printed %q", l)
			}
			inst = append(inst, e)
		case strings.HasPrefix(l, "Conf "):
			m := aptConf.FindStringSubmatch(l)
			e, ok := "", m != nil
			if ok {
				e, ok = dpkgPlanEntry(m[1], m[2], m[3])
			}
			if !ok {
				return nil, fmt.Sprintf("apt-get -s printed %q", l)
			}
			conf = append(conf, e)
		case strings.HasPrefix(l, "Remv ") || strings.HasPrefix(l, "Purg "):
			verb := "removes "
			if strings.HasPrefix(l, "Purg ") {
				verb = "purges "
			}
			other = append(other, verb+strings.Fields(l)[1])
		}
	}
	if len(other) > 0 {
		return nil, "installing it would also change installed packages: " + strings.Join(other, ", ")
	}
	sort.Strings(inst)
	sort.Strings(conf)
	if strings.Join(inst, "\n") != strings.Join(conf, "\n") {
		return nil, "apt-get -s does not configure every package it installs"
	}
	names := map[string]bool{}
	for _, e := range inst {
		if names[dpkgEntryName(e)] {
			return nil, "apt-get -s installs " + dpkgEntryName(e) + " for more than one architecture"
		}
		names[dpkgEntryName(e)] = true
	}
	return checkPlan(name, inst, dpkgEntryName)
}

// CheckRPMInstall compares the rpm database after an install with the one
// before it. It returns "" when the install added exactly the plan, plus at
// most keys (the signing keys attributed to the install, AttributeKeys), and
// removed or replaced nothing; otherwise it names the difference.
func CheckRPMInstall(plan Plan, before, after Set, keys map[string]bool) string {
	want := map[string]bool{}
	for _, p := range plan {
		want[p] = true
	}
	added := Added(before, after)
	var extra, missing, gone []string
	for _, a := range added {
		if !want[a] && !keys[a] {
			extra = append(extra, a)
		}
	}
	for _, p := range plan {
		if _, ok := after.Entries[p]; !ok {
			missing = append(missing, p)
		}
	}
	for k := range before.Entries {
		if _, ok := after.Entries[k]; !ok {
			gone = append(gone, k)
		}
	}
	return describeDifference(extra, missing, gone)
}

// CandidateKeys is the gpg-pubkey entries after holds that before does not,
// with an INSTALLTID no later than the latest of the installed plan members:
// keys rpm may have imported to verify this install, before its transaction
// ran. rpm 4.14 (EL 8) gives an imported key its own, earlier INSTALLTID;
// later rpm gives it the transaction's. Apply refuses unless the database
// is still the captured one just before it installs. A candidate is the
// install's only when AttributeKeys matches it to a package's signer.
func CandidateKeys(plan Plan, before, after Set) map[string]bool {
	var last int64
	for _, p := range plan {
		if tid, err := strconv.ParseInt(after.Entries[p], 10, 64); err == nil && tid > last {
			last = tid
		}
	}
	keys := map[string]bool{}
	if last == 0 {
		return keys
	}
	for k, v := range after.Entries {
		tid, err := strconv.ParseInt(v, 10, 64)
		if _, had := before.Entries[k]; !had && rpmIdentName(k) == "gpg-pubkey" && err == nil && tid <= last {
			keys[k] = true
		}
	}
	return keys
}

// Unchanged returns "" when now lists the same packages as the capture
// (for dpkg, with the same status and version); otherwise the difference.
func Unchanged(captured, now Set) string {
	var gone []string
	for k, v := range captured.Entries {
		if n, ok := now.Entries[k]; !ok || (!captured.RPM && n != v) {
			gone = append(gone, k)
		}
	}
	var added []string
	for k := range now.Entries {
		if _, ok := captured.Entries[k]; !ok {
			added = append(added, k)
		}
	}
	var parts []string
	if len(added) > 0 {
		sort.Strings(added)
		parts = append(parts, "new: "+strings.Join(added, ", "))
	}
	if len(gone) > 0 {
		sort.Strings(gone)
		parts = append(parts, "removed or changed: "+strings.Join(gone, ", "))
	}
	return strings.Join(parts, "; ")
}

// Added is the entries after holds that before does not hold with the same
// value, sorted.
func Added(before, after Set) []string {
	var out []string
	for k, v := range after.Entries {
		if b, ok := before.Entries[k]; !ok || (!before.RPM && b != v) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// CheckDpkgInstall is CheckRPMInstall for dpkg: every plan member must now
// be installed at its planned version, and no other package may have
// changed status or version.
func CheckDpkgInstall(plan Plan, before, after Set) string {
	want := map[string]string{}
	for _, p := range plan {
		k, v, _ := strings.Cut(p, " ")
		want[k] = "ii " + v
	}
	var extra, missing, gone []string
	for _, k := range Added(before, after) {
		if _, ok := want[k]; !ok {
			extra = append(extra, k)
		}
	}
	for k, v := range want {
		if after.Entries[k] != v {
			missing = append(missing, k)
		}
	}
	for k := range before.Entries {
		if _, ok := after.Entries[k]; !ok {
			gone = append(gone, k)
		}
	}
	return describeDifference(extra, missing, gone)
}

func describeDifference(extra, missing, gone []string) string {
	var parts []string
	for _, d := range []struct {
		what string
		list []string
	}{{"added or changed packages outside its plan", extra}, {"did not install as planned", missing}, {"removed or replaced", gone}} {
		if len(d.list) > 0 {
			sort.Strings(d.list)
			parts = append(parts, d.what+": "+strings.Join(d.list, ", "))
		}
	}
	return strings.Join(parts, "; ")
}

// RPMRollbackTargets is what undoing an install removes: the plan members
// installed now that the capture did not list, and keys, the signing keys
// attributed to the install (AttributeKeys). A package the capture listed
// is never among them.
func RPMRollbackTargets(plan Plan, before, now Set, keys map[string]bool) []string {
	var out []string
	for _, p := range plan {
		_, had := before.Entries[p]
		if _, has := now.Entries[p]; has && !had {
			out = append(out, p)
		}
	}
	for k := range keys {
		if _, had := before.Entries[k]; !had {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// RPMRemove returns the command that removes exactly targets (rpm
// identities): rpm -e removes the named packages and nothing else, and
// removes none of them when that would break another installed package.
func RPMRemove(targets []string) (string, error) {
	args := make([]string, 0, len(targets))
	for _, t := range targets {
		m := rpmIdent.FindStringSubmatch(t)
		if m == nil {
			return "", fmt.Errorf("%q is not a package identity", t)
		}
		arg := m[1] + "-" + m[3]
		if m[1] == "gpg-pubkey" {
			arg = strings.TrimSuffix(arg, ".(none)")
		}
		if !version.MatchString(arg) {
			return "", fmt.Errorf("%q is not a package identity", t)
		}
		args = append(args, "'"+arg+"'")
	}
	return "LC_ALL=C; export LC_ALL; rpm -e " + strings.Join(args, " "), nil
}

// DpkgRollbackTargets is what undoing an apt install removes: remove holds
// the plan members installed now that the capture did not list as
// installed (absent, or with only configuration files left); purge holds
// the plan members dpkg knows now that the capture did not list at all, so
// their configuration files go too. A package installed at capture is in
// neither.
func DpkgRollbackTargets(plan Plan, before, now Set) (remove, purge []string) {
	for _, p := range plan {
		k, _, _ := strings.Cut(p, " ")
		b, had := before.Entries[k]
		n, has := now.Entries[k]
		if !has || (had && !configOnly(b)) {
			continue
		}
		if !configOnly(n) {
			remove = append(remove, dpkgEntryName(p))
		}
		if !had {
			purge = append(purge, dpkgEntryName(p))
		}
	}
	return remove, purge
}

// configOnly reports a dpkg "STATUS VERSION" whose status is config-files.
func configOnly(entry string) bool {
	return len(entry) > 1 && entry[1] == 'c'
}

// DpkgRemovalSim returns the command that simulates removing names.
func DpkgRemovalSim(names []string) (string, error) {
	q, err := debArgs(names)
	if err != nil {
		return "", err
	}
	return "LC_ALL=C; export LC_ALL; apt-get -s remove " + q + "; echo \"" + planExit + "$?\"", nil
}

// ParseDpkgRemovalSim returns "" when removing names would remove exactly
// names and change nothing else; otherwise the reason.
func ParseDpkgRemovalSim(names []string, res *api.CommandResult) string {
	lines, code, ok := markedLines(planExit, res)
	if !ok || code != 0 {
		return fmt.Sprintf("apt could not plan the removal (exit %d): %s", code, brief([]string{res.Stderr}))
	}
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	got := map[string]bool{}
	var other []string
	for _, l := range lines {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "Remv":
			base, _, _ := strings.Cut(f[1], ":")
			if want[base] && !got[base] {
				got[base] = true
				continue
			}
			other = append(other, "removes "+f[1])
		case "Inst", "Conf", "Purg":
			other = append(other, strings.ToLower(f[0])+" "+f[1])
		}
	}
	for n := range want {
		if !got[n] {
			other = append(other, "keeps "+n)
		}
	}
	if len(other) > 0 {
		sort.Strings(other)
		return "removing what the install added would also change other packages: " + strings.Join(other, ", ")
	}
	return ""
}

// DpkgRemove returns the command that removes remove and then purges
// purge, so a package the install added leaves no configuration files.
func DpkgRemove(remove, purge []string) (string, error) {
	cmd := "LC_ALL=C; export LC_ALL; DEBIAN_FRONTEND=noninteractive; export DEBIAN_FRONTEND"
	if len(remove) > 0 {
		q, err := debArgs(remove)
		if err != nil {
			return "", err
		}
		cmd += "; apt-get remove -y " + q
	}
	if len(purge) > 0 {
		q, err := debArgs(purge)
		if err != nil {
			return "", err
		}
		if len(remove) > 0 {
			cmd += " &&"
		} else {
			cmd += ";"
		}
		cmd += " dpkg --purge " + q
	}
	return cmd, nil
}

func debArgs(names []string) (string, error) {
	q := make([]string, len(names))
	for i, n := range names {
		if !debName.MatchString(n) {
			return "", fmt.Errorf("package name %q is not a Debian package name", n)
		}
		q[i] = "'" + n + "'"
	}
	return strings.Join(q, " "), nil
}

// AddedPlanMembers is the plan members after holds that before does not,
// sorted: the packages the install added from its plan.
func AddedPlanMembers(plan Plan, before, after Set) []string {
	var out []string
	for _, p := range plan {
		_, had := before.Entries[p]
		if _, has := after.Entries[p]; has && !had {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

const (
	sigMark = "kensa-sig "
	sigExit = "kensa-sig-exit "
)

// sigFormat prints a package's identity and the four signature tags rpm
// may set, each as its pgpsig text or "-". rpm 4.14, 4.16 and 4.19 (EL 8,
// 9, 10) set RSAHEADER on an RSA-signed package; its text ends "Key ID"
// and the signer's 16 hex digits.
const sigFormat = sigMark + "%{NAME}-%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}" +
	" |%|RSAHEADER?{%{RSAHEADER:pgpsig}}:{-}|" +
	" |%|DSAHEADER?{%{DSAHEADER:pgpsig}}:{-}|" +
	" |%|SIGPGP?{%{SIGPGP:pgpsig}}:{-}|" +
	" |%|SIGGPG?{%{SIGGPG:pgpsig}}:{-}|\\n"

var sigKeyID = regexp.MustCompile(`Key ID ([0-9a-f]{16})\b`)

// RPMSignerQuery returns the command that reads the signer of each package
// in idents (rpm identities) from the rpm database.
func RPMSignerQuery(idents []string) (string, error) {
	args := make([]string, 0, len(idents))
	for _, id := range idents {
		m := rpmIdent.FindStringSubmatch(id)
		arg := ""
		if m != nil {
			arg = m[1] + "-" + m[3]
		}
		if m == nil || !version.MatchString(arg) {
			return "", fmt.Errorf("%q is not a package identity", id)
		}
		args = append(args, "'"+arg+"'")
	}
	return "LC_ALL=C; export LC_ALL; rpm -q --qf '" + sigFormat + "' " + strings.Join(args, " ") + "; echo \"" + sigExit + "$?\"", nil
}

// ParseRPMSigners reads RPMSignerQuery's answer for idents. It returns each
// package's signer as the last 8 hex digits of its key ID, the form a
// gpg-pubkey's VERSION takes, or a reason when the answer is incomplete or
// any package's signature cannot be read, or rpm lists a package it was not
// asked for: then no key may be attributed.
func ParseRPMSigners(idents []string, res *api.CommandResult) (map[string]string, string) {
	lines, code, ok := markedLines(sigExit, res)
	if !ok || code != 0 {
		return nil, fmt.Sprintf("rpm could not read the package signatures (exit %d): %s", code, brief(append(lines, res.Stderr)))
	}
	asked := map[string]bool{}
	for _, id := range idents {
		asked[id] = true
	}
	signer := map[string]string{}
	for _, l := range lines {
		rest, found := strings.CutPrefix(l, sigMark)
		if !found {
			return nil, fmt.Sprintf("rpm printed %q", l)
		}
		ident, tags, _ := strings.Cut(rest, " ")
		if !asked[ident] {
			return nil, "rpm listed " + ident + ", which was not asked for"
		}
		m := sigKeyID.FindStringSubmatch(tags)
		if m == nil {
			// No key ID: the package is left without a signer, which the
			// check below reports.
			continue
		}
		if prev, dup := signer[ident]; dup && prev != m[1][8:] {
			return nil, "rpm listed " + ident + " with two signers"
		}
		signer[ident] = m[1][8:]
	}
	for _, id := range idents {
		if _, ok := signer[id]; !ok {
			return nil, "the signature of " + id + " could not be read"
		}
	}
	return signer, ""
}

// AttributeKeys is the candidate keys whose VERSION (lowercase) is the
// signer of at least one of the packages signer lists: the keys the install
// needed. A candidate no added package was signed by is not the install's.
func AttributeKeys(candidates map[string]bool, signer map[string]string) map[string]bool {
	by := map[string]bool{}
	for _, s := range signer {
		by[s] = true
	}
	out := map[string]bool{}
	for k := range candidates {
		m := rpmIdent.FindStringSubmatch(k)
		if m == nil {
			continue
		}
		ver, _, _ := strings.Cut(m[3], "-")
		if by[strings.ToLower(ver)] {
			out[k] = true
		}
	}
	return out
}
