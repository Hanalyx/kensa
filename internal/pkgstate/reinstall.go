package pkgstate

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/Hanalyx/kensa/api"
)

// The rollback of package_absent and apt_absent installs the removed
// package again. An install can add more than the package it names: its
// weak dependencies (Recommends) and any requirement no longer installed.
// The functions below let those handlers learn, before the removal, what
// installing the package again would add, refuse unless it is exactly the
// package, record the whole package database for the read-back, and
// reinstall with weak dependencies off.

// Pre-state keys the removal-side handlers record when the package is
// installed at capture. KeyInstalledSet holds the package database too.
const (
	// KeyReinstallPlan is what installing the package again adds.
	KeyReinstallPlan = "reinstall_plan"
	// KeyReinstallPlanError is why that plan could not be made; it
	// replaces KeyReinstallPlan.
	KeyReinstallPlanError = "reinstall_plan_error"
)

// planCaptured and planReinstall mark the reinstall plan's own lines.
const (
	planCaptured  = "kensa-plan-captured "
	planReinstall = "kensa-plan-reinstall "
)

// rpmReinstallPlanScript resolves, with dnf's resolver and weak
// dependencies off, erasing every installed package named argv[1] and
// installing each again at the same version from the configured
// repositories. It prints the installed packages, then what the resolution
// would install, reinstall and remove. A reinstall that adds nothing else
// lists each installed package as reinstalled and nothing as installed or
// removed. It holds no single quote, so it can be shell-quoted as is.
const rpmReinstallPlanScript = `import sys
def ident(p):
    return "%s-%s:%s-%s.%s" % (p.name, p.epoch, p.version, p.release, p.arch)
try:
    import dnf, hawkey
    b = dnf.Base()
    b.conf.read()
    b.conf.substitutions.update_from_etc(b.conf.installroot)
    b.read_all_repos()
    b.fill_sack(load_system_repo=True, load_available_repos=True)
    inst = b.sack.query().installed().filter(name=sys.argv[1]).run()
    g = hawkey.Goal(b.sack)
    out = []
    for p in inst:
        out.append("` + planCaptured + `" + ident(p))
        av = b.sack.query().available().filter(name=p.name, epoch=p.epoch, version=p.version, release=p.release, arch=p.arch).run()
        if not av:
            raise Exception("no configured repository offers " + ident(p))
        g.erase(p)
        g.install(av[0])
    if not inst:
        raise Exception(sys.argv[1] + " is not installed")
    if not g.run(ignore_weak_deps=True):
        raise Exception("; ".join(g.problems))
    for p in g.list_installs():
        out.append("` + planInstall + `" + ident(p))
    for p in g.list_reinstalls():
        out.append("` + planReinstall + `" + ident(p))
    for p in g.list_erasures() + g.list_upgrades() + g.list_downgrades() + g.list_obsoleted():
        out.append("` + planRemove + `" + ident(p))
except Exception as e:
    print("` + planError + `%s: %s" % (type(e).__name__, " ".join(str(e).split())))
    sys.exit(3)
for l in out:
    print(l)
`

// pyPrefix runs an inline Python script as root safely: from /, in
// isolated mode, so no module in the transport's working directory or the
// environment is imported. EL 8 runs dnf on platform-python; later releases
// on python3.
const pyPrefix = "LC_ALL=C; export LC_ALL; cd / || exit 1; " +
	"if [ -x /usr/libexec/platform-python ]; then _kpy=/usr/libexec/platform-python; else _kpy=python3; fi; "

// RPMReinstallPlan returns the command that resolves installing name again
// after its removal, without changing the host.
func RPMReinstallPlan(name string) (string, error) {
	if !rpmName.MatchString(name) {
		return "", fmt.Errorf("package name %q is not a plain package name", name)
	}
	return pyPrefix + "\"$_kpy\" -I -c '" + rpmReinstallPlanScript + "' '" + name + "'; echo \"" + planExit + "$?\"", nil
}

// ParseRPMReinstallPlan reads RPMReinstallPlan's answer. It returns the
// installed packages named name, which a reinstall restores, or a reason
// the reinstall would not restore exactly them: the resolution failed, or
// it would install another package or remove, replace or upgrade one.
func ParseRPMReinstallPlan(name string, res *api.CommandResult) (Plan, string) {
	lines, code, ok := markedLines(planExit, res)
	if !ok {
		return nil, fmt.Sprintf("the dependency resolution did not complete: %s", brief(append(strings.Split(strings.TrimSpace(res.Stdout), "\n"), res.Stderr)))
	}
	if code != 0 {
		return nil, fmt.Sprintf("the dependency resolution failed (exit %d): %s", code, brief(append(lines, res.Stderr)))
	}
	var captured, reinstall, extra []string
	for _, l := range lines {
		var id string
		var list *[]string
		switch {
		case strings.HasPrefix(l, planCaptured):
			id, list = strings.TrimPrefix(l, planCaptured), &captured
		case strings.HasPrefix(l, planReinstall):
			id, list = strings.TrimPrefix(l, planReinstall), &reinstall
		case strings.HasPrefix(l, planInstall):
			id, list = strings.TrimPrefix(l, planInstall), &extra
		case strings.HasPrefix(l, planRemove):
			id = strings.TrimPrefix(l, planRemove)
			if rpmIdent.MatchString(id) {
				return nil, "installing it again would also remove or replace " + id
			}
		}
		if list == nil || !rpmIdent.MatchString(id) {
			return nil, fmt.Sprintf("the dependency resolution printed %q", l)
		}
		*list = append(*list, id)
	}
	if len(extra) > 0 {
		sort.Strings(extra)
		return nil, "installing it again would also install " + strings.Join(extra, ", ")
	}
	sort.Strings(captured)
	sort.Strings(reinstall)
	for _, c := range captured {
		if rpmIdentName(c) != name {
			return nil, "the dependency resolution listed " + c + " as " + name
		}
	}
	if len(captured) == 0 || strings.Join(captured, "\n") != strings.Join(reinstall, "\n") {
		return nil, fmt.Sprintf("installing it again would not restore exactly %s: installed %s, reinstalled %s",
			name, strings.Join(captured, ", "), strings.Join(reinstall, ", "))
	}
	return Plan(captured), ""
}

// DpkgReinstallPlan returns the command that simulates installing
// name=ver, without recommends, against a copy of dpkg's status from which
// every name entry is removed: what apt would install once name is gone.
// It changes nothing on the host but a temporary directory it removes.
func DpkgReinstallPlan(name, ver string) (string, error) {
	if !debName.MatchString(name) || strings.Contains(name, ":") {
		return "", fmt.Errorf("package name %q is not a Debian package name without an architecture", name)
	}
	if !version.MatchString(ver) {
		return "", fmt.Errorf("captured version %q is not a package version", ver)
	}
	return "LC_ALL=C; export LC_ALL; _kt=$(mktemp -d) || exit 1; " +
		"awk -v n='" + name + "' 'BEGIN{RS=\"\";ORS=\"\\n\\n\"} {k=1; c=split($0,L,\"\\n\"); for(i=1;i<=c;i++) if (L[i]==\"Package: \" n) k=0; if (k) print}' " +
		"/var/lib/dpkg/status > \"$_kt/status\" && " +
		"apt-get -s -o Dir::State::status=\"$_kt/status\" install --no-install-recommends '" + name + "=" + ver + "'; " +
		"_kr=$?; rm -rf \"$_kt\"; echo \"" + planExit + "$_kr\"", nil
}

// ParseDpkgReinstallPlan reads DpkgReinstallPlan's answer. It returns the
// one package entry a reinstall restores, or a reason the reinstall would
// do anything else: install another package, or change an installed one.
func ParseDpkgReinstallPlan(name, ver string, res *api.CommandResult) (Plan, string) {
	plan, reason := ParseDpkgInstallPlan(name, res)
	if reason != "" {
		return nil, strings.Replace(reason, "installing it", "installing it again", 1)
	}
	if len(plan) != 1 {
		var others []string
		for _, p := range plan {
			if dpkgEntryName(p) != name {
				others = append(others, p)
			}
		}
		return nil, "installing it again would also install " + strings.Join(others, ", ")
	}
	if _, v, _ := strings.Cut(plan[0], " "); v != ver {
		return nil, "installing it again would install " + plan[0] + ", not version " + ver
	}
	return plan, ""
}

// CaptureRemoval records in data, for a package installed at capture, the
// package database, the account files (CaptureAccounts) and the plan for
// installing it again (ver is the
// captured dpkg version; rpm reads the installed versions itself). A
// database that cannot be read is an error; a plan that cannot be made is
// recorded as KeyReinstallPlanError, so Apply refuses before any change.
func CaptureRemoval(ctx context.Context, tr api.Transport, rpm bool, name, ver string, data map[string]interface{}) error {
	set, err := readSet(ctx, tr, rpm)
	if err != nil {
		return err
	}
	data[KeyInstalledSet] = set.Record()
	if err := CaptureAccounts(ctx, tr, data); err != nil {
		return err
	}
	var cmd string
	if rpm {
		cmd, err = RPMReinstallPlan(name)
	} else {
		cmd, err = DpkgReinstallPlan(name, ver)
	}
	if err != nil {
		data[KeyReinstallPlanError] = err.Error()
		return nil
	}
	res, err := tr.Run(ctx, cmd)
	if err != nil {
		return fmt.Errorf("reinstall plan transport error: %w", err)
	}
	var plan Plan
	var reason string
	if rpm {
		plan, reason = ParseRPMReinstallPlan(name, res)
	} else {
		plan, reason = ParseDpkgReinstallPlan(name, ver, res)
	}
	if reason != "" {
		data[KeyReinstallPlanError] = reason
	} else {
		data[KeyReinstallPlan] = plan.Record()
	}
	return nil
}

// ReinstallPlanOf reads the reinstall plan and the package database from a
// pre-state captured with the package installed. reason is why there is no
// usable plan: the capture could not make one, or recorded none.
func ReinstallPlanOf(rpm bool, data map[string]interface{}) (plan Plan, before Set, reason string) {
	if r, ok := data[KeyReinstallPlanError].(string); ok && r != "" {
		return nil, Set{}, r
	}
	before, okSet := SetFromRecord(rpm, data[KeyInstalledSet])
	plan, okPlan := PlanFromRecord(rpm, data[KeyReinstallPlan])
	if !okSet || !okPlan {
		return nil, Set{}, "the capture recorded no reinstall plan, so what a rollback would install is unknown"
	}
	return plan, before, ""
}

// ComparableRemoval is the restoration equivalence for package_absent and
// apt_absent: the reinstall plan is how the capture predicted a rollback,
// not host state, so it is left out; everything else, including the whole
// package database, must match.
func ComparableRemoval(pre, post map[string]interface{}, _ string) (map[string]interface{}, map[string]interface{}) {
	return withoutPlan(pre), withoutNewAccounts(pre, withoutPlan(post))
}

// RefuseUnplannedReinstall returns why a removal must be refused before any
// change, or nil: the capture made no reinstall plan, or the package
// database is no longer the captured one, so the plan no longer describes
// what a rollback would install. A database that cannot be read is
// refused too.
func RefuseUnplannedReinstall(ctx context.Context, tr api.Transport, rpm bool, data map[string]interface{}) error {
	_, before, reason := ReinstallPlanOf(rpm, data)
	if reason != "" {
		return fmt.Errorf("a rollback could not install it again exactly: %s", reason)
	}
	diff, err := CheckUnchanged(ctx, tr, rpm, before)
	if err != nil {
		return fmt.Errorf("the package database could not be read before the removal: %w", err)
	}
	if diff != "" {
		return fmt.Errorf("the package database changed since capture (%s), so what a rollback would install is no longer known", diff)
	}
	return nil
}
