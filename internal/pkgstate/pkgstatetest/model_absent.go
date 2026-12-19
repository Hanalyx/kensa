package pkgstatetest

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Hanalyx/kensa/api"
)

// The removal side of the Model: the removal check, the reinstall plan, the
// removal and the reinstall package_absent and apt_absent send.

// absentCommand answers cmd when it is a removal-side command, and reports
// whether it was one. It must be asked before the install-side cases: the
// reinstall plan script also names the install marker.
func (m *Model) absentCommand(cmd string, args []string, last string) (*api.CommandResult, bool) {
	switch {
	case strings.Contains(cmd, "kensa-plan-reinstall"):
		defer m.afterPlan()
		return m.rpmReinstallPlan(last), true
	case strings.Contains(cmd, "Dir::State::status"):
		defer m.afterPlan()
		return m.aptReinstallPlan(last), true
	case strings.Contains(cmd, "rpm -e --test"):
		return m.rpmRemovalCheck(args), true
	case strings.Contains(cmd, "apt-cache madison"):
		return m.aptRemovalCheck(args[0]), true
	case strings.HasPrefix(cmd, "dnf remove -y ") || strings.HasPrefix(cmd, "DEBIAN_FRONTEND=noninteractive apt-get remove -y "):
		m.removeNamed(last)
		return &api.CommandResult{}, true
	case strings.HasPrefix(cmd, "dnf install -y ") && m.isRemoved(last):
		m.reinstall(args, !strings.Contains(cmd, "install_weak_deps=False"))
		return &api.CommandResult{}, true
	case strings.Contains(cmd, "apt-get install -y ") && strings.Contains(last, "="):
		n, _, _ := strings.Cut(last, "=")
		if m.isRemoved(n) {
			m.reinstall([]string{n}, !strings.Contains(cmd, "--no-install-recommends"))
			return &api.CommandResult{}, true
		}
	}
	return nil, false
}

// named is every database entry whose package name is name.
func (m *Model) named(name string) []string {
	var out []string
	for k, v := range m.Installed {
		if m.RPM {
			if p := modelIdent.FindStringSubmatch(k); p != nil && p[1] == name {
				out = append(out, k)
			}
			continue
		}
		if n, _, _ := strings.Cut(k, ":"); n == name && v[1] != 'c' {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func (m *Model) rpmRemovalCheck(args []string) *api.CommandResult {
	name, nevra := args[0], args[len(args)-1]
	var b strings.Builder
	b.WriteString("kensa-deps-exit 0\n")
	for _, k := range m.named(name) {
		p := modelIdent.FindStringSubmatch(k)
		if v := p[1] + "-" + p[3] + "-" + p[4] + "." + p[5]; v == nevra {
			b.WriteString("kensa-avail " + v + "\n")
		}
	}
	b.WriteString("kensa-avail-exit 0\n")
	return &api.CommandResult{Stdout: b.String()}
}

func (m *Model) aptRemovalCheck(name string) *api.CommandResult {
	var b strings.Builder
	for _, k := range m.named(name) {
		_, ver, _ := strings.Cut(m.Installed[k], " ")
		fmt.Fprintf(&b, "Remv %s [%s]\nkensa-deps-exit 0\n      %s | %s | http://archive.ubuntu.com/ubuntu noble/main amd64 Packages\n", name, ver, name, ver)
	}
	b.WriteString("kensa-avail-exit 0\n")
	return &api.CommandResult{Stdout: b.String()}
}

// requiresMissing is what installing name again needs besides itself: its
// Requires not installed.
func (m *Model) requiresMissing(name string) []string {
	var out []string
	for _, p := range m.Requires[name] {
		key := p
		if !m.RPM {
			key, _, _ = strings.Cut(p, " ")
			if st := m.Installed[key]; st != "" && st[1] != 'c' {
				continue
			}
		} else if _, ok := m.Installed[key]; ok {
			continue
		}
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func (m *Model) rpmReinstallPlan(name string) *api.CommandResult {
	if m.PlanError != "" {
		return &api.CommandResult{Stdout: "kensa-plan-error " + m.PlanError + "\nkensa-plan-exit 3"}
	}
	var b strings.Builder
	for _, k := range m.named(name) {
		b.WriteString("kensa-plan-captured " + k + "\n")
	}
	for _, p := range m.requiresMissing(name) {
		b.WriteString("kensa-plan-install " + p + "\n")
	}
	for _, k := range m.named(name) {
		b.WriteString("kensa-plan-reinstall " + k + "\n")
	}
	b.WriteString("kensa-plan-exit 0")
	return &api.CommandResult{Stdout: b.String()}
}

func (m *Model) aptReinstallPlan(spec string) *api.CommandResult {
	if m.PlanError != "" {
		return &api.CommandResult{Stdout: "kensa-plan-exit 100", Stderr: "E: " + m.PlanError}
	}
	name, ver, _ := strings.Cut(spec, "=")
	plan := append([]string{name + ":amd64 " + ver}, m.requiresMissing(name)...)
	var b strings.Builder
	for _, verb := range []string{"Inst", "Conf"} {
		for _, p := range plan {
			k, v, _ := strings.Cut(p, " ")
			n, a, _ := strings.Cut(k, ":")
			fmt.Fprintf(&b, "%s %s (%s Ubuntu:24.04/noble [%s])\n", verb, n, v, a)
		}
	}
	b.WriteString("kensa-plan-exit 0")
	return &api.CommandResult{Stdout: b.String()}
}

// removeNamed removes name as dnf remove or apt-get remove would, and
// remembers its entries for a reinstall.
func (m *Model) removeNamed(name string) {
	if m.removed == nil {
		m.removed = map[string]map[string]string{}
	}
	m.removed[name] = map[string]string{}
	for _, k := range m.named(name) {
		m.removed[name][k] = m.Installed[k]
		m.dropped(m.entryName(k))
		if m.RPM {
			delete(m.Installed, k)
			continue
		}
		_, ver, _ := strings.Cut(m.Installed[k], " ")
		m.Installed[k] = "rc " + ver
	}
}

func (m *Model) isRemoved(arg string) bool {
	for name := range m.removed {
		if arg == name || strings.HasPrefix(arg, name+"-") {
			return true
		}
	}
	return false
}

// reinstall installs the removed packages args name again, with what they
// need, their Recommends when weak is set, and ReinstallDrift.
func (m *Model) reinstall(args []string, weak bool) {
	m.tid++
	tid := fmt.Sprint(m.tid)
	add := func(p string) {
		if m.RPM {
			m.Installed[p] = tid
			return
		}
		k, v, _ := strings.Cut(p, " ")
		m.Installed[k] = "ii " + v
	}
	for name, entries := range m.removed {
		match := false
		for _, a := range args {
			match = match || a == name || strings.HasPrefix(a, name+"-")
		}
		if !match {
			continue
		}
		for _, p := range m.requiresMissing(name) {
			add(p)
			m.added([]string{p})
		}
		for k, v := range entries {
			if m.RPM {
				m.Installed[k] = tid
				continue
			}
			_, ver, _ := strings.Cut(v, " ")
			m.Installed[k] = "ii " + ver
		}
		for k := range entries {
			m.added([]string{k})
		}
		if weak {
			for _, p := range m.Recommends[name] {
				add(p)
			}
		}
		delete(m.removed, name)
	}
	for _, p := range m.ReinstallDrift {
		add(p)
	}
}
