package pkgstatetest

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Hanalyx/kensa/api"
)

// Leftover is a path a package owned that its removal leaves on disk: a
// file, or a directory holding Contents.
type Leftover struct {
	Dir      bool
	Contents []string
}

// entryName is the package name of a database key or plan entry: an rpm
// identity, or a dpkg "NAME:ARCH[ VERSION]".
func (m *Model) entryName(entry string) string {
	if m.RPM {
		if p := modelIdent.FindStringSubmatch(entry); p != nil {
			return p[1]
		}
		return entry
	}
	k, _, _ := strings.Cut(entry, " ")
	name, _, _ := strings.Cut(k, ":")
	return name
}

// argName is the package Files names that a query argument names: rpm
// NAME-VERSION-RELEASE.ARCH or NAME-EPOCH:VERSION-RELEASE.ARCH, dpkg NAME
// or NAME=VERSION.
func (m *Model) argName(arg string) string {
	best := ""
	for name := range m.Files {
		if (arg == name || strings.HasPrefix(arg, name+"-") || strings.HasPrefix(arg, name+"=")) && len(name) > len(best) {
			best = name
		}
	}
	return best
}

// added records that the packages entries were installed: their files are
// on disk and their scripts ran.
func (m *Model) added(entries []string) {
	for _, e := range entries {
		name := m.entryName(e)
		for _, p := range m.Files[name] {
			if m.onDisk == nil {
				m.onDisk = map[string]bool{}
			}
			m.onDisk[p] = true
		}
		if f := m.Scripts[name]; f != nil {
			if m.Etc == nil {
				m.Etc = DefaultEtc()
			}
			f(m.Etc)
		}
	}
}

// dropped records that the package named name was removed: its files go,
// but for its Leaves.
func (m *Model) dropped(name string) {
	for _, p := range m.Files[name] {
		if _, stays := m.Leaves[p]; !stays {
			delete(m.onDisk, p)
		}
	}
}

func (m *Model) installedNames() map[string]bool {
	out := map[string]bool{}
	for k, v := range m.Installed {
		if !m.RPM && len(v) > 1 && v[1] == 'c' {
			continue
		}
		out[m.entryName(k)] = true
	}
	return out
}

// ownedList answers a listing of the files packages own, from the database
// or from their archives, as the marked output the query prints.
func (m *Model) ownedList(args []string) *api.CommandResult {
	if m.ListFail {
		return &api.CommandResult{Stdout: "kensa-own-exit 1", Stderr: "error: listing failed"}
	}
	var b strings.Builder
	for _, a := range args {
		for _, p := range m.Files[m.argName(a)] {
			fmt.Fprintf(&b, "kensa-own %s\n", p)
		}
	}
	b.WriteString("kensa-own-exit 0")
	return &api.CommandResult{Stdout: b.String()}
}

// leftCheck answers which of the quoted paths exist and are owned by no
// installed package.
func (m *Model) leftCheck(args []string) *api.CommandResult {
	installed := m.installedNames()
	var b strings.Builder
	for _, p := range args {
		if !strings.HasPrefix(p, "/") || !m.onDisk[p] {
			continue
		}
		owned := false
		for name, files := range m.Files {
			for _, f := range files {
				owned = owned || (installed[name] && f == p)
			}
		}
		if owned {
			continue
		}
		l := m.Leaves[p]
		if !l.Dir {
			fmt.Fprintf(&b, "kensa-left f %s\n", p)
			continue
		}
		fmt.Fprintf(&b, "kensa-left d %s\n", p)
		contents := append([]string(nil), l.Contents...)
		sort.Strings(contents)
		for _, c := range contents {
			fmt.Fprintf(&b, "kensa-in %s\n", c)
		}
	}
	b.WriteString("kensa-left-exit 0")
	return &api.CommandResult{Stdout: b.String()}
}

// configCheck answers rpm -V --configfiles for the quoted
// NAME-VERSION-RELEASE.ARCH arguments: exit 1 with a line for each
// configuration file that differs, as rpm 4.14 to 4.19 do.
func (m *Model) configCheck(args []string) *api.CommandResult {
	if m.ConfigCheckFail {
		return &api.CommandResult{Stdout: "kensa-cfg-exit 2", Stderr: "error: rpmdb: open failed"}
	}
	var b strings.Builder
	code := 0
	for _, a := range args {
		for name, lines := range m.ConfigChanged {
			if strings.HasPrefix(a, name+"-") {
				for _, l := range lines {
					b.WriteString(l + "\n")
					code = 1
				}
			}
		}
	}
	fmt.Fprintf(&b, "kensa-cfg-exit %d", code)
	return &api.CommandResult{Stdout: b.String()}
}
