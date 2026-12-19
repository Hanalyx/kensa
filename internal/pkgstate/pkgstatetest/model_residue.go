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
		if suffix := m.Saves[p]; suffix != "" {
			if m.onDisk == nil {
				m.onDisk = map[string]bool{}
			}
			m.onDisk[p+suffix] = true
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
// or from their archives, as the marked output the query prints. An archive
// listing prints a found line for each package a repository offers, as
// dnf repoquery --qf and the apt download loop do, and nothing, with exit
// 0, for one Unoffered names, as dnf does.
func (m *Model) ownedList(cmd string, args []string) *api.CommandResult {
	if m.ListFail {
		return &api.CommandResult{Stdout: "kensa-own-exit 1", Stderr: "error: listing failed"}
	}
	archive := strings.Contains(cmd, "repoquery") || strings.Contains(cmd, "apt-get -qq download")
	var b strings.Builder
	seen := map[string]bool{}
	for _, a := range args {
		if seen[a] || strings.HasPrefix(a, "kensa-") {
			continue
		}
		seen[a] = true
		name := m.argName(a)
		if archive && m.Unoffered[name] {
			continue
		}
		if archive && !m.ArchiveNoFiles {
			for _, p := range m.Files[name] {
				fmt.Fprintf(&b, "kensa-own %s\n", p)
			}
		} else if !archive {
			for _, p := range m.Files[name] {
				fmt.Fprintf(&b, "kensa-own %s\n", p)
			}
		}
		if archive {
			fmt.Fprintf(&b, "kensa-own-pkg %s\n", a)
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
	suffixes := []string{".dpkg-old", ".dpkg-dist", ".dpkg-new", ".dpkg-bak", ".ucf-old", ".ucf-new", ".ucf-dist"}
	if m.RPM {
		suffixes = []string{".rpmsave", ".rpmnew", ".rpmorig"}
	}
	for _, p := range args {
		if !strings.HasPrefix(p, "/") {
			continue
		}
		m.leftOne(&b, installed, p)
		for _, s := range suffixes {
			if m.onDisk[p+s] {
				fmt.Fprintf(&b, "kensa-left s %s\n", p+s)
			}
		}
	}
	b.WriteString("kensa-left-exit 0")
	return &api.CommandResult{Stdout: b.String()}
}

func (m *Model) leftOne(b *strings.Builder, installed map[string]bool, p string) {
	if !m.onDisk[p] {
		return
	}
	for name, files := range m.Files {
		for _, f := range files {
			if installed[name] && f == p {
				return
			}
		}
	}
	l := m.Leaves[p]
	if !l.Dir {
		fmt.Fprintf(b, "kensa-left f %s\n", p)
		return
	}
	fmt.Fprintf(b, "kensa-left d %s\n", p)
	contents := append([]string(nil), l.Contents...)
	sort.Strings(contents)
	for _, c := range contents {
		fmt.Fprintf(b, "kensa-in %s\n", c)
	}
}

// changeCheck answers rpm -V for the quoted NAME-VERSION-RELEASE.ARCH
// arguments: exit 1 with a line for each file that differs, as rpm 4.14
// to 4.19 do; with --configfiles, only the configuration files' lines.
func (m *Model) changeCheck(cmd string, args []string) *api.CommandResult {
	if m.ChangeCheckFail {
		return &api.CommandResult{Stdout: "kensa-verify-exit 2", Stderr: "error: rpmdb: open failed"}
	}
	configOnly := strings.Contains(cmd, "--configfiles")
	var b strings.Builder
	code := 0
	for _, a := range args {
		for name, lines := range m.Changed {
			if !strings.HasPrefix(a, name+"-") {
				continue
			}
			for _, l := range lines {
				if configOnly && !strings.Contains(l, " c /") {
					continue
				}
				b.WriteString(l + "\n")
				code = 1
			}
		}
	}
	fmt.Fprintf(&b, "kensa-verify-exit %d", code)
	return &api.CommandResult{Stdout: b.String()}
}
