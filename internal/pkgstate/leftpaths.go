package pkgstate

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/Hanalyx/kensa/api"
)

const (
	ownMark  = "kensa-own "
	ownExit  = "kensa-own-exit "
	leftMark = "kensa-left "
	inMark   = "kensa-in "
	leftExit = "kensa-left-exit "
)

// rpmQueryArgs is plan members (rpm identities) in the NAME-VERSION-RELEASE.ARCH
// form rpm -q takes, quoted; gpg-pubkey entries own no files and are left out.
func rpmQueryArgs(members []string) ([]string, error) {
	var args []string
	for _, t := range members {
		m := rpmIdent.FindStringSubmatch(t)
		if m != nil && m[1] == "gpg-pubkey" {
			continue
		}
		if m == nil || !version.MatchString(m[1]+"-"+m[3]) {
			return nil, fmt.Errorf("%q is not a package identity", t)
		}
		args = append(args, "'"+m[1]+"-"+m[3]+"'")
	}
	return args, nil
}

// OwnedPathsQuery lists the paths the installed packages members own (rpm
// identities, or dpkg names), from the package database.
func OwnedPathsQuery(rpm bool, members []string) (string, error) {
	var list string
	if rpm {
		args, err := rpmQueryArgs(members)
		if err != nil {
			return "", err
		}
		if len(args) == 0 {
			return "", nil
		}
		list = "rpm -ql -- " + strings.Join(args, " ")
	} else {
		q, err := debArgs(members)
		if err != nil {
			return "", err
		}
		list = "dpkg -L " + q
	}
	return ownedFilter(list), nil
}

// ArchivePathsQuery lists the paths packages own that are no longer
// installed, from their archives: dnf repoquery for rpm identities, the
// .deb downloaded to a temporary directory for dpkg "NAME:ARCH VERSION"
// entries. It needs the repositories the install used. want is what each
// package found answers as (kensa-own-pkg IDENT), so ParseArchivePaths can
// require every one: dnf repoquery answers nothing, with exit 0, for a
// build no enabled repository carries.
func ArchivePathsQuery(rpm bool, members []string) (cmd string, want []string, err error) {
	if rpm {
		var args []string
		for _, t := range members {
			m := rpmIdent.FindStringSubmatch(t)
			if m != nil && m[1] == "gpg-pubkey" {
				continue
			}
			if m == nil || !version.MatchString(t) {
				return "", nil, fmt.Errorf("%q is not a package identity", t)
			}
			args = append(args, "'"+t+"'")
			want = append(want, t)
		}
		if len(args) == 0 {
			return "", nil, nil
		}
		q := strings.Join(args, " ")
		// dnf 4.20 (EL10) has no %{files} query tag, so the files come from a
		// second query with -l; the first proves each package was found.
		return ownedFilter("dnf -q repoquery --qf '" + archMark + "%{name}-%{epoch}:%{version}-%{release}.%{arch}' " + q +
			" && dnf -q repoquery -l " + q), want, nil
	}
	var args []string
	for _, p := range members {
		k, ver, _ := strings.Cut(p, " ")
		name := dpkgEntryName(k)
		if !debName.MatchString(name) || !version.MatchString(ver) {
			return "", nil, fmt.Errorf("%q is not a package entry", p)
		}
		args = append(args, "'"+name+"="+ver+"'")
		want = append(want, name+"="+ver)
	}
	if len(args) == 0 {
		return "", nil, nil
	}
	// Each package's marker follows its complete listing; a failure exits
	// the subshell, so its status is the listing's.
	list := "_kt=$(mktemp -d) || exit 1; (cd \"$_kt\" && apt-get -qq download " + strings.Join(args, " ") +
		" && for d in ./*.deb; do dpkg-deb --fsys-tarfile \"$d\" > \"$_kt/kensa.tar\" && tar -tf \"$_kt/kensa.tar\" && printf '" + archMark +
		"%s=%s\\n' \"$(dpkg-deb -f \"$d\" Package)\" \"$(dpkg-deb -f \"$d\" Version)\" || exit 1; done); _kr=$?; rm -rf \"$_kt\"; (exit $_kr)"
	return ownedFilter(list), want, nil
}

// archMark starts the line an archive listing prints for each package it
// found.
const archMark = "kensa-own-pkg "

// ownedFilter wraps a command that prints paths, one per line, so only
// absolute paths (and tar's ./ entries, made absolute), marked, and the
// packages found are kept, and its exit status follows them.
func ownedFilter(list string) string {
	return "LC_ALL=C; export LC_ALL; _ko=$(" + list + "); _kr=$?; " +
		"printf '%s\\n' \"$_ko\" | while IFS= read -r p; do case $p in /|/.) ;; /*) printf '" + ownMark + "%s\\n' \"$p\";; " +
		"./?*) q=${p#.}; q=${q%/}; [ -n \"$q\" ] && printf '" + ownMark + "%s\\n' \"$q\";; " +
		"'" + archMark + "'*) printf '%s\\n' \"$p\";; esac; done; " +
		"echo \"" + ownExit + "$_kr\""
}

// ParseArchivePaths reads ArchivePathsQuery's answer as ParseOwnedPaths
// does, and also requires that every package in want was found and that
// the listing named at least one path: an empty or partial answer is a
// listing that failed, not packages that own nothing.
func ParseArchivePaths(res *api.CommandResult, want []string) ([]string, error) {
	paths, err := ParseOwnedPaths(res)
	if err != nil {
		return nil, err
	}
	found := map[string]bool{}
	lines, _, _ := markedLines(ownExit, res)
	for _, l := range lines {
		if id, ok := strings.CutPrefix(l, archMark); ok {
			found[id] = true
		}
	}
	var missing []string
	for _, w := range want {
		if !found[w] {
			missing = append(missing, w)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("the repositories no longer offer %s, so the packages' files could not be listed", strings.Join(missing, ", "))
	}
	if len(want) > 0 && len(paths) == 0 {
		return nil, fmt.Errorf("the packages' archives listed no files")
	}
	return paths, nil
}

// ParseOwnedPaths reads OwnedPathsQuery's or ArchivePathsQuery's answer: the
// paths, sorted and distinct, or an error when the listing failed.
func ParseOwnedPaths(res *api.CommandResult) ([]string, error) {
	lines, code, ok := markedLines(ownExit, res)
	if !ok || code != 0 {
		return nil, fmt.Errorf("the packages' files could not be listed (exit %d): %s", code, brief(append(lines, res.Stderr)))
	}
	seen := map[string]bool{}
	var out []string
	for _, l := range lines {
		p, found := strings.CutPrefix(l, ownMark)
		if !found {
			continue
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out, nil
}

// savedSuffixes are the copies a removal, or an upgrade, keeps beside a
// configuration file that differs from the package: rpm's .rpmsave,
// .rpmnew and .rpmorig; dpkg's and ucf's copies.
var (
	rpmSaved = []string{".rpmsave", ".rpmnew", ".rpmorig"}
	debSaved = []string{".dpkg-old", ".dpkg-dist", ".dpkg-new", ".dpkg-bak", ".ucf-old", ".ucf-new", ".ucf-dist"}
)

// LeftPathsQuery reports which of paths still exist and are owned by no
// installed package, with each such directory's entries, and every saved
// copy (savedSuffixes) of any of them that exists and no package owns.
func LeftPathsQuery(rpm bool, paths []string) string {
	own := "own() { dpkg -S -- \"$1\" >/dev/null 2>&1; }; "
	saved := debSaved
	if rpm {
		own = "own() { rpm -qf -- \"$1\" >/dev/null 2>&1; }; "
		saved = rpmSaved
	}
	q := make([]string, len(paths))
	for i, p := range paths {
		q[i] = quote(p)
	}
	return "LC_ALL=C; export LC_ALL; (" + own + "for p in " + strings.Join(q, " ") + "; do " +
		"if [ -e \"$p\" ] || [ -L \"$p\" ]; then if ! own \"$p\"; then if [ -d \"$p\" ] && [ ! -L \"$p\" ]; then printf '" + leftMark + "d %s\\n' \"$p\"; for e in \"$p\"/* \"$p\"/.[!.]*; do if [ -e \"$e\" ] || [ -L \"$e\" ]; then printf '" + inMark + "%s\\n' \"$e\"; fi; done; else printf '" + leftMark + "f %s\\n' \"$p\"; fi; fi; fi; " +
		"for s in " + strings.Join(saved, " ") + "; do c=\"$p$s\"; if { [ -e \"$c\" ] || [ -L \"$c\" ]; } && ! own \"$c\"; then printf '" + leftMark + "s %s\\n' \"$c\"; fi; done; " +
		"done; exit 0); " +
		"echo \"" + leftExit + "$?\""
}

// LeftPath is a path the removed packages owned that still exists, owned by
// no package, and, for a directory, what it holds; or, Saved, a copy the
// removal kept of one of their configuration files that differed from the
// package.
type LeftPath struct {
	Path     string
	Dir      bool
	Saved    bool
	Contents []string
}

// ParseLeftPaths reads LeftPathsQuery's answer.
func ParseLeftPaths(res *api.CommandResult) ([]LeftPath, error) {
	lines, code, ok := markedLines(leftExit, res)
	if !ok || code != 0 {
		return nil, fmt.Errorf("the files left by the removed packages could not be checked (exit %d): %s", code, brief(append(lines, res.Stderr)))
	}
	var out []LeftPath
	for _, l := range lines {
		if rest, found := strings.CutPrefix(l, leftMark); found {
			kind, p, _ := strings.Cut(rest, " ")
			if (kind != "d" && kind != "f" && kind != "s") || !strings.HasPrefix(p, "/") {
				return nil, fmt.Errorf("the check of the files left printed %.80q", l)
			}
			out = append(out, LeftPath{Path: p, Dir: kind == "d", Saved: kind == "s"})
			continue
		}
		if e, found := strings.CutPrefix(l, inMark); found && len(out) > 0 && out[len(out)-1].Dir {
			last := &out[len(out)-1]
			last.Contents = append(last.Contents, e)
			continue
		}
		return nil, fmt.Errorf("the check of the files left printed %.80q", l)
	}
	return out, nil
}

// LeftResidue names the paths left: those the packages owned (with each
// directory's contents, but not a directory left inside another, which is
// named on its own) and the saved copies. dirs is the rmdir of each
// directory, deepest first. No command removes a file or a directory's
// contents: they may predate the install, or hold changes made after it,
// so the operator decides.
func LeftResidue(left []LeftPath) (owned, saved string, dirs []string, contents bool) {
	isLeft := map[string]bool{}
	for _, l := range left {
		isLeft[l.Path] = true
	}
	var parts, saves []string
	for _, l := range left {
		if l.Saved {
			saves = append(saves, l.Path)
			continue
		}
		s := l.Path
		var holds []string
		for _, c := range l.Contents {
			if !isLeft[c] {
				holds = append(holds, c)
			}
		}
		if len(holds) > 0 {
			s += " (holding " + strings.Join(holds, ", ") + ")"
			contents = true
		}
		parts = append(parts, s)
	}
	sorted := append([]LeftPath(nil), left...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Path > sorted[j].Path })
	for _, l := range sorted {
		if l.Dir {
			dirs = append(dirs, "rmdir -- "+quote(l.Path))
		}
	}
	return strings.Join(parts, "; "), strings.Join(saves, ", "), dirs, contents
}

// leftBatch bounds the quoted paths in one LeftPathsQuery, well under the
// 128 KiB Linux allows a single argument (the command a transport passes
// to sh -c), since a package can own thousands of paths.
const leftBatch = 32 << 10

// CheckLeftPaths runs LeftPathsQuery for paths, in batches of at most
// leftBatch bytes of paths, and parses each answer.
func CheckLeftPaths(ctx context.Context, tr api.Transport, rpm bool, paths []string) ([]LeftPath, error) {
	var out []LeftPath
	for start := 0; start < len(paths); {
		end, size := start, 0
		for end < len(paths) && (end == start || size+len(quote(paths[end]))+1 <= leftBatch) {
			size += len(quote(paths[end])) + 1
			end++
		}
		res, err := tr.Run(ctx, LeftPathsQuery(rpm, paths[start:end]))
		if err != nil {
			return nil, fmt.Errorf("left-files check transport error: %w", err)
		}
		left, err := ParseLeftPaths(res)
		if err != nil {
			return nil, err
		}
		out = append(out, left...)
		start = end
	}
	return out, nil
}

// listPaths runs a path listing: OwnedPathsQuery, or ArchivePathsQuery
// with the packages it must find in want.
func listPaths(ctx context.Context, tr api.Transport, cmd string, want []string) ([]string, error) {
	if cmd == "" {
		return nil, nil
	}
	res, err := tr.Run(ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("file listing transport error: %w", err)
	}
	if want != nil {
		return ParseArchivePaths(res, want)
	}
	return ParseOwnedPaths(res)
}
