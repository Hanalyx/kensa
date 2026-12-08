// Package pathguard builds the POSIX sh checks that file handlers run before
// they read or change a file through the shell.
//
// The shell tools the handlers use to read and change a file (chmod, chown,
// printf >, base64) follow a symbolic link at the leaf; rm removes the link
// itself. stat -c without -L does not follow it. A capture that
// records a link's own attributes and a restore that applies them through the
// link therefore act on two different objects: a link's mode is 0777, so a
// rollback could leave the real file world-writable while reporting a clean
// restore. These guards make the handler refuse instead, so capture, apply and
// rollback all act on one object.
//
// The policy:
//
//   - A symbolic link at the leaf is refused.
//   - A symbolic link in a parent component is allowed only when the link is
//     owned by root and it resolves to a directory that is owned by root and
//     not writable by its group or by others, and every ancestor of that
//     directory up to / is owned by root and not writable by its group or by
//     others unless it has the sticky bit. The link is resolved one component
//     at a time, and every link met on the way (including one inside another
//     link's target) must be owned by root and sit in a directory owned by
//     root and closed to group and other writes, or sticky. Merged-usr layouts
//     (/bin, /sbin, /lib and /lib64 linked into /usr) pass; a link only an
//     unprivileged user could have planted or retargeted, or one into a
//     directory such a user can change or rename away, is refused. The
//     checks cover each link and the directory holding it, and the resolved
//     directory with its ancestors; a parent component of the original path
//     that is not a link is not checked. Every fixed path in the rule corpus
//     sits under root-owned directories, which is what keeps the original path
//     and its resolved path naming the same object for the whole transaction.
//     A find rule's members can sit under directories an unprivileged user
//     owns; for them the checks hold when they run, not for the whole
//     transaction.
//   - A path with a ".." component is refused.
//   - A find root is treated like a parent: it may be a safe link.
//
// Every guard refuses by printing "kensa: refusing: <reason>" on stderr and
// exiting with RefusedExit, which ends the whole command it was prepended to,
// so no later command in that pipeline runs. A guard run in its own subshell
// inside an && chain, as in each find member's restore entry (after the
// names check for a member recorded by name only), ends that subshell
// instead, so the rest of that chain does not run. The checks narrow, but
// cannot close, the window between the check and the command that follows
// it; the shell offers no descriptor-holding chmod.
package pathguard

import (
	"path/filepath"
	"strings"
)

// RefusedExit is the exit status a guard uses when it refuses.
const RefusedExit = 97

// prelude defines the guard functions. It is POSIX sh. The link checks use
// only stat -c, readlink (without -f), pwd -P (for a relative path) and the
// shell's own tests, which every supported host has. The capability and identity checks also need one reader of
// extended attributes, tried in order: getcap (capabilities only), getfattr,
// python3 -I, then /usr/libexec/platform-python; with none of them they
// refuse.
const prelude = `kensa_refuse() { printf 'kensa: refusing: %s\n' "$*" >&2; exit 97; }
kensa_unsafe_dir() {
  _kg_o=$(stat -c %u "$1") || return 0
  [ "$_kg_o" = 0 ] || return 0
  _kg_m=$(stat -c %a "$1") || return 0
  case $_kg_m in *[2367]?|*[2367]) return 0 ;; esac
  return 1
}
kensa_unsafe_ancestor() {
  _kg_o=$(stat -c %u "$1") || return 0
  [ "$_kg_o" = 0 ] || return 0
  _kg_m=$(stat -c %a "$1") || return 0
  case $_kg_m in [1357]???) return 1 ;; esac
  case $_kg_m in *[2367]?|*[2367]) return 0 ;; esac
  return 1
}
kensa_check_link() {
  # Resolve $1 one component at a time. Every symbolic link met on the way,
  # $1 itself and any inside a link's target, must be owned by root and sit
  # in a directory only root can change (sticky allowed), so no user can
  # retarget any hop. Variable names differ from kensa_check_parents', which
  # calls this from inside its own loop.
  case $1 in /*) _kg_q=${1#/}; _kg_r= ;; *) _kg_q=$1; _kg_r=$(pwd -P) ;; esac
  _kg_h=0
  while [ -n "$_kg_q" ]; do
    _kg_x=${_kg_q%%/*}
    case $_kg_q in */*) _kg_q=${_kg_q#*/} ;; *) _kg_q= ;; esac
    case $_kg_x in ''|.) continue ;; ..) _kg_r=${_kg_r%/*}; continue ;; esac
    _kg_p=$_kg_r/$_kg_x
    if [ -L "$_kg_p" ]; then
      _kg_h=$((_kg_h + 1)); [ "$_kg_h" -le 40 ] || kensa_refuse "too many symbolic links resolving $1"
      _kg_lo=$(stat -c %u "$_kg_p") || kensa_refuse "cannot stat the symbolic link $_kg_p"
      [ "$_kg_lo" = 0 ] || kensa_refuse "$_kg_p is a symbolic link not owned by root (resolving $1)"
      if kensa_unsafe_ancestor "${_kg_r:-/}"; then kensa_refuse "the symbolic link $_kg_p (resolving $1) sits in ${_kg_r:-/}, which is not owned by root or is writable by its group or others without the sticky bit"; fi
      _kg_l=$(readlink "$_kg_p") || kensa_refuse "cannot read the symbolic link $_kg_p"
      case $_kg_l in /*) _kg_r= ;; esac
      _kg_l=${_kg_l#/}
      _kg_q=$_kg_l${_kg_q:+/$_kg_q}
    else
      _kg_r=$_kg_p
    fi
  done
  _kg_t=${_kg_r:-/}
  [ -d "$_kg_t" ] || kensa_refuse "the symbolic link $1 does not resolve to a directory"
  if kensa_unsafe_dir "$_kg_t"; then kensa_refuse "the symbolic link $1 resolves to $_kg_t, which is not owned by root or is writable by its group or others"; fi
  _kg_a=$_kg_t
  while [ "$_kg_a" != / ]; do
    _kg_a=${_kg_a%/*}; [ -n "$_kg_a" ] || _kg_a=/
    if kensa_unsafe_ancestor "$_kg_a"; then kensa_refuse "the symbolic link $1 resolves under $_kg_a, which is not owned by root or is writable by its group or others without the sticky bit"; fi
  done
}
kensa_check_parents() {
  _kg_rest=${1#/}; _kg_acc=
  while :; do
    case $_kg_rest in */*) ;; *) break ;; esac
    _kg_c=${_kg_rest%%/*}; _kg_rest=${_kg_rest#*/}
    _kg_acc=$_kg_acc/$_kg_c
    if [ -L "$_kg_acc" ]; then kensa_check_link "$_kg_acc"; fi
  done
}
kensa_guard_leaf() {
  kensa_check_parents "$1"
  if [ -L "$1" ]; then kensa_refuse "$1 is a symbolic link; changing it would act on the file it points to"; fi
}
kensa_guard_root() {
  kensa_check_parents "$1"
  if [ -L "$1" ]; then kensa_check_link "$1"; fi
}
kensa_xattr_names() {
  if command -v getfattr >/dev/null 2>&1; then
    _kg_o=$(getfattr --absolute-names -h -d -m - "$1" 2>&1) || kensa_refuse "getfattr could not read the extended attributes of $1: $_kg_o"
    _kg_names=$(printf '%s\n' "$_kg_o" | grep -av '^# file:' | grep -av '^$' | cut -d= -f1)
    return 0
  fi
  for _kg_py in python3 /usr/libexec/platform-python; do
    command -v "$_kg_py" >/dev/null 2>&1 || continue
    _kg_names=$("$_kg_py" -I -c 'import os, sys
for n in os.listxattr(sys.argv[1], follow_symlinks=False):
    print(n)' "$1" 2>&1) || kensa_refuse "$_kg_py could not read the extended attributes of $1: $_kg_names"
    return 0
  done
  kensa_refuse "none of getfattr, python3 or platform-python is installed (nor getcap, for a capability check), so the extended attributes of $1 cannot be checked"
}
kensa_no_caps() {
  if command -v getcap >/dev/null 2>&1; then
    _kg_e=$(getcap "$@" 2>&1 >/dev/null) || kensa_refuse "getcap could not read file capabilities: $_kg_e"
    [ -z "$_kg_e" ] || kensa_refuse "getcap could not read file capabilities: $_kg_e"
    _kg_c=$(getcap "$@" 2>/dev/null) || kensa_refuse "getcap could not read file capabilities"
    if [ -n "$_kg_c" ]; then kensa_refuse "a file capability is set, which this change would clear and rollback cannot restore: $_kg_c"; fi
    return 0
  fi
  for _kg_p in "$@"; do
    kensa_xattr_names "$_kg_p"
    case "
$_kg_names
" in *"
security.capability
"*) kensa_refuse "$_kg_p carries a file capability, which this change would clear and rollback cannot restore" ;; esac
  done
}
kensa_identity_kept() {
  [ -e "$1" ] || return 0
  _kg_n=$(stat -c %h "$1") || kensa_refuse "cannot stat $1"
  if [ -f "$1" ] && [ "$_kg_n" -gt 1 ]; then kensa_refuse "$1 has $_kg_n hard links; replacing it would split them"; fi
  kensa_xattr_names "$1"
  _kg_x=$(printf '%s\n' "$_kg_names" | grep -av '^security\.selinux$' | grep -av '^$' | tr '\n' ' ')
  if [ -n "$_kg_x" ]; then kensa_refuse "$1 carries extended attributes ($_kg_x) that replacing it would lose"; fi
}
`

// Prelude returns the guard function definitions. Prepend it, followed by a
// newline, to a command before calling any guard.
func Prelude() string { return prelude }

// Leaf returns a command that refuses when path, after cleaning, is a
// symbolic link or has an unsafe symbolic link among its parents. An absent
// path passes; the handler decides what absence means.
func Leaf(path string) string {
	if hasDotDot(path) {
		return refuseDotDot(path)
	}
	return "kensa_guard_leaf " + Quote(clean(path))
}

// Leaves is Leaf for several paths, as one loop.
func Leaves(paths []string) string {
	if len(paths) == 0 {
		return ":"
	}
	q := make([]string, len(paths))
	for i, p := range paths {
		if hasDotDot(p) {
			return refuseDotDot(p)
		}
		q[i] = Quote(clean(p))
	}
	return "for _kg_f in " + strings.Join(q, " ") + `; do kensa_guard_leaf "$_kg_f"; done`
}

// Root returns a command that checks a find root: the root itself may be a
// symbolic link, under the same rule as a parent component.
func Root(path string) string {
	if hasDotDot(path) {
		return refuseDotDot(path)
	}
	return "kensa_guard_root " + Quote(clean(path))
}

// NoCapabilities returns a command that refuses when any of paths carries a
// file capability (security.capability). A chown, and a write to the file,
// both make the kernel clear it, and no handler restores it. It reads with
// getcap when installed, refusing when getcap fails or writes anything to
// stderr; otherwise with the extended-attribute readers the prelude names.
// When none is installed the command refuses, because the absence of a tool
// is not evidence that no capability is set.
func NoCapabilities(paths []string) string {
	if len(paths) == 0 {
		return ":"
	}
	q := make([]string, len(paths))
	for i, p := range paths {
		if hasDotDot(p) {
			return refuseDotDot(p)
		}
		q[i] = Quote(clean(p))
	}
	return "kensa_no_caps " + strings.Join(q, " ")
}

// IdentityKept returns a command that refuses when an existing path would lose
// part of its identity by being removed and re-created: a regular file with
// more than one hard link, or any extended attribute other than
// security.selinux (ACLs and file capabilities included). An absent path
// passes. It reads attribute names with getfattr, python3 -I or
// /usr/libexec/platform-python, and refuses when none is installed.
func IdentityKept(path string) string {
	if hasDotDot(path) {
		return refuseDotDot(path)
	}
	return "kensa_identity_kept " + Quote(clean(path))
}

// Wrap returns the prelude, then each guard, then cmd, joined so a refusal
// stops before cmd runs.
func Wrap(cmd string, guards ...string) string {
	var b strings.Builder
	b.WriteString(prelude)
	for _, g := range guards {
		b.WriteString(g)
		b.WriteString("\n")
	}
	b.WriteString(cmd)
	return b.String()
}

// Refused reports whether a command's exit status is a guard refusal.
func Refused(exitCode int) bool { return exitCode == RefusedExit }

// Quote single-quotes s for the shell.
func Quote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// hasDotDot reports whether p has a ".." component. The guards check a
// lexically cleaned path, which drops ".." together with the component before
// it, while the kernel resolves that component first, following it if it is
// a symbolic link: the guard would check one object and the command act on
// another. No rule in the corpus has such a path, so the guards refuse it.
func hasDotDot(p string) bool {
	for _, c := range strings.Split(p, "/") {
		if c == ".." {
			return true
		}
	}
	return false
}

func refuseDotDot(p string) string {
	return "kensa_refuse " + Quote(p+" has a '..' component; a rule path must not")
}

func clean(p string) string {
	if p == "" {
		return p
	}
	return filepath.Clean(p)
}

// IfExists runs guard only when path exists (or is a dangling link).
func IfExists(path, guard string) string {
	q := Quote(clean(path))
	return "if [ -e " + q + " ] || [ -L " + q + " ]; then " + guard + "; fi"
}
