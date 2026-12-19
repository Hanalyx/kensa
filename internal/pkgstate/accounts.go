package pkgstate

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Hanalyx/kensa/api"
)

// KeyAccounts is the pre-state key of the local account databases, as
// Accounts records them, for a package step whose change may run package
// scripts: package_present and apt_present with the package not installed,
// package_absent and apt_absent with it installed.
const KeyAccounts = "accounts"

const (
	acctMark    = "kensa-acct "
	acctMissing = "kensa-acct-missing "
	acctExit    = "kensa-acct-exit "
)

// AccountsQuery reads the six local account files as root. Only these leave
// the host: each account and group name; a SHA-256 of a passwd entry's
// uid:gid:home:shell and of a group's gid, which can be guessed since those
// fields are world-readable; each group's member names; the
// names in shadow and gshadow, whose other fields are read into a shell
// variable and dropped; and the subuid and subgid lines, which hold names
// and numbers. A file that does not exist is reported missing; one that
// cannot be read ends the query with a non-zero exit.
const AccountsQuery = "LC_ALL=C; export LC_ALL; (" +
	"h() { printf '%s' \"$1\" | sha256sum | cut -c1-64; }; " +
	"for f in passwd group shadow gshadow subuid subgid; do " +
	"p=/etc/$f; " +
	"if [ ! -e \"$p\" ]; then echo \"" + acctMissing + "$f\"; continue; fi; " +
	"[ -r \"$p\" ] || exit 1; " +
	"case $f in " +
	"passwd) while IFS=: read -r n _x u g _c d s || [ -n \"$n\" ]; do if [ -n \"$n\" ]; then printf '" + acctMark + "passwd %s %s\\n' \"$n\" \"$(h \"$u:$g:$d:$s\")\"; fi; done < \"$p\" || exit 1;; " +
	"group) while IFS=: read -r n _x g m || [ -n \"$n\" ]; do if [ -n \"$n\" ]; then printf '" + acctMark + "group %s %s %s\\n' \"$n\" \"$(h \"$g\")\" \"$m\"; fi; done < \"$p\" || exit 1;; " +
	"shadow|gshadow) while IFS=: read -r n _r || [ -n \"$n\" ]; do if [ -n \"$n\" ]; then printf '" + acctMark + "%s %s\\n' \"$f\" \"$n\"; fi; done < \"$p\" || exit 1;; " +
	"*) while IFS= read -r l || [ -n \"$l\" ]; do if [ -n \"$l\" ]; then printf '" + acctMark + "%s %s\\n' \"$f\" \"$l\"; fi; done < \"$p\" || exit 1;; " +
	"esac; done; exit 0); echo \"" + acctExit + "$?\""

var (
	acctName   = regexp.MustCompile(`^[^\s:,'"\\]+$`)
	acctHash   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	acctSubIDs = regexp.MustCompile(`^([^\s:]+):([0-9]+):([0-9]+)$`)
)

// ParseAccounts reads AccountsQuery's answer. Its keys:
//
//	file:F       present or missing, for each of the six files
//	passwd:NAME  the hash of the entry's uid:gid:home:shell
//	group:NAME   the hash of the group's gid
//	member:G:U   present, for each member U listed for group G
//	shadow:NAME, gshadow:NAME  present
//	subuid:LINE, subgid:LINE   present
//
// Two entries for one name record both hashes. An answer that did not
// complete, exited non-zero, or holds a line it cannot read is an error
// wrapping api.ErrCaptureIncomplete: no state is recorded from it.
func ParseAccounts(res *api.CommandResult) (map[string]string, error) {
	lines, code, ok := markedLines(acctExit, res)
	if !ok || code != 0 {
		return nil, fmt.Errorf("%w: the account files could not be read (exit %d)", api.ErrCaptureIncomplete, code)
	}
	out := map[string]string{}
	add := func(k, v string) {
		if prev, dup := out[k]; dup && prev != v {
			out[k] = prev + "," + v
			return
		}
		out[k] = v
	}
	bad := func(l string) error {
		return fmt.Errorf("%w: the account files gave a line Kensa cannot read: %.80q", api.ErrCaptureIncomplete, l)
	}
	seen := map[string]bool{}
	for _, l := range lines {
		if f, found := strings.CutPrefix(l, acctMissing); found {
			if !accountFile(f) {
				return nil, bad(l)
			}
			out["file:"+f] = "missing"
			seen[f] = true
			continue
		}
		rest, found := strings.CutPrefix(l, acctMark)
		if !found {
			return nil, bad(l)
		}
		f, rest, _ := strings.Cut(rest, " ")
		if !accountFile(f) {
			return nil, bad(l)
		}
		out["file:"+f] = "present"
		seen[f] = true
		switch f {
		case "passwd":
			n, h, _ := strings.Cut(rest, " ")
			if !acctName.MatchString(n) || !acctHash.MatchString(h) {
				return nil, bad(l)
			}
			add("passwd:"+n, h)
		case "group":
			parts := strings.SplitN(rest, " ", 3)
			if len(parts) != 3 || !acctName.MatchString(parts[0]) || !acctHash.MatchString(parts[1]) {
				return nil, bad(l)
			}
			add("group:"+parts[0], parts[1])
			if parts[2] != "" {
				for _, u := range strings.Split(parts[2], ",") {
					if !acctName.MatchString(u) {
						return nil, bad(l)
					}
					out["member:"+parts[0]+":"+u] = "present"
				}
			}
		case "shadow", "gshadow":
			if !acctName.MatchString(rest) {
				return nil, bad(l)
			}
			out[f+":"+rest] = "present"
		default:
			if !acctSubIDs.MatchString(rest) {
				return nil, bad(l)
			}
			out[f+":"+rest] = "present"
		}
	}
	for _, f := range []string{"passwd", "group", "shadow", "gshadow", "subuid", "subgid"} {
		if !seen[f] {
			// An empty existing file prints nothing; record it present.
			out["file:"+f] = "present"
		}
	}
	return out, nil
}

func accountFile(f string) bool {
	switch f {
	case "passwd", "group", "shadow", "gshadow", "subuid", "subgid":
		return true
	}
	return false
}

// ReadAccounts runs AccountsQuery and parses its answer.
func ReadAccounts(ctx context.Context, tr api.Transport) (map[string]string, error) {
	res, err := tr.Run(ctx, AccountsQuery)
	if err != nil {
		return nil, fmt.Errorf("account files transport error: %w", err)
	}
	return ParseAccounts(res)
}

// AccountsRecord is accounts in the form a pre-state holds.
func AccountsRecord(accounts map[string]string) map[string]interface{} {
	out := make(map[string]interface{}, len(accounts))
	for k, v := range accounts {
		out[k] = v
	}
	return out
}

// AccountsFromRecord reads KeyAccounts back from a pre-state; ok is false
// when the pre-state holds none (a capture made before accounts were
// recorded) or holds one Kensa cannot read.
func AccountsFromRecord(data map[string]interface{}) (map[string]string, bool) {
	raw, present := data[KeyAccounts]
	if !present {
		return nil, false
	}
	m, isMap := raw.(map[string]interface{})
	if !isMap {
		if sm, isStr := raw.(map[string]string); isStr {
			return sm, true
		}
		return nil, false
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		s, isStr := v.(string)
		if !isStr {
			return nil, false
		}
		out[k] = s
	}
	return out, true
}

// AccountChange is how the account files differ from a capture: the keys
// (see ParseAccounts) added since, removed since, and changed.
type AccountChange struct {
	Added, Removed, Changed []string
}

// Empty reports whether nothing changed.
func (c AccountChange) Empty() bool {
	return len(c.Added) == 0 && len(c.Removed) == 0 && len(c.Changed) == 0
}

// DiffAccounts compares the account files now with the capture.
func DiffAccounts(before, now map[string]string) AccountChange {
	var c AccountChange
	for k, v := range now {
		prev, had := before[k]
		switch {
		case !had:
			c.Added = append(c.Added, k)
		case prev != v:
			c.Changed = append(c.Changed, k)
		}
	}
	for k := range before {
		if _, has := now[k]; !has {
			c.Removed = append(c.Removed, k)
		}
	}
	sort.Strings(c.Added)
	sort.Strings(c.Removed)
	sort.Strings(c.Changed)
	return c
}

// Residue names what the change left, by account, group and membership,
// and the commands that remove what was added; what was removed or
// changed can only be restored by hand, since the capture holds no field
// of it. It names no field value.
func (c AccountChange) Residue() (named string, commands []string) {
	addedUser := map[string]bool{}
	addedGroup := map[string]bool{}
	for _, k := range c.Added {
		if n, ok := strings.CutPrefix(k, "passwd:"); ok {
			addedUser[n] = true
		}
		if n, ok := strings.CutPrefix(k, "group:"); ok {
			addedGroup[n] = true
		}
	}
	var parts []string
	var members, subids, users, groups []string
	for _, k := range c.Added {
		kind, rest, _ := strings.Cut(k, ":")
		switch kind {
		case "passwd":
			parts = append(parts, "user "+rest)
			users = append(users, "userdel "+quote(rest))
		case "group":
			parts = append(parts, "group "+rest)
			groups = append(groups, "if getent group "+quote(rest)+" >/dev/null; then groupdel "+quote(rest)+"; fi")
		case "member":
			g, u, _ := strings.Cut(rest, ":")
			parts = append(parts, "member "+u+" of group "+g)
			if !addedGroup[g] {
				members = append(members, "gpasswd -d "+quote(u)+" "+quote(g))
			}
		case "subuid", "subgid":
			m := acctSubIDs.FindStringSubmatch(rest)
			parts = append(parts, kind+" range "+rest)
			if m != nil && !addedUser[m[1]] {
				first, _ := strconv.ParseUint(m[2], 10, 64)
				count, _ := strconv.ParseUint(m[3], 10, 64)
				if count > 0 {
					flag := "--del-subuids"
					if kind == "subgid" {
						flag = "--del-subgids"
					}
					subids = append(subids, fmt.Sprintf("usermod %s %d-%d %s", flag, first, first+count-1, quote(m[1])))
				}
			}
		case "shadow", "gshadow":
			if (kind == "shadow" && !addedUser[rest]) || (kind == "gshadow" && !addedGroup[rest]) {
				parts = append(parts, kind+" entry "+rest)
			}
		case "file":
			parts = append(parts, "file /etc/"+rest)
		}
	}
	var out []string
	if len(parts) > 0 {
		out = append(out, "added "+strings.Join(parts, ", "))
	}
	if len(c.Removed) > 0 {
		out = append(out, "removed "+strings.Join(describeKeys(c.Removed), ", ")+" (restore by hand)")
	}
	if len(c.Changed) > 0 {
		out = append(out, "changed "+strings.Join(describeKeys(c.Changed), ", ")+" (restore by hand)")
	}
	commands = append(append(append(append(commands, members...), subids...), users...), groups...)
	return strings.Join(out, "; "), commands
}

func describeKeys(keys []string) []string {
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		kind, rest, _ := strings.Cut(k, ":")
		switch kind {
		case "passwd":
			out = append(out, "user "+rest)
		case "group":
			out = append(out, "group "+rest)
		case "member":
			g, u, _ := strings.Cut(rest, ":")
			out = append(out, "member "+u+" of group "+g)
		case "file":
			out = append(out, "file /etc/"+rest)
		default:
			out = append(out, kind+" "+rest)
		}
	}
	return out
}

func quote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// CaptureAccounts records the account files in data under KeyAccounts.
func CaptureAccounts(ctx context.Context, tr api.Transport, data map[string]interface{}) error {
	accounts, err := ReadAccounts(ctx, tr)
	if err != nil {
		return err
	}
	data[KeyAccounts] = AccountsRecord(accounts)
	return nil
}

// AccountsResidue reads the account files and returns how they differ from
// the capture in data, named (see AccountChange.Residue), with the
// commands that clear what was added. A pre-state with no accounts (one
// captured before they were recorded) has nothing to compare: "".
func AccountsResidue(ctx context.Context, tr api.Transport, data map[string]interface{}) (named string, commands []string, err error) {
	before, ok := AccountsFromRecord(data)
	if !ok {
		if _, present := data[KeyAccounts]; present {
			return "", nil, fmt.Errorf("the captured account files cannot be read back from the pre-state")
		}
		return "", nil, nil
	}
	now, err := ReadAccounts(ctx, tr)
	if err != nil {
		return "", nil, err
	}
	named, commands = DiffAccounts(before, now).Residue()
	return named, commands, nil
}

// withoutNewAccounts drops KeyAccounts from post when pre holds none: a
// pre-state captured before accounts were recorded is compared as it was.
func withoutNewAccounts(pre, post map[string]interface{}) map[string]interface{} {
	if _, has := pre[KeyAccounts]; has {
		return post
	}
	if _, has := post[KeyAccounts]; !has {
		return post
	}
	out := make(map[string]interface{}, len(post))
	for k, v := range post {
		if k != KeyAccounts {
			out[k] = v
		}
	}
	return out
}
