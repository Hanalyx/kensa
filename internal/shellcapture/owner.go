package shellcapture

import (
	"errors"
	"fmt"
	"strings"
)

// UnknownName is what stat -c %U and %G print for an id with no passwd or
// group entry.
const UnknownName = "UNKNOWN"

// ErrNoOwnerToRestore marks a captured owner or group that cannot be put back:
// stat printed UnknownName for it and the capture recorded no numeric id.
var ErrNoOwnerToRestore = errors.New("the captured owner or group cannot be given to chown")

// ChownSpec returns the chown argument that restores a captured owner and
// group. A captured numeric id is used whenever there is one, with chown's
// leading "+" so it is never read as a name: an id with no name is printed by
// stat as UnknownName, and chown UNKNOWN fails, which left such a file
// without its mode (the restore stopped at the chown). A name is used only
// when no id was captured, and a name of UnknownName then returns
// ErrNoOwnerToRestore, so the caller can refuse before changing anything. An
// id that is not all digits is refused the same way. It returns "" when
// neither owner nor group was captured.
func ChownSpec(owner, group, uid, gid string) (string, error) {
	o, err := idOrName(owner, uid, "owner")
	if err != nil {
		return "", err
	}
	g, err := idOrName(group, gid, "group")
	if err != nil {
		return "", err
	}
	switch {
	case o == "" && g == "":
		return "", nil
	case g == "":
		return o, nil
	default:
		return o + ":" + g, nil
	}
}

func idOrName(name, id, what string) (string, error) {
	if id != "" {
		for _, r := range id {
			if r < '0' || r > '9' {
				return "", fmt.Errorf("captured %s id %q is not numeric: %w", what, id, ErrNoOwnerToRestore)
			}
		}
		return "+" + id, nil
	}
	if name == UnknownName {
		return "", fmt.Errorf("captured %s is %s with no numeric id: %w", what, UnknownName, ErrNoOwnerToRestore)
	}
	return name, nil
}

// NamesResolveCommand returns a read-only shell command that fails when a
// captured owner or group that ChownSpec would pass to chown by name no
// longer resolves on the host, so a rollback can refuse before its first
// write instead of failing at the chown after it. It returns "" when every
// captured owner and group has a numeric id, or none was captured.
func NamesResolveCommand(owner, group, uid, gid string) string {
	var checks []string
	if owner != "" && uid == "" {
		checks = append(checks, "getent passwd "+quote(owner)+" >/dev/null")
	}
	if group != "" && gid == "" {
		checks = append(checks, "getent group "+quote(group)+" >/dev/null")
	}
	return strings.Join(checks, " && ")
}

func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
