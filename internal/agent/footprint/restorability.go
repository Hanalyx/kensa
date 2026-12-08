package footprint

import (
	"fmt"
	"sort"

	"github.com/Hanalyx/kensa/internal/agent/fsatomic"
)

// identityLoss reports what a captured file would lose when a native writer
// replaces or removes it. Tests substitute it.
var identityLoss = fsatomic.IdentityLoss

// Unrestorable returns the captured resources that rollback could not restore
// right now, one item per resource in the form "<path>: <reason>", sorted.
// The pre-apply gate refuses the step when any are returned, before any
// mutation, rather than commit a change it cannot reverse. Coverage
// (observed ⊆ captured) is necessary but insufficient; this is the "is it
// restorable now" complement.
//
// A resource is unrestorable when:
//
//   - it carries the immutable inode flag (chattr +i): the kernel refuses the
//     rewrite or removal a rollback needs. That check is injected so the agent
//     supplies the real ioctl probe (kernelio.IsImmutable) and tests a fake.
//   - it is an existing regular file with more than one hard link, or with any
//     extended attribute other than security.selinux (ACLs, file capabilities,
//     IMA/EVM, user or trusted attributes). Every handler that reaches this
//     gate writes its footprint through the footprint recorder, which only
//     creates, replaces or removes inodes, and a new inode carries none of
//     these. Two agent-path shell writes go outside the recorder and outside
//     the footprint, so this gate does not check them: dconf_set's dconf
//     update (the compiled database) and audit_rule_set's augenrules
//     fallback (the loaded rules file). Directories are not checked: the
//     recorder's MkdirAll leaves an existing directory alone.
//
// A probe that cannot answer makes the resource unrestorable: not knowing
// whether rollback can restore it is not evidence that it can.
func Unrestorable(captured *Footprint, immutable func(path string) (bool, error)) []string {
	var bad []string
	for _, e := range captured.Entries() {
		imm, err := immutable(e.Path)
		if err != nil {
			bad = append(bad, fmt.Sprintf("%s: the immutable-flag probe failed (%v)", e.Path, err))
			continue
		}
		if imm {
			bad = append(bad, e.Path+": immutable (chattr +i)")
			continue
		}
		reason, err := identityLoss(e.Path)
		switch {
		case err != nil:
			bad = append(bad, fmt.Sprintf("%s: its hard links and extended attributes could not be read (%v)", e.Path, err))
		case reason != "":
			bad = append(bad, e.Path+": "+reason)
		}
	}
	sort.Strings(bad)
	return bad
}
