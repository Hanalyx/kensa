// Package targetid reads, compares and binds the identity of the machine a
// transaction changes (target-identity spec).
//
// Two probes exist. The PREPARE probe may create the instance marker
// /var/lib/kensa/instance-id once; the compensation probe only reads. Both
// run as one sh script over the transaction's own transport (it uses head -c
// and mktemp, which POSIX does not define) and end their output with a
// Sentinel line, so truncated output is never mistaken for an identity.
package targetid

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
)

// MarkerPath is the Kensa-written instance marker.
const MarkerPath = MarkerDir + "/instance-id"

// MarkerDir is the directory of the instance marker. The marker write
// creates it, mode 0755, when it is missing.
const MarkerDir = "/var/lib/kensa"

// CannotHoldExit is the fixed exit code of the PREPARE probe when the target
// cannot create or read the marker. Exit 255 and negative exits are
// transport failures; every other nonzero exit, this one included, is a
// target that answered without an identity.
const CannotHoldExit = 73

// ProbeTag is a fixed comment in both probe scripts. Test transports match it
// to recognize a probe.
const ProbeTag = "# kensa-target-identity-probe"

// Sentinel is the probe's last output line. Output without it is
// incomplete: it is a target that answered without an identity, which
// classifies as [CannotHold] at PREPARE and [NoIdentity] at compensation.
const Sentinel = "kensa_identity_end=1"

// Outcome is the classification of one probe.
type Outcome int

const (
	// Unknown: the transport failed (a Go error, no result, a negative exit
	// or exit 255), so nothing is known about the target. Refuse.
	Unknown Outcome = iota
	// CannotHold: the PREPARE probe reached the target but got no identity
	// (any other nonzero exit, incomplete output, or a marker it cannot
	// create or read). The transaction records no identity and proceeds.
	CannotHold
	// NoIdentity: the compensation probe reached the target but got no
	// identity, for the same reasons. It is unverified, never a match.
	NoIdentity
	// MarkerUnreadable: the compensation probe completed and found the
	// instance marker present but unreadable by this account. The returned
	// identity carries the other parts. It is unverified, never "missing".
	MarkerUnreadable
	// Observed: the probe completed. Identity may still be missing parts.
	Observed
)

func (o Outcome) String() string {
	switch o {
	case CannotHold:
		return "cannot-hold"
	case NoIdentity:
		return "no-identity"
	case MarkerUnreadable:
		return "marker-unreadable"
	case Observed:
		return "observed"
	}
	return "unknown"
}

// unreadableLine is printed instead of an instance_id line when the marker
// exists, or may exist behind a directory this account cannot search, but
// cannot be read.
const unreadableLine = "instance_unreadable=1"

// hostKeysUnreadableLine is printed for each host public key under /etc/ssh
// this account cannot read, and once when it cannot list /etc/ssh. A digest
// over the keys it could read would differ from the full set's, so the
// observation then carries no digest (see [api.TargetIdentity]).
const hostKeysUnreadableLine = "hostkey_unreadable=1"

// HostKeysUnreadableLine is the probe line that reports host public keys the
// read could not read completely, for fixtures that stand in for a target.
const HostKeysUnreadableLine = hostKeysUnreadableLine

const readBody = `d=/var/lib/kensa
f=` + MarkerPath + `
if [ -r "$f" ]; then printf 'instance_id=%s\n' "$(head -c 128 "$f" | head -n 1)"
elif [ -e "$f" ] || { [ -d "$d" ] && [ ! -x "$d" ]; }; then printf '` + unreadableLine + `\n'; fi
m=
for p in /etc/machine-id /var/lib/dbus/machine-id; do
  if [ -r "$p" ] && [ -s "$p" ]; then m=$(head -n 1 "$p"); break; fi
done
printf 'machine_id=%s\n' "$m"
if [ -d /etc/ssh/ ] && { [ ! -r /etc/ssh/ ] || [ ! -x /etc/ssh/ ]; }; then printf '` + hostKeysUnreadableLine + `\n'; fi
for k in /etc/ssh/ssh_host_*_key.pub; do
  [ -e "$k" ] || continue
  if [ -r "$k" ]; then printf 'hostkey=%s\n' "$(head -n 1 "$k")"; else printf '` + hostKeysUnreadableLine + `\n'; fi
done
printf '` + Sentinel + `\n'
exit 0
`

// ReadScript is the compensation probe. It only reads.
func ReadScript() string {
	return ProbeTag + " read\n" + readBody
}

// PrepareScript is the PREPARE probe. When the marker is absent it writes
// newID to a temporary file and hard-links it into place: ln fails when the
// marker exists, so a concurrent creator never overwrites, and a reader
// never sees a partial value. An existing marker is never rewritten. A
// missing /var/lib/kensa is created with mode 0755 whatever the umask (sudo
// keeps 077), so a later read without sudo can still see the marker; an
// existing directory's mode is never changed.
func PrepareScript(newID uuid.UUID) string {
	return ProbeTag + " prepare\n" + `d=/var/lib/kensa
f=` + MarkerPath + `
if [ ! -e "$f" ]; then
  if [ -e "$d" ] && [ ! -d "$d" ]; then echo "$d exists and is not a directory" >&2; exit ` + fmt.Sprint(CannotHoldExit) + `; fi
  if [ ! -d "$d" ]; then mkdir -m 0755 "$d" 2>/dev/null || [ -d "$d" ] || { echo "cannot create $d" >&2; exit ` + fmt.Sprint(CannotHoldExit) + `; }; fi
  t=$(mktemp "$d/.instance-id.XXXXXX" 2>/dev/null) || { echo "cannot write in $d" >&2; exit ` + fmt.Sprint(CannotHoldExit) + `; }
  if printf '%s\n' '` + newID.String() + `' > "$t" && chmod 0644 "$t"; then
    ln "$t" "$f" 2>/dev/null
  fi
  rm -f "$t"
fi
[ -r "$f" ] || { echo "cannot read $f" >&2; exit ` + fmt.Sprint(CannotHoldExit) + `; }
` + readBody
}

// Probe runs the PREPARE probe (create true) or the compensation probe
// (create false) and classifies the result. Only a transport failure is
// Unknown. A target that answers without an identity is CannotHold at
// PREPARE and NoIdentity at compensation; CannotHold and MarkerUnreadable
// come only from their own probe.
func Probe(ctx context.Context, t api.Transport, create bool) (Outcome, *api.TargetIdentity, error) {
	return probe(ctx, t, create, uuid.New())
}

// ProbeMarking is the PREPARE probe with newID as the marker it writes when
// none exists, so the caller knows the identity the write will produce
// before it runs.
func ProbeMarking(ctx context.Context, t api.Transport, newID uuid.UUID) (Outcome, *api.TargetIdentity, error) {
	return probe(ctx, t, true, newID)
}

// ErrCannotHoldMarker reports that the target answered the marker write
// without an identity: it cannot create or read the instance marker.
var ErrCannotHoldMarker = errors.New("the target cannot hold Kensa's instance marker")

// ErrMarkerMalformed reports a marker write that found the marker present
// but not holding a valid instance id. The write never replaces it, so
// nothing was written, and no privilege changes that. A [MarkWith] error
// that wraps it also wraps [ErrCannotHoldMarker].
var ErrMarkerMalformed = errors.New("the instance marker " + MarkerPath + " is present but does not hold a valid instance id, and Kensa never replaces it")

// markWriteTail ends every failure of [MarkAccepted].
const markWriteTail = "; the write may have created " + MarkerPath + ", its directory or a temporary " + MarkerDir + "/.instance-id.* file, and nothing was restored"

// MarkAccepted writes newID as the instance marker of a target whose
// read-only observation before showed no marker, and returns the identity
// the write's own read observed: before's parts with the marker newID. The
// write never replaces a marker. It fails when the read after the write is
// not newID on the same machine-id and host keys as before, including a
// marker another writer created first. A target that answers without an
// identity fails with an error wrapping [ErrCannotHoldMarker].
func MarkAccepted(ctx context.Context, t api.Transport, before *api.TargetIdentity, newID uuid.UUID) (*api.TargetIdentity, error) {
	return MarkWith(ctx, t, before, newID, markWriteTail)
}

// MarkWith is [MarkAccepted] with tail ending each failure, so a caller
// states its own consequence. The write is the PREPARE probe's: only when
// the marker is absent, by a hard link that never replaces one, and read
// back.
func MarkWith(ctx context.Context, t api.Transport, before *api.TargetIdentity, newID uuid.UUID, tail string) (*api.TargetIdentity, error) {
	if before == nil || before.InstanceID != "" || newID == uuid.Nil {
		return nil, fmt.Errorf("instance marker write refused: the observation before it is missing or already has a marker; nothing was written or restored")
	}
	outcome, marked, err := ProbeMarking(ctx, t, newID)
	switch {
	case outcome == CannotHold && errors.Is(err, ErrMarkerMalformed):
		return nil, fmt.Errorf("%w: %w; it was left unchanged", ErrCannotHoldMarker, ErrMarkerMalformed)
	case outcome == CannotHold:
		why := "no identity"
		if err != nil {
			why = err.Error()
		}
		return nil, fmt.Errorf("%w (%s)%s", ErrCannotHoldMarker, why, tail)
	case outcome != Observed || marked == nil:
		return nil, fmt.Errorf("the instance marker write could not be confirmed (%s%s)%s", outcome, errSuffix(err), tail)
	case marked.InstanceID != newID.String():
		return nil, fmt.Errorf("the instance marker write found another marker (%s), which Kensa did not write in this run%s", marked.InstanceID, tail)
	case marked.MachineID != before.MachineID || marked.HostKeysSHA256 != before.HostKeysSHA256 || marked.HostKeysUnreadable != before.HostKeysUnreadable:
		return nil, fmt.Errorf("the target's machine-id or SSH host keys changed between the identity read and the instance marker write (before: %s; after: %s)%s", Describe(before), Describe(marked), tail)
	}
	return marked, nil
}

func errSuffix(err error) string {
	if err == nil {
		return ""
	}
	return ": " + err.Error()
}

func probe(ctx context.Context, t api.Transport, create bool, newID uuid.UUID) (Outcome, *api.TargetIdentity, error) {
	if t == nil {
		return Unknown, nil, fmt.Errorf("target identity probe: no transport")
	}
	script := ReadScript()
	if create {
		script = PrepareScript(newID)
	}
	// Run under sh explicitly: without sudo the transport hands the command
	// to the account's login shell, which need not be POSIX.
	res, err := t.Run(ctx, "sh -c '"+strings.ReplaceAll(script, "'", `'\''`)+"'")
	if err != nil {
		return Unknown, nil, fmt.Errorf("target identity probe: %w", err)
	}
	if res == nil {
		return Unknown, nil, fmt.Errorf("target identity probe: no result")
	}
	if res.ExitCode < 0 || res.ExitCode == 255 {
		return Unknown, nil, fmt.Errorf("target identity probe: transport exit %d: %s", res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	noIdentity := NoIdentity
	if create {
		noIdentity = CannotHold
	}
	if res.ExitCode != 0 {
		return noIdentity, nil, fmt.Errorf("target identity probe: exit %d: %s", res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	id, unreadable, ok := parse(res.Stdout)
	if !ok {
		return noIdentity, nil, fmt.Errorf("target identity probe: output without the end line")
	}
	if create && id.InstanceID == "" {
		// The marker exists but is not a usable UUID, or cannot be read.
		// It is never rewritten, so this target cannot hold identity.
		if markerPresent(res.Stdout) {
			return CannotHold, nil, ErrMarkerMalformed
		}
		return CannotHold, nil, nil
	}
	if unreadable {
		return MarkerUnreadable, id, nil
	}
	return Observed, id, nil
}

// SameMachine reports whether two observations name one machine: all three
// parts equal, and the instance marker present on both. An empty
// instance_id never matches, not even another empty one.
func SameMachine(a, b *api.TargetIdentity) bool {
	return a != nil && b != nil && a.InstanceID != "" &&
		a.InstanceID == b.InstanceID && a.MachineID == b.MachineID && a.HostKeysSHA256 == b.HostKeysSHA256
}

// ClearanceAdmits reports whether a gate clearance recorded on the machine
// cleared admits the observed target beside a transaction that recorded
// recorded: observed is the cleared machine, all three parts and the
// instance marker equal, and it is told apart from the recorded machine.
// Nil or unmarked inputs admit nothing.
func ClearanceAdmits(recorded, cleared, observed *api.TargetIdentity) bool {
	return SameMachine(cleared, observed) && !CannotTellApart(recorded, observed)
}

// Clearable reports whether any target can ever be told apart from the
// recorded machine: the record holds an instance marker, a machine-id and a
// complete, non-empty host-key digest. Without all of them no gate clearance
// applies, whatever is observed.
func Clearable(recorded *api.TargetIdentity) bool {
	return recorded != nil && recorded.InstanceID != "" && recorded.MachineID != "" &&
		recorded.HostKeysSHA256 != "" && !recorded.HostKeysUnreadable
}

// CannotTellApart reports whether observed cannot be told apart from the
// recorded machine ([CannotTellApartReason] is non-empty).
func CannotTellApart(recorded, observed *api.TargetIdentity) bool {
	return CannotTellApartReason(recorded, observed) != ""
}

// CannotTellApartReason says why observed cannot be told apart from the
// recorded machine, or is empty when it can. A target is told apart only
// when its instance marker differs from the recorded one, the transaction
// recorded a non-empty machine-id and a complete, non-empty host-key
// digest, and both are observed and different. Either part alone never
// tells a machine apart: the recorded machine's own key set changes when
// sshd generates a missing key type at start, and an operator who
// regenerates the recorded machine's machine-id changes the other. The
// recorded machine with its marker removed, replaced by a corrupt one, or
// written again keeps at least one recorded part unless that part was also
// changed. An empty observed part, including host keys that could not all
// be read, cannot tell the target apart. Nil or empty inputs, and an equal
// marker, never read as told apart.
func CannotTellApartReason(recorded, observed *api.TargetIdentity) string {
	switch {
	case recorded == nil || recorded.InstanceID == "":
		return "the transaction recorded no instance marker, so no target can be shown to be another machine"
	case observed == nil:
		return "this target's identity was not observed, so it cannot be shown to be another machine"
	case observed.InstanceID == recorded.InstanceID:
		return "this target carries the instance marker the transaction recorded"
	case recorded.MachineID == "":
		return cannotTellApartWithoutMachineID
	case recorded.HostKeysUnreadable:
		return cannotTellApartKeysNotRecorded
	case recorded.HostKeysSHA256 == "":
		return cannotTellApartWithoutHostKeys
	}
	var same []string
	if observed.MachineID == "" || observed.MachineID == recorded.MachineID {
		same = append(same, "the machine-id the transaction recorded (or none readable)")
	}
	if observed.HostKeysSHA256 == "" || observed.HostKeysSHA256 == recorded.HostKeysSHA256 {
		same = append(same, "the SSH host keys the transaction recorded (or not all of them readable)")
	}
	if len(same) == 0 {
		return ""
	}
	reason := "this target has " + strings.Join(same, " and ") + " and a different or missing instance marker, so it cannot be told apart from the recorded machine with its marker removed or rewritten; a target is told apart only when every part the transaction recorded differs"
	if observed.HostKeysUnreadable {
		reason += "; " + hostKeysUnreadableText
	}
	return reason + "; " + cloneRemedy + ". " + regenerateWarning
}

// cloneRemedy names what a replacement cloned from the recorded machine's
// image must regenerate: both parts, since a clearance needs both recorded.
const cloneRemedy = "if it is a replacement cloned from the recorded machine's image, regenerate its machine-id (remove /etc/machine-id and run systemd-machine-id-setup) and its SSH host keys (remove /etc/ssh/ssh_host_* and run ssh-keygen -A, then restart sshd), and rerun"

// regenerateWarning keeps the operator from making the recorded machine
// look like another one while its retained deadman may still fire. The
// checks run as root: atq run without privilege lists none of root's jobs.
const regenerateWarning = "Do not do this on the machine this transaction changed while its retained deadman may still fire: check first, as root, that the listed timers and jobs are not on this machine (`systemctl list-timers 'kensa-rollback-*'`, `sudo atq`, `sudo ls /var/lib/kensa/deadman`). Regenerating the machine-id and host keys of the recorded machine makes it look like another machine, and a clearance would then admit new work under its live timer"

// hostKeysUnreadableText names an incomplete host-key read and its remedy.
const hostKeysUnreadableText = "some SSH host public keys under /etc/ssh could not be read (this account cannot read them, or a file is malformed); if they are unreadable, run the command again with --sudo (or as the account that remediated)"

// cannotTellApartKeysNotRecorded is the reason for a record whose host-key
// read was incomplete: the recorded machine has host keys the record could
// not capture, so they cannot be compared, and a regenerated machine-id alone
// would otherwise tell the recorded machine apart from itself.
var cannotTellApartKeysNotRecorded = "the transaction could not read all of the recorded machine's SSH host keys, so they cannot be compared and no target with a different or missing instance marker can be shown to be another machine; no gate clearance applies, and this release has no command that resolves this entry without restoring it. Only the recorded machine, with its instance marker in place, can resolve it: run kensa recover with --host and --txn for this transaction against it, with the same connection flags and store (--db) as this run; if that machine lost its marker, nothing in this release resolves the entry"

// cannotTellApartWithoutHostKeys refuses every clearance for a transaction
// whose record holds no host-key digest: the recorded machine had no host
// public keys under /etc/ssh, so a regenerated machine-id alone would tell
// the recorded machine apart from itself.
var cannotTellApartWithoutHostKeys = "the transaction recorded no SSH host keys (the recorded machine had no host public keys under /etc/ssh), so its machine-id is the only recorded part, and regenerating the machine-id would make the recorded machine itself look like another; no target with a different or missing instance marker can be shown to be another machine, no gate clearance applies, and this release has no command that resolves this entry without restoring it. Only the recorded machine, with its instance marker in place, can resolve it: run kensa recover with --host and --txn for this transaction against it, with the same connection flags and store (--db) as this run; if that machine lost its marker, nothing in this release resolves the entry"

// cannotTellApartWithoutMachineID refuses every clearance for a transaction
// recorded without a machine-id. Its host keys alone cannot carry the
// decision, because the recorded machine's key set changes on its own.
var cannotTellApartWithoutMachineID = "the transaction recorded no machine-id, so no target with a different or missing instance marker can be shown to be another machine: SSH host keys alone do not tell machines apart, because the recorded machine's own key set changes (sshd generates a missing key type when it starts); no gate clearance applies, and this release has no command that resolves this entry without restoring it. Only the recorded machine, with its instance marker in place, can resolve it: run kensa recover with --host and --txn for this transaction against it, with the same connection flags and store (--db) as this run; if that machine lost its marker, nothing in this release resolves the entry"

// Parse decodes probe output. ok is false when the output is incomplete.
func Parse(out string) (*api.TargetIdentity, bool) {
	id, _, ok := parse(out)
	return id, ok
}

// markerPresent reports whether a probe's output read a marker file, valid
// or not.
func markerPresent(out string) bool {
	for _, line := range strings.Split(out, "\n") {
		if line == Sentinel {
			return false
		}
		if strings.HasPrefix(line, "instance_id=") {
			return true
		}
	}
	return false
}

func parse(out string) (id *api.TargetIdentity, unreadable bool, ok bool) {
	id = &api.TargetIdentity{}
	var keys []string
	keysIncomplete := false
	complete := false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if complete {
			if strings.TrimSpace(line) != "" {
				return nil, false, false
			}
			continue
		}
		switch {
		case line == Sentinel:
			complete = true
		case line == unreadableLine:
			unreadable = true
		case line == hostKeysUnreadableLine:
			keysIncomplete = true
		case strings.HasPrefix(line, "instance_id="):
			v := strings.TrimSpace(strings.TrimPrefix(line, "instance_id="))
			if u, err := uuid.Parse(v); err == nil && u != uuid.Nil && len(v) == 36 {
				id.InstanceID = u.String()
			}
		case strings.HasPrefix(line, "machine_id="):
			id.MachineID = strings.TrimSpace(strings.TrimPrefix(line, "machine_id="))
		case strings.HasPrefix(line, "hostkey="):
			f := strings.Fields(strings.TrimPrefix(line, "hostkey="))
			if len(f) >= 2 {
				keys = append(keys, f[0]+" "+f[1])
			} else {
				keysIncomplete = true
			}
		}
	}
	if !complete {
		return nil, false, false
	}
	if keysIncomplete {
		// A digest over part of the keys would read as different keys on
		// an unchanged machine: record or observe none.
		id.HostKeysUnreadable = true
	} else if len(keys) > 0 {
		sort.Strings(keys)
		sum := sha256.Sum256([]byte(strings.Join(keys, "\n") + "\n"))
		id.HostKeysSHA256 = hex.EncodeToString(sum[:])
	}
	return id, unreadable && id.InstanceID == "", true
}

// Token returns the acceptance binding for one transaction, its recorded
// identity (nil when none) and one observation (nil when none).
func Token(txnID uuid.UUID, recorded, observed *api.TargetIdentity) string {
	b, _ := json.Marshal(struct {
		TxnID    string              `json:"txn_id"`
		Recorded *api.TargetIdentity `json:"recorded"`
		Observed *api.TargetIdentity `json:"observed"`
	}{txnID.String(), recorded, observed})
	sum := sha256.Sum256(b)
	return "kt1-" + hex.EncodeToString(sum[:])[:32]
}

// Compare classifies a recorded identity against an observation. It
// returns nil when the target matches. Otherwise it returns the refusal,
// with a token when the classification permits an override.
func Compare(txnID uuid.UUID, recorded *api.TargetIdentity, outcome Outcome, observed *api.TargetIdentity) *api.TargetIdentityError {
	refuse := func(class api.TargetIdentityClass, token bool, reason string) *api.TargetIdentityError {
		e := &api.TargetIdentityError{TransactionID: txnID, Class: class, Recorded: recorded, Observed: observed, Reason: reason}
		if token {
			e.Token = Token(txnID, recorded, observed)
		}
		return e
	}
	switch outcome {
	case Observed, MarkerUnreadable, NoIdentity:
	default:
		return refuse(api.TargetProbeUnknown, false, "the target's identity could not be read reliably; nothing was changed, retry when the connection is healthy")
	}
	// An unreadable marker is answered by reading it, whatever was recorded:
	// it never offers a token.
	if outcome == MarkerUnreadable {
		return refuse(api.TargetUnverified, false, "the instance marker "+MarkerPath+" exists but this account cannot read it, or this account cannot search its directory; run the command again with --sudo (or as the account that remediated)")
	}
	if recorded == nil || recorded.InstanceID == "" {
		return refuse(api.TargetUnverified, true, "the transaction recorded no target identity, so this target cannot be shown to be the machine it changed")
	}
	if outcome == NoIdentity {
		return refuse(api.TargetUnverified, false, "the target answered the identity read without an identity, so it cannot be shown to be the machine this transaction recorded; no override is offered because one was recorded")
	}
	// A missing or different marker names a different machine only when
	// the other recorded parts tell this target apart from the recorded
	// machine; otherwise it may be that machine with its marker removed or
	// rewritten (CannotTellApart).
	if observed == nil || observed.InstanceID == "" {
		if CannotTellApart(recorded, observed) {
			return refuse(api.TargetMismatch, false, "the recorded instance marker "+MarkerPath+" is absent on this target, or does not hold a valid instance ID, and nothing else the transaction recorded tells this target apart from the recorded machine, so it may be that machine with its marker removed; "+CannotTellApartReason(recorded, observed))
		}
		return refuse(api.TargetMismatch, false, "the recorded instance marker "+MarkerPath+" is absent on this target, or does not hold a valid instance ID; it is a different machine, a reinstall, or a lost or damaged /var/lib/kensa")
	}
	if observed.InstanceID != recorded.InstanceID {
		if CannotTellApart(recorded, observed) {
			return refuse(api.TargetMismatch, false, "the target's instance marker differs from the recorded one, and nothing else the transaction recorded tells this target apart from the recorded machine, so it may be that machine with its marker rewritten; "+CannotTellApartReason(recorded, observed))
		}
		return refuse(api.TargetMismatch, false, "the target's instance marker differs from the recorded one; this is a different machine")
	}
	var unverified []string
	hostKeysDiffer := false
	if recorded.MachineID != "" {
		switch {
		case observed.MachineID == "":
			unverified = append(unverified, "the recorded machine-id cannot be read now; check /etc/machine-id permissions, and whether this machine came from a template that kept "+MarkerPath)
		case observed.MachineID != recorded.MachineID:
			return refuse(api.TargetMismatch, false, "the target's machine-id differs from the recorded one; this is a different machine, a clone that kept "+MarkerPath+", or the recorded machine with its machine-id changed; if it is the recorded machine, put the recorded machine-id "+recorded.MachineID+" back in /etc/machine-id and rerun")
		}
	}
	if recorded.HostKeysSHA256 != "" {
		switch {
		case observed.HostKeysSHA256 == "" && observed.HostKeysUnreadable:
			unverified = append(unverified, "the recorded SSH host keys cannot all be read now: "+hostKeysUnreadableText)
		case observed.HostKeysSHA256 == "":
			unverified = append(unverified, "the recorded SSH host keys cannot be read now")
		case observed.HostKeysSHA256 != recorded.HostKeysSHA256:
			hostKeysDiffer = true
		}
	}
	if hostKeysDiffer {
		matched := "its instance marker matches"
		if recorded.MachineID != "" && observed.MachineID == recorded.MachineID {
			matched = "its instance marker and machine-id match"
		}
		reason := "the target's SSH host keys differ from the recorded ones while " + matched + "; confirm the keys were rotated on this machine"
		for _, u := range unverified {
			reason += "; " + u
		}
		return refuse(api.TargetMismatch, true, reason)
	}
	if len(unverified) > 0 {
		return refuse(api.TargetUnverified, true, strings.Join(unverified, "; "))
	}
	return nil
}

// Check probes the target read-only and compares it with recorded. An
// accept token equal to the refusal's own token accepts the observation.
// A wrong token refuses with the current token named in the reason.
func Check(ctx context.Context, t api.Transport, txnID uuid.UUID, recorded *api.TargetIdentity, accept string) error {
	_, err := CheckObserved(ctx, t, txnID, recorded, accept)
	return err
}

// CheckObserved is Check that also returns the observation it accepted,
// for the gates that a clearance for that machine may pass.
func CheckObserved(ctx context.Context, t api.Transport, txnID uuid.UUID, recorded *api.TargetIdentity, accept string) (*api.TargetIdentity, error) {
	outcome, observed, perr := Probe(ctx, t, false)
	refusal := Compare(txnID, recorded, outcome, observed)
	if refusal == nil {
		return observed, nil
	}
	if perr != nil {
		refusal.Reason += " (" + perr.Error() + ")"
	}
	if accept != "" {
		if refusal.Token != "" && accept == refusal.Token {
			return observed, nil
		}
		refusal.Reason += SuppliedTokenNote(refusal)
	}
	return nil, refusal
}

// Describe names an identity's parts for refusal texts.
func Describe(id *api.TargetIdentity) string {
	if id == nil {
		return "no identity"
	}
	part := func(v, missing string) string {
		if v == "" {
			return missing
		}
		return v
	}
	keys := part(id.HostKeysSHA256, "none")
	if id.HostKeysUnreadable {
		keys = "not all readable"
	}
	return fmt.Sprintf("instance marker %s, machine-id %s, SSH host keys sha256 %s", part(id.InstanceID, "absent"), part(id.MachineID, "unreadable"), keys)
}

// SuppliedTokenNote explains why a supplied override token was not used.
func SuppliedTokenNote(refusal *api.TargetIdentityError) string {
	if refusal.Token == "" {
		return "; no override is available for this finding, and the supplied token was not used"
	}
	return "; the supplied override token does not match this transaction and this observation"
}
