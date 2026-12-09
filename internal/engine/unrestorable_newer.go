package engine

import (
	"context"
	"fmt"
	"path"
	"reflect"
	"sort"
	"strings"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/store"
)

// unrestorableScope is what a step Kensa cannot restore may have changed
// that a capturable step restores: everything (all), the steps of the
// listed mechanisms, or the steps whose pre-state names a path under one of
// the prefixes.
type unrestorableScope struct {
	all        bool
	mechanisms []string
	prefixes   []string
}

// scopeOf is the scope of a newer step of mechanism m that Kensa cannot
// restore. The kernel command line is written through /etc/default/grub,
// /etc/kernel (cmdline, read by kernel-install on BLS systems) or the boot
// entries and grub.cfg under /boot, which /etc/grub2.cfg and
// /etc/grub2-efi.cfg link to on EL systems; a crypto subpolicy is applied over the
// policy that crypto_policy_set records, in /etc/crypto-policies. A manual
// step runs nothing on the host, so it reaches nothing (the store leaves it
// out already). Any other such mechanism (command_exec, or one this table
// does not know) may change anything on the host.
func scopeOf(m string) unrestorableScope {
	switch m {
	case "manual":
		return unrestorableScope{}
	case "grub_parameter_set", "grub_parameter_remove":
		return unrestorableScope{prefixes: []string{"/etc/default/grub", "/etc/kernel/", "/etc/grub2", "/boot/"}}
	case "crypto_policy_subpolicy":
		return unrestorableScope{mechanisms: []string{"crypto_policy_set"}, prefixes: []string{"/etc/crypto-policies/"}}
	}
	return unrestorableScope{all: true}
}

// RestoreTarget is one step a rollback is about to restore: its mechanism
// and its captured pre-state.
type RestoreTarget struct {
	Mechanism string
	Data      map[string]interface{}
}

// UnrestorableReaches reports whether a newer transaction whose
// unrestorable steps have the given mechanisms may have changed what one of
// targets restores, so that restoring it may write over that change.
func UnrestorableReaches(mechanisms []string, targets []RestoreTarget) bool {
	for _, m := range mechanisms {
		sc := scopeOf(m)
		for _, t := range targets {
			if sc.all {
				return true
			}
			for _, tm := range sc.mechanisms {
				if t.Mechanism == tm {
					return true
				}
			}
			if len(sc.prefixes) > 0 && namesPathUnder(reflect.ValueOf(t.Data), sc.prefixes, 0) {
				return true
			}
		}
	}
	return false
}

// namesPathUnder reports whether a string value or string map key reached
// from v starts with one of prefixes. A whole value is compared, not a
// substring, so captured file content does not match by mentioning a path.
// An absolute path is cleaned first, so "." and ".." elements and repeated
// slashes do not hide a prefix. A relative path, or a path reaching the
// prefix only through a symbolic link other than those the prefixes name,
// does not match: the check reads no host state.
// A value nested deeper than 64 steps counts as a match: it is not read, so
// it is not ruled out.
func namesPathUnder(v reflect.Value, prefixes []string, depth int) bool {
	if depth > 64 {
		return true
	}
	switch v.Kind() {
	case reflect.Interface, reflect.Pointer:
		if v.IsNil() {
			return false
		}
		return namesPathUnder(v.Elem(), prefixes, depth+1)
	case reflect.String:
		s := v.String()
		if strings.HasPrefix(s, "/") {
			s = path.Clean(s)
		}
		for _, p := range prefixes {
			if strings.HasPrefix(s, p) || s+"/" == p {
				return true
			}
		}
	case reflect.Map:
		iter := v.MapRange()
		for iter.Next() {
			if namesPathUnder(iter.Key(), prefixes, depth+1) || namesPathUnder(iter.Value(), prefixes, depth+1) {
				return true
			}
		}
	case reflect.Slice, reflect.Array:
		for i := 0; i < v.Len(); i++ {
			if namesPathUnder(v.Index(i), prefixes, depth+1) {
				return true
			}
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).IsExported() && namesPathUnder(v.Field(i), prefixes, depth+1) {
				return true
			}
		}
	}
	return false
}

type rollbackCommandKey struct{}

// WithRollbackCommand returns ctx carrying the command that starts a
// rollback on the transaction log in use, such as
// "kensa --db /srv/kensa/results.db rollback". A refusal that advises a
// rollback command prints it, so the command runs as printed. Without it
// the refusal prints "kensa rollback".
func WithRollbackCommand(ctx context.Context, command string) context.Context {
	return context.WithValue(ctx, rollbackCommandKey{}, command)
}

// RollbackCommand is the command [WithRollbackCommand] set on ctx, or
// "kensa rollback".
func RollbackCommand(ctx context.Context) string {
	if c, _ := ctx.Value(rollbackCommandKey{}).(string); c != "" {
		return c
	}
	return "kensa rollback"
}

type rollbackSessionKey struct{}

// WithRollbackSession marks ctx as the rollback of session sessID by
// kensa rollback --start. A newer transaction of that session is part of
// the run and is not asked about, and the transactions accepted with
// [api.WithAcceptedUnrestorable] were checked against the whole session
// before any change, so each member's rollback needs only a subset of them.
func WithRollbackSession(ctx context.Context, sessID string) context.Context {
	return context.WithValue(ctx, rollbackSessionKey{}, sessID)
}

func rollbackSession(ctx context.Context) (string, bool) {
	s, ok := ctx.Value(rollbackSessionKey{}).(string)
	return s, ok && s != ""
}

// UnrestorableHolders returns the transactions of found that may have
// changed what targets restores, leaving out those of session (when it is
// not empty), in found's order.
func UnrestorableHolders(found []store.NewerUnrestorable, targets []RestoreTarget, session string) []store.NewerUnrestorable {
	var out []store.NewerUnrestorable
	for _, n := range found {
		if session != "" && n.SessionID == session {
			continue
		}
		if UnrestorableReaches(n.Mechanisms, targets) {
			out = append(out, n)
		}
	}
	return out
}

type unrestorableNewerStore interface {
	NewerUnrestorableOn(context.Context, []string, uuid.UUID) ([]store.NewerUnrestorable, error)
}

// RestoreTargetsOf is the steps of applyResults a rollback restores, with
// their pre-states.
func RestoreTargetsOf(applyResults []api.StepResult, preStates []api.PreState) []RestoreTarget {
	var out []RestoreTarget
	for _, s := range applyResults {
		if !s.Capturable || !s.Success {
			continue
		}
		t := RestoreTarget{Mechanism: s.Mechanism}
		for _, p := range preStates {
			if p.StepIndex == s.StepIndex {
				t.Data = p.Data
			}
		}
		out = append(out, t)
	}
	return out
}

// RestoreTargetsForRecord is what a manual rollback of record may restore,
// as [Engine.RollbackTransaction] builds it before its checks: the steps
// that applied, plus the steps its safety record marker still lists as
// pending, which the rollback restores from their captured pre-states. The
// --start pre-check uses it so that it sees every target a member's own
// check can see.
func RestoreTargetsForRecord(record *api.TransactionRecord, marker *store.Resolution) []RestoreTarget {
	steps := append([]api.StepResult(nil), record.Steps...)
	if ownPending(record, marker) {
		pending, _ := pendingSet(marker.Pending, record.PreStates)
		steps = withPending(steps, record.PreStates, pending)
	}
	return RestoreTargetsOf(steps, record.PreStates)
}

// unrestorableNewerCheck refuses a manual rollback of target, before any
// change, while a newer transaction on its host, or one that cannot be
// ordered against it, ran a step Kensa cannot restore that restoring
// target may write over, unless the caller accepted exactly those
// transactions (see [api.WithAcceptedUnrestorable]). Rolling such a
// transaction back first does not help: no rollback undoes that change.
// It returns the accepted transactions the rollback proceeds past, which
// the result must name. A store that cannot report this admits.
func (e *Engine) unrestorableNewerCheck(ctx context.Context, keys []string, target uuid.UUID, targets []RestoreTarget) ([]store.NewerUnrestorable, error) {
	us, ok := e.store.(unrestorableNewerStore)
	if !ok {
		return nil, nil
	}
	found, err := us.NewerUnrestorableOn(ctx, keys, target)
	if err != nil {
		return nil, &NewerTransactionError{msg: fmt.Sprintf("could not check for newer changes Kensa cannot restore on this host, so transaction %s is not rolled back and nothing was changed: %v%s", target, err, readFault(err)), cause: err}
	}
	session, inSession := rollbackSession(ctx)
	holders := UnrestorableHolders(found, targets, session)
	accepted := api.AcceptedUnrestorable(ctx)
	if len(holders) == 0 && (len(accepted) == 0 || inSession) {
		return nil, nil
	}
	if !AcceptanceCovers(accepted, holders, !inSession) {
		return nil, &NewerTransactionError{msg: UnrestorableNewerAdvice(fmt.Sprintf("transaction %s", target), fmt.Sprintf("%s --txn %s", RollbackCommand(ctx), target), holders, accepted)}
	}
	return holders, nil
}

// AcceptanceCovers reports whether accepted names every holder and, when
// exact is set, nothing else.
func AcceptanceCovers(accepted []uuid.UUID, holders []store.NewerUnrestorable, exact bool) bool {
	acc := map[uuid.UUID]bool{}
	for _, id := range accepted {
		acc[id] = true
	}
	held := map[uuid.UUID]bool{}
	for _, h := range holders {
		held[h.TransactionID] = true
		if !acc[h.TransactionID] {
			return false
		}
	}
	if exact {
		for id := range acc {
			if !held[id] {
				return false
			}
		}
	}
	return true
}

// UnrestorableNewerAdvice states why subject is not rolled back while
// holders stand, and the command that rolls it back anyway: command with
// --accept-unrestorable naming exactly holders. A non-empty accepted set
// that does not match is reported as stale.
func UnrestorableNewerAdvice(subject, command string, holders []store.NewerUnrestorable, accepted []uuid.UUID) string {
	if len(holders) == 0 {
		return fmt.Sprintf("%s is not rolled back and nothing was changed: --accept-unrestorable names transactions that do not hold a change this rollback could write over; run %s again without it, with the same connection flags", subject, command)
	}
	names := make([]string, 0, len(holders))
	ids := make([]string, 0, len(holders))
	for _, h := range holders {
		order := ""
		if h.OrderUnknown {
			order = ", order against it unknown"
		}
		names = append(names, fmt.Sprintf("%s (%s, %s, %s%s)", h.TransactionID, h.RuleID, h.Status, strings.Join(h.Mechanisms, "+"), order))
		ids = append(ids, h.TransactionID.String())
	}
	sort.Strings(ids)
	stale := ""
	if len(accepted) > 0 {
		stale = "; the transactions --accept-unrestorable named do not match these"
	}
	return fmt.Sprintf("%s is not rolled back and nothing was changed: newer transactions on the same host ran steps Kensa cannot restore, which may have changed the host even when recorded as failed, and restoring its saved state may write over those changes: %s%s. No rollback undoes those changes, so rolling them back first does not help. To roll it back anyway, accepting that it may write over them, run: %s --accept-unrestorable=%s with the same connection flags; the rollback is then reported partial and names them",
		subject, strings.Join(names, ", "), stale, command, strings.Join(ids, ","))
}

// UnrestorableAcceptedNote is the detail a rollback that proceeded past
// accepted holders carries.
func UnrestorableAcceptedNote(holders []store.NewerUnrestorable) string {
	names := make([]string, 0, len(holders))
	for _, h := range holders {
		names = append(names, fmt.Sprintf("%s (%s)", h.TransactionID, h.RuleID))
	}
	return "it ran with --accept-unrestorable past changes Kensa cannot restore, made by " + strings.Join(names, ", ") + ", and may have written over them; no rollback restores those changes"
}
