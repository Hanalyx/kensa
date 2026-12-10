package store

import (
	"fmt"
	"strings"
)

// uniqueIDColumn is the column of transactions and recover_journal that
// records the caller's unique id for the host, which [HostKeys.UniqueID]
// matches.
const uniqueIDColumn = "host_uuid"

// UniqueIDLabel names the unique id in refusals and errors.
const UniqueIDLabel = "host id"

// HostKeys are the keys a hold query matches a recorded transaction by:
// the host names it may have recorded, and the unique id the caller gave
// the host. A transaction matches when its recorded host is one of Names
// or, when UniqueID is set, when it recorded the same unique id, whatever
// host it recorded. The unique id only adds matches: it never keeps a
// transaction that a name matches from matching.
type HostKeys struct {
	// Names are the host names: the caller's label or the record's host,
	// and the name the transport reports. An empty name, or no names at
	// all, matches every host.
	Names []string
	// UniqueID, when set, also matches every transaction that recorded it.
	UniqueID string
}

// HostNames returns the keys for names alone, with no unique id.
func HostNames(names ...string) HostKeys {
	return HostKeys{Names: names}
}

// MatchesEveryHost reports whether the keys match every transaction: no
// names, or an empty one.
func (k HostKeys) MatchesEveryHost() bool {
	if len(k.Names) == 0 {
		return true
	}
	for _, n := range k.Names {
		if n == "" {
			return true
		}
	}
	return false
}

// Matches reports whether a transaction that recorded host and uniqueID
// matches the keys, as the store's hold queries match it.
func (k HostKeys) Matches(host, uniqueID string) bool {
	if k.MatchesEveryHost() || (k.UniqueID != "" && uniqueID == k.UniqueID) {
		return true
	}
	for _, n := range k.Names {
		if n == host {
			return true
		}
	}
	return false
}

// MatchedByUniqueIDOnly reports whether a transaction that recorded host and
// uniqueID matches the keys only through the unique id: no name matches its
// host.
func (k HostKeys) MatchedByUniqueIDOnly(host, uniqueID string) bool {
	if k.UniqueID == "" || uniqueID != k.UniqueID || k.MatchesEveryHost() {
		return false
	}
	for _, n := range k.Names {
		if n == host {
			return false
		}
	}
	return true
}

// String names the keys for an error: the quoted names, then the unique id
// when it is set.
func (k HostKeys) String() string {
	quoted := make([]string, 0, len(k.Names))
	for _, n := range k.Names {
		quoted = append(quoted, fmt.Sprintf("%q", n))
	}
	s := strings.Join(quoted, ", ")
	if k.UniqueID != "" {
		if s != "" {
			s += " "
		}
		s += fmt.Sprintf("or %s %q", UniqueIDLabel, k.UniqueID)
	}
	return s
}

// clause returns an SQL condition, and its arguments, that holds when host,
// an SQL expression for the recorded host, matches the keys, or uniqueID, an
// SQL expression for the recorded unique id, equals a set unique id. Keys that
// match every host give a condition that always holds.
func (k HostKeys) clause(host, uniqueID string) (string, []any) {
	if k.MatchesEveryHost() {
		return "1 = 1", nil
	}
	return k.exactClause(host, uniqueID)
}

// exactClause is clause with no name matching every host: an empty name
// matches only an empty recorded host. With no names and no unique id it
// holds for nothing.
func (k HostKeys) exactClause(host, uniqueID string) (string, []any) {
	var parts []string
	var args []any
	if len(k.Names) > 0 {
		marks := make([]string, 0, len(k.Names))
		for _, n := range k.Names {
			marks = append(marks, "?")
			args = append(args, n)
		}
		parts = append(parts, host+" IN ("+strings.Join(marks, ", ")+")")
	}
	if k.UniqueID != "" {
		parts = append(parts, uniqueID+" = ?")
		args = append(args, k.UniqueID)
	}
	if len(parts) == 0 {
		return "1 = 0", nil
	}
	return "(" + strings.Join(parts, " OR ") + ")", args
}
