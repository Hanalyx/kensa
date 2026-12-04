package store

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
)

// RecoverySuperseded checks only existing terminal history. Crash-open replay
// retains the base path. Unknown target identities cannot establish independence.
func (s *SQLite) RecoverySuperseded(ctx context.Context, id uuid.UUID, pending []api.PreState) (string, error) {
	var ordinal int64
	var host, rule, finished string
	err := s.db.QueryRowContext(ctx, `SELECT rowid,host_id,rule_id,finished_at FROM transactions WHERE id=?`, id.String()).Scan(&ordinal, &host, &rule, &finished)
	if err != nil {
		return "", err
	}
	cutoff, err := time.Parse(time.RFC3339Nano, finished)
	if err != nil {
		return "", fmt.Errorf("invalid terminal timestamp: %w", err)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT rowid,id,rule_id,started_at,finished_at FROM transactions WHERE host_id=? AND id!=?`, host, id.String())
	if err != nil {
		return "", err
	}
	type later struct {
		id   uuid.UUID
		rule string
	}
	var candidates []later
	for rows.Next() {
		var n int64
		var raw, r, start, end string
		if err := rows.Scan(&n, &raw, &r, &start, &end); err != nil {
			rows.Close()
			return "", err
		}
		a, e1 := time.Parse(time.RFC3339Nano, start)
		b, e2 := time.Parse(time.RFC3339Nano, end)
		if e1 != nil || e2 != nil {
			rows.Close()
			return "", fmt.Errorf("invalid later transaction timestamp")
		}
		if n > ordinal || a.After(cutoff) || b.After(cutoff) {
			parsed, err := uuid.Parse(raw)
			if err != nil {
				rows.Close()
				return "", err
			}
			candidates = append(candidates, later{parsed, r})
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return "", err
	}
	for _, c := range candidates {
		if c.rule == rule {
			return fmt.Sprintf("later transaction %s names rule %q", c.id, rule), nil
		}
		laterPre, err := s.LoadPreStates(ctx, c.id)
		if err != nil {
			return "", err
		}
		if len(laterPre) == 0 {
			return fmt.Sprintf("target independence from later transaction %s cannot be established: no stored capture", c.id), nil
		}
		for _, a := range pending {
			at := recoveryTargets(a)
			for _, b := range laterPre {
				bt := recoveryTargets(b)
				if len(at) == 0 || len(bt) == 0 {
					return fmt.Sprintf("target independence from later transaction %s cannot be established", c.id), nil
				}
				for target := range at {
					if bt[target] {
						return fmt.Sprintf("later transaction %s overlaps target %q", c.id, target), nil
					}
				}
			}
		}
	}
	return "", nil
}

// Targets are conservative resource identifiers from durable operational capture,
// not desired values. File targets share a namespace across file mechanisms.
// Path cleaning does not resolve remote symlink/hardlink aliases.
func recoveryTargets(p api.PreState) map[string]bool {
	out := map[string]bool{}
	for _, key := range []string{"path", "file", "file_path", "dropin_path", "mountpoint", "mount_point"} {
		if v, ok := p.Data[key].(string); ok && v != "" {
			out["file:"+filepath.Clean(v)] = true
		}
	}
	family := p.Mechanism
	switch {
	case strings.HasPrefix(family, "service_"):
		family = "service"
	case strings.HasPrefix(family, "package_"):
		family = "package"
	case strings.HasPrefix(family, "sysctl_"):
		family = "sysctl"
	case strings.HasPrefix(family, "kernel_module_"):
		family = "module"
	}
	for _, key := range []string{"name", "unit", "key", "module", "boolean"} {
		if v, ok := p.Data[key].(string); ok && v != "" {
			out[family+":"+v] = true
		}
	}
	return out
}
