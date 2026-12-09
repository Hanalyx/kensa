package targetid

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/Hanalyx/kensa/api"
)

// BootIDTag starts the boot id read, so a fixture standing in for a target
// can tell it from every other command.
const BootIDTag = "# kensa-target-boot-id"

// BootIDPath is the kernel's random id for the current boot. A new id is
// drawn at every boot.
const BootIDPath = "/proc/sys/kernel/random/boot_id"

// bootIDScript only reads.
const bootIDScript = BootIDTag + "\nhead -n 1 " + BootIDPath + "\n"

var bootIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ReadBootID reads the target's boot id. It is kept apart from
// [api.TargetIdentity]: the identity names a machine across reboots, and
// a target-identity token must not change when the machine reboots. An
// error means no boot id was read; the caller decides what that refuses.
func ReadBootID(ctx context.Context, t api.Transport) (string, error) {
	if t == nil {
		return "", fmt.Errorf("no connection to read %s", BootIDPath)
	}
	res, err := t.Run(ctx, "sh -c '"+strings.ReplaceAll(bootIDScript, "'", `'\''`)+"'")
	if err != nil {
		return "", fmt.Errorf("could not read %s: %w", BootIDPath, err)
	}
	if res == nil {
		return "", fmt.Errorf("could not read %s: the connection gave no result", BootIDPath)
	}
	if res.ExitCode != 0 {
		return "", fmt.Errorf("could not read %s (exit %d: %s)", BootIDPath, res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	id := strings.TrimSpace(res.Stdout)
	if !bootIDPattern.MatchString(id) {
		return "", fmt.Errorf("%s did not hold a boot id (read %q)", BootIDPath, truncate(id, 64))
	}
	return id, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
