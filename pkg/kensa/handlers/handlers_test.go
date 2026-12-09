package handlers

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/store"
)

// TestHandlerBundleCompleteness is the drift guard for issue #94: every
// internal/handlers/<mechanism>/ package MUST be blank-imported by this
// bundle. Importing this package (the test is in it) registers every
// bundled handler; the count must equal the number of handler packages on
// disk. A new handler dir that isn't added here fails this test — which
// is exactly the regression (#94) we are preventing from recurring.
//
// @spec pkg-handler-registration
// @ac AC-03
func TestHandlerBundleCompleteness(t *testing.T) {
	t.Run("pkg-handler-registration/AC-03", func(t *testing.T) {})

	registered := len(handler.Default().Names())
	dirs := handlerPackageDirs(t)

	if registered != len(dirs) {
		t.Fatalf("pkg/kensa/handlers registers %d handler(s) but internal/handlers has %d package(s) %v — a handler is missing from the bundle; add its blank import to handlers.go (issue #94 drift guard)",
			registered, len(dirs), dirs)
	}
}

// handlerPackageDirs returns the names of the per-mechanism packages under
// internal/handlers/ (directories containing Go source).
func handlerPackageDirs(t *testing.T) []string {
	t.Helper()
	root := repoRoot(t)
	base := filepath.Join(root, "internal", "handlers")
	entries, err := os.ReadDir(base)
	if err != nil {
		t.Fatalf("read %s: %v", base, err)
	}
	// nonHandlerPkgs are directories under internal/handlers/ that are
	// NOT per-mechanism handler packages and so must not be counted by
	// the bundle-completeness guard. servicedbus holds the systemd
	// dual-path helpers shared by the three service handlers; it
	// registers no mechanism of its own.
	nonHandlerPkgs := map[string]bool{
		"servicedbus": true,
	}
	var dirs []string
	for _, e := range entries {
		if !e.IsDir() || nonHandlerPkgs[e.Name()] {
			continue
		}
		// Only count directories that actually hold a handler package.
		goFiles, _ := filepath.Glob(filepath.Join(base, e.Name(), "*.go"))
		if len(goFiles) > 0 {
			dirs = append(dirs, e.Name())
		}
	}
	return dirs
}

// repoRoot walks up from this test file to the directory containing go.mod.
func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	dir := filepath.Dir(file)
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("no go.mod ancestor")
		}
		dir = parent
	}
}

// Every registered handler that is not capturable is either manual, which
// runs nothing on the host, or one of the mechanisms the newer-change gate
// counts as a change Kensa cannot restore; and every mechanism that gate
// counts is a registered handler that is not capturable. A new
// non-capturable handler must be added to the gate's list, or a newer step
// of it would not stop an older rollback from writing over its change.
//
// @spec cli-rollback-session-aware
// @ac AC-23
func TestEveryHandlerKensaCannotRestoreIsCounted(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-23", func(t *testing.T) {})
	reg := handler.Default()
	for _, name := range reg.Names() {
		h, _ := reg.Get(name)
		if h.Capturable() {
			continue
		}
		if name != "manual" && !store.IsHostUnrestorable(name) {
			t.Errorf("handler %q is not capturable and is not counted by the newer-change gate", name)
		}
	}
	for _, name := range store.HostUnrestorableMechanisms {
		h, ok := reg.Get(name)
		if !ok || h.Capturable() {
			t.Errorf("the newer-change gate counts %q, which is not a registered handler that cannot be restored", name)
		}
	}
}

// Every registered capturable handler's failed step is classified for the
// failed-step comparison. The samples are hand-written, one per handler,
// with field names taken from the handler's code; they are not produced by
// the handler's capture. For each, the test proves classification (a path
// or a resource key is compared) and self-reach (a failed step reaches an
// older target with the same saved state). A new capturable handler needs a
// sample here, or this test fails.
//
// @spec cli-rollback-session-aware
// @ac AC-23
func TestEveryCapturableHandlerHasAFailedStepScope(t *testing.T) {
	t.Run("cli-rollback-session-aware/AC-23", func(t *testing.T) {})
	samples := map[string]map[string]interface{}{
		"apt_absent":                {"name": "telnet", "pkg_installed": true},
		"apt_present":               {"name": "aide", "pkg_installed": false},
		"audit_rule_set":            {"path": "/etc/audit/rules.d/50-kensa.rules", "added_rules": []interface{}{"-w /etc/passwd -p wa -k identity"}},
		"authselect_feature_enable": {"feature": "with-faillock", "prior_output": "sssd\n"},
		"config_append":             {"path": "/etc/security/limits.conf", "line": "* hard core 0", "prior_content": "x\n"},
		"config_set":                {"file": "/etc/ssh/sshd_config", "key": "PermitRootLogin", "prior_line": "PermitRootLogin yes"},
		"config_set_dropin":         {"path": "/etc/ssh/sshd_config.d/00-kensa.conf", "prior_content": ""},
		"cron_job":                  {"path": "/etc/cron.d/kensa-aide", "prior_content": ""},
		"crypto_policy_set":         {"prior_policy": "DEFAULT"},
		"dconf_set":                 {"file_path": "/etc/dconf/db/local.d/00-kensa", "lock_path": "/etc/dconf/db/local.d/locks/00-kensa", "db_dir": "/etc/dconf/db/local.d"},
		"file_absent":               {"path": "/etc/hosts.equiv", "content": "x\n"},
		"file_content":              {"path": "/etc/issue", "content": "x\n"},
		"file_permissions":          {"path": "/etc/passwd", "mode": "0644"},
		"kernel_module_disable":     {"module": "cramfs", "path": "/etc/modprobe.d/cramfs.conf"},
		"mount_option_set":          {"mount_point": "/tmp", "option": "nodev", "prior_line": "tmpfs /tmp tmpfs defaults 0 0"},
		"pam_module_arg":            {"files_content": map[string]interface{}{"/etc/pam.d/system-auth": "auth required pam_env.so\n"}},
		"pam_module_configure":      {"path": "/etc/pam.d/su", "prior_content": "x\n"},
		"package_absent":            {"name": "telnet-server", "pkg_installed": true},
		"package_present":           {"name": "aide", "pkg_installed": false},
		"selinux_boolean_set":       {"boolean": "deny_ptrace", "prior_value": "off"},
		"service_disabled":          {"name": "telnet.socket"},
		"service_enabled":           {"name": "auditd"},
		"service_masked":            {"name": "ctrl-alt-del.target"},
		"sysctl_set":                {"key": "kernel.dmesg_restrict", "persist_file": "/etc/sysctl.d/99-kensa.conf"},
	}
	reg := handler.Default()
	n := 0
	for _, name := range reg.Names() {
		h, _ := reg.Get(name)
		if !h.Capturable() {
			continue
		}
		n++
		data, ok := samples[name]
		if !ok {
			t.Errorf("capturable handler %q has no sample pre-state here", name)
			continue
		}
		if paths, keys := engine.WrittenScopeOf(name, data); len(paths) == 0 && len(keys) == 0 {
			t.Errorf("a failed %s step names no path and no resource key: %+v", name, data)
		}
		if !engine.WrittenReaches([]store.WrittenStep{{Mechanism: name, Data: data}}, []engine.RestoreTarget{{Mechanism: name, Data: data}}) {
			t.Errorf("a failed %s step does not reach an older %s target of the same resource", name, name)
		}
	}
	if n == 0 {
		t.Fatal("no capturable handler is registered, so nothing was checked")
	}
}
