package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/transport/local"
	"github.com/Hanalyx/kensa/internal/check"
)

// remainingReaders is every rule C-18 names, with the file and key its
// config_value check reads, and the params that check must declare.
var remainingReaders = map[string]struct {
	path, key string
	params    map[string]string
}{
	"auditd-admin-space-left-action":     {"/etc/audit/auditd.conf", "admin_space_left_action", map[string]string{"line_rules": "auditd"}},
	"auditd-disk-error-action":           {"/etc/audit/auditd.conf", "disk_error_action", map[string]string{"line_rules": "auditd"}},
	"auditd-space-left-action":           {"/etc/audit/auditd.conf", "space_left_action", map[string]string{"line_rules": "auditd"}},
	"auditd-max-log-file":                {"/etc/audit/auditd.conf", "max_log_file", map[string]string{"line_rules": "auditd"}},
	"auditd-space-low-warning":           {"/etc/audit/auditd.conf", "space_left_action", map[string]string{"line_rules": "auditd"}},
	"dnf-weak-deps-disabled":             {"/etc/dnf/dnf.conf", "install_weak_deps", map[string]string{"line_rules": "ini"}},
	"journald-compress":                  {"/etc/systemd/journald.conf", "Compress", map[string]string{"reader": "systemd", "section": "Journal"}},
	"journald-no-forward-syslog":         {"/etc/systemd/journald.conf", "ForwardToSyslog", map[string]string{"reader": "systemd", "section": "Journal"}},
	"journald-storage-persistent":        {"/etc/systemd/journald.conf", "Storage", map[string]string{"reader": "systemd", "section": "Journal", "value_case": "sensitive"}},
	"journald-upload-configured":         {"/etc/systemd/journal-upload.conf", "URL", map[string]string{"reader": "systemd", "section": "Upload", "comparator": "!="}},
	"chrony-makestep-configured":         {"/etc/chrony/chrony.conf", "makestep", map[string]string{"match": "last", "key_case": "insensitive"}},
	"chrony-network-management-disabled": {"/etc/chrony.conf", "cmdport", map[string]string{"match": "last", "key_case": "insensitive"}},
	"password-hashing-algorithm":         {"/etc/login.defs", "ENCRYPT_METHOD", map[string]string{"value_case": "sensitive", "match": "all"}},
	"password-encrypt-method-sha512":     {"/etc/login.defs", "ENCRYPT_METHOD", map[string]string{"value_case": "sensitive", "match": "all"}},
}

// TestRemainingReadersUseConfigValue checks each rule C-18 names reads its
// key with a config_value check that declares its program's reading, in every
// implementation.
//
// @spec check-config-value-precedence
// @ac AC-36
func TestRemainingReadersUseConfigValue(t *testing.T) {
	t.Run("check-config-value-precedence/AC-36/rules read with config_value", func(t *testing.T) {
		seen := map[string]bool{}
		for _, r := range loadCorpusRules(t) {
			want, ok := remainingReaders[r.ID]
			if !ok {
				continue
			}
			seen[r.ID] = true
			for i := range r.Implementations {
				var found []api.Check
				walkChecks(r.Implementations[i].Check, func(c api.Check) {
					if c.Method == "config_value" && c.Params["path"] == want.path && c.Params["key"] == want.key {
						found = append(found, c)
					}
				})
				if len(found) != 1 {
					t.Errorf("%s implementation %d: want one config_value check of %s in %s, found %d", r.ID, i, want.key, want.path, len(found))
					continue
				}
				for k, v := range want.params {
					if got, _ := found[0].Params[k].(string); got != v {
						t.Errorf("%s implementation %d: %s=%q, want %q", r.ID, i, k, got, v)
					}
				}
			}
		}
		if len(seen) != len(remainingReaders) {
			t.Errorf("found %d of the %d rules", len(seen), len(remainingReaders))
		}
	})
}

// TestMakestepConfdirGuard runs chrony-makestep-configured's command check
// against real files: it fails on an include line or on a confdir file that
// sets makestep, and nothing else.
//
// @spec check-config-value-precedence
// @ac AC-36
func TestMakestepConfdirGuard(t *testing.T) {
	var script string
	for _, r := range loadCorpusRules(t) {
		if r.ID != "chrony-makestep-configured" {
			continue
		}
		walkChecks(r.Implementations[0].Check, func(c api.Check) {
			if c.Method == "command" {
				script, _ = c.Params["run"].(string)
			}
		})
	}
	if !strings.Contains(script, "/etc/chrony/chrony.conf") {
		t.Fatalf("no command check on /etc/chrony/chrony.conf in chrony-makestep-configured")
	}
	for _, tc := range []struct {
		name    string
		conf    string
		confdir map[string]string
		pass    bool
	}{
		{"confdir without files", "confdir <dir>\nmakestep 1 -1\n", nil, true},
		{"confdir file without makestep", "confdir <dir>\nmakestep 1 -1\n", map[string]string{"50.conf": "server x\n"}, true},
		{"confdir file sets makestep", "confdir <dir>\nmakestep 1 -1\n", map[string]string{"50.conf": "MAKESTEP 1 3\n"}, false},
		{"include line", "makestep 1 -1\ninclude /etc/x.conf\n", nil, false},
		{"no include or confdir", "makestep 1 -1\n", nil, true},
	} {
		t.Run("check-config-value-precedence/AC-36/makestep guard: "+tc.name, func(t *testing.T) {
			dir := t.TempDir()
			confdir := filepath.Join(dir, "conf.d")
			if err := os.Mkdir(confdir, 0o755); err != nil {
				t.Fatal(err)
			}
			for name, content := range tc.confdir {
				if err := os.WriteFile(filepath.Join(confdir, name), []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			f := filepath.Join(dir, "chrony.conf")
			if err := os.WriteFile(f, []byte(strings.ReplaceAll(tc.conf, "<dir>", confdir)), 0o644); err != nil {
				t.Fatal(err)
			}
			err := exec.Command("/bin/sh", "-c", strings.ReplaceAll(script, "/etc/chrony/chrony.conf", f)).Run()
			if got := err == nil; got != tc.pass {
				t.Errorf("pass=%v, want %v (err %v)", got, tc.pass, err)
			}
		})
	}
}

// TestSpaceLowWarningRejectsSyslog runs auditd-space-low-warning's check
// against real files: syslog only logs, which CIS 6.3.2.4 does not accept.
//
// @spec check-config-value-precedence
// @ac AC-36
func TestSpaceLowWarningRejectsSyslog(t *testing.T) {
	var chk api.Check
	for _, r := range loadCorpusRules(t) {
		if r.ID == "auditd-space-low-warning" {
			chk = r.Implementations[0].Check
		}
	}
	if chk.Method != "config_value" {
		t.Fatalf("auditd-space-low-warning: want a config_value check, got %q", chk.Method)
	}
	for _, tc := range []struct {
		line string
		pass bool
	}{{"space_left_action = syslog", false}, {"space_left_action = Email", true}} {
		t.Run("check-config-value-precedence/AC-36/space-low-warning: "+tc.line, func(t *testing.T) {
			f := filepath.Join(t.TempDir(), "auditd.conf")
			if err := os.WriteFile(f, []byte(tc.line+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			params := api.Params{}
			for k, v := range chk.Params {
				params[k] = v
			}
			params["path"] = f
			res, err := check.Run(context.Background(), local.New(), api.Check{Method: "config_value", Params: params})
			if err != nil {
				t.Fatal(err)
			}
			if res.Passed != tc.pass {
				t.Errorf("passed=%v, want %v (%s)", res.Passed, tc.pass, res.Detail)
			}
		})
	}
}

// TestPassMaxDaysNegativeFails runs login-defs-pass-max-days's check against
// real files: -1 turns expiry off and must fail.
//
// @spec check-config-value-precedence
// @ac AC-37
func TestPassMaxDaysNegativeFails(t *testing.T) {
	var chk api.Check
	for _, r := range loadCorpusRules(t) {
		if r.ID == "login-defs-pass-max-days" {
			chk = r.Implementations[0].Check
		}
	}
	if chk.Method != "config_value" {
		t.Fatalf("login-defs-pass-max-days: want a config_value check, got %q", chk.Method)
	}
	for _, tc := range []struct {
		line string
		pass bool
	}{{"PASS_MAX_DAYS -1", false}, {"PASS_MAX_DAYS 60", true}} {
		t.Run("check-config-value-precedence/AC-37/"+tc.line, func(t *testing.T) {
			dir := t.TempDir()
			f := filepath.Join(dir, "login.defs")
			if err := os.WriteFile(f, []byte(tc.line+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			params := api.Params{}
			for k, v := range chk.Params {
				params[k] = v
			}
			params["path"], params["dropin_dir"], params["expected"] = f, filepath.Join(dir, "login.defs.d"), "60"
			res, err := check.Run(context.Background(), local.New(), api.Check{Method: "config_value", Params: params})
			if err != nil {
				t.Fatal(err)
			}
			if res.Passed != tc.pass {
				t.Errorf("passed=%v, want %v (%s)", res.Passed, tc.pass, res.Detail)
			}
		})
	}
}
