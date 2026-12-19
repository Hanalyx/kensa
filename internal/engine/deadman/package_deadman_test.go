package deadman_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine"
	"github.com/Hanalyx/kensa/internal/engine/deadman"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/handlers/aptpresent"
	"github.com/Hanalyx/kensa/internal/handlers/commandexec"
	"github.com/Hanalyx/kensa/internal/handlers/packagepresent"
	"github.com/Hanalyx/kensa/internal/pkgstate/pkgstatetest"
	"github.com/Hanalyx/kensa/internal/store"
)

const (
	rpmAide   = "aide-0:0.16-14.el9.x86_64"
	rpmLibdep = "libdep-0:1.0-1.el9.x86_64"
	rpmLibpre = "libpre-0:2.0-1.el9.x86_64"
)

// installModel is a host without aide whose install adds aide and libdep;
// libpre, which the install also needs, is installed already.
func installModel(t *testing.T, rpm bool) *pkgstatetest.Model {
	m := pkgstatetest.NewModel(t, rpm, nil)
	if rpm {
		m.Installed[rpmLibpre] = "1600000000"
		m.Adds["aide"] = []string{rpmAide, rpmLibdep, rpmLibpre}
	} else {
		m.Installed["libpre:all"] = "ii 2.0-1"
		m.Adds["aide"] = []string{"aide:amd64 0.18.6-2build2", "libdep:amd64 1.0-1", "libpre:all 2.0-1"}
	}
	return m
}

// splitHost sends the deadman's scheduler and script commands to an at(1)
// host and every other command to the package model.
type splitHost struct {
	*pkgstatetest.Model
	at *substringFakeTransport
}

func (s splitHost) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	for _, w := range []string{"command -v systemd-run", "command -v at", "/var/lib/kensa/deadman", "atq", "atrm", "| at now", "systemd-run", "systemctl"} {
		if strings.Contains(cmd, w) {
			return s.at.Run(ctx, cmd)
		}
	}
	return s.Model.Run(ctx, cmd)
}

func (s splitHost) ControlChannelSensitive() bool { return false }

// The deadman arms for a package_present or apt_present step whose package
// was absent at capture without reading the host: its script removes the
// planned packages the capture did not list, each only when installed, and
// never one the capture listed.
//
// @spec handler-package-present
// @ac AC-15
func TestTheDeadmanArmsForAnInstallFromItsPreState(t *testing.T) {
	t.Log("// @spec handler-package-present\n// @ac AC-15")
	for _, c := range []struct {
		name      string
		rpm       bool
		h         api.CaptureHandler
		mechanism string
		removes   []string
		keeps     string
	}{
		{"rpm", true, packagepresent.New(), "package_present", []string{"'aide-0.16-14.el9.x86_64'", "'libdep-1.0-1.el9.x86_64'"}, "libpre"},
		{"apt", false, aptpresent.New(), "apt_present", []string{"'aide'", "'libdep'"}, "libpre"},
	} {
		t.Run("handler-package-present/AC-15/"+c.name, func(t *testing.T) {
			m := installModel(t, c.rpm)
			pre, err := c.h.Capture(context.Background(), m, api.Params{"name": "aide"})
			if err != nil {
				t.Fatal(err)
			}
			pre.StepIndex = 0
			exec := api.PreState{StepIndex: 1, Mechanism: "command_exec", Capturable: false}
			at := atHostTP()
			if _, _, err := deadman.New(0, handler.Default()).Arm(context.Background(), at, uuid.New(), []api.PreState{*pre, exec}); err != nil {
				t.Fatalf("Arm: %v", err)
			}
			var script string
			for _, r := range at.Runs {
				if strings.Contains(r, "rollback step") {
					script = strings.ReplaceAll(r, `'\''`, "'")
				}
				if strings.Contains(r, "rpm -qa") || strings.Contains(r, "dpkg-query -W -f='${db:Status-Abbrev}|") {
					t.Errorf("Arm read the package database: %q", r)
				}
			}
			for _, want := range c.removes {
				if !strings.Contains(script, want) {
					t.Errorf("the script does not remove %s:\n%s", want, script)
				}
			}
			if strings.Contains(script, c.keeps) {
				t.Errorf("the script names %s, which the capture listed:\n%s", c.keeps, script)
			}
			if _, ok := pre.Data["accounts"]; !ok {
				t.Errorf("the capture recorded no accounts: %v", pre.Data)
			}
			for _, w := range []string{"userdel", "groupdel", "gpasswd", "usermod", "/etc/passwd", "kensa-acct", "rpm -ql", "dpkg -L", "repoquery", "rmdir"} {
				if strings.Contains(script, w) {
					t.Errorf("the script runs %q:\n%s", w, script)
				}
			}
		})
	}
}

// A rule like aide-installed, a package_present step and a command_exec
// step, which arms the deadman, remediates a host without the package:
// the deadman arms, the transaction commits, and the deadman is canceled.
//
// @spec handler-package-present
// @ac AC-15
func TestAnInstallWithACommandStepRemediates(t *testing.T) {
	t.Log("// @spec handler-package-present\n// @ac AC-15")
	for _, rpm := range []bool{true, false} {
		mech, h := "package_present", api.Handler(packagepresent.New())
		if !rpm {
			mech, h = "apt_present", aptpresent.New()
		}
		t.Run("handler-package-present/AC-15/"+mech+" then command_exec", func(t *testing.T) {
			ctx := context.Background()
			s, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "s.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Close() })
			reg := handler.NewRegistry()
			reg.Register(h)
			reg.Register(commandexec.New())
			host := splitHost{Model: installModel(t, rpm), at: atHostTP()}
			e := engine.New(engine.WithStore(s), engine.WithRegistry(reg), engine.WithDeadman(deadman.New(0, reg)))
			txn := &api.Transaction{ID: uuid.New(), HostID: "web1", RuleID: "aide-installed", Transactional: false, StartedAt: time.Now().UTC(),
				Steps: []api.Step{
					{Index: 0, Mechanism: mech, Params: api.Params{"name": "aide"}},
					{Index: 1, Mechanism: "command_exec", Params: api.Params{"run": "true"}},
				}}
			res, err := e.Run(ctx, host, txn, false)
			if err != nil {
				t.Fatal(err)
			}
			if res.Status != api.StatusCommitted {
				t.Fatalf("status %s, want committed; error %v; steps %+v", res.Status, res.Error, res.Steps)
			}
			var armed bool
			for _, r := range host.at.Runs {
				armed = armed || strings.Contains(r, "rollback step")
			}
			if !armed {
				t.Errorf("the deadman did not arm: %q", host.at.Runs)
			}
		})
	}
}
