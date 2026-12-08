package deadman_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/engine/deadman"
	"github.com/Hanalyx/kensa/internal/handler"
	"github.com/Hanalyx/kensa/internal/store"
)

// shellHost runs every command with /bin/sh as the user running the test,
// which is not root: the non-root stand-in. The deadman's fixed host paths
// are moved into a temporary tree, and atq, at, atrm and systemctl are
// fakes backed by a queue directory, so the commands the cancel sends run
// as written, with real shell semantics, file permissions and kill(2).
type shellHost struct {
	t       *testing.T
	root    string
	queue   string
	bin     string
	idAsked bool
	// rootID answers a bare "id -u" with 0: a session that passes the root
	// check but still lacks a permission, as root can under a confined
	// policy. Commands that ask id -u inside a script still get the real
	// answer.
	rootID bool
	// sysPath, when set, replaces /usr/bin:/bin on the host's PATH.
	sysPath string
}

const fakeAtq = `#!/bin/sh
[ -e "$KQ/.atq-fails" ] && { echo "atq: cannot open lockfile" >&2; exit 1; }
for f in "$KQ"/*; do
  [ -f "$f" ] && printf '%s\tMon Dec  7 10:00:00 2026 a root\n' "${f##*/}"
done
exit 0
`

const fakeAt = `#!/bin/sh
if [ "$1" = now ]; then
  n=1; while [ -e "$KQ/$n" ]; do n=$((n+1)); done
  cat > "$KQ/$n"
  echo "warning: commands will be executed using /bin/sh" >&2
  echo "job $n at Mon Dec  7 10:02:00 2026" >&2
  exit 0
fi
if [ "$1" = -c ]; then
  [ -e "$KQ/.at-c-fails" ] && { echo "Cannot find jobid $2" >&2; exit 1; }
  cat "$KQ/$2" 2>/dev/null || { echo "Cannot find jobid $2" >&2; exit 1; }
  exit 0
fi
exit 1
`

const fakeAtrm = `#!/bin/sh
echo "$*" >> "$KQ.atrm"
rm -f "$KQ/$1"
`

const fakeSystemctl = `#!/bin/sh
case "$1" in
  show) printf 'LoadState=not-found\nActiveState=inactive\nJob=\n' ;;
esac
exit 0
`

// notPID1 replays, word for word, what systemd-run and systemctl print in a
// container whose PID 1 is not systemd (captured from kensa-kn373-sysd run
// with sleep as PID 1).
const notPID1 = `#!/bin/sh
echo "System has not been booted with systemd as init system (PID 1). Can't operate." >&2
echo "Failed to connect to bus: Host is down" >&2
exit 1
`

func newShellHost(t *testing.T) *shellHost {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("the non-root stand-in needs a non-root test user")
	}
	h := &shellHost{t: t, root: t.TempDir()}
	h.queue = filepath.Join(h.root, "queue")
	h.bin = filepath.Join(h.root, "bin")
	for _, d := range []string{h.queue, h.bin, h.path("/var/lib/kensa/deadman"), h.path("/run/kensa/deadman"), h.path("/run/systemd/system")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string]string{"atq": fakeAtq, "at": fakeAt, "atrm": fakeAtrm, "systemctl": fakeSystemctl} {
		if err := os.WriteFile(filepath.Join(h.bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

// rootShell makes every id -u on the host, inside scripts too, answer 0:
// a root session, for the branches only root takes.
func (h *shellHost) rootShell() *shellHost {
	h.t.Helper()
	h.rootID = true
	if err := os.WriteFile(filepath.Join(h.bin, "id"), []byte("#!/bin/sh\necho 0\n"), 0o755); err != nil {
		h.t.Fatal(err)
	}
	return h
}

// withoutSystemd makes the host one whose PID 1 is not systemd: no
// /run/systemd/system, and systemd-run and systemctl answer as such a host
// does.
func (h *shellHost) withoutSystemd() *shellHost {
	h.t.Helper()
	if err := os.Remove(h.path("/run/systemd/system")); err != nil {
		h.t.Fatal(err)
	}
	for _, name := range []string{"systemd-run", "systemctl"} {
		if err := os.WriteFile(filepath.Join(h.bin, name), []byte(notPID1), 0o755); err != nil {
			h.t.Fatal(err)
		}
	}
	return h
}

// withoutSystemctl takes systemctl off the host's PATH: the fake is
// removed, and /usr/bin and /bin are replaced by a directory linking every
// tool they hold except systemctl.
func (h *shellHost) withoutSystemctl() *shellHost {
	h.t.Helper()
	if err := os.Remove(filepath.Join(h.bin, "systemctl")); err != nil {
		h.t.Fatal(err)
	}
	sys := filepath.Join(h.root, "sysbin")
	if err := os.MkdirAll(sys, 0o700); err != nil {
		h.t.Fatal(err)
	}
	for _, dir := range []string{"/usr/bin", "/bin"} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			h.t.Fatal(err)
		}
		for _, e := range entries {
			if e.Name() == "systemctl" {
				continue
			}
			if err := os.Symlink(filepath.Join(dir, e.Name()), filepath.Join(sys, e.Name())); err != nil && !os.IsExist(err) {
				h.t.Fatal(err)
			}
		}
	}
	h.sysPath = sys
	if res, _ := h.Run(context.Background(), "command -v systemctl || echo none"); strings.TrimSpace(res.Stdout) != "none" {
		h.t.Fatalf("systemctl is still on the host's PATH: %q", res.Stdout)
	}
	return h
}

// path maps a host path to its place in the temporary tree.
func (h *shellHost) path(p string) string { return filepath.Join(h.root, "host", p) }

func (h *shellHost) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	if strings.TrimSpace(cmd) == "id -u" {
		h.idAsked = true
		if h.rootID {
			return &api.CommandResult{Stdout: "0\n"}, nil
		}
	}
	for _, p := range []string{"/var/lib/kensa/deadman", "/run/kensa/deadman", "/run/systemd/system", "/var/spool/at", "/var/spool/cron/atjobs"} {
		cmd = strings.ReplaceAll(cmd, p, h.path(p))
	}
	c := exec.CommandContext(ctx, "/bin/sh", "-c", cmd)
	sys := "/usr/bin:/bin"
	if h.sysPath != "" {
		sys = h.sysPath
	}
	c.Env = append(os.Environ(), "PATH="+h.bin+":"+sys, "KQ="+h.queue, "LC_ALL=C")
	var out, errOut bytes.Buffer
	c.Stdout, c.Stderr = &out, &errOut
	err := c.Run()
	code := 0
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		code = exit.ExitCode()
	} else if err != nil {
		return nil, err
	}
	return &api.CommandResult{ExitCode: code, Stdout: out.String(), Stderr: errOut.String()}, nil
}
func (*shellHost) Put(context.Context, string, string, fs.FileMode) error { return nil }
func (*shellHost) Get(context.Context, string, string) error              { return nil }
func (*shellHost) Close() error                                           { return nil }
func (*shellHost) ControlChannelSensitive() bool                          { return false }

// failingTool puts a tool first on the host's PATH that fails as a missing
// one does, printing nothing and exiting 127.
func failingTool(t *testing.T, h *shellHost, name string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(h.bin, name), []byte("#!/bin/sh\nexit 127\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

// queueAt puts an at job with body into the fake queue.
func (h *shellHost) queueAt(id, body string) {
	h.t.Helper()
	if err := os.WriteFile(filepath.Join(h.queue, id), []byte(body), 0o600); err != nil {
		h.t.Fatal(err)
	}
}

func (h *shellHost) flag(name string) {
	h.t.Helper()
	if err := os.WriteFile(filepath.Join(h.queue, name), nil, 0o600); err != nil {
		h.t.Fatal(err)
	}
}

func (h *shellHost) removed() string {
	b, _ := os.ReadFile(h.queue + ".atrm")
	return string(b)
}

func (h *shellHost) queued(id string) bool {
	_, err := os.Stat(filepath.Join(h.queue, id))
	return err == nil
}

// atBody is the body the arm queues for txn: the fired marker as a no-op,
// then the script, with the host paths as this host maps them.
func (h *shellHost) atBody(txn uuid.UUID) string {
	dir := h.path("/var/lib/kensa/deadman")
	return fmt.Sprintf(": %s/kensa-rollback-%s.fired; sh %s/kensa-rollback-%s.sh\n", dir, txn, dir, txn)
}

func keptAll(t *testing.T, got deadman.RecordedCancel, err error, legs []store.DeadmanLeg, want string) {
	t.Helper()
	if err == nil || len(got.Remaining) != len(legs) {
		t.Fatalf("a leg was counted gone without a positive answer: remaining=%v err=%v", got.Remaining, err)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("the refusal does not say %q: %v", want, err)
	}
}

// Without root on the host, no recorded leg is confirmed gone: other
// users' at jobs, the fired marker and the rollback's lock are not all
// readable, and each reads as absent. In a root session (every id -u
// answers 0), an unreadable marker directory, as a confined root meets
// it, an atq or at -c that fails, and an empty pid file each count as
// unknown and keep the legs. A kill -0 refused with EPERM is met only by a
// script that is not root, since root's kill -0 is not refused: that
// subtest passes the session's root check alone, and its script runs as
// this non-root user.
//
// @spec deadman-timer
// @ac AC-23
func TestCancelRecordedNeedsAPositiveAnswerAsRoot(t *testing.T) {
	t.Log("// @spec deadman-timer\n// @ac AC-23")
	ctx := context.Background()
	txn := uuid.New()
	legs := []store.DeadmanLeg{
		{Scheduler: "systemd-run", JobID: "kensa-rollback-" + txn.String()},
		{Scheduler: "at", JobID: "7"},
		{Scheduler: "opaque", JobID: txn.String()},
	}

	t.Run("a non-root session refuses and keeps every leg", func(t *testing.T) {
		h := newShellHost(t)
		got, err := deadman.New(0, nil).CancelRecorded(ctx, h, txn, legs)
		keptAll(t, got, err, legs, "--sudo")
		if h.removed() != "" {
			t.Fatalf("a refused cancel removed at jobs: %q", h.removed())
		}
	})

	t.Run("an unreadable fired marker keeps every leg", func(t *testing.T) {
		h := newShellHost(t).rootShell()
		dir := h.path("/var/lib/kensa/deadman")
		if err := os.Chmod(dir, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		got, err := deadman.New(0, nil).CancelRecorded(ctx, h, txn, legs)
		keptAll(t, got, err, legs, "fired marker")
	})

	t.Run("an unsearchable rollback lock directory keeps the legs of a fired rollback", func(t *testing.T) {
		h := newShellHost(t).rootShell()
		marker := h.path(fmt.Sprintf("/var/lib/kensa/deadman/kensa-rollback-%s.fired", txn))
		if err := os.WriteFile(marker, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		dir := h.path("/run/kensa/deadman")
		if err := os.Chmod(dir, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		got, err := deadman.New(0, nil).CancelRecorded(ctx, h, txn, legs[:1])
		keptAll(t, got, err, legs[:1], "lock directory")
	})

	t.Run("an atq that fails keeps the leg", func(t *testing.T) {
		h := newShellHost(t).rootShell()
		h.flag(".atq-fails")
		opaque := legs[2:]
		got, err := deadman.New(0, nil).CancelRecorded(ctx, h, txn, opaque)
		keptAll(t, got, err, opaque, "atq")
	})

	t.Run("an at -c that fails keeps the leg", func(t *testing.T) {
		h := newShellHost(t).rootShell()
		h.queueAt("5", h.atBody(uuid.New()))
		h.flag(".at-c-fails")
		opaque := legs[2:]
		got, err := deadman.New(0, nil).CancelRecorded(ctx, h, txn, opaque)
		keptAll(t, got, err, opaque, "at -c")
		if h.removed() != "" {
			t.Fatalf("an unread job was removed: %q", h.removed())
		}
	})

	t.Run("a script that is not root, refused kill -0 with EPERM, keeps the legs of a fired rollback", func(t *testing.T) {
		// Only the session's root check answers 0; the script runs as this
		// non-root user, the one case in which kill -0 is refused.
		h := newShellHost(t)
		h.rootID = true
		marker := h.path(fmt.Sprintf("/var/lib/kensa/deadman/kensa-rollback-%s.fired", txn))
		lock := h.path(fmt.Sprintf("/run/kensa/deadman/kensa-rollback-%s.lock", txn))
		if err := os.WriteFile(marker, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(lock, 0o700); err != nil {
			t.Fatal(err)
		}
		// PID 1 belongs to root: kill -0 from this user fails with EPERM,
		// which says the process exists.
		if err := os.WriteFile(filepath.Join(lock, "pid"), []byte("1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := deadman.New(0, nil).CancelRecorded(ctx, h, txn, legs[:1])
		keptAll(t, got, err, legs[:1], "may still be running")
	})

	t.Run("an empty pid file, caught mid-write, keeps the legs of a fired rollback", func(t *testing.T) {
		h := newShellHost(t).rootShell()
		marker := h.path(fmt.Sprintf("/var/lib/kensa/deadman/kensa-rollback-%s.fired", txn))
		lock := h.path(fmt.Sprintf("/run/kensa/deadman/kensa-rollback-%s.lock", txn))
		if err := os.WriteFile(marker, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(lock, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(lock, "pid"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := deadman.New(0, nil).CancelRecorded(ctx, h, txn, legs[:1])
		keptAll(t, got, err, legs[:1], "may still be running")
	})

	t.Run("a root session with nothing queued confirms the legs gone", func(t *testing.T) {
		h := newShellHost(t).rootShell()
		got, err := deadman.New(0, nil).CancelRecorded(ctx, h, txn, legs)
		if err != nil || len(got.Remaining) != 0 || got.Fired || !h.idAsked {
			t.Fatalf("a root session with nothing queued: idAsked=%v %+v %v", h.idAsked, got, err)
		}
	})
}

// An at leg is canceled by the marker its job body carries, not by its
// number alone. at(1) reuses job numbers: a recorded number may now name
// another job, which is never removed, and the leg's own job may carry
// another number. The leg is gone only when no queued job carries its
// marker.
//
// @spec deadman-timer
// @ac AC-24
func TestCancelRecordedFindsAnAtLegByItsMarker(t *testing.T) {
	t.Log("// @spec deadman-timer\n// @ac AC-24")
	ctx := context.Background()
	txn := uuid.New()
	leg := []store.DeadmanLeg{{Scheduler: "at", JobID: "7"}}

	t.Run("a reused job number is never removed", func(t *testing.T) {
		h := newShellHost(t)
		h.rootID = true
		h.queueAt("7", h.atBody(uuid.New()))
		got, err := deadman.New(0, nil).CancelRecorded(ctx, h, txn, leg)
		if err != nil || len(got.Remaining) != 0 {
			t.Fatalf("a leg whose job number was reused, with no job carrying its marker, was kept: %+v %v", got, err)
		}
		if !h.queued("7") || h.removed() != "" {
			t.Fatalf("an unrelated job with the recorded number was removed: queued=%v atrm=%q", h.queued("7"), h.removed())
		}
	})

	t.Run("the leg's job under another number is removed", func(t *testing.T) {
		h := newShellHost(t)
		h.rootID = true
		h.queueAt("9", h.atBody(txn))
		got, err := deadman.New(0, nil).CancelRecorded(ctx, h, txn, leg)
		if err != nil || len(got.Remaining) != 0 || h.queued("9") || strings.TrimSpace(h.removed()) != "9" {
			t.Fatalf("the job carrying the marker was not removed: queued=%v atrm=%q %+v %v", h.queued("9"), h.removed(), got, err)
		}
	})

	t.Run("the leg's own job is removed", func(t *testing.T) {
		h := newShellHost(t)
		h.rootID = true
		h.queueAt("7", h.atBody(txn))
		h.queueAt("8", h.atBody(uuid.New()))
		got, err := deadman.New(0, nil).CancelRecorded(ctx, h, txn, leg)
		if err != nil || len(got.Remaining) != 0 || h.queued("7") || !h.queued("8") || strings.TrimSpace(h.removed()) != "7" {
			t.Fatalf("queued7=%v queued8=%v atrm=%q %+v %v", h.queued("7"), h.queued("8"), h.removed(), got, err)
		}
	})
}

// On a host whose PID 1 is not systemd, systemd-run refuses and no
// transient unit can exist: the arm falls to at(1) alone, as a refusal
// does, and a recorded systemd leg there is gone.
//
// @spec deadman-timer
// @ac AC-25
func TestAHostWithoutSystemdAsPID1ArmsAtAlone(t *testing.T) {
	t.Log("// @spec deadman-timer\n// @ac AC-25")
	ctx := context.Background()

	t.Run("the arm falls to at", func(t *testing.T) {
		h := newShellHost(t).withoutSystemd()
		h.rootID = true
		a := deadman.New(120*time.Second, handler.Default())
		txn := uuid.New()
		if _, _, err := a.Arm(ctx, h, txn, realPreStates()); err != nil {
			t.Fatalf("the arm did not fall to at(1): %v", err)
		}
		state, known := a.DeadmanState(txn)
		if !known || len(state.Legs) != 1 || state.Legs[0].Scheduler != "at" || !h.queued(state.Legs[0].JobID) {
			t.Fatalf("the arm's legs are not the one queued at job: known=%v %+v", known, state)
		}
		if err := a.Cancel(ctx, h, txn); err != nil {
			t.Fatalf("cancel of the at leg: %v", err)
		}
		if h.queued(state.Legs[0].JobID) {
			t.Fatal("the at job is still queued after the cancel")
		}
	})

	t.Run("a recorded systemd leg is gone", func(t *testing.T) {
		h := newShellHost(t).withoutSystemd()
		h.rootID = true
		txn := uuid.New()
		legs := []store.DeadmanLeg{{Scheduler: "systemd-run", JobID: "kensa-rollback-" + txn.String()}, {Scheduler: "opaque", JobID: txn.String()}}
		got, err := deadman.New(0, nil).CancelRecorded(ctx, h, txn, legs)
		if err != nil || len(got.Remaining) != 0 {
			t.Fatalf("a systemd leg on a host without systemd as PID 1 was kept: %+v %v", got, err)
		}
	})
}

// A host where no deadman ever ran has no /var/lib/kensa. A root session
// reads a missing marker directory as "not fired" when the nearest
// existing ancestor is a real directory it can search; an ancestor that is
// a symlink or that the session cannot search is no answer.
//
// @spec deadman-timer
// @ac AC-26
func TestAMissingMarkerDirectoryIsNotFiredUnderASearchableAncestor(t *testing.T) {
	t.Log("// @spec deadman-timer\n// @ac AC-26")
	ctx := context.Background()
	txn := uuid.New()
	legs := []store.DeadmanLeg{{Scheduler: "at", JobID: "7"}}
	gone := func(t *testing.T, h *shellHost) {
		t.Helper()
		got, err := deadman.New(0, nil).CancelRecorded(ctx, h, txn, legs)
		if err != nil || len(got.Remaining) != 0 || got.Fired {
			t.Fatalf("a host with no marker directory under a searchable ancestor kept the leg: %+v %v", got, err)
		}
	}
	kept := func(t *testing.T, h *shellHost) {
		t.Helper()
		got, err := deadman.New(0, nil).CancelRecorded(ctx, h, txn, legs)
		keptAll(t, got, err, legs, "fired marker")
	}
	removeAll := func(t *testing.T, p string) {
		t.Helper()
		if err := os.RemoveAll(p); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("no /var/lib/kensa", func(t *testing.T) {
		h := newShellHost(t)
		h.rootID = true
		removeAll(t, h.path("/var/lib/kensa"))
		gone(t, h)
	})
	t.Run("no /var at all", func(t *testing.T) {
		h := newShellHost(t)
		h.rootID = true
		removeAll(t, h.path("/var"))
		gone(t, h)
	})
	t.Run("a host with no dirname", func(t *testing.T) {
		h := newShellHost(t)
		h.rootID = true
		removeAll(t, h.path("/var/lib/kensa"))
		failingTool(t, h, "dirname")
		bounded, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		got, err := deadman.New(0, nil).CancelRecorded(bounded, h, txn, legs)
		if err != nil || len(got.Remaining) != 0 || got.Fired {
			t.Fatalf("the walk-up depends on dirname: %+v %v", got, err)
		}
	})
	// The other host tools the recorded cancel calls fail closed: a grep or
	// cut that fails while this transaction's at job is still queued, and a
	// cat that cannot print a live lock holder's pid, keep the leg.
	for _, tool := range []string{"grep", "cut"} {
		t.Run("a host whose "+tool+" fails, with the job still queued", func(t *testing.T) {
			h := newShellHost(t).rootShell()
			h.queueAt("7", h.atBody(txn))
			failingTool(t, h, tool)
			got, err := deadman.New(0, nil).CancelRecorded(ctx, h, txn, legs)
			keptAll(t, got, err, legs, "at")
			if !h.queued("7") || h.removed() != "" {
				t.Fatalf("the queued job was touched: removed %q", h.removed())
			}
		})
	}
	// Three readings that looked like an empty at queue are no answer: atq
	// missing from the PATH beside an at spool, a grep that misses the job
	// body's own first line, and an at -c that prints nothing.
	t.Run("a host whose atq is not on the PATH but whose at spool exists", func(t *testing.T) {
		h := newShellHost(t).rootShell()
		h.queueAt("7", h.atBody(txn))
		if err := os.Remove(filepath.Join(h.bin, "atq")); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(h.path("/var/spool/at"), 0o700); err != nil {
			t.Fatal(err)
		}
		got, err := deadman.New(0, nil).CancelRecorded(ctx, h, txn, legs)
		keptAll(t, got, err, legs, "atq is not on the session's PATH")
	})
	t.Run("a host without atq and without an at spool has no at jobs", func(t *testing.T) {
		h := newShellHost(t).rootShell()
		if err := os.Remove(filepath.Join(h.bin, "atq")); err != nil {
			t.Fatal(err)
		}
		got, err := deadman.New(0, nil).CancelRecorded(ctx, h, txn, legs)
		if err != nil || len(got.Remaining) != 0 {
			t.Fatalf("a host with no at at all kept the at leg: %+v %v", got, err)
		}
	})
	t.Run("a host whose grep exits 1 without searching, with the job still queued", func(t *testing.T) {
		h := newShellHost(t).rootShell()
		h.queueAt("7", h.atBody(txn))
		if err := os.WriteFile(filepath.Join(h.bin, "grep"), []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		got, err := deadman.New(0, nil).CancelRecorded(ctx, h, txn, legs)
		keptAll(t, got, err, legs, "grep could not search the bodies of at jobs 7 (it failed, or did not find their own first line)")
		if !h.queued("7") || h.removed() != "" {
			t.Fatalf("the queued job was touched: removed %q", h.removed())
		}
	})
	t.Run("a host whose at -c prints nothing, with the job still queued", func(t *testing.T) {
		h := newShellHost(t).rootShell()
		h.queueAt("7", h.atBody(txn))
		if err := os.WriteFile(filepath.Join(h.bin, "at"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		got, err := deadman.New(0, nil).CancelRecorded(ctx, h, txn, legs)
		keptAll(t, got, err, legs, "printed nothing")
		if !h.queued("7") || h.removed() != "" {
			t.Fatalf("the queued job was touched: removed %q", h.removed())
		}
	})
	t.Run("a host whose cat fails, with a fired rollback still running", func(t *testing.T) {
		h := newShellHost(t).rootShell()
		marker := h.path(fmt.Sprintf("/var/lib/kensa/deadman/kensa-rollback-%s.fired", txn))
		lock := h.path(fmt.Sprintf("/run/kensa/deadman/kensa-rollback-%s.lock", txn))
		if err := os.WriteFile(marker, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(lock, 0o700); err != nil {
			t.Fatal(err)
		}
		// The holder is this test's own process, alive throughout.
		if err := os.WriteFile(filepath.Join(lock, "pid"), []byte(fmt.Sprintf("%d\n", os.Getpid())), 0o600); err != nil {
			t.Fatal(err)
		}
		failingTool(t, h, "cat")
		systemd := []store.DeadmanLeg{{Scheduler: "systemd-run", JobID: "kensa-rollback-" + txn.String()}}
		got, err := deadman.New(0, nil).CancelRecorded(ctx, h, txn, systemd)
		keptAll(t, got, err, systemd, "may still be running")
	})
	t.Run("systemctl missing from PATH on a host running systemd", func(t *testing.T) {
		h := newShellHost(t).rootShell().withoutSystemctl()
		systemd := []store.DeadmanLeg{{Scheduler: "systemd-run", JobID: "kensa-rollback-" + txn.String()}}
		got, err := deadman.New(0, nil).CancelRecorded(ctx, h, txn, systemd)
		keptAll(t, got, err, systemd, "systemctl is not on the session's PATH")
	})
	t.Run("systemctl missing on a host not running systemd", func(t *testing.T) {
		h := newShellHost(t).rootShell().withoutSystemctl()
		removeAll(t, h.path("/run/systemd/system"))
		systemd := []store.DeadmanLeg{{Scheduler: "systemd-run", JobID: "kensa-rollback-" + txn.String()}}
		got, err := deadman.New(0, nil).CancelRecorded(ctx, h, txn, systemd)
		if err != nil || len(got.Remaining) != 0 {
			t.Fatalf("a host with no systemctl and no running systemd kept the unit leg: %+v %v", got, err)
		}
	})
	t.Run("a rollback that fired before a reboot: no /run/kensa", func(t *testing.T) {
		h := newShellHost(t).rootShell()
		marker := h.path(fmt.Sprintf("/var/lib/kensa/deadman/kensa-rollback-%s.fired", txn))
		if err := os.WriteFile(marker, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		removeAll(t, h.path("/run/kensa"))
		got, err := deadman.New(0, nil).CancelRecorded(ctx, h, txn, legs)
		if err != nil || len(got.Remaining) != 0 || !got.Fired {
			t.Fatalf("a fired rollback with no lock directory under a searchable ancestor was not confirmed finished: %+v %v", got, err)
		}
	})
	t.Run("the nearest existing ancestor is a symlink", func(t *testing.T) {
		h := newShellHost(t)
		h.rootID = true
		removeAll(t, h.path("/var/lib"))
		if err := os.Symlink(t.TempDir(), h.path("/var/lib")); err != nil {
			t.Fatal(err)
		}
		kept(t, h)
	})
	t.Run("the nearest existing ancestor cannot be searched", func(t *testing.T) {
		h := newShellHost(t)
		h.rootID = true
		removeAll(t, h.path("/var/lib/kensa"))
		lib := h.path("/var/lib")
		if err := os.Chmod(lib, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(lib, 0o700) })
		kept(t, h)
	})
}

// The restoration gate is Kensa's own record, not a timer: a cancel of a
// gate alone sends no command to the host, and needs no root session.
//
// @spec deadman-timer
// @ac AC-27
func TestARestorationGateIsGoneWithoutAskingTheHost(t *testing.T) {
	t.Log("// @spec deadman-timer\n// @ac AC-27")
	h := newShellHost(t)
	txn := uuid.New()
	got, err := deadman.New(0, nil).CancelRecorded(context.Background(), h, txn, []store.DeadmanLeg{store.RestorationGate(txn)})
	if err != nil || len(got.Remaining) != 0 || got.Fired || h.idAsked {
		t.Fatalf("a gate alone was not gone without asking the host: idAsked=%v %+v %v", h.idAsked, got, err)
	}
}
