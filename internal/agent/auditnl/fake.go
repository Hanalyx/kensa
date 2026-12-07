package auditnl

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"syscall"

	"github.com/Hanalyx/kensa/internal/agent/kernelio"
)

// FakeAuditTransport is an in-memory test double implementing
// AuditTransport. It embeds kernelio.FakeSysctlTransport for the file +
// api.Transport surface and adds an in-memory kernel rule list, so a test
// can exercise a full audit Apply → Capture → Rollback round trip without
// a real netlink socket. Lives in the production package (a normal file)
// so the audit_rule_set handler tests can share it, mirroring
// servicedbus.FakeTransport / kernelio.FakeSysctlTransport.
type FakeAuditTransport struct {
	*kernelio.FakeSysctlTransport
	// Loaded is the in-memory kernel rule list, keyed by hex(wire).
	Loaded map[string][]byte
	// OpenErr, when set, is returned by AuditClient() — set it to
	// ErrAuditUnavailable to exercise the shell fallback.
	OpenErr error
	// DeleteNoop, when true, makes DeleteRule return nil WITHOUT removing
	// the rule — modeling a kernel that accepts the call but leaves the
	// rule loaded, so the rollback read-back verify can be exercised.
	DeleteNoop bool
	// DeleteErr, when set, is returned by DeleteRule without removing the
	// rule. It models a failed send or receive. go-libaudit v2.6.2's
	// DeleteRule never parses the kernel's reply, so a kernel refusal (EPERM,
	// ENOENT) reaches the caller as nil, which DeleteNoop models.
	DeleteErr error
	// Enabled models `auditctl -s` enabled: 0=disabled, 1=enabled(mutable),
	// 2=immutable. GetStatus() returns it. Set 2 to exercise the staged
	// (reboot-deferred) path where the handler must NOT attempt a load.
	Enabled int
	// AddErr, when set, is returned by AddRule — modeling a kernel that
	// rejects the load (e.g. EPERM on an immutable config that a caller
	// reached without a GetStatus pre-check).
	AddErr error
	// AddFailAt, when positive, makes the AddFailAt-th AddRule call (counted
	// from 1 over the fake's life) fail with AddFailErr, or with a generic
	// error when AddFailErr is nil, without loading the rule. It models a
	// load that the kernel refuses partway through a multi-line rule.
	AddFailAt  int
	AddFailErr error
	// AddCalls counts AddRule calls, including refused ones.
	AddCalls int
	// AddLoadsThenFails, with AddFailAt, makes the failing call load the rule
	// before it returns its error, modeling an ACK lost or garbled after the
	// kernel accepted the load.
	AddLoadsThenFails bool
	// DeleteCalls counts DeleteRule calls.
	DeleteCalls int
	// ReadFileErr, when set, is returned by ReadFileIfExists.
	ReadFileErr error
	// ReadFileErrAt, when positive, makes the ReadFileErrAt-th
	// ReadFileIfExists call (counted in ReadCalls from 1) return an error.
	ReadFileErrAt int
	ReadCalls     int
	// WriteFaults fail the next file writes in order, one per
	// kernelio.WriteFile call. A fault fires in the call where fsatomic
	// publishes: AtomicWrite for a new file, AtomicReplace for an existing
	// one. WriteCalls counts those publishing calls, failed ones included.
	WriteFaults []WriteFault
	WriteCalls  int
	// RemoveFaults fail the next AtomicRemove calls in order. With Published,
	// the file is removed before Err is returned, as fsatomic returns "file
	// removed but not durable" when the sync after its unlink fails.
	RemoveFaults []WriteFault
	// GetRulesErr, when set, is returned by GetRules, modeling a rule
	// listing that cannot be read.
	GetRulesErr error
	// GetRulesErrAt, when positive, makes the GetRulesErrAt-th GetRules call
	// (counted in GetRulesCalls from 1) fail, so a later listing, such as
	// the one an undo reads back, can fail alone.
	GetRulesErrAt int
	GetRulesCalls int
	// GetStatusErr, when set, is returned by GetStatus, modeling an audit
	// status that cannot be read.
	GetStatusErr error
}

// NewFakeAudit returns a FakeAuditTransport with initialized state.
func NewFakeAudit() *FakeAuditTransport {
	return &FakeAuditTransport{
		FakeSysctlTransport: kernelio.NewFakeSysctl(),
		Loaded:              map[string][]byte{},
	}
}

// AuditClient returns an in-memory client over the fake's rule list, or
// OpenErr when set.
func (f *FakeAuditTransport) AuditClient() (AuditClient, error) {
	if f.OpenErr != nil {
		return nil, f.OpenErr
	}
	return &fakeAuditClient{t: f}, nil
}

// LoadedLines is a test helper returning the count of loaded rules.
func (f *FakeAuditTransport) LoadedCount() int { return len(f.Loaded) }

type fakeAuditClient struct{ t *FakeAuditTransport }

func key(wire []byte) string { return hex.EncodeToString(wire) }

// WriteFault is one injected file-write failure. With Published, the new
// bytes are in place before Err is returned, as fsatomic returns "new bytes
// published but not durable" when a sync after its rename fails. Without
// it, the file is untouched, as on fsatomic's "(old bytes intact)" errors.
type WriteFault struct {
	Err       error
	Published bool
	// Silent makes the write report success without changing the file,
	// modeling a write that claims to land but does not.
	Silent bool
}

// errSilentWrite tells AtomicWrite and AtomicReplace to skip a Silent write.
var errSilentWrite = errors.New("fake silent write")

// ErrFakeRuleExists is the error AddRule returns for a rule that is already
// loaded. It is a plain error, not one that wraps EEXIST, because that is
// what go-libaudit v2.6.2 returns: its AddRule replaces the kernel's EEXIST
// with errors.New("rule exists").
var ErrFakeRuleExists = errors.New("rule exists")

func (c *fakeAuditClient) AddRule(wire []byte) error {
	c.t.AddCalls++
	if c.t.AddErr != nil {
		return c.t.AddErr // kernel rejected the load (e.g. EPERM on immutable)
	}
	if c.t.AddFailAt > 0 && c.t.AddCalls == c.t.AddFailAt {
		if c.t.AddLoadsThenFails {
			c.t.Loaded[key(wire)] = append([]byte(nil), wire...)
		}
		if c.t.AddFailErr != nil {
			return c.t.AddFailErr
		}
		// go-libaudit wraps the kernel's errno for a refused load.
		return fmt.Errorf("error adding audit rule: %w", syscall.EINVAL)
	}
	if _, ok := c.t.Loaded[key(wire)]; ok {
		return ErrFakeRuleExists
	}
	c.t.Loaded[key(wire)] = append([]byte(nil), wire...)
	return nil
}

func (c *fakeAuditClient) DeleteRule(wire []byte) error {
	c.t.DeleteCalls++
	if c.t.DeleteErr != nil {
		return c.t.DeleteErr // a failed send or receive; no kernel refusal reaches here
	}
	if c.t.DeleteNoop {
		return nil // accepted but not removed (immutable-kernel model)
	}
	delete(c.t.Loaded, key(wire))
	return nil
}

func (c *fakeAuditClient) GetRules() ([][]byte, error) {
	c.t.GetRulesCalls++
	if c.t.GetRulesErrAt > 0 && c.t.GetRulesCalls == c.t.GetRulesErrAt {
		return nil, errors.New("fake list failure")
	}
	if c.t.GetRulesErr != nil {
		return nil, c.t.GetRulesErr
	}
	out := make([][]byte, 0, len(c.t.Loaded))
	for _, w := range c.t.Loaded {
		out = append(out, w)
	}
	return out, nil
}

func (c *fakeAuditClient) GetStatus() (int, error) {
	if c.t.GetStatusErr != nil {
		return 0, c.t.GetStatusErr
	}
	return c.t.Enabled, nil
}

func (c *fakeAuditClient) Close() error { return nil }

// Compile-time assertions.
var (
	_ AuditTransport = (*FakeAuditTransport)(nil)
	_ AuditClient    = (*fakeAuditClient)(nil)
)

// ReadFileIfExists serves the in-memory files, or ReadFileErr when set.
func (f *FakeAuditTransport) ReadFileIfExists(path string) (string, bool, error) {
	f.ReadCalls++
	if f.ReadFileErrAt > 0 && f.ReadCalls == f.ReadFileErrAt {
		return "", false, errors.New("fake read failure")
	}
	if f.ReadFileErr != nil {
		return "", false, f.ReadFileErr
	}
	return f.FakeSysctlTransport.ReadFileIfExists(path)
}

// writeFault counts a publishing write and returns the next injected fault,
// publishing content first when the fault says so.
func (f *FakeAuditTransport) writeFault(fullPath string, content []byte) error {
	f.WriteCalls++
	if len(f.WriteFaults) == 0 {
		return nil
	}
	w := f.WriteFaults[0]
	f.WriteFaults = f.WriteFaults[1:]
	if w.Silent {
		return errSilentWrite
	}
	if w.Published {
		f.Files[fullPath] = string(content)
	}
	if w.Err != nil {
		return w.Err
	}
	return errors.New("fake drop-in write failure")
}

// AtomicWrite creates a new in-memory file, or fails as WriteFaults says. On
// an existing file it fails with ErrAlreadyExists, as fsatomic does, and
// kernelio.WriteFile goes on to AtomicReplace, where the fault fires.
func (f *FakeAuditTransport) AtomicWrite(ctx context.Context, dir, name string, mode fs.FileMode, content []byte) error {
	p := filepath.Join(dir, name)
	if _, ok := f.Files[p]; ok {
		return f.FakeSysctlTransport.AtomicWrite(ctx, dir, name, mode, content)
	}
	if err := f.writeFault(p, content); err != nil {
		if errors.Is(err, errSilentWrite) {
			return nil
		}
		return err
	}
	return f.FakeSysctlTransport.AtomicWrite(ctx, dir, name, mode, content)
}

// AtomicReplace replaces an in-memory file, or fails as WriteFaults says.
func (f *FakeAuditTransport) AtomicReplace(ctx context.Context, fullPath string, mode fs.FileMode, content []byte) error {
	if _, ok := f.Files[fullPath]; !ok {
		return f.FakeSysctlTransport.AtomicReplace(ctx, fullPath, mode, content)
	}
	if err := f.writeFault(fullPath, content); err != nil {
		if errors.Is(err, errSilentWrite) {
			return nil
		}
		return err
	}
	return f.FakeSysctlTransport.AtomicReplace(ctx, fullPath, mode, content)
}

// AtomicRemove removes an in-memory file, or fails as RemoveFaults says.
func (f *FakeAuditTransport) AtomicRemove(ctx context.Context, fullPath string) error {
	if len(f.RemoveFaults) > 0 {
		r := f.RemoveFaults[0]
		f.RemoveFaults = f.RemoveFaults[1:]
		if r.Published {
			delete(f.Files, fullPath)
		}
		if r.Err != nil {
			return r.Err
		}
		return errors.New("fake drop-in remove failure")
	}
	return f.FakeSysctlTransport.AtomicRemove(ctx, fullPath)
}
