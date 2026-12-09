package targetid

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/kensa/api"
)

// shTransport runs probe commands in a real local sh with every absolute
// target path rebased under root, so the scripts' file logic is exercised
// without touching this machine's /etc or /var.
type shTransport struct {
	root string
	mu   sync.Mutex
	runs []string
}

func (s *shTransport) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	s.mu.Lock()
	s.runs = append(s.runs, cmd)
	s.mu.Unlock()
	cmd = strings.ReplaceAll(cmd, "/var/lib/", s.root+"/var/lib/")
	cmd = strings.ReplaceAll(cmd, "/etc/", s.root+"/etc/")
	c := exec.CommandContext(ctx, "sh", "-c", cmd)
	var out, errb strings.Builder
	c.Stdout, c.Stderr = &out, &errb
	err := c.Run()
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			return nil, err
		}
		code = ee.ExitCode()
	}
	return &api.CommandResult{ExitCode: code, Stdout: strings.TrimRight(out.String(), "\n"), Stderr: errb.String()}, nil
}
func (s *shTransport) Put(context.Context, string, string, fs.FileMode) error { return nil }
func (s *shTransport) Get(context.Context, string, string) error              { return nil }
func (s *shTransport) ControlChannelSensitive() bool                          { return false }
func (s *shTransport) Close() error                                           { return nil }

func newTarget(t *testing.T) *shTransport {
	t.Helper()
	root := t.TempDir()
	for _, d := range []string{"etc/ssh", "var/lib"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write(t, filepath.Join(root, "etc/machine-id"), "11112222333344445555666677778888\n")
	write(t, filepath.Join(root, "etc/ssh/ssh_host_ed25519_key.pub"), "ssh-ed25519 AAAAC3Nza root@buildkitsandbox\n")
	write(t, filepath.Join(root, "etc/ssh/ssh_host_rsa_key.pub"), "ssh-rsa AAAAB3Nza root@buildkitsandbox\n")
	return &shTransport{root: root}
}

func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func snapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	m := map[string]string{}
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if d.IsDir() {
			m[rel] = "dir"
			return nil
		}
		b, _ := os.ReadFile(p)
		m[rel] = string(b)
		return nil
	})
	return m
}

// @spec target-identity
// @ac AC-11
func TestTargetIdentity_AC11_CompensationProbeWritesNothing(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-11")
	script := ReadScript()
	if strings.Contains(script, ">") {
		t.Fatalf("read probe contains a redirection:\n%s", script)
	}
	write := regexp.MustCompile(`\b(mkdir|mktemp|ln|mv|rm|cp|dd|tee|touch|chmod|chown|install|truncate|sed)\b`)
	if m := write.FindString(script); m != "" {
		t.Fatalf("read probe contains write command %q:\n%s", m, script)
	}

	// Behavior: against a target without a marker, the read probe leaves the
	// tree byte-identical, and reports no instance_id.
	tr := newTarget(t)
	before := snapshot(t, tr.root)
	outcome, id, err := Probe(context.Background(), tr, false)
	if err != nil || outcome != Observed {
		t.Fatalf("read probe: outcome %v err %v", outcome, err)
	}
	if id.InstanceID != "" {
		t.Fatalf("read probe invented an instance_id %q", id.InstanceID)
	}
	after := snapshot(t, tr.root)
	if len(before) != len(after) {
		t.Fatalf("read probe changed the tree: before %v after %v", before, after)
	}
	for k, v := range before {
		if after[k] != v {
			t.Fatalf("read probe changed %s", k)
		}
	}
}

// @spec target-identity
// @ac AC-21
func TestTargetIdentity_AC21_MarkerCreatedOnceNeverRewritten(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-21")
	ctx := context.Background()
	tr := newTarget(t)
	o1, id1, err := Probe(ctx, tr, true)
	if err != nil || o1 != Observed || id1.InstanceID == "" {
		t.Fatalf("first prepare probe: %v %+v %v", o1, id1, err)
	}
	if id1.MachineID != "11112222333344445555666677778888" || id1.HostKeysSHA256 == "" {
		t.Fatalf("identity parts not read: %+v", id1)
	}
	o2, id2, err := Probe(ctx, tr, true)
	if err != nil || o2 != Observed || *id2 != *id1 {
		t.Fatalf("second prepare probe rewrote or changed identity: %+v vs %+v (%v)", id2, id1, err)
	}
	_, rid, _ := Probe(ctx, tr, false)
	if *rid != *id1 {
		t.Fatalf("read probe disagrees with prepare probe: %+v vs %+v", rid, id1)
	}
	entries, _ := os.ReadDir(filepath.Join(tr.root, "var/lib/kensa"))
	if len(entries) != 1 {
		t.Fatalf("temporary files left behind: %v", entries)
	}

	// An invalid existing marker is not rewritten, and the target cannot hold
	// identity.
	bad := newTarget(t)
	_ = os.MkdirAll(filepath.Join(bad.root, "var/lib/kensa"), 0o755)
	write(t, filepath.Join(bad.root, "var/lib/kensa/instance-id"), "not-a-uuid\n")
	o, id, err := Probe(ctx, bad, true)
	if !errors.Is(err, ErrMarkerMalformed) || o != CannotHold || id != nil {
		t.Fatalf("invalid marker: outcome %v id %+v err %v, want cannot-hold naming the malformed marker", o, id, err)
	}
	// The marker write says so as its own cause, still a target that cannot
	// hold the marker, and says the marker was left unchanged.
	_, before, _ := Probe(ctx, bad, false)
	if _, err := MarkWith(ctx, bad, before, uuid.New(), "; TAIL"); !errors.Is(err, ErrMarkerMalformed) || !errors.Is(err, ErrCannotHoldMarker) ||
		!strings.Contains(err.Error(), "it was left unchanged") || strings.Contains(err.Error(), "TAIL") {
		t.Fatalf("the marker write did not name the malformed marker as its cause: %v", err)
	}
	// A target with no marker is not read as malformed.
	if _, _, err := Probe(ctx, newTarget(t), true); errors.Is(err, ErrMarkerMalformed) {
		t.Fatalf("a fresh target read as a malformed marker: %v", err)
	}
	// A write that leaves no marker, answered with no instance_id line and
	// exit 0, cannot hold the marker and is not a malformed one.
	noMarker := fixedTransport{res: &api.CommandResult{Stdout: "machine_id=m\nhostkey=ssh-ed25519 AAAA\n" + Sentinel + "\n"}}
	if o, _, err := Probe(ctx, noMarker, true); o != CannotHold || errors.Is(err, ErrMarkerMalformed) {
		t.Fatalf("a target with no marker line: outcome %v err %v, want cannot-hold, not malformed", o, err)
	}
	unmarked := &api.TargetIdentity{MachineID: "m"}
	if _, err := MarkWith(ctx, noMarker, unmarked, uuid.New(), "; TAIL"); !errors.Is(err, ErrCannotHoldMarker) || errors.Is(err, ErrMarkerMalformed) {
		t.Fatalf("a target with no marker line was not refused as cannot-hold alone: %v", err)
	}
	b, _ := os.ReadFile(filepath.Join(bad.root, "var/lib/kensa/instance-id"))
	if string(b) != "not-a-uuid\n" {
		t.Fatalf("invalid marker rewritten to %q", b)
	}

	// Concurrent creators converge on one value.
	race := newTarget(t)
	var wg sync.WaitGroup
	got := make([]string, 8)
	for i := range got {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, id, err := Probe(ctx, race, true)
			if err == nil && id != nil {
				got[i] = id.InstanceID
			}
		}(i)
	}
	wg.Wait()
	for i := range got {
		if got[i] == "" || got[i] != got[0] {
			t.Fatalf("concurrent creators diverged: %v", got)
		}
	}
}

type fixedTransport struct {
	res *api.CommandResult
	err error
}

func (f fixedTransport) Run(context.Context, string) (*api.CommandResult, error) { return f.res, f.err }
func (f fixedTransport) Put(context.Context, string, string, fs.FileMode) error  { return nil }
func (f fixedTransport) Get(context.Context, string, string) error               { return nil }
func (f fixedTransport) ControlChannelSensitive() bool                           { return false }
func (f fixedTransport) Close() error                                            { return nil }

// @spec target-identity
// @ac AC-09
// @ac AC-24
func TestTargetIdentity_AC09_AC24_ProbeOutcomeClassification(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-09\n// @ac AC-24")
	ctx := context.Background()
	full := "instance_id=" + uuid.NewString() + "\nmachine_id=m\n" + Sentinel
	cases := []struct {
		name    string
		tr      fixedTransport
		prepare Outcome // create true
		comp    Outcome // create false
	}{
		// Transport failures: nothing is known. Refuse at both points.
		{"nil result", fixedTransport{}, Unknown, Unknown},
		{"transport error", fixedTransport{err: errors.New("broken pipe")}, Unknown, Unknown},
		{"negative exit", fixedTransport{res: &api.CommandResult{ExitCode: -1}}, Unknown, Unknown},
		{"exit 255", fixedTransport{res: &api.CommandResult{ExitCode: 255}}, Unknown, Unknown},
		// The target answered without an identity: cannot hold at
		// PREPARE, unverified at compensation.
		{"exit 127", fixedTransport{res: &api.CommandResult{ExitCode: 127}}, CannotHold, NoIdentity},
		{"exit 1", fixedTransport{res: &api.CommandResult{ExitCode: 1}}, CannotHold, NoIdentity},
		{"cannot-hold code", fixedTransport{res: &api.CommandResult{ExitCode: CannotHoldExit}}, CannotHold, NoIdentity},
		{"exit 0 empty", fixedTransport{res: &api.CommandResult{}}, CannotHold, NoIdentity},
		{"no end line", fixedTransport{res: &api.CommandResult{Stdout: "instance_id=" + uuid.NewString()}}, CannotHold, NoIdentity},
		{"text after end line", fixedTransport{res: &api.CommandResult{Stdout: full + "\nmore"}}, CannotHold, NoIdentity},
		{"observed", fixedTransport{res: &api.CommandResult{Stdout: full}}, Observed, Observed},
		{"marker unreadable", fixedTransport{res: &api.CommandResult{Stdout: unreadableLine + "\nmachine_id=m\n" + Sentinel}}, CannotHold, MarkerUnreadable},
	}
	for _, c := range cases {
		for _, create := range []bool{true, false} {
			want := c.comp
			if create {
				want = c.prepare
			}
			if got, _, _ := Probe(ctx, c.tr, create); got != want {
				t.Errorf("%s (create=%v): outcome %v, want %v", c.name, create, got, want)
			}
		}
	}
}

// @spec target-identity
// @ac AC-24
func TestTargetIdentity_AC24_CompensationWithoutIdentity(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-24")
	txn := uuid.New()
	rec := ident(uuid.NewString(), "m", "k")
	if r := Compare(txn, rec, NoIdentity, nil); r == nil || r.Class != api.TargetUnverified || r.Token != "" {
		t.Fatalf("recorded identity, no observation: %+v", r)
	}
	if r := Compare(txn, nil, NoIdentity, nil); r == nil || r.Class != api.TargetUnverified || r.Token == "" {
		t.Fatalf("legacy entry, no observation: %+v", r)
	}
	if r := Compare(txn, rec, Unknown, nil); r == nil || r.Class != api.TargetProbeUnknown || r.Token != "" {
		t.Fatalf("transport failure: %+v", r)
	}
}

// @spec target-identity
// @ac AC-25
func TestTargetIdentity_AC25_MarkerDirectoryModeAndUnreadableMarker(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-25")
	ctx := context.Background()
	// sudo keeps umask 077; the directory must still be 0755.
	tg := newTarget(t)
	umask := umaskTransport{tg}
	if out, id, err := Probe(ctx, umask, true); out != Observed || err != nil {
		t.Fatalf("prepare: %v %+v %v", out, id, err)
	}
	dir := filepath.Join(tg.root, "var/lib/kensa")
	if st, err := os.Stat(dir); err != nil || st.Mode().Perm() != 0o755 {
		t.Fatalf("marker directory mode %v %v, want 0755", st.Mode().Perm(), err)
	}
	if st, err := os.Stat(filepath.Join(dir, "instance-id")); err != nil || st.Mode().Perm() != 0o644 {
		t.Fatalf("marker mode %v %v, want 0644", st.Mode().Perm(), err)
	}
	// An existing directory is never loosened.
	tight := newTarget(t)
	tdir := filepath.Join(tight.root, "var/lib/kensa")
	if err := os.Mkdir(tdir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Probe(ctx, tight, true); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(tdir); st.Mode().Perm() != 0o700 {
		t.Fatalf("existing directory loosened to %v", st.Mode().Perm())
	}
	if os.Geteuid() == 0 {
		t.Skip("root reads any file; the unreadable cases need an unprivileged account")
	}
	_, recorded, _ := Probe(ctx, tg, false)
	txn := uuid.New()
	for name, lock := range map[string]func() func(){
		"marker file": func() func() {
			p := filepath.Join(dir, "instance-id")
			_ = os.Chmod(p, 0)
			return func() { _ = os.Chmod(p, 0o644) }
		},
		"directory not searchable": func() func() {
			_ = os.Chmod(dir, 0)
			return func() { _ = os.Chmod(dir, 0o755) }
		},
	} {
		restore := lock()
		out, observed, _ := Probe(ctx, tg, false)
		restore()
		if out != MarkerUnreadable {
			t.Fatalf("%s: outcome %v, want marker-unreadable", name, out)
		}
		r := Compare(txn, recorded, out, observed)
		if r == nil || r.Class != api.TargetUnverified || r.Token != "" || !strings.Contains(r.Reason, "--sudo") || strings.Contains(r.Reason, "absent") {
			t.Fatalf("%s: refusal %+v, want unverified with --sudo guidance, not missing", name, r)
		}
	}
	// Absent is still a mismatch, as before.
	if err := os.Remove(filepath.Join(dir, "instance-id")); err != nil {
		t.Fatal(err)
	}
	out, observed, _ := Probe(ctx, tg, false)
	if r := Compare(txn, recorded, out, observed); out != Observed || r == nil || r.Class != api.TargetMismatch {
		t.Fatalf("absent marker: %v %+v", out, r)
	}
}

// umaskTransport runs every command under umask 077, as sudo does.
type umaskTransport struct{ *shTransport }

func (u umaskTransport) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	return u.shTransport.Run(ctx, "umask 077; "+cmd)
}

// @spec target-identity
// @ac AC-20
func TestSameMachineNeedsAllThreePartsAndAMarker(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-20")
	a := ident(uuid.NewString(), "m", "k")
	if !SameMachine(a, ident(a.InstanceID, "m", "k")) {
		t.Fatal("equal identities do not match")
	}
	for name, b := range map[string]*api.TargetIdentity{
		"other marker":     ident(uuid.NewString(), "m", "k"),
		"other machine-id": ident(a.InstanceID, "n", "k"),
		"other host keys":  ident(a.InstanceID, "m", "j"),
		"nil":              nil,
	} {
		if SameMachine(a, b) || SameMachine(b, a) {
			t.Errorf("%s matched", name)
		}
	}
	if SameMachine(ident("", "m", "k"), ident("", "m", "k")) {
		t.Error("two empty markers matched")
	}
}

func ident(inst, mid, keys string) *api.TargetIdentity {
	return &api.TargetIdentity{InstanceID: inst, MachineID: mid, HostKeysSHA256: keys}
}

// @spec target-identity
// @ac AC-06
// @ac AC-07
// @ac AC-08
// @ac AC-18
func TestTargetIdentity_CompareClassification(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-06\n// @ac AC-07\n// @ac AC-08\n// @ac AC-18")
	txn := uuid.New()
	a, b := uuid.NewString(), uuid.NewString()
	rec := ident(a, "m1", "k1")
	cases := []struct {
		name      string
		recorded  *api.TargetIdentity
		outcome   Outcome
		observed  *api.TargetIdentity
		class     api.TargetIdentityClass // "" = match
		token     bool
		Sentinel  error
		reasonHas string
	}{
		{"match", rec, Observed, ident(a, "m1", "k1"), "", false, nil, ""},
		{"instance differs", rec, Observed, ident(b, "m1", "k1"), api.TargetMismatch, false, api.ErrTargetMismatch, "may be that machine with its marker rewritten"},
		{"every part differs", rec, Observed, ident(b, "m2", "k2"), api.TargetMismatch, false, api.ErrTargetMismatch, "this is a different machine"},
		{"machine differs", rec, Observed, ident(a, "m2", "k1"), api.TargetMismatch, false, api.ErrTargetMismatch, "machine-id differs"},
		{"instance now absent", rec, Observed, ident("", "m1", "k1"), api.TargetMismatch, false, api.ErrTargetMismatch, "absent"},
		{"host keys only", rec, Observed, ident(a, "m1", "k2"), api.TargetMismatch, true, api.ErrTargetMismatch, "rotated"},
		{"machine-id unreadable", rec, Observed, ident(a, "", "k1"), api.TargetUnverified, true, api.ErrTargetUnverified, "/etc/machine-id permissions"},
		{"host keys unreadable", rec, Observed, ident(a, "m1", ""), api.TargetUnverified, true, api.ErrTargetUnverified, "host keys"},
		{"host keys not all readable", rec, Observed, &api.TargetIdentity{InstanceID: a, MachineID: "m1", HostKeysUnreadable: true}, api.TargetUnverified, true, api.ErrTargetUnverified, "run the command again with --sudo"},
		{"nothing recorded", nil, Observed, ident(a, "m1", "k1"), api.TargetUnverified, true, api.ErrTargetUnverified, "recorded no target identity"},
		{"nothing recorded, cannot hold now", nil, Observed, nil, api.TargetUnverified, true, api.ErrTargetUnverified, ""},
		{"probe unknown", rec, Unknown, nil, api.TargetProbeUnknown, false, api.ErrTargetUnverified, "retry"},
		{"probe unknown, legacy", nil, Unknown, nil, api.TargetProbeUnknown, false, api.ErrTargetUnverified, ""},
		{"machine-id not recorded", ident(a, "", "k1"), Observed, ident(a, "m9", "k1"), "", false, nil, ""},
	}
	for _, c := range cases {
		got := Compare(txn, c.recorded, c.outcome, c.observed)
		if c.class == "" {
			if got != nil {
				t.Errorf("%s: refused %v, want match", c.name, got)
			}
			continue
		}
		if got == nil {
			t.Errorf("%s: matched, want %s", c.name, c.class)
			continue
		}
		if got.Class != c.class || (got.Token != "") != c.token {
			t.Errorf("%s: class %s token %q, want %s token=%v", c.name, got.Class, got.Token, c.class, c.token)
		}
		var err error = got
		var tie *api.TargetIdentityError
		if !errors.As(err, &tie) || !errors.Is(err, c.Sentinel) || tie.TransactionID != txn || tie.Recorded != c.recorded || tie.Observed != c.observed {
			t.Errorf("%s: error does not expose its fields or Sentinel: %#v", c.name, got)
		}
		if c.reasonHas != "" && !strings.Contains(got.Reason, c.reasonHas) {
			t.Errorf("%s: reason %q lacks %q", c.name, got.Reason, c.reasonHas)
		}
	}
}

// @spec target-identity
// @ac AC-05
func TestTargetIdentity_AC05_TokenBindsTransactionAndObservation(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-05")
	t1, t2 := uuid.New(), uuid.New()
	a := uuid.NewString()
	rec := ident(a, "m1", "k1")
	obs := ident(a, "m1", "k2")
	tok := Token(t1, rec, obs)
	if !regexp.MustCompile(`^kt1-[0-9a-f]{32}$`).MatchString(tok) {
		t.Fatalf("token format %q", tok)
	}
	if tok != Token(t1, rec, ident(a, "m1", "k2")) {
		t.Fatal("token is not deterministic")
	}
	if tok == Token(t2, rec, obs) {
		t.Fatal("token does not bind the transaction")
	}
	if tok == Token(t1, rec, ident(a, "m1", "k3")) {
		t.Fatal("token does not bind the observation")
	}
	if Token(t1, nil, obs) == Token(t1, rec, obs) {
		t.Fatal("token does not bind the recorded identity")
	}
}

// @spec target-identity
// @ac AC-06
func TestSuppliedTokenNoteNamesWhyItWasNotUsed(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-06")
	noOverride := SuppliedTokenNote(&api.TargetIdentityError{Class: api.TargetMismatch})
	if !strings.Contains(noOverride, "no override is available") || !strings.Contains(noOverride, "was not used") || strings.Contains(noOverride, "does not match") {
		t.Fatalf("no-token class: %q", noOverride)
	}
	if wrong := SuppliedTokenNote(&api.TargetIdentityError{Class: api.TargetUnverified, Token: "kt1-a"}); !strings.Contains(wrong, "does not match") {
		t.Fatalf("token class: %q", wrong)
	}
}

// @spec target-identity
// @ac AC-25
func TestUnreadableMarkerOffersNoTokenEvenWithoutARecord(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-25")
	observed := &api.TargetIdentity{MachineID: "m", HostKeysSHA256: "k"}
	for name, recorded := range map[string]*api.TargetIdentity{"no record": nil, "recorded": {InstanceID: "i", MachineID: "m", HostKeysSHA256: "k"}} {
		got := Compare(uuid.New(), recorded, MarkerUnreadable, observed)
		if got == nil || got.Class != api.TargetUnverified || got.Token != "" || !strings.Contains(got.Reason, "--sudo") {
			t.Fatalf("%s: %+v", name, got)
		}
	}
}

// A target is told apart from the recorded machine only when its marker
// differs and every part the transaction recorded is observed and
// different. Nil, empty and equal inputs never read as told apart.
//
// @spec target-identity
// @ac AC-22
func TestCannotTellApart(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-22")
	rec := &api.TargetIdentity{InstanceID: "8a3e6c1e-1b1f-4f63-9c43-0a4f1d2b9e71", MachineID: "m1", HostKeysSHA256: "k"}
	other := "1d2c3b4a-0000-4000-8000-000000000001"
	onlyMID := &api.TargetIdentity{InstanceID: rec.InstanceID, MachineID: "m1"}
	noMID := &api.TargetIdentity{InstanceID: rec.InstanceID, HostKeysSHA256: "k"}
	neither := &api.TargetIdentity{InstanceID: rec.InstanceID}
	keysUnread := &api.TargetIdentity{InstanceID: rec.InstanceID, MachineID: "m1", HostKeysUnreadable: true}
	for name, c := range map[string]struct {
		recorded, observed *api.TargetIdentity
		want               bool
	}{
		// Both parts recorded: both must differ.
		"no marker, recorded machine-id, other keys":   {rec, &api.TargetIdentity{MachineID: "m1", HostKeysSHA256: "other"}, true},
		"no marker, other machine-id, recorded keys":   {rec, &api.TargetIdentity{MachineID: "m2", HostKeysSHA256: "k"}, true},
		"no marker, other machine-id, no keys read":    {rec, &api.TargetIdentity{MachineID: "m2"}, true},
		"no marker, other machine-id, keys unreadable": {rec, &api.TargetIdentity{MachineID: "m2", HostKeysUnreadable: true}, true},
		"no marker, no machine-id read, other keys":    {rec, &api.TargetIdentity{HostKeysSHA256: "k2"}, true},
		"no marker, both other":                        {rec, &api.TargetIdentity{MachineID: "m2", HostKeysSHA256: "k2"}, false},
		"another marker, both other":                   {rec, &api.TargetIdentity{InstanceID: other, MachineID: "m2", HostKeysSHA256: "k2"}, false},
		"another marker, recorded machine-id":          {rec, &api.TargetIdentity{InstanceID: other, MachineID: "m1", HostKeysSHA256: "k2"}, true},
		"another marker, nothing read":                 {rec, &api.TargetIdentity{InstanceID: other}, true},
		// Only a machine-id recorded (the machine had no host public keys):
		// nothing tells a target apart, since an operator who regenerates
		// the recorded machine's machine-id changes its only recorded part.
		"only machine-id recorded, other":            {onlyMID, &api.TargetIdentity{MachineID: "m2", HostKeysSHA256: "k"}, true},
		"only machine-id recorded, other, no keys":   {onlyMID, &api.TargetIdentity{MachineID: "m2"}, true},
		"only machine-id recorded, everything other": {onlyMID, &api.TargetIdentity{InstanceID: other, MachineID: "m2", HostKeysSHA256: "k2"}, true},
		"only machine-id recorded, the same":         {onlyMID, &api.TargetIdentity{MachineID: "m1", HostKeysSHA256: "k2"}, true},
		"only machine-id recorded, none read":        {onlyMID, &api.TargetIdentity{HostKeysSHA256: "k2"}, true},
		// No machine-id recorded: nothing tells a target apart, not even
		// other host keys, since the recorded machine's key set changes.
		"no recorded machine-id, recorded host keys": {noMID, &api.TargetIdentity{MachineID: "m9", HostKeysSHA256: "k"}, true},
		"no recorded machine-id, no host keys read":  {noMID, &api.TargetIdentity{InstanceID: other}, true},
		"no recorded machine-id, keys unreadable":    {noMID, &api.TargetIdentity{HostKeysUnreadable: true}, true},
		"no recorded machine-id, other host keys":    {noMID, &api.TargetIdentity{HostKeysSHA256: "k2"}, true},
		"no recorded machine-id, everything other":   {noMID, &api.TargetIdentity{InstanceID: other, MachineID: "m9", HostKeysSHA256: "k2"}, true},
		// Host keys present but not all read when recorded: they cannot be
		// compared, so a regenerated machine-id alone tells nothing apart.
		"recorded keys unreadable, other machine-id":    {keysUnread, &api.TargetIdentity{MachineID: "m2", HostKeysSHA256: "k2"}, true},
		"recorded keys unreadable, everything other":    {keysUnread, &api.TargetIdentity{InstanceID: other, MachineID: "m2", HostKeysSHA256: "k2"}, true},
		"recorded keys unreadable, other id, none read": {keysUnread, &api.TargetIdentity{MachineID: "m2"}, true},
		// Neither recorded: only the marker told it apart.
		"neither recorded, no marker":      {neither, &api.TargetIdentity{MachineID: "m2", HostKeysSHA256: "k2"}, true},
		"neither recorded, another marker": {neither, &api.TargetIdentity{InstanceID: other, MachineID: "m2"}, true},
		// Fail closed: nil, empty and equal inputs.
		"the recorded marker":                    {rec, &api.TargetIdentity{InstanceID: rec.InstanceID, MachineID: "m2", HostKeysSHA256: "k2"}, true},
		"nothing recorded":                       {nil, &api.TargetIdentity{InstanceID: other, MachineID: "m2", HostKeysSHA256: "k2"}, true},
		"no recorded marker, an observed marker": {&api.TargetIdentity{MachineID: "m1", HostKeysSHA256: "k"}, &api.TargetIdentity{InstanceID: other, MachineID: "m2", HostKeysSHA256: "k2"}, true},
		"nothing observed":                       {rec, nil, true},
	} {
		if got := CannotTellApart(c.recorded, c.observed); got != c.want {
			t.Errorf("%s: %v, want %v: %q", name, got, c.want, CannotTellApartReason(c.recorded, c.observed))
		}
	}
	// Each reason names the parts that did not differ, the remedy names
	// every recorded part, and the warning names the root checks.
	warning := []string{"Do not do this on the machine this transaction changed", "as root", "systemctl list-timers 'kensa-rollback-*'", "`sudo atq`", "`sudo ls /var/lib/kensa/deadman`"}
	for _, c := range []struct {
		recorded, observed *api.TargetIdentity
		want, not          []string
	}{
		{rec, &api.TargetIdentity{MachineID: "m1", HostKeysSHA256: "k2"}, append([]string{"the machine-id the transaction recorded", "every part the transaction recorded differs", "regenerate its machine-id", "and its SSH host keys", "Regenerating the machine-id and host keys"}, warning...), []string{"the SSH host keys the transaction recorded", "recorded no machine-id", "--sudo"}},
		{rec, &api.TargetIdentity{MachineID: "m2", HostKeysSHA256: "k"}, append([]string{"the SSH host keys the transaction recorded", "regenerate its machine-id", "and its SSH host keys"}, warning...), []string{"the machine-id the transaction recorded", "--sudo"}},
		{rec, &api.TargetIdentity{MachineID: "m2", HostKeysUnreadable: true}, []string{"not all of them readable", "cannot read them", "--sudo"}, nil},
		{rec, &api.TargetIdentity{HostKeysSHA256: "k2"}, []string{"the machine-id the transaction recorded (or none readable)"}, []string{"the SSH host keys the transaction recorded"}},
		{noMID, &api.TargetIdentity{MachineID: "m9", HostKeysSHA256: "k2"}, []string{"recorded no machine-id", "SSH host keys alone do not tell machines apart", "sshd generates a missing key type", "no gate clearance applies", "Only the recorded machine, with its instance marker in place", "kensa recover with --host and --txn for this transaction against it, with the same connection flags and store (--db)"}, []string{"regenerate", "Regenerating"}},
		{onlyMID, &api.TargetIdentity{MachineID: "m2"}, []string{"recorded no SSH host keys", "had no host public keys under /etc/ssh", "regenerating the machine-id would make the recorded machine itself look like another", "no gate clearance applies", "Only the recorded machine, with its instance marker in place", "kensa recover with --host and --txn for this transaction against it, with the same connection flags and store (--db)"}, []string{"regenerate its", "Regenerating", "recorded no machine-id"}},
		{neither, &api.TargetIdentity{}, []string{"recorded no machine-id", "no gate clearance applies"}, []string{"regenerate"}},
		{keysUnread, &api.TargetIdentity{MachineID: "m2", HostKeysSHA256: "k2"}, []string{"could not read all of the recorded machine's SSH host keys", "cannot be compared", "no gate clearance applies", "Only the recorded machine, with its instance marker in place", "kensa recover with --host and --txn for this transaction against it, with the same connection flags and store (--db)"}, []string{"regenerate", "Regenerating", "recorded no machine-id"}},
	} {
		reason := CannotTellApartReason(c.recorded, c.observed)
		for _, w := range c.want {
			if !strings.Contains(reason, w) {
				t.Errorf("reason for %+v against %+v lacks %q: %q", c.recorded, c.observed, w, reason)
			}
		}
		for _, w := range c.not {
			if strings.Contains(reason, w) {
				t.Errorf("reason for %+v against %+v has %q: %q", c.recorded, c.observed, w, reason)
			}
		}
	}
}

// A host-key read is complete or carries no digest: a digest over the keys
// one account could read would read as different keys on an unchanged
// machine. The probe reports what it could not read.
//
// @spec target-identity
// @ac AC-22
func TestHostKeyReadIsCompleteOrEmpty(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-22")
	ctx := context.Background()
	full := newTarget(t)
	_, want, err := Probe(ctx, full, false)
	if err != nil || want == nil || want.HostKeysSHA256 == "" || want.HostKeysUnreadable {
		t.Fatalf("full read: %+v %v", want, err)
	}
	for name, c := range map[string]struct {
		prep       func(t *testing.T, root string)
		unprivOnly bool
		digest     string
		unreadable bool
	}{
		"no host keys": {func(t *testing.T, root string) {
			for _, k := range []string{"ed25519", "rsa"} {
				_ = os.Remove(filepath.Join(root, "etc/ssh/ssh_host_"+k+"_key.pub"))
			}
		}, false, "", false},
		"a malformed key line": {func(t *testing.T, root string) {
			write(t, filepath.Join(root, "etc/ssh/ssh_host_rsa_key.pub"), "garbage\n")
		}, false, "", true},
		"one key unreadable": {func(t *testing.T, root string) {
			_ = os.Chmod(filepath.Join(root, "etc/ssh/ssh_host_rsa_key.pub"), 0)
		}, true, "", true},
		"/etc/ssh not listable": {func(t *testing.T, root string) {
			_ = os.Chmod(filepath.Join(root, "etc/ssh"), 0o311)
		}, true, "", true},
		"an empty key file": {func(t *testing.T, root string) {
			write(t, filepath.Join(root, "etc/ssh/ssh_host_rsa_key.pub"), "")
		}, false, "", true},
		"/etc/ssh readable, not searchable": {func(t *testing.T, root string) {
			_ = os.Chmod(filepath.Join(root, "etc/ssh"), 0o644)
		}, true, "", true},
		"no /etc/ssh": {func(t *testing.T, root string) {
			if err := os.RemoveAll(filepath.Join(root, "etc/ssh")); err != nil {
				t.Fatal(err)
			}
		}, false, "", false},
		"a key type added": {func(t *testing.T, root string) {
			write(t, filepath.Join(root, "etc/ssh/ssh_host_ecdsa_key.pub"), "ecdsa-sha2-nistp256 AAAAE2Vj root@x\n")
		}, false, "differs", false},
	} {
		if c.unprivOnly && os.Geteuid() == 0 {
			continue
		}
		tg := newTarget(t)
		c.prep(t, tg.root)
		out, got, err := Probe(ctx, tg, false)
		_ = os.Chmod(filepath.Join(tg.root, "etc/ssh"), 0o755)
		if out != Observed || err != nil || got == nil {
			t.Fatalf("%s: %v %+v %v", name, out, got, err)
		}
		switch {
		case c.digest == "differs" && (got.HostKeysSHA256 == "" || got.HostKeysSHA256 == want.HostKeysSHA256):
			t.Errorf("%s: digest %q, want a different full digest", name, got.HostKeysSHA256)
		case c.digest == "" && got.HostKeysSHA256 != "":
			t.Errorf("%s: digest %q, want none", name, got.HostKeysSHA256)
		}
		if got.HostKeysUnreadable != c.unreadable {
			t.Errorf("%s: host_keys_unreadable %v, want %v", name, got.HostKeysUnreadable, c.unreadable)
		}
		if c.unreadable {
			// Against a record with another machine-id and these host
			// keys, the incomplete read cannot tell the recorded machine
			// apart, and says why.
			rec := &api.TargetIdentity{InstanceID: "8a3e6c1e-1b1f-4f63-9c43-0a4f1d2b9e71", MachineID: "recorded-machine-id", HostKeysSHA256: want.HostKeysSHA256}
			if r := CannotTellApartReason(rec, got); r == "" || !strings.Contains(r, "could not be read") || !strings.Contains(r, "--sudo") {
				t.Errorf("%s: told apart or no remedy: %q", name, r)
			}
		}
	}
}

// A target that cannot keep the marker says why on stderr, so a refusal can
// name the cause instead of only its exit status.
//
// @spec target-identity
// @ac AC-21
func TestPrepareProbeNamesWhyTheMarkerCannotBeKept(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-21")
	tr := newTarget(t)
	write(t, filepath.Join(tr.root, "var/lib/kensa"), "a regular file\n")
	outcome, id, err := Probe(context.Background(), tr, true)
	if outcome != CannotHold || id != nil || err == nil || !strings.Contains(err.Error(), "/var/lib/kensa exists and is not a directory") {
		t.Fatalf("outcome %s id %+v err %v", outcome, id, err)
	}
}

// Clearable agrees with the predicate: a record it rejects is never told
// apart from any observation.
//
// @spec target-identity
// @ac AC-22
func TestClearableAgreesWithCannotTellApart(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-22")
	full := &api.TargetIdentity{InstanceID: "8a3e6c1e-1b1f-4f63-9c43-0a4f1d2b9e71", MachineID: "m1", HostKeysSHA256: "k"}
	if !Clearable(full) || CannotTellApart(full, &api.TargetIdentity{MachineID: "m2", HostKeysSHA256: "k2"}) {
		t.Fatal("a full record is not clearable")
	}
	observations := []*api.TargetIdentity{
		{MachineID: "m2", HostKeysSHA256: "k2"},
		{InstanceID: "1d2c3b4a-0000-4000-8000-000000000001", MachineID: "m2", HostKeysSHA256: "k2"},
		{MachineID: "m2"}, {HostKeysSHA256: "k2"}, {},
	}
	for name, rec := range map[string]*api.TargetIdentity{
		"nil":                  nil,
		"no marker":            {MachineID: "m1", HostKeysSHA256: "k"},
		"no machine-id":        {InstanceID: full.InstanceID, HostKeysSHA256: "k"},
		"no host keys":         {InstanceID: full.InstanceID, MachineID: "m1"},
		"host keys unreadable": {InstanceID: full.InstanceID, MachineID: "m1", HostKeysUnreadable: true},
	} {
		if Clearable(rec) {
			t.Errorf("%s: clearable", name)
		}
		for _, o := range observations {
			if !CannotTellApart(rec, o) {
				t.Errorf("%s: told apart from %+v", name, o)
			}
		}
	}
}

// A refusal's reason names only what the read showed: a marker file that
// holds no valid instance ID is not called absent only, and a host-key
// change does not claim a machine-id match that was never compared.
//
// @spec target-identity
// @ac AC-06
// @ac AC-07
func TestCompareReasonsSayOnlyWhatWasRead(t *testing.T) {
	t.Log("// @spec target-identity\n// @ac AC-06\n// @ac AC-07")
	ctx := context.Background()
	tg := newTarget(t)
	if out, _, err := Probe(ctx, tg, true); out != Observed || err != nil {
		t.Fatalf("prepare: %v %v", out, err)
	}
	_, recorded, err := Probe(ctx, tg, false)
	if err != nil || recorded == nil || recorded.InstanceID == "" {
		t.Fatalf("read: %+v %v", recorded, err)
	}
	write(t, filepath.Join(tg.root, "var/lib/kensa/instance-id"), "not-a-uuid\n")
	out, observed, err := Probe(ctx, tg, false)
	if err != nil || out != Observed {
		t.Fatalf("read of a damaged marker: %v %+v %v", out, observed, err)
	}
	r := Compare(uuid.New(), recorded, out, observed)
	if r == nil || r.Class != api.TargetMismatch || r.Token != "" || !strings.Contains(r.Reason, "or does not hold a valid instance ID") {
		t.Fatalf("a damaged marker is reported as absent only: %+v", r)
	}
	// The same read on a target whose machine-id differs takes the branch
	// that names a different machine.
	r = Compare(uuid.New(), ident("00000000-0000-4000-8000-000000000001", "m1", "aa"), Observed, ident("", "m2", "bb"))
	if r == nil || r.Class != api.TargetMismatch || r.Token != "" ||
		!strings.Contains(r.Reason, "or does not hold a valid instance ID; it is a different machine") {
		t.Fatalf("a damaged marker on a machine told apart is reported as absent only: %+v", r)
	}

	rec := ident("00000000-0000-4000-8000-000000000001", "", "aa")
	obs := ident("00000000-0000-4000-8000-000000000001", "m1", "bb")
	r = Compare(uuid.New(), rec, Observed, obs)
	if r == nil || r.Class != api.TargetMismatch || r.Token == "" ||
		!strings.Contains(r.Reason, "while its instance marker matches;") || strings.Contains(r.Reason, "machine-id match") {
		t.Fatalf("a host-key change claims a machine-id match that was not compared: %+v", r)
	}
	rec.MachineID = "m1"
	if r = Compare(uuid.New(), rec, Observed, obs); r == nil || !strings.Contains(r.Reason, "while its instance marker and machine-id match;") {
		t.Fatalf("a host-key change with an equal machine-id: %+v", r)
	}
}
