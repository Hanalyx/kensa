package pkgstatetest

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// Model is a package host with state, for install and rollback tests. It
// answers the package queries a capture sends through the stand-ins (built
// from its current state at each call), and itself answers the package
// list, the install plan, the install, the removal simulation and the
// removal, changing its state as the real tools would.
type Model struct {
	t   *testing.T
	sh  *Shell
	RPM bool

	mu sync.Mutex
	// Installed is the package database: an rpm identity
	// (NAME-EPOCH:VERSION-RELEASE.ARCH) to its INSTALLTID, or a dpkg
	// NAME:ARCH to "STATUS VERSION" ("ii 1.0", "rc 1.0").
	Installed map[string]string
	// Adds maps a package name to every package installing it needs, itself
	// included, as rpm identities or dpkg "NAME:ARCH VERSION". An install
	// adds those not installed.
	Adds map[string][]string
	// PlanError, when set, is the resolver's failure.
	PlanError string
	// Replaces is what the resolver says the install would also remove or
	// upgrade.
	Replaces []string
	// Drift is installed by the install besides its plan.
	Drift []string
	// Keys are rpm signing keys (gpg-pubkey identities) the install imports.
	Keys []string
	// KeysEarlier gives the imported keys an INSTALLTID that many seconds
	// before the install's, as rpm 4.14 does.
	KeysEarlier int
	// Signer maps a package identity to the 16-hex-digit key ID that signed
	// it; a package not listed was signed by DefaultSigner, the key whose
	// gpg-pubkey VERSION is 6d745a60 (Rocky 8's).
	Signer map[string]string
	// Unsigned packages have no readable signature.
	Unsigned map[string]bool
	// AfterPlan, when set, changes the host after the install plan is
	// answered, as another program could between capture and apply.
	AfterPlan func(m *Model)
	// Stuck are packages a removal reports removed but leaves installed.
	Stuck map[string]bool
	// Requires maps a package name to the packages installing it again
	// needs; those not installed are added and the reinstall plan lists
	// them.
	Requires map[string][]string
	// Recommends maps a package name to its weak dependencies: a reinstall
	// adds them unless it turns weak dependencies off.
	Recommends map[string][]string
	// ReinstallDrift is installed by a reinstall besides its plan.
	ReinstallDrift []string
	// Etc is the host's account files, as Host.Etc; NewModel sets
	// DefaultEtc.
	Etc map[string]string
	// Scripts maps a package name to what its install scripts do to the
	// account files; they run at each install, and a removal leaves their
	// changes, as useradd in a %pre or postinst does.
	Scripts map[string]func(etc map[string]string)
	// Files maps a package name to the paths it owns. They are on disk
	// while it is installed.
	Files map[string][]string
	// Leaves are the paths a removal leaves on disk.
	Leaves map[string]Leftover
	// Saves maps a configuration file a package owns to the suffix of the
	// copy its removal keeps (".rpmsave", ".dpkg-old"), as for a file
	// edited after the install.
	Saves map[string]string
	// ListFail makes listing the files packages own fail.
	ListFail bool
	// Unoffered are packages no repository carries any more: an archive
	// listing answers nothing for them, with exit 0.
	Unoffered map[string]bool
	// ArchiveNoFiles makes an archive listing find the packages but list
	// no file.
	ArchiveNoFiles bool
	// Changed maps a package name to rpm -V lines for its files that
	// differ from the package, such as "S.5......  c /etc/x.conf" or
	// ".M.......    /usr/sbin/x".
	Changed map[string][]string
	// ChangeCheckFail makes rpm -V fail without output.
	ChangeCheckFail bool

	onDisk map[string]bool

	removed map[string]map[string]string

	tid  int
	runs []string
}

// NewModel returns a Model holding installed; the package tool itself
// (rpm, or dpkg) is added so the database probe answers.
func NewModel(t *testing.T, rpm bool, installed map[string]string) *Model {
	t.Helper()
	m := &Model{t: t, sh: New(t, Host{NoRPM: !rpm, NoDpkg: rpm}), RPM: rpm, Installed: map[string]string{}, Adds: map[string][]string{}, Stuck: map[string]bool{},
		Signer: map[string]string{}, Unsigned: map[string]bool{}, tid: 1800000000, Etc: DefaultEtc()}
	if rpm {
		m.Installed["rpm-0:4.16.1.3-39.el9.x86_64"] = "1700000000"
	} else {
		m.Installed["dpkg:amd64"] = "ii 1.22.6ubuntu6"
	}
	for k, v := range installed {
		m.Installed[k] = v
	}
	return m
}

// Snapshot is a copy of the package database.
func (m *Model) Snapshot() map[string]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]string, len(m.Installed))
	for k, v := range m.Installed {
		out[k] = v
	}
	return out
}

// Runs is every command sent so far.
func (m *Model) Runs() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.runs...)
}

var (
	modelIdent  = regexp.MustCompile(`^([^\s:]+)-([0-9]+):([^\s:]+)-([^\s:-]+)\.([^\s.:]+)$`)
	quotedWords = regexp.MustCompile(`'([^']*)'`)
)

func (m *Model) host() Host {
	h := Host{DB: DBOK, NoRPM: !m.RPM, NoDpkg: m.RPM, Etc: m.Etc}
	keys := make([]string, 0, len(m.Installed))
	for k := range m.Installed {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := m.Installed[k]
		if m.RPM {
			p := modelIdent.FindStringSubmatch(k)
			if p == nil {
				continue
			}
			h.RPMs = append(h.RPMs, RPM{Name: p[1], Epoch: p[2], Version: p[3], Release: p[4], Arch: p[5], InstallTID: v})
			continue
		}
		name, arch, _ := strings.Cut(k, ":")
		st, ver, _ := strings.Cut(v, " ")
		h.Debs = append(h.Debs, Deb{Abbrev: st + " ", Package: name, Version: ver, Arch: arch})
	}
	return h
}

// Run answers cmd from the model's state.
func (m *Model) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.runs = append(m.runs, cmd)
	words := quotedWords.FindAllStringSubmatch(cmd, -1)
	args := make([]string, 0, len(words))
	for _, w := range words {
		args = append(args, w[1])
	}
	last := ""
	if len(args) > 0 {
		last = args[len(args)-1]
	}
	if res, ok := m.absentCommand(cmd, args, last); ok {
		return res, nil
	}
	switch {
	case strings.Contains(cmd, "kensa-verify-exit"):
		return m.changeCheck(cmd, args), nil
	case strings.Contains(cmd, "kensa-own-exit"):
		return m.ownedList(cmd, args), nil
	case strings.Contains(cmd, "kensa-left-exit"):
		return m.leftCheck(args), nil
	case strings.Contains(cmd, "kensa-plan-install"):
		defer m.afterPlan()
		return m.rpmPlan(last), nil
	case strings.Contains(cmd, "apt-get -s install"):
		defer m.afterPlan()
		return m.aptPlan(last), nil
	case strings.Contains(cmd, "apt-get -s remove"):
		return m.aptRemoveSim(args), nil
	case strings.HasPrefix(cmd, "dnf install -y ") || strings.Contains(cmd, "apt-get install -y "):
		return m.install(last), nil
	case strings.Contains(cmd, "kensa-sig-exit"):
		return m.signers(args), nil
	case strings.Contains(cmd, "rpm -e "):
		return m.rpmErase(args), nil
	case strings.Contains(cmd, "apt-get remove -y ") || strings.Contains(cmd, "dpkg --purge "):
		return m.aptRemove(cmd), nil
	case strings.Contains(cmd, "dnf") || strings.Contains(cmd, "apt-get") || strings.Contains(cmd, "dpkg -"):
		return nil, fmt.Errorf("pkgstatetest model: unexpected package command %q", cmd)
	}
	m.sh.host = m.host()
	return m.sh.Run(ctx, cmd)
}

func (m *Model) afterPlan() {
	if m.AfterPlan != nil {
		m.AfterPlan(m)
		m.AfterPlan = nil
	}
}

func (m *Model) missing(name string) []string {
	var out []string
	for _, p := range m.Adds[name] {
		key := p
		if !m.RPM {
			key, _, _ = strings.Cut(p, " ")
			if st := m.Installed[key]; st != "" && st[1] != 'c' {
				continue
			}
		} else if _, ok := m.Installed[key]; ok {
			continue
		}
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func (m *Model) rpmPlan(name string) *api.CommandResult {
	if m.PlanError != "" {
		return &api.CommandResult{Stdout: "kensa-plan-error " + m.PlanError + "\nkensa-plan-exit 3"}
	}
	var b strings.Builder
	for _, p := range m.missing(name) {
		b.WriteString("kensa-plan-install " + p + "\n")
	}
	for _, p := range m.Replaces {
		b.WriteString("kensa-plan-remove " + p + "\n")
	}
	b.WriteString("kensa-plan-exit 0")
	return &api.CommandResult{Stdout: b.String()}
}

func (m *Model) aptPlan(name string) *api.CommandResult {
	if m.PlanError != "" {
		return &api.CommandResult{Stdout: "kensa-plan-exit 100", Stderr: "E: " + m.PlanError}
	}
	var b strings.Builder
	b.WriteString("NOTE: This is only a simulation!\nReading package lists...\n")
	plan := m.missing(name)
	for _, p := range plan {
		k, v, _ := strings.Cut(p, " ")
		n, a, _ := strings.Cut(k, ":")
		fmt.Fprintf(&b, "Inst %s (%s Ubuntu:24.04/noble [%s])\n", n, v, a)
	}
	for _, p := range m.Replaces {
		fmt.Fprintf(&b, "Inst %s [0.9] (1.0 Ubuntu:24.04/noble [amd64])\n", p)
	}
	for _, p := range plan {
		k, v, _ := strings.Cut(p, " ")
		n, a, _ := strings.Cut(k, ":")
		fmt.Fprintf(&b, "Conf %s (%s Ubuntu:24.04/noble [%s])\n", n, v, a)
	}
	b.WriteString("kensa-plan-exit 0")
	return &api.CommandResult{Stdout: b.String()}
}

func (m *Model) install(name string) *api.CommandResult {
	m.tid++
	tid := fmt.Sprint(m.tid)
	for _, k := range m.Keys {
		m.Installed[k] = fmt.Sprint(m.tid - m.KeysEarlier)
	}
	adds := append(m.missing(name), m.Drift...)
	for _, p := range adds {
		if m.RPM {
			m.Installed[p] = tid
		} else {
			k, v, _ := strings.Cut(p, " ")
			m.Installed[k] = "ii " + v
		}
	}
	m.added(adds)
	return &api.CommandResult{}
}

// DefaultSigner is the key ID of Rocky 8's signing key, as rpm 4.14.3
// printed it for zsh on Rocky 8.10.
const DefaultSigner = "15af5dac6d745a60" // pragma: allowlist secret (a public rpm signing key ID)

// signers answers the signature query for the named packages (the format's
// argument comes first among the quoted words), as rpm 4.14 to 4.19 print
// an RSA header signature.
func (m *Model) signers(args []string) *api.CommandResult {
	var b strings.Builder
	for _, a := range args[1:] {
		for k := range m.Installed {
			p := modelIdent.FindStringSubmatch(k)
			if p == nil || a != p[1]+"-"+p[3]+"-"+p[4]+"."+p[5] {
				continue
			}
			sig := "-"
			if !m.Unsigned[k] {
				id := m.Signer[k]
				if id == "" {
					id = DefaultSigner
				}
				sig = "RSA/SHA256, Sun 02 Oct 2022 02:18:01 PM UTC, Key ID " + id
			}
			fmt.Fprintf(&b, "kensa-sig %s |%s |- |- |-\n", k, sig)
		}
	}
	b.WriteString("kensa-sig-exit 0")
	return &api.CommandResult{Stdout: b.String()}
}

// rpmErase removes the named packages, all or none, as rpm -e does.
func (m *Model) rpmErase(args []string) *api.CommandResult {
	var keys []string
	for _, a := range args {
		found := ""
		for k := range m.Installed {
			p := modelIdent.FindStringSubmatch(k)
			if p == nil {
				continue
			}
			if a == p[1]+"-"+p[3]+"-"+p[4]+"."+p[5] || (p[1] == "gpg-pubkey" && a == p[1]+"-"+p[3]+"-"+p[4]) {
				found = k
			}
		}
		if found == "" {
			return &api.CommandResult{ExitCode: 1, Stderr: "error: package " + a + " is not installed"}
		}
		keys = append(keys, found)
	}
	for _, k := range keys {
		if !m.Stuck[k] {
			delete(m.Installed, k)
			m.dropped(m.entryName(k))
		}
	}
	return &api.CommandResult{}
}

func (m *Model) aptRemoveSim(args []string) *api.CommandResult {
	var b strings.Builder
	for _, a := range args {
		for k, v := range m.Installed {
			n, _, _ := strings.Cut(k, ":")
			if n == a && v[1] != 'c' {
				_, ver, _ := strings.Cut(v, " ")
				fmt.Fprintf(&b, "Remv %s [%s]\n", n, ver)
			}
		}
	}
	b.WriteString("kensa-plan-exit 0")
	return &api.CommandResult{Stdout: b.String()}
}

// aptRemove runs "apt-get remove -y A... [&& dpkg --purge B...]": a removed
// package keeps its configuration files (status rc), a purged one is gone.
func (m *Model) aptRemove(cmd string) *api.CommandResult {
	rm, purge := cmd, ""
	if i := strings.Index(cmd, "dpkg --purge "); i >= 0 {
		rm, purge = cmd[:i], cmd[i:]
	}
	names := func(s string) []string {
		var out []string
		for _, w := range quotedWords.FindAllStringSubmatch(s, -1) {
			out = append(out, w[1])
		}
		return out
	}
	if _, list, ok := strings.Cut(rm, "apt-get remove -y "); ok {
		for _, n := range names(list) {
			for k, v := range m.Installed {
				if kn, _, _ := strings.Cut(k, ":"); kn == n && !m.Stuck[k] {
					_, ver, _ := strings.Cut(v, " ")
					m.Installed[k] = "rc " + ver
					m.dropped(n)
				}
			}
		}
	}
	for _, n := range names(purge) {
		for k := range m.Installed {
			if kn, _, _ := strings.Cut(k, ":"); kn == n && !m.Stuck[k] {
				delete(m.Installed, k)
				m.dropped(n)
			}
		}
	}
	return &api.CommandResult{}
}

// Put is not used by package handlers.
func (m *Model) Put(context.Context, string, string, fs.FileMode) error {
	return errors.New("pkgstatetest: Put not supported")
}

// Get is not used by package handlers.
func (m *Model) Get(context.Context, string, string) error {
	return errors.New("pkgstatetest: Get not supported")
}

// ControlChannelSensitive reports false.
func (m *Model) ControlChannelSensitive() bool { return false }

// Close does nothing.
func (m *Model) Close() error { return nil }
