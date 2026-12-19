package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Schema names the verdict file format. A file with any other value is
// rejected, so a later format change cannot be compared silently against
// this one.
const Schema = "kensa-verdict-baseline/v2"

// Status values for one OS in a verdict set.
const (
	StatusScanned = "scanned"
	StatusSkipped = "skipped"
)

// absent stands in for a verdict or an OS that one side of a diff lacks.
const absent = "absent"

// Scanner provenance values for kensa_source. Only a scanner built from the
// recorded commit can be compared; an override set is recorded for
// inspection and refused by diff.
const (
	SourceCommit   = "commit"
	SourceOverride = "override"
)

// ConfigEmbedded is the only config value a verdict file may carry: the scan
// ran with an empty --config-dir and no config environment, so only the
// variable defaults embedded in the scanner applied.
const ConfigEmbedded = "embedded-defaults"

// Matrix is the supported OS matrix, in the order scripts/verdict-baseline.sh
// scans it. diff requires every entry in both sets unless -subset is given.
var Matrix = []string{
	"rhel-8", "rhel-9", "rhel-10", "rocky-8", "rocky-9", "rocky-10",
	"alma-8", "alma-9", "alma-10", "oracle-8", "oracle-9", "oracle-10",
	"ubuntu-22.04", "ubuntu-24.04", "ubuntu-26.04",
}

func inMatrix(id string) bool {
	for _, m := range Matrix {
		if m == id {
			return true
		}
	}
	return false
}

var (
	digestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	commitRE = regexp.MustCompile(`^[0-9a-f]{40}$`)
	osIDRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*$`)
)

// validVerdicts are the compliance verdicts a scan reports.
var validVerdicts = map[string]bool{"pass": true, "fail": true, "skipped": true, "error": true}

// Platform is the OS the scan detected on its target.
type Platform struct {
	Family  string `json:"family"`
	Version string `json:"version"`
}

// Verdict is one rule's result on one OS.
type Verdict struct {
	RuleID     string `json:"rule_id"`
	Verdict    string `json:"verdict"`
	DetailHash string `json:"detail_hash"`
}

// Repin records that an OS was pulled by a freshly resolved digest instead
// of the digest the pinning set recorded. PreviousDigest is that recorded
// digest, or empty when the pinning set had none (an OS skipped before its
// image could be pulled).
type Repin struct {
	PreviousDigest string `json:"previous_digest"`
}

// VerdictFile is the verdict set of one OS at one commit.
type VerdictFile struct {
	Schema       string    `json:"schema"`
	OS           string    `json:"os"`
	Image        string    `json:"image"`
	ImageDigest  string    `json:"image_digest,omitempty"`
	Repin        *Repin    `json:"repin,omitempty"`
	Commit       string    `json:"commit"`
	KensaVersion string    `json:"kensa_version"`
	KensaSource  string    `json:"kensa_source"`
	Config       string    `json:"config"`
	Status       string    `json:"status"`
	SkipReason   string    `json:"skip_reason,omitempty"`
	Platform     *Platform `json:"platform,omitempty"`
	Verdicts     []Verdict `json:"verdicts"`
}

// Meta is the provenance every verdict file carries.
type Meta struct {
	OS           string
	Image        string
	ImageDigest  string
	Repin        *Repin
	Commit       string
	KensaVersion string
	KensaSource  string
	Config       string
}

func (m Meta) validate(requireDigest bool) error {
	switch {
	case !osIDRE.MatchString(m.OS):
		return fmt.Errorf("os %q is not a lowercase identifier", m.OS)
	case strings.TrimSpace(m.Image) == "":
		return errors.New("image is empty")
	case !commitRE.MatchString(m.Commit):
		return fmt.Errorf("commit %q is not a full 40-character lowercase hex SHA", m.Commit)
	case strings.TrimSpace(m.KensaVersion) == "":
		return errors.New("kensa version is empty")
	case m.Config != ConfigEmbedded:
		return fmt.Errorf("config %q: only %q scans are recorded", m.Config, ConfigEmbedded)
	}
	switch m.KensaSource {
	case SourceCommit:
		if want := "+g" + m.Commit[:12]; !strings.Contains(m.KensaVersion, want) {
			return fmt.Errorf("kensa version %q lacks %s: the scanner was not built from commit %s",
				m.KensaVersion, want, m.Commit)
		}
	case SourceOverride:
	default:
		return fmt.Errorf("kensa source %q, want %q or %q", m.KensaSource, SourceCommit, SourceOverride)
	}
	if m.ImageDigest != "" || requireDigest {
		if !digestRE.MatchString(m.ImageDigest) {
			return fmt.Errorf("image digest %q is not sha256:<64 hex>", m.ImageDigest)
		}
	}
	if m.Repin != nil && m.Repin.PreviousDigest != "" && !digestRE.MatchString(m.Repin.PreviousDigest) {
		return fmt.Errorf("repin previous digest %q is not sha256:<64 hex>", m.Repin.PreviousDigest)
	}
	return nil
}

func (m Meta) file(status string) *VerdictFile {
	return &VerdictFile{
		Schema: Schema, OS: m.OS, Image: m.Image, ImageDigest: m.ImageDigest, Repin: m.Repin,
		Commit: m.Commit, KensaVersion: m.KensaVersion, KensaSource: m.KensaSource,
		Config: m.Config, Status: status,
	}
}

// DetailHash is the first 12 hex characters of the SHA-256 of the detail and
// skip reason, separated by a NUL byte so the two fields cannot run together.
func DetailHash(detail, skipReason string) string {
	sum := sha256.Sum256([]byte(detail + "\x00" + skipReason))
	return hex.EncodeToString(sum[:])[:12]
}

// scanOutcome is the part of one `kensa check -o json` outcome this tool reads.
type scanOutcome struct {
	RuleID     string `json:"RuleID"`
	Status     string `json:"Status"`
	Detail     string `json:"Detail"`
	SkipReason string `json:"SkipReason"`
}

type scanResult struct {
	Outcomes []scanOutcome `json:"Outcomes"`
	Platform struct {
		Family  string `json:"Family"`
		Version string `json:"Version"`
	} `json:"Platform"`
}

// Expect is the platform the scan must report for its target. An empty
// Family disables the check; Version is matched exactly or as a major-release
// prefix ("9" matches "9.6", not "90").
type Expect struct {
	Family  string
	Version string
}

func (e Expect) matches(p Platform) bool {
	if e.Family == "" {
		return true
	}
	if p.Family != e.Family {
		return false
	}
	if e.Version == "" {
		return true
	}
	return p.Version == e.Version || strings.HasPrefix(p.Version, e.Version+".")
}

// Record converts the JSON of one `kensa check -o json` run into a verdict
// file. It refuses anything that would make the set untrustworthy: an
// unreadable scan, a scan with no outcomes, a duplicate rule, an unknown
// verdict, or a platform that is not the expected one.
func Record(meta Meta, scanJSON []byte, expect Expect) (*VerdictFile, error) {
	if err := meta.validate(true); err != nil {
		return nil, err
	}
	var sr scanResult
	if err := json.Unmarshal(scanJSON, &sr); err != nil {
		return nil, fmt.Errorf("scan output is not kensa JSON: %w", err)
	}
	if len(sr.Outcomes) == 0 {
		return nil, errors.New("scan output has no outcomes")
	}
	plat := Platform{Family: sr.Platform.Family, Version: sr.Platform.Version}
	if !expect.matches(plat) {
		return nil, fmt.Errorf("scan target reports platform %q %q, expected %q %q",
			plat.Family, plat.Version, expect.Family, expect.Version)
	}
	seen := make(map[string]bool, len(sr.Outcomes))
	vs := make([]Verdict, 0, len(sr.Outcomes))
	for _, o := range sr.Outcomes {
		if o.RuleID == "" {
			return nil, errors.New("scan outcome has an empty rule id")
		}
		if seen[o.RuleID] {
			return nil, fmt.Errorf("scan reports rule %q more than once", o.RuleID)
		}
		seen[o.RuleID] = true
		if !validVerdicts[o.Status] {
			return nil, fmt.Errorf("rule %q has unknown verdict %q", o.RuleID, o.Status)
		}
		vs = append(vs, Verdict{RuleID: o.RuleID, Verdict: o.Status, DetailHash: DetailHash(o.Detail, o.SkipReason)})
	}
	sort.Slice(vs, func(i, j int) bool { return vs[i].RuleID < vs[j].RuleID })
	vf := meta.file(StatusScanned)
	vf.Platform = &plat
	vf.Verdicts = vs
	return vf, nil
}

// Skip builds the verdict file of an OS that could not be scanned. The reason
// is required: a skip that does not say why is refused.
func Skip(meta Meta, reason string) (*VerdictFile, error) {
	if err := meta.validate(false); err != nil {
		return nil, err
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return nil, errors.New("skip reason is empty")
	}
	vf := meta.file(StatusSkipped)
	vf.SkipReason = reason
	vf.Verdicts = []Verdict{}
	return vf, nil
}

// WriteNew writes the file as indented JSON and refuses to replace one that
// already exists.
func WriteNew(path string, vf *VerdictFile) error {
	b, err := json.MarshalIndent(vf, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	return f.Close()
}

func decodeStrict(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	// More() reports false before a stray closing bracket, so read one more
	// token: only a clean end of input is accepted.
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data after the JSON value")
	}
	return nil
}

// validateFile checks a loaded verdict file against the format.
func validateFile(vf *VerdictFile) error {
	if vf.Schema != Schema {
		return fmt.Errorf("schema %q is not supported, want %q; record the set again with this tool", vf.Schema, Schema)
	}
	meta := Meta{OS: vf.OS, Image: vf.Image, ImageDigest: vf.ImageDigest, Repin: vf.Repin, Commit: vf.Commit,
		KensaVersion: vf.KensaVersion, KensaSource: vf.KensaSource, Config: vf.Config}
	if !inMatrix(vf.OS) {
		return fmt.Errorf("os %q is not in the supported matrix", vf.OS)
	}
	switch vf.Status {
	case StatusScanned:
		if err := meta.validate(true); err != nil {
			return err
		}
		if len(vf.Verdicts) == 0 {
			return errors.New("scanned set has no verdicts")
		}
	case StatusSkipped:
		if err := meta.validate(false); err != nil {
			return err
		}
		if strings.TrimSpace(vf.SkipReason) == "" {
			return errors.New("skipped set has no skip reason")
		}
		if len(vf.Verdicts) != 0 {
			return errors.New("skipped set carries verdicts")
		}
	default:
		return fmt.Errorf("status %q, want %q or %q", vf.Status, StatusScanned, StatusSkipped)
	}
	seen := make(map[string]bool, len(vf.Verdicts))
	for _, v := range vf.Verdicts {
		if v.RuleID == "" || seen[v.RuleID] {
			return fmt.Errorf("empty or duplicate rule id %q", v.RuleID)
		}
		seen[v.RuleID] = true
		if !validVerdicts[v.Verdict] {
			return fmt.Errorf("rule %q has unknown verdict %q", v.RuleID, v.Verdict)
		}
	}
	return nil
}

// Set is the verdict files of one commit, keyed by OS.
type Set struct {
	Dir    string
	Commit string
	ByOS   map[string]*VerdictFile
}

// LoadSet reads every *.json file directly under dir. Each must be a valid
// verdict file, every OS may appear once, and all files must name the same
// commit: a directory that mixes commits is not one verdict set.
func LoadSet(dir string) (*Set, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, err
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("%s: no verdict files", dir)
	}
	sort.Strings(paths)
	s := &Set{Dir: dir, ByOS: map[string]*VerdictFile{}}
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		var vf VerdictFile
		if err := decodeStrict(b, &vf); err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		if err := validateFile(&vf); err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		if vf.KensaSource == SourceOverride {
			return nil, fmt.Errorf("%s: kensa_source is override: the scanner was not built from %s, so the set is not comparable", p, vf.Commit)
		}
		if _, dup := s.ByOS[vf.OS]; dup {
			return nil, fmt.Errorf("%s: os %q appears more than once in %s", p, vf.OS, dir)
		}
		if s.Commit == "" {
			s.Commit = vf.Commit
		} else if vf.Commit != s.Commit {
			return nil, fmt.Errorf("%s: commit %s differs from %s in the same set", p, vf.Commit, s.Commit)
		}
		s.ByOS[vf.OS] = &vf
	}
	return s, nil
}

// Change kinds.
const (
	KindOS   = "os"   // the OS was not scanned on at least one side
	KindPin  = "pin"  // the OS was re-pinned to a new image digest
	KindRule = "rule" // a rule's verdict changed, or the rule is on one side only
)

// Change is one difference between two verdict sets. An OS change has an
// empty RuleID and From/To among "scanned", "skipped" and "absent"; it is
// listed whenever the OS was not scanned on both sides, including when it
// was skipped on both. A pin change has From/To set to image digests ("none"
// when the old set had no digest). A rule change has From/To among the
// verdicts and "absent".
type Change struct {
	OS          string `json:"os"`
	Kind        string `json:"kind"`
	RuleID      string `json:"rule_id,omitempty"`
	From        string `json:"from"`
	To          string `json:"to"`
	Detail      string `json:"detail,omitempty"`
	Explained   bool   `json:"explained"`
	Explanation string `json:"explanation,omitempty"`
}

// DetailChange is a rule whose verdict held but whose detail hash moved. It
// is reported for the reviewer and never fails the diff.
type DetailChange struct {
	OS       string `json:"os"`
	RuleID   string `json:"rule_id"`
	Verdict  string `json:"verdict"`
	FromHash string `json:"from_hash"`
	ToHash   string `json:"to_hash"`
}

// Explanation accounts for one expected change. OS may be "*" only for a
// rule change: an OS that was not scanned, or was re-pinned, must be named.
type Explanation struct {
	OS     string `json:"os"`
	RuleID string `json:"rule_id,omitempty"`
	From   string `json:"from,omitempty"`
	To     string `json:"to"`
	Reason string `json:"reason"`
}

type explanationsFile struct {
	Explanations []Explanation `json:"explanations"`
}

// LoadExplanations reads and validates an explanations file. Unknown fields
// are refused so a misspelled key cannot silently widen or void an entry.
func LoadExplanations(path string) ([]Explanation, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f explanationsFile
	if err := decodeStrict(b, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for i, e := range f.Explanations {
		switch {
		case e.OS == "":
			return nil, fmt.Errorf("%s: explanation %d has no os", path, i)
		case e.OS == "*" && e.RuleID == "":
			return nil, fmt.Errorf("%s: explanation %d: an OS-level change needs the exact os, not \"*\"", path, i)
		case e.OS != "*" && !inMatrix(e.OS):
			return nil, fmt.Errorf("%s: explanation %d: os %q is not in the supported matrix", path, i, e.OS)
		case strings.TrimSpace(e.To) == "":
			return nil, fmt.Errorf("%s: explanation %d has no \"to\"", path, i)
		case strings.TrimSpace(e.Reason) == "":
			return nil, fmt.Errorf("%s: explanation %d has no reason", path, i)
		}
	}
	return f.Explanations, nil
}

func (e Explanation) covers(c Change) bool {
	if e.OS != "*" && e.OS != c.OS {
		return false
	}
	if e.OS == "*" && c.Kind != KindRule {
		return false
	}
	if e.RuleID != c.RuleID || e.To != c.To {
		return false
	}
	return e.From == "" || e.From == c.From
}

// Report is the result of comparing two verdict sets.
type Report struct {
	OldCommit     string         `json:"old_commit"`
	NewCommit     string         `json:"new_commit"`
	Subset        bool           `json:"subset"`
	NotCompared   []string       `json:"not_compared"`
	Changes       []Change       `json:"changes"`
	DetailChanges []DetailChange `json:"detail_changes"`
	Unused        []Explanation  `json:"unused_explanations"`
	Unexplained   int            `json:"unexplained"`
	// OS is the single OS compared under Options.OS, empty otherwise.
	OS string `json:"os,omitempty"`
	// UnusedFatal counts the unused explanations that fail the diff: those
	// naming an exact OS when Options.FailUnused is set.
	UnusedFatal int `json:"unused_fatal"`
	// StarUse lists every "*" entry compared, with whether it covered a
	// change here. CI fails an entry that no OS used.
	StarUse []StarUse `json:"star_use"`
}

// StarUse records whether one "*" explanation covered a change.
type StarUse struct {
	Key    string `json:"key"`
	RuleID string `json:"rule_id"`
	To     string `json:"to"`
	Used   bool   `json:"used"`
}

// Key identifies an explanation by its content: the first 12 hex characters
// of the SHA-256 of its fields, each followed by a NUL byte.
func (e Explanation) Key() string {
	h := sha256.Sum256([]byte(e.OS + "\x00" + e.RuleID + "\x00" + e.From + "\x00" + e.To + "\x00" + e.Reason + "\x00"))
	return hex.EncodeToString(h[:])[:12]
}

// trailerValue is the value of one Verdict-change commit trailer:
// RULE OS FROM->TO, single spaces.
var commitSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)

var trailerValue = regexp.MustCompile(`^([a-z0-9][a-z0-9._-]*) (\*|[a-z0-9][a-z0-9.-]*) ([a-z][a-z_]*)->([a-z][a-z_]*)$`)

// LoadTrailers reads Verdict-change trailers collected from commits, one per
// line as COMMIT<TAB>SUBJECT<TAB>VALUE, and returns them as explanations
// whose reason is the commit's short sha and subject. A malformed line or
// an OS outside the matrix is an input error.
func LoadTrailers(path string) ([]Explanation, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []Explanation
	for n, line := range strings.Split(string(b), "\n") {
		if line == "" {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 3 || !commitSHA.MatchString(f[0]) {
			return nil, fmt.Errorf("%s:%d: want COMMIT<TAB>SUBJECT<TAB>VALUE", path, n+1)
		}
		m := trailerValue.FindStringSubmatch(f[2])
		if m == nil {
			return nil, fmt.Errorf("commit %.12s: Verdict-change %q: want RULE OS FROM->TO, for example etc-passwd-permissions rhel-9 pass->fail", f[0], f[2])
		}
		if m[2] != "*" && !inMatrix(m[2]) {
			return nil, fmt.Errorf("commit %.12s: Verdict-change %q: os %q is not in the supported matrix", f[0], f[2], m[2])
		}
		out = append(out, Explanation{OS: m[2], RuleID: m[1], From: m[3], To: m[4], Reason: f[0][:12] + " " + f[1]})
	}
	return out, nil
}

// Failed reports whether the diff fails: an unexplained change, or an
// unused explanation that Options.FailUnused makes fatal.
func (r *Report) Failed() bool { return r.Unexplained > 0 || r.UnusedFatal > 0 }

// Options selects how Diff compares two sets.
type Options struct {
	// Subset allows a deliberate subset of the matrix (see Diff).
	Subset bool
	// OS compares only this matrix OS. Both sets must hold it; their other
	// files are not compared, and an explanation naming another exact OS is
	// out of scope: it neither covers a change nor counts as unused.
	OS string
	// FailUnused makes an unused explanation that names an exact OS fail the
	// diff. An unused "*" entry stays a warning, because under OS it may
	// cover a change on another OS.
	FailUnused bool
	// RequireScanned refuses, as an input error, any compared OS that was
	// not scanned on both sides, so no explanation can stand in for a scan.
	RequireScanned bool
}

// ErrNotScanned reports a compared OS that was not scanned on both sides
// while Options.RequireScanned is set.
var ErrNotScanned = errors.New("not scanned on both sides")

// ErrNotComparable reports two sets that scanned an OS from different
// images without a recorded re-pin, so a verdict change could come from the
// image rather than the code.
var ErrNotComparable = errors.New("verdict sets are not comparable")

// Diff compares two verdict sets and marks each change explained or not.
// Without subset, every matrix OS must be present in both sets. With subset,
// a matrix OS absent from both is reported in NotCompared, and one absent
// from a single set is a change.
func Diff(oldSet, newSet *Set, expl []Explanation, subset bool) (*Report, error) {
	return DiffWith(oldSet, newSet, expl, Options{Subset: subset})
}

// DiffWith is Diff with every option. See Options.
func DiffWith(oldSet, newSet *Set, expl []Explanation, opt Options) (*Report, error) {
	subset := opt.Subset
	r := &Report{OldCommit: oldSet.Commit, NewCommit: newSet.Commit, Subset: subset, NotCompared: []string{},
		Changes: []Change{}, DetailChanges: []DetailChange{}, Unused: []Explanation{}, OS: opt.OS,
		StarUse: []StarUse{}}

	ids := Matrix
	if opt.OS != "" {
		if subset {
			return nil, errors.New("-os and -subset cannot be combined")
		}
		if !inMatrix(opt.OS) {
			return nil, fmt.Errorf("os %q is not in the supported matrix", opt.OS)
		}
		for _, s := range []*Set{oldSet, newSet} {
			if s.ByOS[opt.OS] == nil {
				return nil, fmt.Errorf("%s has no verdict file for %s", s.Dir, opt.OS)
			}
		}
		ids = []string{opt.OS}
		for _, id := range Matrix {
			if id != opt.OS {
				r.NotCompared = append(r.NotCompared, id)
			}
		}
		scoped := make([]Explanation, 0, len(expl))
		for _, e := range expl {
			if e.OS == "*" || e.OS == opt.OS {
				scoped = append(scoped, e)
			}
		}
		expl = scoped
	}

	for _, id := range ids {
		o, n := oldSet.ByOS[id], newSet.ByOS[id]
		if opt.RequireScanned {
			for _, side := range []struct {
				set *Set
				vf  *VerdictFile
			}{{oldSet, o}, {newSet, n}} {
				switch {
				case side.vf == nil:
					return nil, fmt.Errorf("%w: %s has no verdict file for %s", ErrNotScanned, side.set.Dir, id)
				case side.vf.Status != StatusScanned:
					return nil, fmt.Errorf("%w: %s in %s is %s: %s", ErrNotScanned, id, side.set.Dir, side.vf.Status, side.vf.SkipReason)
				}
			}
		}
		if !subset && opt.OS == "" {
			for _, side := range []struct {
				set *Set
				vf  *VerdictFile
			}{{oldSet, o}, {newSet, n}} {
				if side.vf == nil {
					return nil, fmt.Errorf("matrix coverage: %s has no verdict file for %s; pass -subset to compare a deliberate subset",
						side.set.Dir, id)
				}
			}
		}
		switch {
		case o == nil && n == nil:
			r.NotCompared = append(r.NotCompared, id)
			continue
		case o == nil:
			r.Changes = append(r.Changes, Change{OS: id, Kind: KindOS, From: absent, To: n.Status, Detail: n.SkipReason})
			continue
		case n == nil:
			r.Changes = append(r.Changes, Change{OS: id, Kind: KindOS, From: o.Status, To: absent, Detail: o.SkipReason})
			continue
		}
		if err := comparePins(id, oldSet, newSet, o, n, r); err != nil {
			return nil, err
		}
		if o.Status != StatusScanned || n.Status != StatusScanned {
			reason := n.SkipReason
			if reason == "" {
				reason = o.SkipReason
			}
			r.Changes = append(r.Changes, Change{OS: id, Kind: KindOS, From: o.Status, To: n.Status, Detail: reason})
			continue
		}
		diffRules(id, o, n, r)
	}

	used := make([]bool, len(expl))
	for i := range r.Changes {
		c := &r.Changes[i]
		for j, e := range expl {
			if e.covers(*c) {
				c.Explained = true
				c.Explanation = e.Reason
				used[j] = true
				break
			}
		}
		if !c.Explained {
			r.Unexplained++
		}
	}
	for j, e := range expl {
		if e.OS == "*" {
			r.StarUse = append(r.StarUse, StarUse{Key: e.Key(), RuleID: e.RuleID, To: e.To, Used: used[j]})
		}
		if !used[j] {
			r.Unused = append(r.Unused, e)
			if opt.FailUnused && e.OS != "*" {
				r.UnusedFatal++
			}
		}
	}
	return r, nil
}

// comparePins accepts a digest change only when the new file records a
// re-pin from exactly the digest the old set used, and lists it as a change.
func comparePins(id string, oldSet, newSet *Set, o, n *VerdictFile, r *Report) error {
	if n.Repin != nil {
		if o.Status == StatusScanned {
			return fmt.Errorf("%w: %s in %s records a repin, but %s scanned it; only an OS that was not scanned may be re-pinned",
				ErrNotComparable, id, newSet.Dir, oldSet.Dir)
		}
		if n.Repin.PreviousDigest != o.ImageDigest {
			return fmt.Errorf("%w: %s in %s records a repin from %q, but %s used %q",
				ErrNotComparable, id, newSet.Dir, n.Repin.PreviousDigest, oldSet.Dir, o.ImageDigest)
		}
		if n.ImageDigest != o.ImageDigest {
			from := o.ImageDigest
			if from == "" {
				from = "none"
			}
			to := n.ImageDigest
			if to == "" {
				to = "none"
			}
			r.Changes = append(r.Changes, Change{OS: id, Kind: KindPin, From: from, To: to})
		}
		return nil
	}
	if o.ImageDigest != "" && n.ImageDigest != "" && o.ImageDigest != n.ImageDigest {
		return fmt.Errorf("%w: %s scanned %s in %s and %s in %s without a recorded repin; rerun with the same PINS, or REPIN the OS",
			ErrNotComparable, id, o.ImageDigest, oldSet.Dir, n.ImageDigest, newSet.Dir)
	}
	return nil
}

func diffRules(id string, o, n *VerdictFile, r *Report) {
	ov := make(map[string]Verdict, len(o.Verdicts))
	for _, v := range o.Verdicts {
		ov[v.RuleID] = v
	}
	nv := make(map[string]Verdict, len(n.Verdicts))
	for _, v := range n.Verdicts {
		nv[v.RuleID] = v
	}
	rules := make([]string, 0, len(ov)+len(nv))
	for k := range ov {
		rules = append(rules, k)
	}
	for k := range nv {
		if _, ok := ov[k]; !ok {
			rules = append(rules, k)
		}
	}
	sort.Strings(rules)
	for _, rid := range rules {
		a, inOld := ov[rid]
		b, inNew := nv[rid]
		switch {
		case !inOld:
			r.Changes = append(r.Changes, Change{OS: id, Kind: KindRule, RuleID: rid, From: absent, To: b.Verdict})
		case !inNew:
			r.Changes = append(r.Changes, Change{OS: id, Kind: KindRule, RuleID: rid, From: a.Verdict, To: absent})
		case a.Verdict != b.Verdict:
			r.Changes = append(r.Changes, Change{OS: id, Kind: KindRule, RuleID: rid, From: a.Verdict, To: b.Verdict})
		case a.DetailHash != b.DetailHash:
			r.DetailChanges = append(r.DetailChanges, DetailChange{OS: id, RuleID: rid,
				Verdict: a.Verdict, FromHash: a.DetailHash, ToHash: b.DetailHash})
		}
	}
}
