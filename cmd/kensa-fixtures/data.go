package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// The two scan identities a case can expect outcomes for.
const (
	userRoot = "root"
	userKfx  = "kfx"
)

// validStatus is the closed set of outcomes a case may expect.
var validStatus = map[string]bool{"PASS": true, "FAIL": true, "ERROR": true, "SKIP": true}

var (
	digestRef = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]*@sha256:[0-9a-f]{64}$`)
	caseID    = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*$`)
	pkgName   = regexp.MustCompile(`^[a-z0-9][a-z0-9.+-]*$`)
)

// Image is a pinned image and the packages installed on top of it.
type Image struct {
	Image    string   `yaml:"image"`
	Packages []string `yaml:"packages"`
}

// OSImage is one supported OS of the matrix.
type OSImage struct {
	ID       string   `yaml:"id"`
	Family   string   `yaml:"family"`
	Image    string   `yaml:"image"`
	Packages []string `yaml:"packages"`
}

// Images is images.yaml.
type Images struct {
	Controller Image     `yaml:"controller"`
	ELPackages []string  `yaml:"el_packages"`
	UbPackages []string  `yaml:"ubuntu_packages"`
	OS         []OSImage `yaml:"os"`
}

// Want is the expected status of one rule for one identity. It is a single
// status, or a map from selector to status, where a selector is an OS id, a
// family, or "default". The most specific selector wins.
type Want map[string]string

// UnmarshalYAML accepts a scalar status or a selector map.
func (w *Want) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		*w = Want{"default": n.Value}
		return nil
	case yaml.MappingNode:
		m := map[string]string{}
		if err := n.Decode(&m); err != nil {
			return err
		}
		*w = Want(m)
		return nil
	}
	return fmt.Errorf("line %d: an expectation is a status or a map of selector to status", n.Line)
}

// Resolve returns the expected status on o.
func (w Want) Resolve(o OSImage) (string, bool) {
	for _, k := range []string{o.ID, o.Family, "default"} {
		if v, ok := w[k]; ok {
			return v, true
		}
	}
	return "", false
}

// Case is one fixture state: a setup script, the rules it scans, and the
// outcome each identity must see.
type Case struct {
	ID     string                     `yaml:"id"`
	OS     []string                   `yaml:"os"`
	Rules  []string                   `yaml:"rules"`
	Reason string                     `yaml:"reason"`
	Setup  string                     `yaml:"setup"`
	Expect map[string]map[string]Want `yaml:"expect"`

	file    string
	ruleIDs map[string]string // rule id -> path
}

// AppliesTo reports whether the case runs on o.
func (c *Case) AppliesTo(o OSImage) bool {
	for _, s := range c.OS {
		if s == "all" || s == o.ID || s == o.Family {
			return true
		}
	}
	return false
}

// Users returns the identities the case scans as, root first.
func (c *Case) Users() []string {
	var us []string
	for _, u := range []string{userRoot, userKfx} {
		if _, ok := c.Expect[u]; ok {
			us = append(us, u)
		}
	}
	return us
}

// Data is the whole fixture set.
type Data struct {
	Images Images
	Cases  []*Case
}

// OSByID returns the OS with the given id.
func (d *Data) OSByID(id string) (OSImage, bool) {
	for _, o := range d.Images.OS {
		if o.ID == id {
			return o, true
		}
	}
	return OSImage{}, false
}

func decodeStrict(path string, v any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// Load reads and validates the fixture data under dir. repo is the
// repository root that case rule paths are relative to.
func Load(repo, dir string) (*Data, error) {
	d := &Data{}
	if err := decodeStrict(filepath.Join(dir, "images.yaml"), &d.Images); err != nil {
		return nil, err
	}
	files, err := filepath.Glob(filepath.Join(dir, "cases", "*.yaml"))
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	for _, f := range files {
		var doc struct {
			Cases []*Case `yaml:"cases"`
		}
		if err := decodeStrict(f, &doc); err != nil {
			return nil, err
		}
		for _, c := range doc.Cases {
			c.file = filepath.Base(f)
		}
		d.Cases = append(d.Cases, doc.Cases...)
	}
	if err := d.validate(repo); err != nil {
		return nil, err
	}
	return d, nil
}

func ruleID(path string) (string, error) {
	var r struct {
		ID string `yaml:"id"`
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	if err := yaml.Unmarshal(raw, &r); err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	if r.ID == "" {
		return "", fmt.Errorf("%s: no id", path)
	}
	return r.ID, nil
}

func validPackages(where string, pkgs []string) error {
	if len(pkgs) == 0 {
		return fmt.Errorf("%s: no packages", where)
	}
	for _, p := range pkgs {
		if !pkgName.MatchString(p) {
			return fmt.Errorf("%s: bad package name %q", where, p)
		}
	}
	return nil
}

func (d *Data) validate(repo string) error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	if !digestRef.MatchString(d.Images.Controller.Image) {
		bad("controller image %q is not pinned by digest", d.Images.Controller.Image)
	}
	if err := validPackages("controller", d.Images.Controller.Packages); err != nil {
		errs = append(errs, err)
	}
	if len(d.Images.OS) == 0 {
		bad("images.yaml lists no OS")
	}
	selectors := map[string]bool{"all": true, "el": true, "ubuntu": true}
	for _, o := range d.Images.OS {
		if !caseID.MatchString(o.ID) || selectors[o.ID] {
			bad("bad OS id %q", o.ID)
		}
		if o.Family != "el" && o.Family != "ubuntu" {
			bad("%s: family %q is not el or ubuntu", o.ID, o.Family)
		}
		if !digestRef.MatchString(o.Image) {
			bad("%s: image %q is not pinned by digest", o.ID, o.Image)
		}
		if err := validPackages(o.ID, o.Packages); err != nil {
			errs = append(errs, err)
		}
		selectors[o.ID] = true
	}
	if len(d.Cases) == 0 {
		bad("no cases")
	}
	seen := map[string]bool{}
	for _, c := range d.Cases {
		where := c.file + ": " + c.ID
		if !caseID.MatchString(c.ID) {
			bad("%s: bad case id", where)
		}
		if seen[c.ID] {
			bad("%s: duplicate case id", where)
		}
		seen[c.ID] = true
		if len(c.OS) == 0 {
			bad("%s: no os", where)
		}
		for _, s := range c.OS {
			if !selectors[s] {
				bad("%s: unknown os selector %q", where, s)
			}
		}
		if strings.TrimSpace(c.Setup) == "" {
			bad("%s: no setup", where)
		}
		if len(c.Rules) == 0 {
			bad("%s: no rules", where)
		}
		c.ruleIDs = map[string]string{}
		for _, p := range c.Rules {
			if filepath.IsAbs(p) || strings.Contains(p, "..") || !strings.HasSuffix(p, ".yml") {
				bad("%s: rule path %q must be a relative .yml path inside the repository", where, p)
				continue
			}
			id, err := ruleID(filepath.Join(repo, p))
			if err != nil {
				bad("%s: %v", where, err)
				continue
			}
			if _, dup := c.ruleIDs[id]; dup {
				bad("%s: rule %s listed twice", where, id)
			}
			c.ruleIDs[id] = p
		}
		if len(c.Expect) == 0 {
			bad("%s: no expectations", where)
		}
		for u, rules := range c.Expect {
			if u != userRoot && u != userKfx {
				bad("%s: unknown user %q", where, u)
				continue
			}
			for id := range c.ruleIDs {
				if _, ok := rules[id]; !ok {
					bad("%s: %s has no expectation for rule %s", where, u, id)
				}
			}
			for id, w := range rules {
				if _, ok := c.ruleIDs[id]; !ok {
					bad("%s: %s expects rule %s, which the case does not scan", where, u, id)
				}
				for sel, st := range w {
					if sel != "default" && !selectors[sel] || sel == "all" {
						bad("%s: %s %s: unknown selector %q", where, u, id, sel)
					}
					if !validStatus[st] {
						bad("%s: %s %s: unknown status %q", where, u, id, st)
					}
				}
				for _, o := range d.Images.OS {
					if !c.AppliesTo(o) {
						continue
					}
					if _, ok := w.Resolve(o); !ok {
						bad("%s: %s %s: no expectation on %s", where, u, id, o.ID)
					}
				}
			}
		}
	}
	for _, o := range d.Images.OS {
		n := 0
		for _, c := range d.Cases {
			if c.AppliesTo(o) {
				n++
			}
		}
		if n == 0 {
			bad("%s: no case applies", o.ID)
		}
	}
	return errors.Join(errs...)
}
