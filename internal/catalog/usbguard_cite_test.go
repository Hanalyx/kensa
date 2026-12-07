package catalog

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// usbguardCite is one STIG item about USBGuard, the text its own check must
// contain, and what a rule citing it has to check to carry its verdict.
type usbguardCite struct {
	os, vulnID string
	// stigCheck is a substring of the STIG item's check text that fixes what
	// the item asks for. The test fails if the vendored STIG no longer says it.
	stigCheck string
	// matches reports whether a citing rule's check tests that same thing.
	matches func(check map[string]interface{}) bool
	want    string
}

func readsUSBGuardPolicy(check map[string]interface{}) bool {
	run, _ := check["run"].(string)
	return check["method"] == "command" && strings.Contains(run, "usbguard list-rules")
}

func usbguardPackagePresent(check map[string]interface{}) bool {
	return check["method"] == "package_state" && check["name"] == "usbguard" && check["state"] == "present"
}

// TestUSBGuardSTIGCitesMatchTheirChecks holds each USBGuard STIG item on a rule
// whose check tests what the item's own check text tests. The three "block
// unauthorized peripherals" items are checked with "usbguard list-rules", so a
// rule that only checks the service state must not cite them: it passes a host
// whose service runs with no policy. The RHEL 10 package item is checked with
// the package manager, so it belongs on the package rule.
func TestUSBGuardSTIGCitesMatchTheirChecks(t *testing.T) {
	cases := []usbguardCite{
		{"rhel8", "V-230524", "usbguard list-rules", readsUSBGuardPolicy, "a command check running usbguard list-rules"},
		{"rhel9", "V-258038", "usbguard list-rules", readsUSBGuardPolicy, "a command check running usbguard list-rules"},
		{"rhel10", "V-280964", "usbguard list-rules", readsUSBGuardPolicy, "a command check running usbguard list-rules"},
		{"rhel10", "V-280962", "list --installed usbguard", usbguardPackagePresent, "package_state usbguard present"},
	}

	root := filepath.Join("..", "..")
	srcDir := filepath.Join(root, "catalog", "sources")

	raw, err := os.ReadFile(filepath.Join(srcDir, "manifest.json"))
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	var m manifestDoc
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("parse manifest: %v", err)
	}
	stigText := map[string]map[string]string{}
	for _, b := range m.Stig {
		_, controls, err := parseSTIG(filepath.Join(srcDir, b.File))
		if err != nil {
			t.Fatalf("parseSTIG %s: %v", b.File, err)
		}
		cm := map[string]string{}
		for _, c := range controls {
			cm[c.ControlID] = c.CheckText
		}
		stigText[b.OS] = cm
	}

	// citers maps "os|vuln_id" to the default check of every rule citing it.
	type citer struct {
		id    string
		check map[string]interface{}
	}
	citers := map[string][]citer{}
	err = filepath.Walk(filepath.Join(root, "rules"), func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || filepath.Ext(path) != ".yml" {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var r struct {
			ID         string                   `yaml:"id"`
			References map[string]interface{}   `yaml:"references"`
			Impls      []map[string]interface{} `yaml:"implementations"`
		}
		if err := yaml.Unmarshal(data, &r); err != nil || r.ID == "" {
			return nil
		}
		stig, _ := r.References["stig"].(map[string]interface{})
		var check map[string]interface{}
		for _, impl := range r.Impls {
			if d, _ := impl["default"].(bool); d {
				check, _ = impl["check"].(map[string]interface{})
			}
		}
		for osKey, v := range stig {
			for _, entry := range asList(v) {
				if vid := dupCiteStr(entry["vuln_id"]); vid != "" {
					k := osKey + "|" + vid
					citers[k] = append(citers[k], citer{r.ID, check})
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk rules: %v", err)
	}

	for _, c := range cases {
		text, ok := stigText[c.os][c.vulnID]
		if !ok {
			t.Errorf("%s %s: not in the vendored STIG", c.os, c.vulnID)
			continue
		}
		if !strings.Contains(text, c.stigCheck) {
			t.Errorf("%s %s: the STIG check text no longer contains %q; re-read the item before trusting this test", c.os, c.vulnID, c.stigCheck)
		}
		got := citers[c.os+"|"+c.vulnID]
		if len(got) == 0 {
			t.Errorf("%s %s: no rule cites it; want one whose check is %s", c.os, c.vulnID, c.want)
			continue
		}
		var bad []string
		for _, r := range got {
			if !c.matches(r.check) {
				bad = append(bad, r.id)
			}
		}
		sort.Strings(bad)
		if len(bad) > 0 {
			t.Errorf("%s %s is cited by %v, whose default check is not %s", c.os, c.vulnID, bad, c.want)
		}
	}
}
