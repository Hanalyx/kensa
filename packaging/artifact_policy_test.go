package packaging

import (
	"os"
	"os/exec"
	"slices"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestFragmentArtifactPolicy checks the package recipe and both snapshot readers.
// Actual artifacts remain a separate mandatory check in release-snapshot.
// @spec packaging-sudoers-helper
// @ac AC-08
func TestFragmentArtifactPolicy(t *testing.T) {
	t.Log("// @spec packaging-sudoers-helper")
	t.Log("// @ac AC-08")
	raw, err := os.ReadFile("../.goreleaser.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var recipe struct {
		NFPMS []struct {
			ID       string
			Formats  []string
			Contents []struct {
				Src, Dst, Type string
				Info           struct {
					Mode         int
					Owner, Group string
				} `yaml:"file_info"`
			}
		}
	}
	if err := yaml.Unmarshal(raw, &recipe); err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, pkg := range recipe.NFPMS {
		for _, entry := range pkg.Contents {
			if entry.Dst != "/etc/sudoers.d/kensa-systemd-helper" {
				continue
			}
			count++
			if pkg.ID != "kensa" || !slices.Contains(pkg.Formats, "rpm") || !slices.Contains(pkg.Formats, "deb") ||
				entry.Src != "./packaging/sudoers-kensa-systemd-helper" || entry.Type != "config" ||
				entry.Info.Mode != 0o440 || entry.Info.Owner != "root" || entry.Info.Group != "root" {
				t.Fatalf("wrong package %s formats %v fragment %+v", pkg.ID, pkg.Formats, entry)
			}
		}
	}
	if count != 1 {
		t.Fatalf("expected one sudoers fragment, got %d", count)
	}
	const runner = `
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path("../scripts").resolve(strict=True)))
names = [
    "test_candidate_package_policy.PackagePolicyTests.test_deb",
    "test_candidate_package_policy.PackagePolicyTests.test_rpm",
]
suite = unittest.TestLoader().loadTestsFromNames(names)
result = unittest.TextTestRunner().run(suite)
if (result.testsRun != len(names) or result.skipped or result.expectedFailures
        or not result.wasSuccessful()):
    raise SystemExit("Both package policy tests must run and pass")
`
	cmd := exec.CommandContext(t.Context(), "python3", "-I", "-B", "-c", runner)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("package policy: %v\n%s", err, out)
	}
}

// TestCorpusPayloadReader exercises the reader used by the real snapshot gate.
// @spec pkg-corpus-identity
// @ac AC-07
func TestCorpusPayloadReader(t *testing.T) {
	t.Log("// @spec pkg-corpus-identity")
	t.Log("// @ac AC-07")
	const control = `
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
sys.path.insert(0, str(Path("../scripts").resolve(strict=True)))
from candidate_checks import corpus_payload
for archive, sub in [("kensa-rules_1_noarch.rpm","usr/share/kensa/rules"),
                     ("kensa-rules_1_noarch.deb","usr/share/kensa/rules"),
                     ("kensa_1_linux_amd64_with-rules.tar.gz","rules")]:
    with TemporaryDirectory() as work:
        source = Path(work)
        root = source/"payload"
        path = root/sub
        path.mkdir(parents=True)
        (source/"rules").mkdir()
        (source/"rules/.corpus-version").write_bytes(b"1")
        version = source/"VERSION"
        version.write_bytes(b"1\n")
        marker = path/".corpus-version"
        for data, error in [(None, FileNotFoundError), (b"2", ValueError), (b"1", None)]:
            if data is not None:
                marker.write_bytes(data)
            try:
                actual = corpus_payload(root, Path(archive), source)
            except (ValueError, FileNotFoundError) as exc:
                assert type(exc) is error, exc
            else:
                assert error is None and actual == path, archive
        version.write_bytes(b"2")
        try:
            corpus_payload(root, Path(archive), source)
        except ValueError:
            pass
        else:
            raise AssertionError("accepted wrong VERSION")
`
	if out, err := exec.CommandContext(t.Context(), "python3", "-I", "-B", "-c", control).CombinedOutput(); err != nil {
		t.Fatalf("corpus marker control: %v: %s", err, out)
	}
}
