package detect

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// osTestTransport is a minimal Transport for unit tests that intercepts
// the os-release Run call. Real SSH paths are exercised in the
// detect_test.go integration tests.
type osTestTransport struct {
	stdout   string
	exitCode int
	err      error
}

func (f *osTestTransport) Run(_ context.Context, _ string) (*api.CommandResult, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &api.CommandResult{
		Stdout:   f.stdout,
		ExitCode: f.exitCode,
	}, nil
}

func (f *osTestTransport) Put(_ context.Context, _, _ string, _ fs.FileMode) error {
	return nil
}
func (f *osTestTransport) Get(_ context.Context, _, _ string) error { return nil }
func (f *osTestTransport) ControlChannelSensitive() bool            { return false }
func (f *osTestTransport) Close() error                             { return nil }

func TestParseOSRelease_RHEL(t *testing.T) {
	content := `NAME="Red Hat Enterprise Linux"
VERSION="9.6 (Plow)"
ID="rhel"
ID_LIKE="fedora"
VERSION_ID="9.6"
PRETTY_NAME="Red Hat Enterprise Linux 9.6 (Plow)"`
	info := parseOSRelease(content)
	if info.Family != "rhel" {
		t.Errorf("Family = %q, want rhel", info.Family)
	}
	if info.Version != "9.6" {
		t.Errorf("Version = %q, want 9.6", info.Version)
	}
	if info.PrettyName != "Red Hat Enterprise Linux 9.6 (Plow)" {
		t.Errorf("PrettyName = %q", info.PrettyName)
	}
}

func TestParseOSRelease_Ubuntu(t *testing.T) {
	content := `NAME="Ubuntu"
VERSION="22.04.3 LTS (Jammy Jellyfish)"
ID=ubuntu
ID_LIKE=debian
VERSION_ID="22.04"
PRETTY_NAME="Ubuntu 22.04.3 LTS"`
	info := parseOSRelease(content)
	if info.Family != "ubuntu" {
		t.Errorf("Family = %q, want ubuntu", info.Family)
	}
	if info.Version != "22.04" {
		t.Errorf("Version = %q, want 22.04", info.Version)
	}
}

func TestParseOSRelease_SingleQuotes(t *testing.T) {
	// os-release(5) allows single-quoted values too.
	content := `ID='alpine'
VERSION_ID='3.18'`
	info := parseOSRelease(content)
	if info.Family != "alpine" {
		t.Errorf("Family = %q, want alpine", info.Family)
	}
	if info.Version != "3.18" {
		t.Errorf("Version = %q, want 3.18", info.Version)
	}
}

func TestParseOSRelease_NoQuotes(t *testing.T) {
	// Some minimal images (Alpine) ship unquoted values.
	content := `ID=alpine
VERSION_ID=3.19`
	info := parseOSRelease(content)
	if info.Family != "alpine" || info.Version != "3.19" {
		t.Errorf("got %+v, want {alpine, 3.19}", info)
	}
}

func TestParseOSRelease_EmptyAndComments(t *testing.T) {
	content := `# This is a comment
NAME=Linux

ID=foo
VERSION_ID=1.0`
	info := parseOSRelease(content)
	if info.Family != "foo" || info.Version != "1.0" {
		t.Errorf("got %+v", info)
	}
}

func TestParseOSRelease_MissingFile_EmptyContent(t *testing.T) {
	if got := parseOSRelease(""); got.Family != "" || got.Version != "" {
		t.Errorf("empty content should produce zero OSInfo; got %+v", got)
	}
}

func TestParseOSRelease_MalformedLine(t *testing.T) {
	// Lines without '=' should be ignored, not crash.
	content := `ID=foo
malformed line without equals
VERSION_ID=1.0`
	info := parseOSRelease(content)
	if info.Family != "foo" || info.Version != "1.0" {
		t.Errorf("got %+v", info)
	}
}

func TestOSInfo_Label(t *testing.T) {
	tests := []struct {
		name string
		in   OSInfo
		want string
	}{
		{"rhel", OSInfo{Family: "rhel", Version: "9.6"}, "RHEL 9.6"},
		{"ubuntu", OSInfo{Family: "ubuntu", Version: "22.04"}, "Ubuntu 22.04"},
		{"fedora-no-version", OSInfo{Family: "fedora"}, "Fedora"},
		{"empty", OSInfo{}, ""},
		{"unknown-family", OSInfo{Family: "novel-distro", Version: "1.0"}, "NOVEL-DISTRO 1.0"},
		{"version-only", OSInfo{Version: "1.0"}, "1.0"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.in.Label(); got != tc.want {
				t.Errorf("Label() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestDetectOS_HappyPath(t *testing.T) {
	tx := &osTestTransport{
		stdout: `ID=rhel
VERSION_ID="9.6"`,
		exitCode: 0,
	}
	info, err := DetectOS(context.Background(), tx)
	if err != nil {
		t.Fatalf("DetectOS: %v", err)
	}
	if info.Label() != "RHEL 9.6" {
		t.Errorf("Label() = %q, want RHEL 9.6", info.Label())
	}
}

// TestDetectOS_MissingFile: some minimal hosts (containers, RHEL 6) have no
// /etc/os-release. The read answers that it is absent, with exit 0, and
// DetectOS returns a zero OSInfo without erroring: platform gating gates
// nothing and the host banner falls back.
//
// @spec no-answer
// @ac AC-02
func TestDetectOS_MissingFile(t *testing.T) {
	t.Run("no-answer/AC-02", func(t *testing.T) {
		tx := &osTestTransport{stdout: "KENSA_OSRELEASE_ABSENT\n"}
		info, err := DetectOS(context.Background(), tx)
		if err != nil {
			t.Errorf("missing file should not produce an error: %v", err)
		}
		if info.Label() != "" {
			t.Errorf("missing file should produce zero OSInfo; got Label %q", info.Label())
		}
	})
}

// nilTransport returns neither a result nor an error.
type nilTransport struct{ osTestTransport }

func (*nilTransport) Run(context.Context, string) (*api.CommandResult, error) { return nil, nil }

// TestDetectOSFailsClosedOnAFailedRead: a nonzero exit is not proof that
// /etc/os-release is missing, because sudo can refuse or the read can fail.
// Nor is a transport that returned nothing. Each is an error, never an empty
// OSInfo that turns platform gating off.
//
// @spec no-answer
// @ac AC-02
func TestDetectOSFailsClosedOnAFailedRead(t *testing.T) {
	for _, c := range []struct {
		name string
		tx   api.Transport
	}{
		{"sudo refused", &osTestTransport{exitCode: 1}},
		{"exit 255 reported as a result", &osTestTransport{exitCode: 255}},
		{"neither a result nor an error", &nilTransport{}},
	} {
		t.Run("no-answer/AC-02/"+c.name, func(t *testing.T) {
			var (
				info OSInfo
				err  error
			)
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("DetectOS panicked: %v", r)
					}
				}()
				info, err = DetectOS(context.Background(), c.tx)
			}()
			if err == nil {
				t.Errorf("DetectOS = %+v, nil; want an error", info)
			}
		})
	}
}

// shTransport runs each command under the local sh, with /etc/os-release
// replaced by path, so the read's own shell logic answers.
type shTransport struct {
	osTestTransport
	path string
	ran  []string
}

func (f *shTransport) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	f.ran = append(f.ran, cmd)
	var stdout, stderr strings.Builder
	c := exec.CommandContext(ctx, "sh", "-c", strings.ReplaceAll(cmd, "/etc/os-release", f.path))
	c.Stdout, c.Stderr = &stdout, &stderr
	err := c.Run()
	var exitErr *exec.ExitError
	if err != nil && !errors.As(err, &exitErr) {
		return nil, err
	}
	return &api.CommandResult{Stdout: stdout.String(), Stderr: stderr.String(), ExitCode: c.ProcessState.ExitCode()}, nil
}

// TestOSReleaseReadTellsAnAbsentFileFromAFailedRead runs the command DetectOS
// sends under sh against a stand-in path. Only an absent file (a link to
// nothing counts as absent) reads as "no OS"; a file that exists but cannot
// be read is an error.
//
// @spec no-answer
// @ac AC-02
func TestOSReleaseReadTellsAnAbsentFileFromAFailedRead(t *testing.T) {
	dir := t.TempDir()
	present := filepath.Join(dir, "present")
	if err := os.WriteFile(present, []byte("ID=rocky\nVERSION_ID=\"9.8\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	unreadable := filepath.Join(dir, "a-directory")
	if err := os.Mkdir(unreadable, 0o755); err != nil {
		t.Fatal(err)
	}
	dangling := filepath.Join(dir, "dangling")
	if err := os.Symlink(filepath.Join(dir, "nothing"), dangling); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, path, family string
		wantErr            bool
	}{
		{"present", present, "rocky", false},
		{"absent", filepath.Join(dir, "absent"), "", false},
		{"a link to nothing", dangling, "", false},
		{"exists but cannot be read", unreadable, "", true},
	} {
		t.Run("no-answer/AC-02/"+c.name, func(t *testing.T) {
			tx := &shTransport{path: c.path}
			info, err := DetectOS(context.Background(), tx)
			if len(tx.ran) != 1 || !strings.Contains(tx.ran[0], "/etc/os-release") {
				t.Fatalf("DetectOS ran %q; want one read of /etc/os-release", tx.ran)
			}
			if (err != nil) != c.wantErr || info.Family != c.family {
				t.Errorf("DetectOS = %+v, %v; want family %q, error %v", info, err, c.family, c.wantErr)
			}
		})
	}
}

func TestDetectOS_TransportError(t *testing.T) {
	// Network/transport failures DO surface as errors so callers
	// can retry or fall through.
	tx := &osTestTransport{err: errors.New("ssh closed")}
	_, err := DetectOS(context.Background(), tx)
	if err == nil {
		t.Error("transport error should surface")
	}
}
