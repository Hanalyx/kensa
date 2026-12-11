package output

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

// TestValidateForChecksEachSpecAgainstItsPayload: a format is accepted only
// where its payload has a writer, and the error names the spec and wraps
// ErrUnsupportedFormat.
//
// @spec output-validate
// @ac AC-01
func TestValidateForChecksEachSpecAgainstItsPayload(t *testing.T) {
	t.Log("// @spec output-validate\n// @ac AC-01")
	for _, tc := range []struct {
		payload Payload
		value   string
		ok      bool
	}{
		{RemediationPayload, "json", true},
		{RemediationPayload, "evidence", true},
		{RemediationPayload, "jsonl", false},
		{RemediationPayload, "markdown", false},
		{ScanPayload, "jsonl", true},
		{ScanPayload, "evidence", false},
		{CapsPayload, "json", true},
		{CapsPayload, "csv", false},
	} {
		specs, err := ValidateFor([]string{tc.value}, tc.payload)
		if tc.ok {
			if err != nil || len(specs) != 1 || specs[0].Format != tc.value {
				t.Errorf("%s %s: specs %v, err %v; want it accepted", tc.payload, tc.value, specs, err)
			}
			continue
		}
		if !errors.Is(err, ErrUnsupportedFormat) {
			t.Errorf("%s %s: err %v, want ErrUnsupportedFormat", tc.payload, tc.value, err)
		}
		if err != nil && !strings.HasPrefix(err.Error(), "output[0] ("+tc.value+")") {
			t.Errorf("%s %s: error %q does not name the spec", tc.payload, tc.value, err)
		}
	}
	if _, err := ValidateFor([]string{"table"}, RemediationPayload); !errors.Is(err, ErrUnknownFormat) {
		t.Errorf("an unknown format: err %v, want ErrUnknownFormat", err)
	}
	if specs, err := ValidateFor(nil, RemediationPayload); err != nil || len(specs) != 0 {
		t.Errorf("no outputs: specs %v, err %v", specs, err)
	}
}

// TestValidateForChecksADestinationWithoutTouchingIt: a destination that
// cannot be written is refused, a writable one is accepted, and neither is
// created or changed.
//
// @spec output-validate
// @ac AC-02
func TestValidateForChecksADestinationWithoutTouchingIt(t *testing.T) {
	t.Log("// @spec output-validate\n// @ac AC-02")
	dir := t.TempDir()
	existing := filepath.Join(dir, "existing.json")
	if err := os.WriteFile(existing, []byte("kept\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	locked := filepath.Join(dir, "locked")
	if err := os.MkdirAll(locked, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
	readOnly := filepath.Join(dir, "read-only.json")
	if err := os.WriteFile(readOnly, []byte("kept\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	notDir := filepath.Join(dir, "a-file")
	if err := os.WriteFile(notDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	refused := map[string]string{
		"a missing directory":   filepath.Join(dir, "missing", "out.json"),
		"a directory":           dir,
		"a parent that is file": filepath.Join(notDir, "out.json"),
		"a path under /dev":     "/dev/kensa-validate",
		"a path under /proc":    "/proc/kensa-validate",
		"a path under /sys":     "/sys/kensa-validate",
	}
	// Every account may write these, so only the rule for /dev, /proc and
	// /sys refuses them, and every path under those three must be refused by
	// that rule, not by an access check that happens to fail too.
	shm := "/dev/shm/kensa-validate-new"
	pseudo := map[string]string{
		"/dev/null":           "/dev/null",
		"/dev/stdout":         "/dev/stdout",
		"a new name /dev/shm": shm,
		"a path under /dev":   "/dev/kensa-validate",
		"a path under /proc":  "/proc/kensa-validate",
		"a path under /sys":   "/sys/kensa-validate",
	}
	for name, path := range pseudo {
		refused[name] = path
	}
	if os.Geteuid() != 0 {
		refused["a directory this account cannot write"] = filepath.Join(locked, "out.json")
		refused["a file this account cannot write"] = readOnly
	}
	for name, path := range refused {
		_, err := ValidateFor([]string{"json:" + path}, RemediationPayload)
		if err == nil {
			t.Errorf("%s (%s) was accepted", name, path)
			continue
		}
		if _, ok := pseudo[name]; ok && !strings.Contains(err.Error(), "writing under /dev, /proc, or /sys is unsupported") {
			t.Errorf("%s (%s) was refused, but not by the rule for /dev, /proc and /sys: %v", name, path, err)
		}
	}
	if _, err := os.Stat(shm); !os.IsNotExist(err) {
		t.Errorf("validation created %s (stat err %v)", shm, err)
	}
	for name, path := range map[string]string{
		"a new file in a writable directory": filepath.Join(dir, "new.json"),
		"an existing writable file":          existing,
	} {
		if _, err := ValidateFor([]string{"json:" + path}, RemediationPayload); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "new.json")); !os.IsNotExist(err) {
		t.Errorf("validation created the destination (stat err %v)", err)
	}
	for _, path := range []string{existing, readOnly} {
		if b, err := os.ReadFile(path); err != nil || string(b) != "kept\n" {
			t.Errorf("validation changed %s: %q, %v", path, b, err)
		}
	}
}

// TestWritersForListsEachPayloadsWriters: WritersFor names, sorted, exactly
// the formats HasWriter accepts.
//
// @spec output-validate
// @ac AC-03
func TestWritersForListsEachPayloadsWriters(t *testing.T) {
	t.Log("// @spec output-validate\n// @ac AC-03")
	want := map[Payload][]string{
		RemediationPayload: {"csv", "evidence", "json", "oscal", "pdf", "text"},
		ScanPayload:        {"csv", "json", "jsonl", "oscal", "pdf", "text"},
		CapsPayload:        {"json", "text"},
	}
	for p, w := range want {
		if got := WritersFor(p); !reflect.DeepEqual(got, w) {
			t.Errorf("%s: %v, want %v", p, got, w)
		}
	}
}

// agreesWithCreate fails when CheckDestination's answer for path differs
// from what os.Create(path) does, and removes whatever os.Create made.
func agreesWithCreate(t *testing.T, name, path string) {
	t.Helper()
	checkErr := CheckDestination(path)
	if _, err := os.Lstat(path); err == nil {
		if target, err := filepath.EvalSymlinks(path); err == nil {
			t.Errorf("%s: the check created %s", name, target)
		}
	}
	f, createErr := os.Create(path)
	if createErr == nil {
		_ = f.Close()
		if target, err := filepath.EvalSymlinks(path); err == nil {
			_ = os.Remove(target)
		}
	}
	switch {
	case checkErr != nil && createErr == nil:
		t.Errorf("%s: refused (%v), but os.Create writes it", name, checkErr)
	case checkErr == nil && createErr != nil:
		t.Errorf("%s: accepted, but os.Create fails: %v", name, createErr)
	}
}

// TestCheckDestinationFollowsADanglingLinkAsCreateWould: a destination that
// is a symbolic link to a name that does not exist yet is judged where
// os.Create would make the file, at the end of the link, not beside the link.
// A link into a writable directory is accepted wherever the link itself is;
// a link into a missing or unwritable directory, or under /dev, is refused.
//
// @spec output-validate
// @ac AC-04
func TestCheckDestinationFollowsADanglingLinkAsCreateWould(t *testing.T) {
	t.Log("// @spec output-validate\n// @ac AC-04")
	dir := t.TempDir()
	open, locked, linkDir := filepath.Join(dir, "open"), filepath.Join(dir, "locked"), filepath.Join(dir, "links")
	for _, d := range []string{open, locked, linkDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	link := func(name, target string) string {
		p := filepath.Join(linkDir, name)
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cases := map[string]string{
		"a link into a writable directory":                 link("abs", filepath.Join(open, "a.json")),
		"a relative link, resolved beside the link":        link("rel", "../open/b.json"),
		"a link to a link into a writable directory":       link("chain", filepath.Join(linkDir, "abs2")),
		"a link into a missing directory":                  link("missing", filepath.Join(dir, "missing", "c.json")),
		"a relative link that only works from elsewhere":   link("rel-wrong", "open/d.json"),
		"a link into a directory this account can't write": link("locked", filepath.Join(locked, "e.json")),
	}
	link("abs2", filepath.Join(open, "f.json"))
	if err := os.Chmod(locked, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
	// os.Create writes at the link's end, so whether the links' own
	// directory is writable must not matter.
	t.Cleanup(func() { _ = os.Chmod(linkDir, 0o700) })
	for _, perm := range []os.FileMode{0o700, 0o500} {
		if err := os.Chmod(linkDir, perm); err != nil {
			t.Fatal(err)
		}
		for name, path := range cases {
			agreesWithCreate(t, fmt.Sprintf("%s, from a directory of mode %o", name, perm), path)
		}
	}
	if os.Geteuid() != 0 {
		if err := CheckDestination(cases["a link into a directory this account can't write"]); err == nil {
			t.Error("a link into a directory this account cannot write was accepted")
		}
	}
	if err := CheckDestination(cases["a link into a writable directory"]); err != nil {
		t.Errorf("a link into a writable directory, from a directory this account cannot write: %v", err)
	}
	_ = os.Chmod(linkDir, 0o700)
	// /dev/shm is writable by every account, so only the /dev rule can
	// refuse a link into it.
	if fi, err := os.Stat("/dev/shm"); err != nil || fi.Mode().Perm()&0o002 == 0 {
		t.Fatalf("this test needs a world-writable /dev/shm (%v, %v)", fi, err)
	}
	toDev := link("dev", "/dev/shm/kensa-validate")
	toDevRel := link("dev-rel", "../../../../../../../../../../dev/shm/kensa-validate")
	for _, p := range []string{toDev, toDevRel} {
		if err := CheckDestination(p); err == nil {
			t.Errorf("a link to a name under /dev (%s) was accepted", p)
		}
	}
	if _, err := os.Stat("/dev/shm/kensa-validate"); !os.IsNotExist(err) {
		t.Errorf("the check created /dev/shm/kensa-validate (stat err %v)", err)
	}
}

// TestCheckDestinationHonorsAnACLGrant: a new file in a directory this
// account may write only through an access ACL entry is accepted, as open
// accepts it, also where the faccessat2 system call is unavailable. It needs
// such a directory, owned by another account, named by KENSA_TEST_ACL_DIR.
//
// @spec output-validate
// @ac AC-05
func TestCheckDestinationHonorsAnACLGrant(t *testing.T) {
	t.Log("// @spec output-validate\n// @ac AC-05")
	dir := os.Getenv("KENSA_TEST_ACL_DIR")
	if dir == "" {
		t.Skip("KENSA_TEST_ACL_DIR names no directory writable only through an ACL")
	}
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	// With an ACL, the group mode bits show the ACL mask, not the owning
	// group's access, so only the owner and the other bits are checked.
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) == os.Geteuid() || fi.Mode().Perm()&0o002 != 0 {
		t.Fatalf("%s must belong to another account and give others no write (mode %v)", dir, fi.Mode())
	}
	agreesWithCreate(t, "a new file in a directory writable through an ACL", filepath.Join(dir, "new.json"))
	if err := CheckDestination(filepath.Join(dir, "new.json")); err != nil {
		t.Errorf("refused: %v", err)
	}
}
