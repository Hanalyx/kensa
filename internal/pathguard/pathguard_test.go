package pathguard

import (
	"fmt"

	"golang.org/x/sys/unix"

	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// run executes the guards then a marker command under real sh, with PATH as
// given (empty keeps the test process's PATH).
type result struct {
	exit   int
	stderr string
	ran    bool
}

// The guards call /usr/libexec/platform-python by absolute path, which a
// PATH cannot hide; it exists on RHEL-family hosts. run points it at a path
// that does not exist, so a case that hides every reader gets the same answer
// on every host. The platform-python rung's own test points it at a fake.
func run(t *testing.T, path string, guards ...string) (r result) {
	t.Helper()
	cmd := exec.Command("sh", "-c", noPlatformPython(t)(Wrap("echo RAN", guards...)))
	if path != "" {
		cmd.Env = append(os.Environ(), "PATH="+path)
	}
	var out, errb strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if ee, ok := err.(*exec.ExitError); ok {
		r.exit = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("sh: %v", err)
	}
	r.stderr, r.ran = errb.String(), strings.Contains(out.String(), "RAN")
	return r
}

func wantRefused(t *testing.T, r result, why string) {
	t.Helper()
	exit, stderr, ran := r.exit, r.stderr, r.ran
	if exit != RefusedExit || ran {
		t.Fatalf("want refusal (exit %d, command not run) because %s; got exit %d, ran=%v, stderr=%q", RefusedExit, why, exit, ran, stderr)
	}
	if !strings.Contains(stderr, "kensa: refusing:") {
		t.Fatalf("refusal must name its reason on stderr; got %q", stderr)
	}
}

func wantPassed(t *testing.T, r result) {
	t.Helper()
	exit, stderr, ran := r.exit, r.stderr, r.ran
	if exit != 0 || !ran {
		t.Fatalf("want pass; got exit %d, ran=%v, stderr=%q", exit, ran, stderr)
	}
}

func TestLeaf_RegularFileAndAbsentPathPass(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "motd")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	wantPassed(t, run(t, "", Leaf(f)))
	wantPassed(t, run(t, "", Leaf(filepath.Join(dir, "absent"))))
}

func TestLeaf_SymlinkLeafRefuses(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "motd.real")
	link := filepath.Join(dir, "motd")
	if err := os.WriteFile(real, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	wantRefused(t, run(t, "", Leaf(link)), "the leaf is a symbolic link")
	// A dangling link is refused too: the write would create its target.
	dangling := filepath.Join(dir, "dangling")
	if err := os.Symlink(filepath.Join(dir, "nowhere"), dangling); err != nil {
		t.Fatal(err)
	}
	wantRefused(t, run(t, "", Leaf(dangling)), "the leaf is a dangling symbolic link")
}

// A parent link into a directory writable by others is refused whoever owns
// it, so this case holds when the test runs as root too.
func TestLeaf_ParentLinkIntoWritableDirRefuses(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "open")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "etc")); err != nil {
		t.Fatal(err)
	}
	wantRefused(t, run(t, "", Leaf(filepath.Join(dir, "etc", "motd"))), "a parent link resolves into a world-writable directory")
	wantRefused(t, run(t, "", Root(filepath.Join(dir, "etc"))), "a find root link resolves into a world-writable directory")
}

// A parent link an unprivileged user owns is refused. Skipped as root, where
// the temporary link would be root-owned.
func TestLeaf_NonRootParentLinkRefuses(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("needs a non-root owner for the link")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "real")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "lib")); err != nil {
		t.Fatal(err)
	}
	wantRefused(t, run(t, "", Leaf(filepath.Join(dir, "lib", "x"))), "a parent link is not owned by root")
	wantRefused(t, run(t, "", Root(filepath.Join(dir, "lib"))), "a find root link is not owned by root")
}

// mergedUsrLib returns /lib when this host has the merged-usr layout the
// guard must accept: a root-owned link to a root-owned directory nobody else
// can write.
func mergedUsrLib(t *testing.T) string {
	t.Helper()
	fi, err := os.Lstat("/lib")
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Skip("/lib is not a symbolic link on this host")
	}
	out, err := exec.Command("sh", "-c", `stat -c %u /lib; t=$(readlink -f /lib); stat -c '%u %a' "$t"`).Output()
	if err != nil {
		t.Skipf("cannot inspect /lib: %v", err)
	}
	f := strings.Fields(string(out))
	if len(f) != 3 || f[0] != "0" || f[1] != "0" || strings.ContainsAny(f[2][len(f[2])-2:], "2367") {
		t.Skipf("/lib is not a root-only merged-usr link here: %q", out)
	}
	return "/lib"
}

// Merged-usr links (/lib -> usr/lib) pass the parent rule as a parent and as
// a find root.
// @spec handler-file-permissions
// @ac AC-14
func TestMergedUsrParentAndRootPass(t *testing.T) {
	t.Run("handler-file-permissions/AC-14", func(t *testing.T) {})
	lib := mergedUsrLib(t)
	wantPassed(t, run(t, "", Root(lib)))
	wantPassed(t, run(t, "", Leaf(filepath.Join(lib, "kensa-pathguard-absent"))))
	entries, err := os.ReadDir(lib + "/")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Type().IsRegular() {
			wantPassed(t, run(t, "", Leaf(filepath.Join(lib, e.Name()))))
			return
		}
	}
}

func TestLeaves_RefusesWhenAnyMemberIsALink(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a")
	b := filepath.Join(dir, "b")
	if err := os.WriteFile(a, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(a, b); err != nil {
		t.Fatal(err)
	}
	wantPassed(t, run(t, "", Leaves([]string{a})))
	wantRefused(t, run(t, "", Leaves([]string{a, b})), "one member is a symbolic link")
}

// fakeTools writes executable stand-ins for getcap/getfattr into a fresh
// directory and returns a PATH holding only it and the basic tools sh needs.
func fakeTools(t *testing.T, tools map[string]string) string {
	t.Helper()
	bin := t.TempDir()
	for name, body := range tools {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// stat, readlink, grep, cut, tr and printf come from the real system.
	for _, name := range []string{"stat", "readlink", "grep", "cut", "tr"} {
		p, err := exec.LookPath(name)
		if err != nil {
			t.Skipf("%s not found", name)
		}
		if err := os.Symlink(p, filepath.Join(bin, name)); err != nil {
			t.Fatal(err)
		}
	}
	return bin
}

func TestNoCapabilities(t *testing.T) {
	f := filepath.Join(t.TempDir(), "ping")
	if err := os.WriteFile(f, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	// getcap prints nothing for a file without capabilities.
	wantPassed(t, run(t, fakeTools(t, map[string]string{"getcap": "exit 0"}), NoCapabilities([]string{f})))
	wantRefused(t, run(t, fakeTools(t, map[string]string{"getcap": `echo "$1 cap_net_raw=ep"`}), NoCapabilities([]string{f})), "the file carries a capability")
	wantRefused(t, run(t, fakeTools(t, map[string]string{"getcap": "echo boom >&2; exit 1"}), NoCapabilities([]string{f})), "getcap failed, so the capability state is unknown")
	wantRefused(t, run(t, fakeTools(t, nil), NoCapabilities([]string{f})), "no tool can read capabilities")
	// getfattr is the fallback when getcap is missing.
	wantRefused(t, run(t, fakeTools(t, map[string]string{"getfattr": `printf '# file: %s\nsecurity.capability=0sAQAAAg==\n' "$6"`}), NoCapabilities([]string{f})), "getfattr reports a capability")
}

func TestIdentityKept(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "cron.deny")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	noXattr := map[string]string{"getfattr": `printf '# file: %s\nsecurity.selinux="system_u:object_r:etc_t:s0"\n' "$6"`}
	wantPassed(t, run(t, fakeTools(t, noXattr), IdentityKept(f)))
	wantPassed(t, run(t, fakeTools(t, nil), IdentityKept(filepath.Join(dir, "absent"))))

	acl := map[string]string{"getfattr": `printf '# file: %s\nsystem.posix_acl_access=0sAgAAAAEABgD/////\n' "$6"`}
	r := run(t, fakeTools(t, acl), IdentityKept(f))
	wantRefused(t, r, "the file carries an ACL")
	if !strings.Contains(r.stderr, "system.posix_acl_access") {
		t.Errorf("refusal should name the attribute; got %q", r.stderr)
	}
	wantRefused(t, run(t, fakeTools(t, nil), IdentityKept(f)), "getfattr is missing")

	if err := os.Link(f, filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	wantRefused(t, run(t, fakeTools(t, noXattr), IdentityKept(f)), "the file has two hard links")
}

// noPlatformPython returns an edit that points /usr/libexec/platform-python
// at a path that does not exist.
func noPlatformPython(t *testing.T) func(string) string {
	t.Helper()
	missing := filepath.Join(t.TempDir(), "no-platform-python")
	return func(s string) string { return strings.ReplaceAll(s, "/usr/libexec/platform-python", missing) }
}

// runWith is run with the generated script passed through edit first, so a
// test can point the absolute platform-python path at a fake.
func runWith(t *testing.T, path string, edit func(string) string, guards ...string) (r result) {
	t.Helper()
	cmd := exec.Command("sh", "-c", edit(Wrap("echo RAN", guards...)))
	cmd.Env = append(os.Environ(), "PATH="+path)
	var out, errb strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if ee, ok := err.(*exec.ExitError); ok {
		r.exit = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("sh: %v", err)
	}
	r.stderr, r.ran = errb.String(), strings.Contains(out.String(), "RAN")
	return r
}

// withRealPython3 is fakeTools plus the system python3, for the python3 rung.
func withRealPython3(t *testing.T, tools map[string]string) string {
	t.Helper()
	bin := fakeTools(t, tools)
	p, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not found")
	}
	if err := os.Symlink(p, filepath.Join(bin, "python3")); err != nil {
		t.Fatal(err)
	}
	return bin
}

// Without getfattr (stock Ubuntu, minimal RHEL 8), python3's os.listxattr
// reads every attribute, user.* included, which an ls ACL flag cannot see.
func TestIdentityKept_Python3Rung(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "cron.deny")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := withRealPython3(t, nil)
	wantPassed(t, run(t, bin, IdentityKept(f)))
	if err := unix.Setxattr(f, "user.kensa-test", []byte("1"), 0); err != nil {
		t.Skipf("filesystem refuses user xattrs: %v", err)
	}
	r := run(t, bin, IdentityKept(f))
	wantRefused(t, r, "python3 sees a user xattr")
	if !strings.Contains(r.stderr, "user.kensa-test") {
		t.Errorf("refusal should name the attribute; got %q", r.stderr)
	}
	wantRefused(t, run(t, fakeTools(t, map[string]string{"python3": "echo boom >&2; exit 1"}), IdentityKept(f)), "python3 failed, so the attributes are unknown")
}

// RHEL 8 minimal has no getfattr and no python3 on PATH, but always has
// /usr/libexec/platform-python.
func TestIdentityKept_PlatformPythonRung(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "at.deny")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	fake := func(body string) func(string) string {
		py := filepath.Join(t.TempDir(), "platform-python")
		if err := os.WriteFile(py, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return func(s string) string { return strings.ReplaceAll(s, "/usr/libexec/platform-python", py) }
	}
	bin := fakeTools(t, nil)
	wantPassed(t, runWith(t, bin, fake("echo security.selinux"), IdentityKept(f)))
	wantRefused(t, runWith(t, bin, fake("echo security.ima"), IdentityKept(f)), "platform-python sees an IMA signature")
	wantRefused(t, runWith(t, bin, fake("exit 1"), IdentityKept(f)), "platform-python failed")
	wantRefused(t, runWith(t, bin, noPlatformPython(t), IdentityKept(f)), "no tool at all")
}

func TestNoCapabilities_PythonRung(t *testing.T) {
	f := filepath.Join(t.TempDir(), "ping")
	if err := os.WriteFile(f, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	wantPassed(t, run(t, fakeTools(t, map[string]string{"python3": "exit 0"}), NoCapabilities([]string{f})))
	wantRefused(t, run(t, fakeTools(t, map[string]string{"python3": "echo security.capability"}), NoCapabilities([]string{f})), "python3 reports a capability")
	wantPassed(t, run(t, fakeTools(t, map[string]string{"python3": "echo security.selinux"}), NoCapabilities([]string{f})))
}

// A root-owned link into a root-owned directory is still unsafe when a user
// owns a directory above that one: the user can rename the directory away and
// put another in its place. Every ancestor of the resolved directory must be
// root-owned and closed to group and other writes, unless it is sticky.
// A fake stat makes the link and its target look root-owned, since the test
// cannot create root-owned files.
// @spec handler-file-permissions
// @ac AC-14
func TestLeaf_ParentLinkUnderUserOwnedAncestorRefuses(t *testing.T) {
	t.Run("handler-file-permissions/AC-14", func(t *testing.T) {})
	if os.Geteuid() == 0 {
		t.Skip("the temporary ancestor would be root-owned")
	}
	dir := t.TempDir()
	userDir := filepath.Join(dir, "home")
	rootDir := filepath.Join(userDir, "lib")
	if err := os.MkdirAll(rootDir, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "lib")
	if err := os.Symlink(rootDir, link); err != nil {
		t.Fatal(err)
	}
	realStat, err := exec.LookPath("stat")
	if err != nil {
		t.Skip("stat not found")
	}
	bin := t.TempDir()
	script := fmt.Sprintf("#!/bin/sh\ncase \"$3\" in %s|%s) case \"$2\" in %%u) echo 0; exit 0 ;; %%a) echo 755; exit 0 ;; esac ;; esac\nexec %s \"$@\"\n",
		link, rootDir, realStat)
	if err := os.WriteFile(filepath.Join(bin, "stat"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"readlink", "grep", "cut", "tr"} {
		p, err := exec.LookPath(name)
		if err != nil {
			t.Skipf("%s not found", name)
		}
		if err := os.Symlink(p, filepath.Join(bin, name)); err != nil {
			t.Fatal(err)
		}
	}
	wantRefused(t, run(t, bin, Leaf(filepath.Join(link, "x"))), "the resolved directory sits under a user-owned directory")
	wantRefused(t, run(t, bin, Root(link)), "a find root link resolves under a user-owned directory")
}

// getcap exits 0 and writes only to stderr for a file it cannot read. That
// message is not a capability: the refusal must say the state is unknown,
// not that a capability is set.
func TestNoCapabilities_GetcapStderrIsNotACapability(t *testing.T) {
	f := filepath.Join(t.TempDir(), "ping")
	if err := os.WriteFile(f, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	r := run(t, fakeTools(t, map[string]string{"getcap": `echo "Failed to get capabilities of file $1 (Permission denied)" >&2; exit 0`}), NoCapabilities([]string{f}))
	wantRefused(t, r, "getcap could not read the file")
	if strings.Contains(r.stderr, "a file capability is set") || !strings.Contains(r.stderr, "could not read") {
		t.Errorf("the refusal must report a read failure, not a capability: %q", r.stderr)
	}
}

// ulinkShim returns a PATH whose stat reports uid 1000 for any path containing
// "ulink" and root for everything else, so a test can build chains of
// "root-owned" and "user-owned" links without privilege.
func ulinkShim(t *testing.T) string {
	t.Helper()
	realStat, err := exec.LookPath("stat")
	if err != nil {
		t.Skip("stat not found")
	}
	bin := t.TempDir()
	script := fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = -c ] && [ \"$2\" = %%u ]; then case \"$3\" in *ulink*) echo 1000; exit 0;; esac; %s -c %%u \"$3\" >/dev/null || exit 1; echo 0; exit 0; fi\nexec %s \"$@\"\n", realStat, realStat)
	if err := os.WriteFile(filepath.Join(bin, "stat"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"readlink", "grep", "cut", "tr"} {
		p, err := exec.LookPath(name)
		if err != nil {
			t.Skipf("%s not found", name)
		}
		if err := os.Symlink(p, filepath.Join(bin, name)); err != nil {
			t.Fatal(err)
		}
	}
	return bin
}

// A root-owned parent link whose chain passes through a user-owned link is
// refused, whether that link is the next hop or a component inside the
// target path: the user could retarget it to any other root-owned directory.
// A root link straight to a root directory passes, and so does a root link
// that sits in a sticky world-writable directory, which no other user can
// replace.
// @spec handler-file-permissions
// @ac AC-14
func TestLeaf_ParentLinkChainRule(t *testing.T) {
	t.Run("handler-file-permissions/AC-14", func(t *testing.T) {})
	bin := ulinkShim(t)
	// The links point at a directory the test creates, not at a host
	// directory whose mode varies between hosts, and the temporary
	// directories the guard walks are set to 0755 so the umask does not
	// decide the result.
	fs := t.TempDir()
	for _, d := range []string{filepath.Dir(fs), fs} {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	etc, sticky, share := filepath.Join(fs, "etc"), filepath.Join(fs, "sticky"), filepath.Join(fs, "share")
	for _, d := range []string{etc, sticky, share, filepath.Join(share, "doc")} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(sticky, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	mk := func(target, link string) {
		t.Helper()
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	mk(share, filepath.Join(sticky, "ulink"))
	mk(filepath.Join(sticky, "ulink"), filepath.Join(etc, "hop"))
	mk(filepath.Join(sticky, "ulink", "doc"), filepath.Join(etc, "inner"))
	mk(share, filepath.Join(etc, "plain"))
	mk(share, filepath.Join(sticky, "rootlink"))

	wantRefused(t, run(t, bin, Leaf(filepath.Join(etc, "hop", "x"))), "the next hop is a user-owned link")
	wantRefused(t, run(t, bin, Root(filepath.Join(etc, "hop"))), "a find root's next hop is a user-owned link")
	wantRefused(t, run(t, bin, Leaf(filepath.Join(etc, "inner", "x"))), "a user-owned link sits inside the target path")
	wantPassed(t, run(t, bin, Leaf(filepath.Join(etc, "plain", "x"))))
	wantPassed(t, run(t, bin, Leaf(filepath.Join(sticky, "rootlink", "x"))))
}

// A path with a ".." component is refused by every guard. The guards check a
// lexically cleaned path, so /etc/lnk/../target would be checked as
// /etc/target while the kernel follows lnk first and acts elsewhere.
// @spec handler-file-permissions
// @ac AC-15
func TestGuards_RefuseADotDotComponent(t *testing.T) {
	t.Run("handler-file-permissions/AC-15", func(t *testing.T) {})
	dir := t.TempDir()
	open := filepath.Join(dir, "open")
	if err := os.Mkdir(open, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(open, filepath.Join(dir, "lnk")); err != nil {
		t.Fatal(err)
	}
	p := dir + "/lnk/../target"
	// The cleaned path names a real plain file, so a guard that checked the
	// cleaned path would pass: only the '..' refusal can refuse here.
	if err := os.WriteFile(filepath.Join(dir, "target"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, g := range map[string]string{
		"Leaf": Leaf(p), "Leaves": Leaves([]string{dir + "/ok", p}), "Root": Root(p),
		"IdentityKept": IdentityKept(p), "NoCapabilities": NoCapabilities([]string{p}),
	} {
		t.Run(name, func(t *testing.T) { wantRefused(t, run(t, "", g), "the path has a '..' component") })
	}
	wantPassed(t, run(t, "", Leaf(dir+"/a..b/./x")))
}

// getfattr prints an attribute name as raw bytes. In a UTF-8 locale, with
// GNU grep 3.5 and later, grep without -a drops a line holding a byte that is
// not valid UTF-8, so a file whose only other attribute had such a name
// passed the identity check and lost the attribute when replaced. (grep 3.1
// printed a "Binary file ... matches" line instead, and the check refused.)
// The fake prints what getfattr prints on Rocky 9 for a user.caf<0xe0>
// attribute.
//
// @spec handler-config-set
// @ac AC-12
func TestIdentityKept_AttributeNameNotUTF8Refuses(t *testing.T) {
	t.Log("// @spec handler-config-set\n// @ac AC-12")
	dir := t.TempDir()
	f := filepath.Join(dir, "cron.deny")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, listing := range map[string]string{
		"only that name":            `user.caf\340="1"`,
		"beside an SELinux context": `security.selinux="system_u:object_r:etc_t:s0"\nuser.caf\340="1"`,
	} {
		t.Run(name, func(t *testing.T) {
			bin := fakeTools(t, map[string]string{"getfattr": `printf '# file: %s\n` + listing + `\n\n' "$6"`})
			for _, locale := range []string{"C.UTF-8", "C"} {
				cmd := exec.Command("sh", "-c", noPlatformPython(t)(Wrap("echo RAN", IdentityKept(f))))
				cmd.Env = append(os.Environ(), "PATH="+bin, "LC_ALL="+locale)
				var out, errb strings.Builder
				cmd.Stdout, cmd.Stderr = &out, &errb
				err := cmd.Run()
				var r result
				if ee, ok := err.(*exec.ExitError); ok {
					r.exit = ee.ExitCode()
				} else if err != nil {
					t.Fatalf("sh: %v", err)
				}
				r.stderr, r.ran = errb.String(), strings.Contains(out.String(), "RAN")
				wantRefused(t, r, "the file carries a user attribute whose name is not valid UTF-8 (LC_ALL="+locale+")")
			}
		})
	}
}

// python3, the reader when getfattr is missing, prints such a name as raw
// bytes in the C or C.UTF-8 locale, and with GNU grep 3.5 and later the
// identity check's own grep dropped it the same way. In en_US.UTF-8 python3
// fails to print it, and the check refuses at the reader.
//
// @spec handler-config-set
// @ac AC-12
func TestIdentityKept_Python3RungAttributeNameNotUTF8Refuses(t *testing.T) {
	t.Log("// @spec handler-config-set\n// @ac AC-12")
	f := filepath.Join(t.TempDir(), "cron.deny")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := unix.Setxattr(f, "user.caf\xe0", []byte("1"), 0); err != nil {
		t.Skipf("filesystem refuses user xattrs: %v", err)
	}
	bin := withRealPython3(t, nil)
	for _, locale := range []string{"C.UTF-8", "C"} {
		cmd := exec.Command("sh", "-c", noPlatformPython(t)(Wrap("echo RAN", IdentityKept(f))))
		cmd.Env = append(os.Environ(), "PATH="+bin, "LC_ALL="+locale)
		var out, errb strings.Builder
		cmd.Stdout, cmd.Stderr = &out, &errb
		err := cmd.Run()
		var r result
		if ee, ok := err.(*exec.ExitError); ok {
			r.exit = ee.ExitCode()
		} else if err != nil {
			t.Fatalf("sh: %v", err)
		}
		r.stderr, r.ran = errb.String(), strings.Contains(out.String(), "RAN")
		wantRefused(t, r, "python3 sees a user attribute whose name is not valid UTF-8 (LC_ALL="+locale+")")
	}
}
