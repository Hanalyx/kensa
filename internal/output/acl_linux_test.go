package output

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// TestCheckDestinationHonorsAnACLGrant checks ordinary ACL access on the
// operator-supplied fixture, independently of kernel syscall availability.
func TestCheckDestinationHonorsAnACLGrant(t *testing.T) {
	checkACLGrant(t, aclDirectory(t))
}

func aclDirectory(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("KENSA_TEST_ACL_DIR")
	if dir == "" {
		t.Skip("KENSA_TEST_ACL_DIR names no directory writable only through an ACL")
	}
	if os.Geteuid() == 0 {
		t.Fatal("ACL-only access requires an unprivileged user")
	}
	return dir
}

// Only the restricted fixture can establish the fallback criterion.
// @spec output-validate
// @ac AC-05
func TestCheckDestinationACLGrantENOSYS(t *testing.T) {
	if os.Getenv("KENSA_TEST_ACL_ENOSYS") != "1" {
		t.Skip("requires the dedicated faccessat2 ENOSYS fixture")
	}
	dir := aclDirectory(t)
	t.Log("// @spec output-validate\n// @ac AC-05")
	if err := unix.Faccessat2(unix.AT_FDCWD, dir, unix.W_OK, unix.AT_EACCESS); !errors.Is(err, unix.ENOSYS) {
		t.Fatalf("fixture requires unavailable faccessat2, got %v", err)
	}
	t.Log("faccessat2 returned ENOSYS")
	checkACLGrant(t, dir)
}

func checkACLGrant(t *testing.T, dir string) {
	t.Helper()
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
