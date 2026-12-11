package output

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/sys/unix"
)

// Payload names the result a command writes through its outputs.
type Payload string

// The payloads a command can write.
const (
	ScanPayload        Payload = "scan"
	RemediationPayload Payload = "remediation"
	CapsPayload        Payload = "caps"
)

// HasWriter reports whether format has a writer for payload.
func HasWriter(p Payload, format string) bool {
	var ok bool
	switch p {
	case ScanPayload:
		_, ok = scanResultWriters[format]
	case RemediationPayload:
		_, ok = remediationResultWriters[format]
	case CapsPayload:
		_, ok = capsWriters[format]
	}
	return ok
}

// WritersFor returns, sorted, the formats with a writer for payload.
func WritersFor(p Payload) []string {
	var names []string
	add := func(name string) {
		if HasWriter(p, name) {
			names = append(names, name)
		}
	}
	for _, name := range knownFormatsOrder {
		add(name)
	}
	sort.Strings(names)
	return names
}

// ErrUnwritableDestination is the sentinel for an output path that cannot be
// created or written.
var ErrUnwritableDestination = errors.New("output: destination cannot be written")

// ValidateFor parses values as ParseAll does and checks that each spec can be
// written before a command contacts any host: its format has a writer for p,
// and a file destination is outside /dev, /proc and /sys, is not a directory,
// and is a writable file or a new name in a writable directory. It creates
// and changes no file. A failure names the spec as the fan-out does,
// "output[i] (spec): cause".
//
// The checks are made once, before the run: a destination can still fail
// when the result is written, for example when its file system fills.
func ValidateFor(values []string, p Payload) ([]Spec, error) {
	specs, err := ParseAll(values)
	if err != nil {
		return nil, err
	}
	for i, spec := range specs {
		if err := checkSpec(spec, p); err != nil {
			return nil, fmt.Errorf("output[%d] (%s): %w", i, spec.String(), err)
		}
	}
	return specs, nil
}

func checkSpec(spec Spec, p Payload) error {
	if !HasWriter(p, spec.Format) {
		return fmt.Errorf("%w: %q has no %s-result writer", ErrUnsupportedFormat, spec.Format, p)
	}
	if spec.Path == "" {
		return nil
	}
	return CheckDestination(spec.Path)
}

// CheckDestination checks, without opening it, whether path is a destination
// this process may write. It refuses a path written under /dev, /proc or
// /sys, a dangling link whose end is there, and a directory. An existing file
// must pass faccessat for writing with the real ids; a new name needs a
// directory that passes it for writing and search. For a symbolic link to a
// name that does not exist yet, that directory is the one at the link's end,
// where os.Create makes the file. The check is not open: open can still
// refuse a path it accepts (an existing file under fs.protected_regular or
// fs.protected_fifos, a socket), so a caller that writes after changing a
// host must still handle a failed write. An existing FIFO is accepted too;
// os.Create opens it read-write, which does not wait for a reader, so with
// none a result that fits in the pipe's buffer is lost when the file is
// closed, and a larger one waits for a reader.
func CheckDestination(path string) error {
	if err := rejectPseudoFS(path); err != nil {
		return err
	}
	fi, err := os.Stat(path)
	switch {
	case err == nil && fi.IsDir():
		return fmt.Errorf("%w: %q is a directory", ErrUnwritableDestination, path)
	case err == nil:
		if err := writable(path, unix.W_OK); err != nil {
			return fmt.Errorf("%w: %q: %v", ErrUnwritableDestination, path, err)
		}
		return nil
	case !errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("%w: %q: %v", ErrUnwritableDestination, path, err)
	}
	name, err := createdName(path)
	if err != nil {
		return fmt.Errorf("%w: %q: %v", ErrUnwritableDestination, path, err)
	}
	dir := parentDir(name)
	di, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("%w: %q: its directory %q: %v", ErrUnwritableDestination, path, dir, err)
	}
	if !di.IsDir() {
		return fmt.Errorf("%w: %q: %q is not a directory", ErrUnwritableDestination, path, dir)
	}
	if name != path {
		real, err := filepath.EvalSymlinks(dir)
		if err != nil {
			return fmt.Errorf("%w: %q: its directory %q: %v", ErrUnwritableDestination, path, dir, err)
		}
		if err := rejectPseudoFS(filepath.Join(real, filepath.Base(name))); err != nil {
			return fmt.Errorf("%w: %q links to %q: %v", ErrUnwritableDestination, path, name, err)
		}
	}
	if err := writable(dir, unix.W_OK|unix.X_OK); err != nil {
		return fmt.Errorf("%w: %q: its directory %q: %v", ErrUnwritableDestination, path, dir, err)
	}
	return nil
}

// maxLinkHops is the number of symbolic links the kernel follows in one path
// before open fails with ELOOP.
const maxLinkHops = 40

// createdName returns the name os.Create(path) creates when path does not
// exist: path itself, or, when path is a symbolic link whose target does not
// exist, the name at the end of the chain of links. A relative link target
// is taken from the directory that holds the link, as the kernel takes it;
// names are joined, not cleaned, so that ".." keeps the kernel's meaning.
func createdName(path string) (string, error) {
	name := path
	for hops := 0; ; hops++ {
		fi, err := os.Lstat(name)
		if err != nil || fi.Mode()&fs.ModeSymlink == 0 {
			return name, nil
		}
		if hops == maxLinkHops {
			return "", unix.ELOOP
		}
		target, err := os.Readlink(name)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(target) {
			target = parentDir(name) + "/" + target
		}
		name = target
	}
}

// parentDir returns the directory part of name as written, without cleaning
// it, or "." for a bare name.
func parentDir(name string) string {
	i := strings.LastIndex(name, "/")
	switch {
	case i < 0:
		return "."
	case i == 0:
		return "/"
	}
	return name[:i]
}

// writable asks the kernel, with faccessat and no flags, whether the real
// user and group ids may access path in mode; the kernel takes ACLs into
// account. kensa is not set-user-ID, so its real and effective ids are the
// same, and under sudo both are root. For a non-root caller faccessat also
// drops the effective capabilities, so an account that may write only
// through a capability such as CAP_DAC_OVERRIDE is refused here, though open
// would succeed. The AT_EACCESS flag would ask for the effective ids instead,
// through faccessat2; where that call is unavailable or blocked,
// golang.org/x/sys falls back to comparing mode bits, which ignores ACLs.
func writable(path string, mode uint32) error {
	return unix.Faccessat(unix.AT_FDCWD, path, mode, 0)
}
