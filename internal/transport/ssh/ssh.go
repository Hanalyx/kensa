// Package ssh implements [api.Transport] over the system OpenSSH
// client with persistent ControlMaster multiplexing. Choosing the
// system binary instead of golang.org/x/crypto/ssh is a deliberate
// architectural decision:
//
//   - FIPS compliance through RHEL's certified OpenSSH binary instead
//     of an internal Go crypto stack.
//   - The operator's ~/.ssh/config, ProxyJump, ProxyCommand,
//     PKCS#11 / FIDO2 keys, ssh-agent, and Kerberos / GSSAPI all
//     work without reimplementation.
//   - The system crypto policy (update-crypto-policies on RHEL 8+)
//     governs the transport automatically.
//   - Smaller supply chain: no Go-side crypto module to audit.
//
// Construct a transport with [Connect]; close it with
// [Transport.Close] when done. Concurrent calls against the same
// transport are safe; the engine's per-host serialization (engine-
// transaction spec C-05) is the source of higher-level ordering.
package ssh

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/completion"
	"github.com/Hanalyx/kensa/internal/targetenv"
	"github.com/Hanalyx/kensa/internal/transport/sshmux"
)

// Config configures [Connect].
type Config struct {
	// Host is the target hostname or IP.
	Host string
	// User is the SSH login user. Empty defers to the system ssh
	// client's defaults (~/.ssh/config plus current $USER).
	User string
	// Port defaults to 22 when zero.
	Port int
	// Sudo wraps every Run command in sudo. With SudoPassword empty
	// this is the non-interactive `sudo -n sh -c` path (host must
	// allow passwordless sudo); with SudoPassword set it becomes
	// `sudo -S -p '' sh -c`.
	Sudo bool
	// SudoPassword, when non-empty AND Sudo is true, switches the
	// wrap to `sudo -S -p '' sh -c` and feeds the password over the
	// ssh subprocess's stdin. The password never enters argv (so it
	// is not /proc-visible) nor the captured stdout/stderr, so it
	// cannot reach recorded evidence. `-p ''` suppresses sudo's
	// prompt so nothing is written to the captured stderr on success.
	// Empty keeps the `sudo -n` behavior. Ignored when Sudo is false
	// (Connect rejects that combination).
	SudoPassword string
	// KeyPath is an explicit identity file. Empty defers to ssh-agent
	// and ~/.ssh/config.
	KeyPath string
	// Password is the SSH password for password-auth hosts. Wired
	// in C-026. When non-empty, the ControlMaster connection is
	// established via `sshpass -e ssh ...` with the password
	// passed in via the SSHPASS environment variable (NOT argv,
	// to avoid /proc-visible exposure). Empty defers to key-based
	// auth (KeyPath / ssh-agent / ~/.ssh/config).
	//
	// Operators must have `sshpass` installed on the host running
	// kensa for this to work; if absent, Connect returns a clear
	// error instructing the operator how to install it.
	Password string
	// StrictHostKeys controls the StrictHostKeyChecking option on
	// the ControlMaster ssh invocation. When true, the option is
	// set to "yes" (reject unknown host keys). When false, the
	// option is set to "accept-new" (TOFU: trust on first use,
	// reject on key change). Default false to match Python kensa.
	// Wired in C-027.
	StrictHostKeys bool
	// ConnectTimeout is the maximum wall time to establish the
	// ControlMaster connection. Zero means 30 seconds.
	ConnectTimeout time.Duration
	// SocketDir is the directory in which each Connect creates the
	// private directory that holds its ControlMaster socket. Empty means
	// $TMPDIR (typically /tmp).
	SocketDir string

	// SocketTag names this transport's ControlMaster socket within its
	// private directory, so a listing of processes shows which connection
	// is the agent's. Every Connect has its own directory and socket, so
	// the tag does not keep two transports apart; it labels them.
	SocketTag string
}

// Transport is the active SSH session backed by a ControlMaster
// process. Each transport owns one persistent connection; subsequent
// [Transport.Run] calls multiplex over it.
type Transport struct {
	cfg        Config
	socketPath string
	// socketDir is the private directory Connect created for the socket;
	// Close removes it.
	socketDir string
	dir       *os.File
	bindSlot  int
	bindPath  string
	// socket pins the entry seen during the original ownership check.
	socket *os.File
	// mark is the random mark on this Connect's master command line; Close
	// ends the processes that carry it. Empty for a transport not built by
	// Connect, which then ends no process.
	mark string

	mu       sync.Mutex
	closed   bool
	closeErr error

	ccSensitive bool
}

// HostID returns the host name this connection was dialed with, as given
// in its configuration. It is a name, not a verified machine identity: two
// names for one machine return different values. The engine uses it as a
// host key for the retained-deadman gate on every admission, beside the
// caller's or the record's host, and as the plan's host when a prebuilt plan
// carries none.
func (t *Transport) HostID() string { return t.cfg.Host }

// ControlSocket returns the path to this transport's live ControlMaster
// socket, or "" once the transport is closed.
//
// It exists so the agent dispatcher can multiplex its own ssh session over
// THIS connection rather than opening a second one of its own. That is a
// correctness fix, not an optimization. A separately built connection has to
// re-derive the port, the key, the host-key policy and the auth method, and
// when it forgot to, `-P 2231` silently became port 22 of the same address,
// which is a different machine. Multiplexing cannot drift from the connection
// it reuses, and it inherits password authentication, which the dispatcher
// could never do on its own.
//
// The path is inside a directory this Connect created with a random name, so
// callers must ask the live transport rather than recomputing it.
func (t *Transport) ControlSocket() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return ""
	}
	return t.socketPath
}

// Connect establishes the ControlMaster connection to cfg.Host. Returns
// a [Transport] ready for [Transport.Run] / [Transport.Put] /
// [Transport.Get] calls.
//
// The persistent connection holds until [Transport.Close]; subsequent
// commands reuse it through the control socket with sub-millisecond
// connection overhead.
func Connect(ctx context.Context, cfg Config) (*Transport, error) {
	if cfg.Host == "" {
		return nil, errors.New("ssh: Config.Host is required")
	}
	if cfg.SudoPassword != "" && !cfg.Sudo {
		return nil, errors.New("ssh: SudoPassword set without Sudo — a sudo password is only meaningful when sudo is enabled")
	}
	if cfg.Port == 0 {
		cfg.Port = 22
	}
	if cfg.ConnectTimeout == 0 {
		cfg.ConnectTimeout = 30 * time.Second
	}
	if cfg.SocketDir == "" {
		cfg.SocketDir = os.TempDir()
	}

	// Each Connect's socket lives in a directory it creates, mode 0700, so
	// no other user can bind there and no earlier run's master, which may
	// answer from the machine the name reached then, can be at the path.
	name := socketName(cfg.SocketTag)
	// The name must remain one literal component under the pinned
	// directory. OpenSSH expands percent tokens and environment variables.
	if strings.ContainsAny(name, "/%$") {
		return nil, errors.New("ssh: invalid control socket tag")
	}
	dir, err := makeSocketDir(cfg.SocketDir)
	if err != nil {
		return nil, err
	}
	socketPath := filepath.Join(dir, name)
	t := &Transport{cfg: cfg, socketPath: socketPath, socketDir: dir}
	keepPins := false
	defer func() {
		if !keepPins {
			t.releasePins()
		}
	}()
	if err := t.prepareBind(); err != nil {
		return nil, errors.Join(err, removePinned(dir, t.dir, true))
	}
	if n := len(socketPath); n > ControlPathLimit {
		_ = removePinned(dir, t.dir, true)
		return nil, fmt.Errorf("ssh: control socket path %s is %d characters, over Kensa's limit of %d; set TMPDIR to a shorter directory", socketPath, n, ControlPathLimit)
	}
	// Nothing should be at the path in a directory this Connect just made.
	// If something is, it is not this Connect's: never adopt it, and never
	// touch it.
	if _, err := os.Lstat(socketPath); err == nil {
		// The directory holds the entry found, so it cannot be removed
		// without removing that entry: both stay, untouched.
		return nil, fmt.Errorf("ssh: control socket %s already exists; refusing to use or remove another connection's socket", socketPath)
	} else if !errors.Is(err, fs.ErrNotExist) {
		_ = removePinned(dir, t.dir, true)
		return nil, fmt.Errorf("ssh: control socket %s: %w", socketPath, err)
	}

	// Establish the master connection in background mode with -fN so
	// no remote command runs; the connection persists for ControlPersist
	// after the foreground client exits.
	// The master's command line carries a random mark of this Connect's own,
	// in an option that runs nothing, so a process forked from this
	// Connect's ssh is told from any other that names its path, even when
	// ssh rewrites its arguments.
	mark, err := connectMark()
	if err != nil {
		_ = removePinned(dir, t.dir, true)
		return nil, fmt.Errorf("ssh: connection mark: %w", err)
	}
	t.mark = mark
	args := markArgs(masterArgs(cfg, t.bindPath), mark)
	bin := "ssh"
	if cfg.Password != "" {
		// Wrap in sshpass for password-auth hosts. -e reads the
		// password from the SSHPASS environment variable; passing
		// it via -p would expose it in /proc/.../cmdline.
		if _, err := exec.LookPath("sshpass"); err != nil {
			_ = removePinned(dir, t.dir, true)
			return nil, fmt.Errorf("ssh: --password requires sshpass on PATH (install via your package manager); not found: %w", err)
		}
		bin = "sshpass"
		args = append([]string{"-e", "ssh"}, args...)
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	if cfg.Password != "" {
		cmd.Env = append(os.Environ(), "SSHPASS="+cfg.Password)
	}
	// ssh's stderr goes to a file, never a pipe. The master that -f
	// leaves behind keeps the stderr it started with (an OpenSSH 8.0
	// client does), and Run waits for every holder of a pipe to close it:
	// with a pipe, Run would return only when the master exits. A file
	// holds no one up.
	stderrFile, err := connectStderrFile(dir)
	if err != nil {
		// A failed unlink leaves the file; it is removed with the
		// directory, which holds nothing else before ssh runs.
		removeConnectStderrFiles(dir)
		_ = removePinned(dir, t.dir, true)
		return nil, err
	}
	defer func() { _ = stderrFile.Close() }()
	cmd.Stderr = stderrFile

	// From here ssh may have forked a process with this socket path. Every
	// refusal ends the processes that carry this Connect's mark, and only
	// those: one that disabled multiplexing would otherwise stay up as a
	// direct connection, and a master no transport owns would stay up for
	// MasterIdleLimit. A process without the mark may be another
	// connection's, whatever its options say, so it is never ended.
	//
	// Only when the master answering at the path is shown to carry the mark
	// is it asked to exit through the socket, and the socket removed
	// (refuseOwn). Every other refusal (ssh reports the path taken, the
	// master there lacks the mark, no master answers, its pid cannot be
	// read, or the connect failed with none of its own answering) sends
	// nothing through the socket after at most one read-only ssh -O check,
	// and leaves it and the process there (refuseTaken).
	if err := probeSignalSupport(); err != nil {
		_ = removePinned(dir, t.dir, true)
		return nil, fmt.Errorf("ssh: cannot safely end a master by process descriptor: %w", err)
	}
	// Reserve a harmless, non-directory descriptor before starting ssh.
	// The descriptor slot must never retain the master's diagnostics.
	inert, err := unix.Open("/dev/null", unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.Join(err, removePinned(dir, t.dir, true))
	}
	defer unix.Close(inert)
	reclaimBindSlots(ctx, scanProcesses)
	if _, err := scanProcesses(ctx, func([]string) bool { return false }); err != nil {
		return nil, errors.Join(fmt.Errorf("ssh: cannot observe marked processes: %w", err), removePinned(dir, t.dir, true))
	}
	runErr := cmd.Run()
	refuseTaken := func(err error) (*Transport, error) {
		cleanupErr := t.endMarked(true)
		// A preexisting entry and its directory must stay in place.
		if _, e := os.Lstat(socketPath); errors.Is(e, fs.ErrNotExist) {
			cleanupErr = errors.Join(cleanupErr, removePinned(dir, t.dir, true))
		}
		return nil, errors.Join(err, cleanupErr)
	}
	// Keep the alias occupied by a non-directory. Merely closing it
	// would let an unrelated descriptor reuse the same number.
	if err := unix.Dup3(inert, t.bindSlot, unix.O_CLOEXEC); err != nil {
		return refuseTaken(fmt.Errorf("ssh: cannot retire control path alias: %w", err))
	}
	t.socket = pinSocket(socketPath)
	refuseOwn := func(err error) (*Transport, error) {
		keepPins = true
		return nil, errors.Join(err, t.Close())
	}
	// ssh's messages are matched on its own text; only the scrubbed text is
	// ever put in an error.
	raw, rerr := readConnectStderr(stderrFile, cfg)
	stderr := scrubWithin(cfg, raw, connectStderrMax)
	if rerr != nil {
		stderr = "ssh's error output could not be read: " + rerr.Error()
	}
	if strings.Contains(raw, "disabling multiplexing") {
		// ssh found the socket taken after the check above and started no
		// master of its own; the direct connection it fell back to may also
		// have failed. The socket is another connection's: do not close or
		// remove it.
		detail := ""
		if runErr != nil {
			detail = fmt.Sprintf("ssh: %v; ", runErr)
		}
		return refuseTaken(fmt.Errorf("ssh: control socket %s was taken by another connection, and ssh disabled multiplexing; refusing to use it (%sstderr: %s)", socketPath, detail, strings.TrimSpace(stderr)))
	}
	if err := runErr; err != nil {
		stderrText := stderr
		// Operator guidance for the most common --strict-host-keys
		// failure: unknown host key. ssh prints "Host key
		// verification failed" to stderr; surface a kensa-side
		// hint about how to recover (ssh-keyscan after out-of-band
		// fingerprint check, or fall back to TOFU).
		hint := ""
		if cfg.StrictHostKeys && strings.Contains(raw, "Host key verification failed") {
			hint = " (host key not in ~/.ssh/known_hosts; verify the fingerprint out-of-band, then `ssh-keyscan -H " + cfg.Host + " >> ~/.ssh/known_hosts`, or re-run with --no-strict-host-keys for TOFU)"
		}
		failed := fmt.Errorf("ssh: connect failed: %w (stderr: %s)%s", err, stderrText, hint)
		// ssh may have started this Connect's master before it failed. The
		// check gets its own time limit: ctx may be what ended ssh.
		probe, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if marked, _ := t.checkOwnMaster(probe); marked {
			return refuseOwn(failed)
		}
		return refuseTaken(failed)
	}
	// ssh's message about a taken socket can be silenced (LogLevel QUIET in
	// an ssh_config; the master pins LogLevel, but a wrapper may not pass it
	// on), so the master at the path must also be shown to be this
	// Connect's.
	if marked, err := t.checkOwnMaster(ctx); err != nil {
		if marked {
			return refuseOwn(err)
		}
		return refuseTaken(err)
	}
	if !t.sameSocket() {
		return refuseTaken(errors.New("ssh: control socket changed during ownership check"))
	}
	// Fail fast with an actionable message when sudo can't proceed:
	// either --sudo is set but the host lacks passwordless sudo (no
	// SudoPassword), or a SudoPassword was supplied but rejected.
	// Probe once here instead of letting every remote command fail
	// with a cryptic per-command error.
	if cfg.Sudo {
		if err := t.checkSudo(ctx); err != nil {
			return refuseOwn(err)
		}
	}
	keepPins = true
	return t, nil
}

// checkSudo runs a no-op sudo probe over the established connection so a
// misconfigured host fails fast with one actionable error instead of a
// cryptic failure on every remote command. A clean exit means sudo works.
//
// The probe goes through [Transport.Run], so it uses whichever wrap the
// config selects: `sudo -n` (no SudoPassword) or `sudo -S -p ”` (password
// fed over stdin). The error message is tailored to the path:
//
//   - SudoPassword set, probe fails with a rejected-password signature →
//     the password is wrong/expired.
//   - No SudoPassword, probe fails needing a password/tty → the host lacks
//     passwordless sudo; configure NOPASSWD or supply a sudo password.
//   - Any other failure (not in sudoers, etc.) is surfaced verbatim so it
//     is not mistaken for a kensa bug.
func (t *Transport) checkSudo(ctx context.Context) error {
	res, err := t.Run(ctx, "true")
	if err != nil {
		return err // transport-level error, already wrapped by Run
	}
	if res.ExitCode == 0 {
		return nil
	}
	user := t.cfg.User
	if user == "" {
		user = "the SSH user"
	}
	stderr := strings.TrimSpace(scrubSecrets(t.cfg, res.Stderr))
	if t.cfg.SudoPassword != "" {
		if sudoPasswordRejected(res.Stderr) {
			return fmt.Errorf(
				"sudo password rejected on %s for %s — verify the supplied sudo password is correct and not expired. [sudo: %s]",
				t.cfg.Host, user, stderr)
		}
		return fmt.Errorf("sudo probe on %s failed (exit %d): %s", t.cfg.Host, res.ExitCode, stderr)
	}
	if sudoPasswordRequired(res.Stderr) {
		return fmt.Errorf(
			"sudo on %s requires a password for %s, but no sudo password was supplied. "+
				"Configure passwordless sudo for that user on the target — a NOPASSWD sudoers entry covering the operations kensa runs "+
				"(see the shipped /etc/sudoers.d/ guidance) — supply a sudo password (--sudo-password / HostConfig.SudoPassword), or drop --sudo if root elevation isn't needed. [sudo: %s]",
			t.cfg.Host, user, stderr)
	}
	return fmt.Errorf("sudo probe on %s failed (exit %d): %s", t.cfg.Host, res.ExitCode, stderr)
}

// sudoPasswordRequired reports whether sudo stderr indicates it needed a
// password or terminal — the non-interactive (sudo -n) failure modes.
func sudoPasswordRequired(stderr string) bool {
	s := strings.ToLower(stderr)
	return strings.Contains(s, "password is required") ||
		strings.Contains(s, "a terminal is required") ||
		strings.Contains(s, "no tty present") ||
		strings.Contains(s, "askpass")
}

// sudoPasswordRejected reports whether sudo stderr indicates the supplied
// password was wrong — the `sudo -S` authentication-failure signatures.
func sudoPasswordRejected(stderr string) bool {
	s := strings.ToLower(stderr)
	return strings.Contains(s, "incorrect password") ||
		strings.Contains(s, "sorry, try again") ||
		strings.Contains(s, "1 incorrect password attempt") ||
		strings.Contains(s, "no password was provided")
}

// ControlPathLimit is Kensa's limit on the length of a control socket path.
// The master binds through the /proc alias that prepareBind builds, never
// through the public socket path, and the alias is checked against this
// limit because of how ssh binds: a Unix socket path holds 107 characters,
// and ssh first binds the path plus a 17-character temporary suffix, then
// links it into place. Measured on OpenSSH 9.6p1: a 90-character path
// binds, and a 91-character path fails with "too long for Unix domain
// socket". Clients only connect to the public path, which adds no suffix;
// Connect holds that path to the same limit as Kensa's own bound.
const ControlPathLimit = 90

// socketName is the control socket's name within its private directory.
func socketName(tag string) string {
	if tag == "" {
		return "m"
	}
	return "m-" + tag
}

// connectStderrMax bounds how much of ssh's stderr a failed connect
// reads back into its error.
const connectStderrMax = 64 << 10

// connectStderrFile creates the file the ssh that starts the master
// writes its stderr to: created mode 0600 in dir, this Connect's private
// directory, and unlinked before ssh runs, so only the open descriptors
// reach it and ssh's output never stays on disk. A run killed between the
// create and the unlink leaves the empty file in the directory. Connect
// refuses when the file cannot be created or unlinked; it never falls back
// to a pipe. Tests replace it to reach that refusal.
var connectStderrFile = func(dir string) (*os.File, error) {
	f, err := os.CreateTemp(dir, connectStderrPattern)
	if err != nil {
		return nil, fmt.Errorf("ssh: cannot create a file for ssh's error output in %s: %w", dir, err)
	}
	if err := os.Remove(f.Name()); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("ssh: cannot unlink the file for ssh's error output: %w", err)
	}
	return f, nil
}

// removeConnectStderrFiles removes the connect error files in dir, a
// Connect's private directory, so a refusal before ssh runs can remove the
// directory even when the file's unlink failed.
// The names are matched by prefix, not as a glob, so a directory whose
// path holds glob characters (such as '[') still has its file found.
func removeConnectStderrFiles(dir string) {
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), connectStderrPrefix) {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

// connectStderrPrefix begins the connect error file's name, and
// connectStderrPattern is the os.CreateTemp pattern that makes it.
const (
	connectStderrPrefix  = "kensa-ssh-stderr-"
	connectStderrPattern = connectStderrPrefix + "*"
)

// readConnectStderr reads back what ssh wrote to f: at most
// connectStderrMax bytes, and past that bound one byte less than the longer
// of cfg's passwords, so a password that starts before the bound is read
// whole and scrubWithin can replace it whole.
func readConnectStderr(f *os.File, cfg Config) (string, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	limit := int64(connectStderrMax)
	if n := max(len(cfg.Password), len(cfg.SudoPassword)); n > 0 {
		limit += int64(n) - 1
	}
	b, err := io.ReadAll(io.LimitReader(f, limit))
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// scrubWithin bounds the rendered diagnostic after redacting passwords.
// The input extends past n only to include a password crossing the bound.
func scrubWithin(cfg Config, s string, n int) string {
	if n <= 0 {
		return ""
	}
	if len(s) <= n {
		return boundScrubbed(scrubSecrets(cfg, s), n)
	}
	cut := n
	for _, pw := range []string{cfg.Password, cfg.SudoPassword} {
		if pw == "" {
			continue
		}
		for i := max(0, n-len(pw)+1); i < n; i++ {
			if strings.HasPrefix(s[i:], pw) && i+len(pw) > cut {
				cut = i + len(pw)
			}
		}
	}
	return boundScrubbed(scrubSecrets(cfg, s[:cut]), n)
}

// boundScrubbed does not cut through a redaction marker at the byte limit.
func boundScrubbed(s string, n int) string {
	if len(s) <= n {
		return s
	}
	if n >= 3 {
		for start := max(0, n-2); start < n; start++ {
			if strings.HasPrefix(s[start:], "***") {
				return s[:n-3] + "***"
			}
		}
	}
	return s[:n]
}

// makeSocketDir creates the private directory, mode 0700, that holds one
// Connect's control socket, under base or $TMPDIR. Its name is random, so
// two Connects, in one process or across runs, never share a socket: a
// shared path let one transport's Close end the other's master, and let a
// later run adopt a crashed run's orphan master, which may answer from the
// machine the name reached then. The name is short, so the socket path stays
// within [ControlPathLimit].
func makeSocketDir(base string) (string, error) {
	if base == "" {
		base = os.TempDir()
	}
	for try := 0; try < 8; try++ {
		suffix, err := socketSuffix()
		if err != nil {
			return "", fmt.Errorf("ssh: control socket directory name: %w", err)
		}
		dir := filepath.Join(base, "kensa-"+suffix)
		if err := os.Mkdir(dir, 0o700); err != nil {
			if errors.Is(err, fs.ErrExist) {
				continue
			}
			return "", fmt.Errorf("ssh: control socket directory: %w", err)
		}
		// Mkdir never follows a link at the last component, so dir is the
		// directory just made. A umask or a default ACL can only narrow
		// 0700; the mode check refuses a directory that does not read back
		// as 0700, as on a file system that does not keep Unix modes.
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
			_ = os.Remove(dir)
			return "", fmt.Errorf("ssh: control socket directory %s is not private (mode 0700): %v", dir, err)
		}
		return dir, nil
	}
	return "", fmt.Errorf("ssh: could not create a control socket directory under %s: every name tried was taken", base)
}

// socketSuffix returns the random part of a control socket directory's
// name. Tests replace it to reach a taken name or a fixed path length.
var socketSuffix = func() (string, error) {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// masterRunning is ssh -O check's answer: "Master running (pid=N)".
var masterRunning = regexp.MustCompile(`Master running \(pid=([0-9]+)\)`)

// boundedStderr keeps only the bytes needed for a bounded, redacted
// diagnostic. Write reports all bytes consumed so a noisy child cannot make
// exec fail for a diagnostic limit.
type boundedStderr struct {
	buf   bytes.Buffer
	limit int
}

func (b *boundedStderr) Write(p []byte) (int, error) {
	n := len(p)
	if remaining := b.limit - b.buf.Len(); remaining > 0 {
		_, _ = b.buf.Write(p[:min(n, remaining)])
	}
	return n, nil
}

func (b *boundedStderr) String() string { return b.buf.String() }

// checkOwnMaster asks the master at socketPath for its pid and refuses
// unless that process is this Connect's. With ControlPersist, ssh always
// forks the master after authentication, so the master is not Connect's
// child and its pid is not known in advance. It is identified instead by
// its command line, which carries this Connect's mark, ControlMaster=yes
// and this Connect's socket path. marked reports whether the process
// answering carries the mark: only then may a refusal act through the
// socket or remove it.
func (t *Transport) checkOwnMaster(ctx context.Context) (marked bool, err error) {
	cfg, socketPath, mark := t.cfg, t.socketPath, t.mark
	target := cfg.Host
	if cfg.User != "" {
		target = cfg.User + "@" + cfg.Host
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	args := append([]string{"-O", "check"}, append(sshmux.ClientOptions(socketPath), target)...)
	cmd := exec.CommandContext(ctx, "ssh", args...)
	stderr := boundedStderr{limit: connectStderrMax + max(len(cfg.Password), len(cfg.SudoPassword))}
	cmd.Stderr = &stderr
	cmd.WaitDelay = 250 * time.Millisecond
	runErr := cmd.Run()
	if ctx.Err() != nil {
		// The check was cut off, by the caller or by its own time limit:
		// that is not an answer that no master is there.
		return false, fmt.Errorf("ssh: the check of the master at control socket %s did not finish: %w", socketPath, ctx.Err())
	}
	m := masterRunning.FindStringSubmatch(stderr.String())
	if runErr != nil || m == nil {
		return false, fmt.Errorf("ssh: no master answers at control socket %s after ssh started one; refusing the connection (ssh -O check: %v; stderr: %s)", socketPath, runErr, strings.TrimSpace(scrubWithin(cfg, stderr.String(), connectStderrMax)))
	}
	pid, err := strconv.Atoi(m[1])
	if err != nil {
		return false, fmt.Errorf("ssh: control socket %s: master pid cannot be represented; refusing it", socketPath)
	}
	// A process without this Connect's mark is another's, whatever its
	// options say.
	markedPIDs, err := markedProcesses(mark)
	if err != nil {
		return false, fmt.Errorf("ssh: cannot verify master ownership: %w", err)
	}
	for _, own := range markedPIDs {
		marked = marked || own == pid
	}
	if !marked {
		return false, &otherMasterError{socketPath: socketPath}
	}
	masterPIDs, err := masterProcesses(t.bindPath)
	if err != nil {
		return false, fmt.Errorf("ssh: cannot verify master arguments: %w", err)
	}
	for _, own := range masterPIDs {
		if own == pid {
			return true, nil
		}
	}
	// It carries the mark but not the master's options as Kensa passed
	// them: an ssh that rewrites its arguments. It is this Connect's, and is
	// refused as one.
	return true, fmt.Errorf("ssh: the master answering at control socket %s is not the one this connection started: its command line does not carry ControlMaster=yes and ControlPath as Kensa passed them; refusing it", socketPath)
}

// connectMark is a random mark for one Connect's master command line.
var connectMark = func() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "kensa-connect-" + hex.EncodeToString(b), nil
}

// markArgs puts mark on a master's command line, after -fN, in an option
// that runs nothing: LocalCommand runs only when PermitLocalCommand is yes,
// and the first value of an option wins over any ssh_config.
func markArgs(args []string, mark string) []string {
	out := append([]string{}, args[:1]...)
	out = append(out, "-o", "PermitLocalCommand=no", "-o", "LocalCommand=#"+mark)
	return append(out, args[1:]...)
}

func processMark(arg string) string {
	if value, ok := strings.CutPrefix(arg, "-oLocalCommand=#"); ok {
		return value
	}
	return strings.TrimPrefix(arg, "LocalCommand=#")
}

func carriesMark(args []string, mark string) bool {
	if mark == "" {
		return false
	}
	for _, arg := range args {
		if processMark(arg) == mark {
			return true
		}
	}
	return false
}

func markedProcesses(mark string) ([]int, error) {
	return scanProcesses(context.Background(), func(args []string) bool { return carriesMark(args, mark) })
}

// Probe signal zero on this process before starting a master. A kernel or
// sandbox that denies descriptor signaling cannot guarantee safe cleanup.
var sendProcessSignal = unix.PidfdSendSignal

func probeSignalSupport() error {
	dir, err := os.Open("/proc/self")
	if err != nil {
		return err
	}
	defer dir.Close()
	return sendProcessSignal(int(dir.Fd()), 0, nil, 0)
}

// signalMarked treats a scan as a hint. A /proc/PID directory descriptor
// pins the process for both the ownership check and pidfd_send_signal.
// If that task exits, the descriptor cannot signal a new owner of the PID.
// Never fall back to numeric kill, even on an older or restricted kernel.
func signalMarked(pid int, mark string, sig syscall.Signal) {
	if pid <= 0 || mark == "" {
		return
	}
	dir, err := os.Open(filepath.Join("/proc", strconv.Itoa(pid)))
	if err != nil {
		return
	}
	defer dir.Close()
	info, err := dir.Stat()
	if err != nil {
		return
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != processUID() {
		return
	}
	fd, err := unix.Openat(int(dir.Fd()), "cmdline", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return
	}
	f := os.NewFile(uintptr(fd), "cmdline")
	defer f.Close()
	raw, err := io.ReadAll(f)
	if err != nil || !carriesMark(strings.Split(string(raw), "\x00"), mark) {
		return
	}
	_ = sendProcessSignal(int(dir.Fd()), sig, nil, 0)
}

// otherMasterError is checkOwnMaster's refusal of a master that answers at
// the path but is not a process this Connect started.
type otherMasterError struct {
	socketPath string
}

func (e *otherMasterError) Error() string {
	return fmt.Sprintf("ssh: the master answering at control socket %s is not the one this connection started; refusing it, and leaving it and its socket", e.socketPath)
}

// exitMaster asks the master at socketPath, if any answers, to exit, as
// Close does. Its error is not reported: a refusal already explains itself,
// and with no master there it has nothing to end.
func exitMaster(cfg Config, socketPath string) {
	target := cfg.Host
	if cfg.User != "" {
		target = cfg.User + "@" + cfg.Host
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	args := append([]string{"-O", "exit"}, append(sshmux.ClientOptions(socketPath), target)...)
	_ = exec.CommandContext(ctx, "ssh", args...).Run()
}

// processUID is the user whose processes masterProcesses counts. Tests
// replace it to show that another user's process is never counted.
var processUID = os.Getuid

// masterProcesses lists this user's processes started as a master for
// socketPath: their command line holds ControlMaster=yes and
// ControlPath=socketPath. It reads /proc, so it finds them on Linux only,
// the one OS Kensa runs on.
func masterProcesses(socketPath string) ([]int, error) {
	return scanProcesses(context.Background(), func(args []string) bool {
		master, path := false, false
		for _, arg := range args {
			master = master || arg == "ControlMaster=yes"
			path = path || arg == "ControlPath="+socketPath
		}
		return master && path
	})
}

// scanProcesses lists this user's processes whose arguments match.
func scanProcesses(ctx context.Context, match func([]string) bool) ([]int, error) {
	return scanProcessDir(ctx, "/proc", match)
}

// A process disappearing during a scan is normal. A failed observation
// of a process that may still be running cannot prove termination.
func scanProcessDir(ctx context.Context, root string, match func([]string) bool) ([]int, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	var scanErr error
	uid := processUID()
	var pids []int
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		dir := filepath.Join(root, e.Name())
		info, err := os.Stat(dir)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ESRCH) {
				scanErr = err
			}
			continue
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			scanErr = errors.New("process owner unavailable")
			continue
		}
		if int(st.Uid) != uid {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, "cmdline"))
		if err != nil {
			if errors.Is(err, syscall.ESRCH) {
				continue
			}
			if errors.Is(err, fs.ErrNotExist) {
				if _, statErr := os.Stat(dir); errors.Is(statErr, fs.ErrNotExist) {
					continue
				}
			}
			scanErr = err
			continue
		}
		if match(strings.Split(string(raw), "\x00")) {
			pids = append(pids, pid)
		}
	}
	return pids, scanErr
}

// endSelected sends the first signal to each process list returns, scanning every
// 20 ms until two scans in a row return none, and after 2 s sends SIGKILL
// to any process the last scan still returned. One empty scan is not taken
// as proof that none is left: while a process is in execve, its
// /proc/<pid>/cmdline reads empty, so a scan can miss a process that is
// starting (observed with a stand-in master that a shell forks and then
// execs). SIGKILL goes only to a process the last scan returned, never to a
// pid only remembered from an earlier scan, which may have been reused.
func endSelected(mark string, list func() []int, first syscall.Signal) {
	if mark == "" {
		return
	}

	empty := 0
	var pids []int
	for end := time.Now().Add(2 * time.Second); ; {
		pids = list()
		if len(pids) == 0 {
			empty++
		} else {
			empty = 0
		}
		for _, pid := range pids {
			signalMarked(pid, mark, first)
		}
		if empty >= 2 || !time.Now().Before(end) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	for _, pid := range pids {
		signalMarked(pid, mark, syscall.SIGKILL)
	}
}

// MasterIdleLimit is how long a ControlMaster stays up with no client
// (ssh's ControlPersist). A client of the master never connects on its own,
// so a master that expired mid-run leaves every later command failing with
// [ErrConnectionLost]. In agent mode the agent's Apply runs on its own
// connection while the run's other masters sit idle, so the limit must
// outlast the longest Apply: the corpus's longest is aide --init, which
// hashes every file under the system trees. An estimate scaled from one
// workstation's file count, not a measurement, puts that at about 430,000
// files and 23 GB, some 8 minutes at 50 MB/s; four hours covers about
// 700 GB at that rate. The same limit bounds how long a master left behind
// by a crashed or interrupted run (Ctrl-C, SIGTERM) stays up: four hours,
// where it was ten minutes before.
// Its random socket name keeps a later run from adopting it.
//
// The limit does not bound drops outside ssh: a NAT gateway or firewall
// that drops an idle connection, or an sshd that ends idle clients
// (ClientAliveCountMax 0 or UnusedConnectionTimeout). The master sends a
// keepalive every [MasterAliveInterval], which keeps a middlebox's idle
// timer from expiring, and ends after [MasterAliveCountMax] missed replies,
// so a dropped connection fails closed within minutes.
const MasterIdleLimit = 4 * time.Hour

// MasterAliveInterval and MasterAliveCountMax are the master's ssh
// ServerAliveInterval and ServerAliveCountMax.
const (
	MasterAliveInterval = 60 * time.Second
	MasterAliveCountMax = 3
)

// masterArgs assembles the `ssh -fN` argument list for establishing
// the ControlMaster connection.
func masterArgs(cfg Config, socketPath string) []string {
	hostKeyPolicy := "accept-new"
	if cfg.StrictHostKeys {
		hostKeyPolicy = "yes"
	}
	args := []string{
		"-fN",
		"-o", "ControlMaster=yes",
		"-o", "ControlPath=" + socketPath,
		// ssh reports a taken socket ("disabling multiplexing") at log
		// level ERROR; an ssh_config LogLevel QUIET would hide it.
		"-o", "LogLevel=ERROR",
		"-o", "ControlPersist=" + strconv.Itoa(int(MasterIdleLimit.Seconds())),
		"-o", "ServerAliveInterval=" + strconv.Itoa(int(MasterAliveInterval.Seconds())),
		"-o", "ServerAliveCountMax=" + strconv.Itoa(MasterAliveCountMax),
		"-o", "StrictHostKeyChecking=" + hostKeyPolicy,
		"-o", "ConnectTimeout=" + strconv.Itoa(int(cfg.ConnectTimeout.Seconds())),
		"-p", strconv.Itoa(cfg.Port),
	}
	if cfg.StrictHostKeys {
		// OpenSSH 8.5+ defaults UpdateHostKeys=yes which silently
		// learns rotated keys from the server; under strict policy
		// we want any key change to surface as a connect failure.
		args = append(args, "-o", "UpdateHostKeys=no")
	}
	if cfg.KeyPath != "" {
		args = append(args, "-i", cfg.KeyPath)
		args = append(args, "-o", "IdentitiesOnly=yes")
	}
	target := cfg.Host
	if cfg.User != "" {
		target = cfg.User + "@" + cfg.Host
	}
	args = append(args, target)
	return args
}

// reuseArgs assembles the per-command argument list that reuses the
// existing ControlMaster socket. The command never opens a connection of
// its own: with the socket gone it fails as a transport loss
// ([sshmux.ClientOptions]).
func (t *Transport) reuseArgs() []string {
	args := append(sshmux.ClientOptions(t.socketPath), "-p", strconv.Itoa(t.cfg.Port))
	return append(args, t.target())
}

func (t *Transport) target() string {
	if t.cfg.User != "" {
		return t.cfg.User + "@" + t.cfg.Host
	}
	return t.cfg.Host
}

// scpArgs assembles an scp argument list over the existing ControlMaster
// socket, with the same no-direct-connection options as reuseArgs.
func (t *Transport) scpArgs(from, to string) []string {
	return append(sshmux.ClientOptions(t.socketPath), "-P", strconv.Itoa(t.cfg.Port), from, to)
}

// Run executes cmd on the target host and returns the result. If the
// transport is closed, ssh cannot start or report a status, or ssh exits
// 255 or dies by signal, Run returns nil and wraps [ErrConnectionLost].
//
// The command is wrapped via [sudoWrap] so it runs in a clean environment
// whatever the login shell's startup file sets: `exec /usr/bin/env -i
// PATH=... /bin/sh -c 'umask 022; ...'`, or with sudo `... sudo -n
// /usr/bin/env -i PATH=... /bin/sh -c 'umask 022; ...'` (non-interactive
// — a password prompt fails immediately) or the same with `sudo -S -p ”`
// and the password fed over stdin. The exact forms are in
// [targetenv.Remote]. The password is never placed in argv; see [sudoWrap].
func (t *Transport) Run(ctx context.Context, command string) (*api.CommandResult, error) {
	return t.run(ctx, command, t.cfg.Sudo, t.cfg.SudoPassword)
}

// RunAsLogin runs a bootstrap staging command as the user that scp runs
// as. It reuses the same verified connection and clean target environment.
func (t *Transport) RunAsLogin(ctx context.Context, command string) (*api.CommandResult, error) {
	return t.run(ctx, command, false, "")
}

func (t *Transport) run(ctx context.Context, command string, sudo bool, password string) (result *api.CommandResult, runErr error) {
	notSent := false
	defer func() {
		if notSent {
			completion.NotSent(ctx, runErr)
			return
		}
		classifyRemoteCompletion(ctx, result, runErr)
	}()
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		notSent = true // no ssh process starts for this call
		return nil, &clientFailure{"ssh: transport is closed, command not sent", errors.Join(ErrConnectionLost, ctx.Err())}
	}
	t.mu.Unlock()

	command, stdin := sudoWrap(command, sudo, password)

	args := append(t.reuseArgs(), command)
	cmd := exec.CommandContext(ctx, "ssh", args...)
	if stdin != "" {
		// The sudo password rides the ssh subprocess's stdin pipe only.
		// It is not in argv (not /proc-visible) and not captured into
		// stdout/stderr, so it cannot reach recorded evidence.
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	start := time.Now()
	err := runClient(cmd)
	duration := time.Since(start)

	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			// Cmd.Run leaves Process nil only when Start failed. Once
			// started, losing the status cannot rule out remote changes.
			notSent = cmd.Process == nil
			reason := "no exit status, remote completion unknown"
			if notSent {
				reason = "client did not start, command not sent"
			}
			ctxErr := ctx.Err()
			if ctxErr != nil && !errors.Is(err, ctxErr) {
				reason += " (" + ctxErr.Error() + ")"
			}
			msg := fmt.Sprintf("ssh: %s: %s (stderr: %s)", reason,
				oneLine(scrubSecrets(t.cfg, err.Error())), oneLine(scrubSecrets(t.cfg, stderr.String())))
			return nil, &clientFailure{msg, errors.Join(ErrConnectionLost, err, ctxErr)}
		}
	}
	if exitCode == 255 || exitCode < 0 {
		// ssh exits 255 when the connection fails or is lost, including
		// when the ControlMaster is gone or refuses a session and the
		// client may not connect on its own; a negative code means ssh was
		// ended by a signal. Neither is the command's answer: a check would
		// read it as the host's state.
		if ctx.Err() != nil {
			// The caller's deadline or cancellation ended ssh: the error
			// says so, and wraps the context's error as well. Only the
			// local ssh is ended; with a master, the remote command can
			// still run to completion.
			return nil, fmt.Errorf("ssh: run %q: the caller's deadline or cancellation ended ssh before its result arrived (%w); the command may still have run to completion, so its result is unknown: %w (stderr: %s)", command, ctx.Err(), ErrConnectionLost, oneLine(scrubSecrets(t.cfg, stderr.String())))
		}
		return nil, fmt.Errorf("ssh: run %q: %s: %w (stderr: %s)", command, lostReason(exitCode), ErrConnectionLost, oneLine(scrubSecrets(t.cfg, stderr.String())))
	}

	return &api.CommandResult{
		ExitCode: exitCode,
		Stdout:   trimNewline(stdout.String()),
		Stderr:   trimNewline(stderr.String()),
		Duration: duration,
	}, nil
}

// clientFailure keeps the displayed diagnostic separate from the original
// causes. In particular, the no-answer sentinel's text would imply that
// even a command refused before startup could have run.
type clientFailure struct {
	message string
	cause   error
}

func (e *clientFailure) Error() string { return e.message }
func (e *clientFailure) Unwrap() error { return e.cause }

// runClient runs one of Run's ssh clients. Tests replace it to reach the
// branch where the client ends without an exit status after writing to its
// stderr, which no stand-in ssh reaches reliably.
var runClient = func(cmd *exec.Cmd) error { return cmd.Run() }

// lostReason says why Run has no result for an ssh exit of 255 or a
// signal. A remote command that itself exits 255, or that a signal ended,
// cannot be told apart from a lost connection, so the message names each.
func lostReason(exitCode int) string {
	if exitCode < 0 {
		return "ssh was ended by a signal before the command's result arrived"
	}
	return "ssh exited 255: the connection failed, was lost or refused the session, or the remote command itself exited 255 or was ended by a signal"
}

// oneLine joins the lines of ssh's stderr with "; ", so an error that
// carries it prints as one line in a result table.
func oneLine(s string) string {
	var lines []string
	for _, l := range strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == '\r' }) {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	return strings.Join(lines, "; ")
}

// ErrConnectionLost marks any Run without an answer, including a refusal
// before startup or a missing status. When ssh exits 255 or is ended by
// a signal, the connection to the host may have failed, been lost or refused the
// session, so whether the command ran, and what it returned, is unknown. A
// remote command that itself exits 255, or a remote command a signal ends,
// cannot be told apart from that, so it is reported the same way; callers
// fail closed on it and never read it as the command's result.
var ErrConnectionLost = completion.ErrConnectionLost

func classifyRemoteCompletion(ctx context.Context, result *api.CommandResult, runErr error) {
	switch {
	case runErr != nil:
		completion.Unknown(ctx, runErr)
	case result == nil || result.ExitCode < 0 || result.ExitCode == 255:
		completion.Unknown(ctx, fmt.Errorf("ssh: remote completion not established: result=%v", result))
	default:
		completion.Acknowledge(ctx)
	}
}

// Put uploads a local file to remotePath on the target host. The mode
// is applied via chmod after upload.
//
// Implementation uses scp(1) over the existing ControlMaster socket so
// the upload reuses the multiplexed connection, and never opens one of its
// own.
func (t *Transport) Put(ctx context.Context, localPath, remotePath string, mode fs.FileMode) (putErr error) {
	notSent := false
	defer func() {
		switch {
		case notSent:
			completion.NotSent(ctx, putErr)
		case putErr != nil:
			completion.Unknown(ctx, putErr)
		default:
			completion.Acknowledge(ctx)
		}
	}()
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		notSent = true // no scp process starts for this call
		return errors.New("ssh: transport is closed")
	}
	t.mu.Unlock()

	cmd := exec.CommandContext(ctx, "scp", t.scpArgs(localPath, t.target()+":"+remotePath)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("ssh: scp upload %s -> %s: %w (stderr: %s)", localPath, remotePath, err, scrubSecrets(t.cfg, stderr.String()))
	}

	// Apply mode via a chmod follow-up.
	chmodCmd := fmt.Sprintf("chmod %o %s", mode.Perm(), shellQuote(remotePath))
	if _, err := t.Run(ctx, chmodCmd); err != nil {
		return fmt.Errorf("ssh: chmod after upload: %w", err)
	}
	return nil
}

// Get downloads remotePath to localPath via scp over the existing
// ControlMaster socket.
func (t *Transport) Get(ctx context.Context, remotePath, localPath string) (getErr error) {
	notSent := false
	defer func() {
		switch {
		case notSent:
			completion.NotSent(ctx, getErr)
		case getErr != nil:
			completion.Unknown(ctx, getErr)
		default:
			completion.Acknowledge(ctx)
		}
	}()
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		notSent = true // no scp process starts for this call
		return errors.New("ssh: transport is closed")
	}
	t.mu.Unlock()

	cmd := exec.CommandContext(ctx, "scp", t.scpArgs(t.target()+":"+remotePath, localPath)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("ssh: scp download %s -> %s: %w (stderr: %s)", remotePath, localPath, err, scrubSecrets(t.cfg, stderr.String()))
	}
	return nil
}

// ControlChannelSensitive reports whether the engine's deadman-timer
// subsystem has flagged the in-flight transaction as
// control-channel-affecting. Set via [Transport.SetControlChannelSensitive]
// before the relevant transaction begins.
func (t *Transport) ControlChannelSensitive() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.ccSensitive
}

// SetControlChannelSensitive flips the flag. The engine calls this
// when pre-flight detects a mechanism in the transaction that could
// disrupt SSH, networking, PAM, or firewall state.
func (t *Transport) SetControlChannelSensitive(v bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.ccSensitive = v
}

// BeginTransactionCall supplies internal acknowledgment tracking without
// changing api.Transport or hiding the connection's optional capabilities.
func (t *Transport) BeginTransactionCall(ctx context.Context) (context.Context, func() (bool, error)) {
	return completion.Begin(ctx)
}

// Close ends this connection and reports incomplete cleanup. Subsequent
// calls return the same result without issuing another exit.
func (t *Transport) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.closed {
		t.closed = true
		t.closeErr = t.cleanup()
	}
	return t.closeErr
}

func (t *Transport) cleanup() error {
	if t.mark == "" {
		// A transport not created by Connect has no ownership proof. Its
		// path and any master answering there belong to someone else.
		return nil
	}

	defer t.releasePins()
	// Only the original socket can receive exit. Check again because a
	// successful Connect may be followed by a failed sudo probe or a
	// replacement before Close.
	owned := false
	if t.sameSocket() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		marked, _ := t.checkOwnMaster(ctx)
		cancel()
		if marked && t.sameSocket() {
			owned = true
			exitMaster(t.cfg, fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), t.socket.Fd()))
		}
	}
	err := t.endMarked(!owned || !t.sameSocket())
	if owned {
		if e := removePinned(t.socketPath, t.socket, false); e != nil {
			return errors.Join(err, fmt.Errorf("ssh: control socket remains after cleanup: %w", e))
		}
	} else if _, e := os.Lstat(t.socketPath); !errors.Is(e, fs.ErrNotExist) {
		return errors.Join(err, errors.New("ssh: cannot confirm control socket ownership"))
	}
	if t.socketDir != "" {
		if e := removePinned(t.socketDir, t.dir, true); e != nil {
			return errors.Join(err, fmt.Errorf("ssh: control directory remains after cleanup: %w", e))
		}
	}
	return err
}

func pinSocket(path string) *os.File {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil
	}
	return os.NewFile(uintptr(fd), path)
}

func (t *Transport) sameSocket() bool {
	if t.socket == nil {
		return false
	}
	if t.dir != nil {
		if same, _ := matchesPin(t.socketDir, t.dir); !same {
			return false
		}
	}
	same, _ := matchesPin(t.socketPath, t.socket)
	return same
}

// OpenSSH handles SIGTERM by unlinking its configured path. If the path
// no longer belongs to this master, bypass that handler.
func (t *Transport) endMarked(unsafePath bool) error {
	first := syscall.SIGTERM
	if unsafePath {
		first = syscall.SIGKILL
	}
	err := endObserved(t.mark, first, markedProcesses)
	if err != nil {
		t.retainBindSlot()
	}
	return err
}

func endObserved(mark string, first syscall.Signal, list func(string) ([]int, error)) error {
	var scanErr error
	endSelected(mark, func() []int {
		pids, err := list(mark)
		if err != nil {
			scanErr = err
		}
		return pids
	}, first)
	pids, err := list(mark)
	if err != nil {
		scanErr = err
	}
	if scanErr != nil {
		return fmt.Errorf("ssh: could not confirm termination of a marked master: %w", scanErr)
	}
	if len(pids) != 0 {
		return errors.New("ssh: could not confirm termination of a marked master")
	}
	return nil
}

// scrubSecrets replaces each of cfg's passwords in s with "***". Every error
// the transport builds from the output of an ssh, sshpass or scp process
// passes that output through here first. It is defense in depth: sshpass
// 1.06 and later do not print the password, and Kensa runs sudo with an
// empty prompt, but verbose ssh output, another sshpass or a remote program
// could print one. A command's own stderr in a result is the host's answer,
// not an error, and is left as it is.
//
// Every occurrence of each password is found in s before anything is
// replaced, overlaps included, and each run of overlapping or adjacent
// occurrences becomes one "***". Replacing one password first would break
// a copy of the other when one contains the other or they overlap, and
// leave the rest of it in clear.
//
// Output can also end partway through a password, when ssh is ended or
// stops while it prints one: what was printed is then only the password's
// first bytes, which no whole match finds. So the longest end of s, from one
// byte up, that is the start of either password is replaced too. Its cost:
// output that ends, by chance, with the first bytes of a password shows ***
// in their place, which hides a few bytes of diagnostic text and never shows
// a password. The end checked is s's own; no trailing whitespace is removed
// first, since output cut inside a password ends at the cut.
func scrubSecrets(cfg Config, s string) string {
	type span struct{ start, end int }
	var spans []span
	for _, pw := range []string{cfg.Password, cfg.SudoPassword} {
		if pw == "" {
			continue
		}
		for i := 0; i+len(pw) <= len(s); {
			j := strings.Index(s[i:], pw)
			if j < 0 {
				break
			}
			spans = append(spans, span{i + j, i + j + len(pw)})
			i += j + 1
		}
		for k := min(len(pw)-1, len(s)); k > 0; k-- {
			if strings.HasSuffix(s, pw[:k]) {
				spans = append(spans, span{len(s) - k, len(s)})
				break
			}
		}
	}
	if len(spans) == 0 {
		return s
	}
	sort.Slice(spans, func(a, b int) bool { return spans[a].start < spans[b].start })
	var out strings.Builder
	last := 0
	for k := 0; k < len(spans); {
		start, end := spans[k].start, spans[k].end
		for k++; k < len(spans) && spans[k].start <= end; k++ {
			if spans[k].end > end {
				end = spans[k].end
			}
		}
		out.WriteString(s[last:start])
		out.WriteString("***")
		last = end
	}
	out.WriteString(s[last:])
	return out.String()
}

// trimNewline strips a single trailing \n from s. Matches the
// convention from [api.CommandResult] field comments.
func trimNewline(s string) string {
	if n := len(s); n > 0 && s[n-1] == '\n' {
		return s[:n-1]
	}
	return s
}

// sudoWrap returns the command to execute on the host and the stdin
// payload to feed it. It is a pure function so the wrapping (and the
// invariant that the password never enters the command string) is
// unit-testable without a live host. Each form starts the command from
// env -i with a fixed PATH ([targetenv.Remote]), so nothing the login
// shell sets reaches it:
//
//   - sudo off              → ("exec E /bin/sh -c 'umask 022; <command>'", "")
//   - sudo on, no password  → ("exec E sudo -n E /bin/sh -c 'umask 022; <command>'", "")
//   - sudo on, with password→ ("exec E sudo -S -p ” E /bin/sh -c 'umask 022; <command>'", password+"\n")
//
// where E is `/usr/bin/env -i PATH=...`; sudo is started from a clean
// environment and starts the shell from one again.
//
// In the password case the secret is returned ONLY as the stdin payload,
// never interpolated into the returned command string — so it stays out
// of argv, /proc, and any captured stdout/stderr. `-p ”` suppresses
// sudo's prompt so the success path writes nothing to stderr. sudo
// consumes the single password line; the wrapped command then sees EOF
// on stdin (compliance checks do not read stdin).
func sudoWrap(command string, sudo bool, sudoPassword string) (wrapped, stdin string) {
	if !sudo {
		return targetenv.Remote(command, false, false), ""
	}
	if sudoPassword != "" {
		return targetenv.Remote(command, true, true), sudoPassword + "\n"
	}
	return targetenv.Remote(command, true, false), ""
}

// SudoArgument returns the longest single argument the remote shell can
// receive for command: the sudo-with-password form of [sudoWrap]. Each
// single quote in command grows by three bytes, and the env -i prefix adds
// a fixed length. The kernel's single-argument limit applies to this, not
// to the bare command. No handler calls it: the find-based file_permissions
// handler charges the quote growth itself (sudoCost) against a budget that
// leaves room for the prefix, and one of its tests measures its commands
// through this function.
func SudoArgument(command string) string {
	wrapped, _ := sudoWrap(command, true, "x")
	return wrapped
}

// shellQuote wraps s in single quotes for safe inclusion in a
// `sudo … sh -c` argument or chmod path. Embedded single quotes are
// escaped via the standard '\” idiom.
func shellQuote(s string) string {
	return "'" + replaceAll(s, "'", `'\''`) + "'"
}

// replaceAll is a tiny helper to avoid pulling strings just for
// strings.ReplaceAll in this otherwise stdlib-heavy file.
func replaceAll(s, old, new string) string {
	out := make([]byte, 0, len(s))
	for {
		i := indexOf(s, old)
		if i < 0 {
			out = append(out, s...)
			return string(out)
		}
		out = append(out, s[:i]...)
		out = append(out, new...)
		s = s[i+len(old):]
	}
}

// indexOf returns the position of substr in s, or -1.
func indexOf(s, substr string) int {
	if substr == "" {
		return 0
	}
	for i := 0; i+len(substr) <= len(s); i++ {
		if s[i:i+len(substr)] == substr {
			return i
		}
	}
	return -1
}

// Compile-time assertion: *Transport satisfies [api.Transport].
var _ api.Transport = (*Transport)(nil)
