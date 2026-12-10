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
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/completion"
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
	// SocketDir is the directory where the ControlMaster socket
	// lives. Empty means $TMPDIR (typically /tmp).
	SocketDir string

	// SocketTag distinguishes this transport's ControlMaster socket from
	// another transport's to the SAME host in the same process. Empty means
	// the shared, untagged socket.
	//
	// Without it, two transports to one host collide: the socket name is
	// user@host:port plus the pid, all of which they share, so the second
	// Close tears down the first one's master. That is fine when both are
	// short-lived command runners, and it is not fine when something is
	// multiplexing a long-lived session over the master, which is exactly what
	// the agent dispatcher does. Tag the connection the agent rides on so only
	// its owner can end it.
	SocketTag string
}

// Transport is the active SSH session backed by a ControlMaster
// process. Each transport owns one persistent connection; subsequent
// [Transport.Run] calls multiplex over it.
type Transport struct {
	cfg        Config
	socketPath string

	mu     sync.Mutex
	closed bool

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
// The value is the INSTANCE path, which embeds the pid, so callers must ask the
// live transport rather than recomputing it.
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

	socketPath := computeSocketPath(cfg)

	// Establish the master connection in background mode with -fN so
	// no remote command runs; the connection persists for ControlPersist
	// after the foreground client exits.
	args := masterArgs(cfg, socketPath)
	bin := "ssh"
	if cfg.Password != "" {
		// Wrap in sshpass for password-auth hosts. -e reads the
		// password from the SSHPASS environment variable; passing
		// it via -p would expose it in /proc/.../cmdline.
		if _, err := exec.LookPath("sshpass"); err != nil {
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
	stderrFile, err := connectStderrFile(cfg.SocketDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = stderrFile.Close() }()
	cmd.Stderr = stderrFile

	if err := cmd.Run(); err != nil {
		stderrText, rerr := readConnectStderr(stderrFile, cfg.Password)
		if rerr != nil {
			stderrText = "ssh's error output could not be read: " + rerr.Error()
		}
		// Defense-in-depth: scrub the password from any stderr we
		// echo back to the operator. sshpass v1.06+ doesn't echo
		// SSHPASS itself, but verbose ssh debug output or future
		// sshpass behavior could surface fragments.
		if cfg.Password != "" {
			stderrText = strings.ReplaceAll(stderrText, cfg.Password, "***")
		}
		// Operator guidance for the most common --strict-host-keys
		// failure: unknown host key. ssh prints "Host key
		// verification failed" to stderr; surface a kensa-side
		// hint about how to recover (ssh-keyscan after out-of-band
		// fingerprint check, or fall back to TOFU).
		hint := ""
		if cfg.StrictHostKeys && strings.Contains(stderrText, "Host key verification failed") {
			hint = " (host key not in ~/.ssh/known_hosts; verify the fingerprint out-of-band, then `ssh-keyscan -H " + cfg.Host + " >> ~/.ssh/known_hosts`, or re-run with --no-strict-host-keys for TOFU)"
		}
		return nil, fmt.Errorf("ssh: connect failed: %w (stderr: %s)%s", err, stderrText, hint)
	}
	t := &Transport{cfg: cfg, socketPath: socketPath}
	// Fail fast with an actionable message when sudo can't proceed:
	// either --sudo is set but the host lacks passwordless sudo (no
	// SudoPassword), or a SudoPassword was supplied but rejected.
	// Probe once here instead of letting every remote command fail
	// with a cryptic per-command error.
	if cfg.Sudo {
		if err := t.checkSudo(ctx); err != nil {
			_ = t.Close()
			return nil, err
		}
	}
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
	stderr := strings.TrimSpace(res.Stderr)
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

// computeSocketPath generates a deterministic socket path for the
// given config. The pid is included so concurrent transports against
// the same host from different processes do not collide.
func computeSocketPath(cfg Config) string {
	user := cfg.User
	if user == "" {
		user = os.Getenv("USER")
	}
	name := fmt.Sprintf("kensa-%s@%s:%d-%d", user, cfg.Host, cfg.Port, os.Getpid())
	if cfg.SocketTag != "" {
		name += "-" + cfg.SocketTag
	}
	return filepath.Join(cfg.SocketDir, name)
}

// connectStderrMax bounds how much of ssh's stderr a failed connect
// reads back into its error.
const connectStderrMax = 64 << 10

// connectStderrFile creates the file the ssh that starts the master
// writes its stderr to: created mode 0600 in dir, and unlinked at once,
// so only the open descriptors reach it. Connect refuses when the file
// cannot be created or unlinked; it never falls back to a pipe.
func connectStderrFile(dir string) (*os.File, error) {
	f, err := os.CreateTemp(dir, "kensa-ssh-stderr-*")
	if err != nil {
		return nil, fmt.Errorf("ssh: cannot create a file for ssh's error output in %s: %w", dir, err)
	}
	if err := os.Remove(f.Name()); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("ssh: cannot unlink the file for ssh's error output: %w", err)
	}
	return f, nil
}

// readConnectStderr reads back what ssh wrote to f, scrubs password from
// it, and returns at most connectStderrMax bytes of the output. It reads
// len(password)-1 bytes past the bound, so a password that starts before
// the bound is scrubbed whole rather than cut.
func readConnectStderr(f *os.File, password string) (string, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	limit := int64(connectStderrMax)
	if password != "" {
		limit += int64(len(password)) - 1
	}
	b, err := io.ReadAll(io.LimitReader(f, limit))
	if err != nil {
		return "", err
	}
	return scrubWithin(string(b), password, connectStderrMax), nil
}

// scrubWithin replaces each password in s that starts within the first
// n bytes with "***", and drops everything from byte n of s on.
func scrubWithin(s, password string, n int) string {
	if password == "" {
		if len(s) > n {
			return s[:n]
		}
		return s
	}
	var out strings.Builder
	for i := 0; i < len(s) && i < n; {
		if strings.HasPrefix(s[i:], password) {
			out.WriteString("***")
			i += len(password)
			continue
		}
		out.WriteByte(s[i])
		i++
	}
	return out.String()
}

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
		"-o", "ControlPersist=600",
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
// existing ControlMaster socket.
func (t *Transport) reuseArgs() []string {
	args := []string{
		"-o", "ControlPath=" + t.socketPath,
		"-p", strconv.Itoa(t.cfg.Port),
	}
	target := t.cfg.Host
	if t.cfg.User != "" {
		target = t.cfg.User + "@" + t.cfg.Host
	}
	args = append(args, target)
	return args
}

// Run executes cmd on the target host and returns the result.
//
// When the transport is configured with sudo, the command is wrapped
// via [sudoWrap]: `sudo -n sh -c '...'` (non-interactive — a password
// prompt fails immediately) when no sudo password is configured, or
// `sudo -S -p ” sh -c '...'` with the password fed over stdin when one
// is. The password is never placed in argv; see [sudoWrap].
func (t *Transport) Run(ctx context.Context, command string) (result *api.CommandResult, runErr error) {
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
		return nil, errors.New("ssh: transport is closed")
	}
	t.mu.Unlock()

	command, stdin := sudoWrap(command, t.cfg.Sudo, t.cfg.SudoPassword)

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
	err := cmd.Run()
	duration := time.Since(start)

	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			// Transport-level error (cannot reach host, socket gone).
			return nil, fmt.Errorf("ssh: run %q: %w (stderr: %s)", command, err, stderr.String())
		}
	}

	return &api.CommandResult{
		ExitCode: exitCode,
		Stdout:   trimNewline(stdout.String()),
		Stderr:   trimNewline(stderr.String()),
		Duration: duration,
	}, nil
}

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
// the upload reuses the multiplexed connection.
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

	target := t.cfg.Host
	if t.cfg.User != "" {
		target = t.cfg.User + "@" + t.cfg.Host
	}
	args := []string{
		"-o", "ControlPath=" + t.socketPath,
		"-P", strconv.Itoa(t.cfg.Port),
		localPath,
		target + ":" + remotePath,
	}
	cmd := exec.CommandContext(ctx, "scp", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("ssh: scp upload %s -> %s: %w (stderr: %s)", localPath, remotePath, err, stderr.String())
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

	target := t.cfg.Host
	if t.cfg.User != "" {
		target = t.cfg.User + "@" + t.cfg.Host
	}
	args := []string{
		"-o", "ControlPath=" + t.socketPath,
		"-P", strconv.Itoa(t.cfg.Port),
		target + ":" + remotePath,
		localPath,
	}
	cmd := exec.CommandContext(ctx, "scp", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("ssh: scp download %s -> %s: %w (stderr: %s)", remotePath, localPath, err, stderr.String())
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

// Close terminates the ControlMaster connection and removes the
// control socket. Safe to call multiple times.
func (t *Transport) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	t.mu.Unlock()

	target := t.cfg.Host
	if t.cfg.User != "" {
		target = t.cfg.User + "@" + t.cfg.Host
	}
	args := []string{
		"-O", "exit",
		"-o", "ControlPath=" + t.socketPath,
		target,
	}
	// Best-effort: if the ControlMaster already exited (timed out),
	// the exit command returns non-zero; we still try to clean up the
	// socket file.
	_ = exec.Command("ssh", args...).Run()
	_ = os.Remove(t.socketPath)
	return nil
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
// unit-testable without a live host.
//
//   - sudo off              → (command, "")
//   - sudo on, no password  → ("sudo -n sh -c '<command>'", "")
//   - sudo on, with password→ ("sudo -S -p ” sh -c '<command>'", password+"\n")
//
// In the password case the secret is returned ONLY as the stdin payload,
// never interpolated into the returned command string — so it stays out
// of argv, /proc, and any captured stdout/stderr. `-p ”` suppresses
// sudo's prompt so the success path writes nothing to stderr. sudo
// consumes the single password line; the wrapped command then sees EOF
// on stdin (compliance checks do not read stdin).
func sudoWrap(command string, sudo bool, sudoPassword string) (wrapped, stdin string) {
	if !sudo {
		return command, ""
	}
	if sudoPassword != "" {
		return "sudo -S -p '' sh -c " + shellQuote(command), sudoPassword + "\n"
	}
	return "sudo -n sh -c " + shellQuote(command), ""
}

// SudoArgument returns the single argument the remote shell receives for
// command under --sudo: command quoted into `sudo -n sh -c '…'`. Each single
// quote in command grows by three bytes. The kernel's single-argument limit
// applies to this, not to the bare command. No handler calls it: the
// find-based file_permissions handler charges the same growth itself
// (sudoCost), and one of its tests measures its commands through this
// function.
func SudoArgument(command string) string {
	wrapped, _ := sudoWrap(command, true, "")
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
