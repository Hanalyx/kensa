// Agent-mode lifecycle setup. L-014b deliverable per spec
// agent-cli-env-var.
//
// **What this does.** Encapsulates the bootstrap + spawn +
// open + handshake lifecycle so cmd/kensa/main.go's
// runRemediate path doesn't have to inline every step:
//
//   1. bootstrap.EnsureAgent → cachePath on target
//   2. spawn `ssh <user>@<host> <cachePath> agent --stdio`
//      as exec.Cmd; pipe stdin/stdout to/from the AgentClient
//   3. client.Open on the pipes
//   4. client.Handshake; abort with clear stderr on
//      ErrIncompatibleProtocol
//   5. return *Client + cleanup closure that, on engine
//      completion, runs client.Close, cmd.Wait, and surfaces
//      non-zero subprocess exit codes.
//
// **Testability.** The SSH command-builder is injectable
// (`SSHCommandFunc`). Tests pass a function that exec's
// the local kensa binary directly, bypassing the SSH wire
// entirely. Live-host integration ships separately when
// CI has a real SSH-able target.

package dispatcher

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/agent/bootstrap"
	"github.com/Hanalyx/kensa/internal/agent/client"
	"github.com/Hanalyx/kensa/internal/transport/sshmux"
)

// Options configures OpenAgent. Zero value works for the
// default production path (ssh subprocess to <host>).
type Options struct {
	// LocalBinary is the path to the kensa binary the
	// controller side is running. EnsureAgent SHA-hashes
	// this for cache-keying and pushes if absent on target.
	// If empty, defaults to os.Args[0].
	LocalBinary string

	// SSHCommandFunc builds the exec.Cmd that runs
	// `<remotePath> agent --stdio` on the target. Default
	// builds `ssh <user>@<host> <remotePath> agent --stdio`.
	// Tests inject a function that exec's the local kensa
	// binary directly, bypassing SSH.
	SSHCommandFunc func(ctx context.Context, user, host, remotePath string) *exec.Cmd

	// Stderr is the operator-visible diagnostic sink for
	// the agent-mode announce line and any bootstrap
	// errors. Defaults to os.Stderr. File sinks keep direct subprocess
	// descriptor wiring. Other sinks serialize this session's writes,
	// including subprocess forwarding. Callers sharing an unsafe sink with
	// other sessions or writers must coordinate those accesses. Read it
	// only after cleanup, or use a synchronized snapshot method.
	Stderr io.Writer

	// User is the SSH user for the target connection.
	// Empty means "current user" (per ssh's default).
	User string

	// Sudo controls whether the agent invocation runs under
	// `sudo -n` on the target. Pre-B1 (2026-05-13) the
	// agent always ran as the SSH user; that worked when the
	// SSH user was root but broke for the documented
	// security model of "unprivileged SSH user + sudo for
	// privileged ops" because the agent binary lives in
	// `/var/cache/kensa/` (root-owned) and the non-root SSH
	// user can't enter the cache dir to exec the binary.
	// Setting Sudo=true prefixes the invocation with
	// `sudo -n` so sudo elevates BEFORE the binary path is
	// resolved by the remote shell. Callers pass through
	// from api.HostConfig.Sudo.
	Sudo bool

	// SudoPassword, when non-empty (and Sudo true), switches the
	// agent spawn from `sudo -n` to `sudo -S -p ''` and OpenAgent
	// writes the password as the FIRST line of the agent's stdin —
	// sudo consumes that line, then the spawned agent (now root)
	// reads the wire protocol from the remaining stdin. The
	// password never enters argv. Callers pass through from
	// api.HostConfig.SudoPassword. Empty keeps the `sudo -n` path.
	// Note: the on-host local transport needs no password — the
	// agent runs as root after the sudo spawn, so its NewAuto sees
	// euid 0 and does not re-sudo.
	SudoPassword string
}

// OpenAgent runs the L-014b lifecycle setup and returns a
// ready-to-use AgentClient + a cleanup closure.
//
// Spec C-03 / C-05 / C-06.
//
// Errors are wrapped with a "dispatcher: " prefix and
// include the step that failed for operator diagnosability.
// Returns nil cleanup on error (caller doesn't need to
// defer cleanup on err != nil).
func OpenAgent(ctx context.Context, transport api.Transport, host string, opts Options) (*client.Client, func(), error) {
	if opts.Stderr == nil {
		opts.Stderr = os.Stderr
	}
	// os.File supports concurrent calls and preserves direct child descriptor
	// wiring. Wrapping it would add a copying goroutine that could wait for an
	// unrelated descendant to close inherited stderr during cleanup.
	if _, direct := opts.Stderr.(*os.File); !direct {
		opts.Stderr = &diagnosticWriter{out: opts.Stderr}
	}
	if opts.LocalBinary == "" {
		opts.LocalBinary = os.Args[0]
	}
	cachePath, err := bootstrap.EnsureAgent(ctx, transport, opts.LocalBinary)
	if err != nil {
		return nil, nil, fmt.Errorf("dispatcher: ensure agent on target: %w", err)
	}

	// Resolved AFTER the bootstrap, deliberately. Bootstrap is the step with
	// host-specific reasons to fail (unreachable, no space, permission), and its
	// error is the one an operator can act on, so it must surface first.
	if opts.SSHCommandFunc == nil {
		// The agent session multiplexes over the ControlMaster of the transport
		// that just bootstrapped the binary, so it inherits that connection's
		// port, identity file, host-key policy and auth method instead of
		// re-deriving them. See defaultSSHCommand for what re-deriving them cost.
		//
		// REFUSING is deliberate when the socket is unavailable. The obvious
		// fallback, a plain `ssh <target>`, is exactly the behavior being fixed:
		// it silently ignores every connection setting and can reach a different
		// machine than the one named. An error that says so is the safe outcome.
		// Only the ssh transport reaches this path in production; both callers
		// build one with ssh.Factory. Tests inject SSHCommandFunc and never get
		// here.
		sock, ok := controlSocketOf(transport)
		if !ok {
			return nil, nil, fmt.Errorf(
				"dispatcher: agent mode needs the ssh transport's control socket to "+
					"reuse its connection settings (port, key, host-key policy, auth), "+
					"and this transport (%T) does not expose one. Re-run with "+
					"KENSA_NO_AGENT=1 to use the direct-SSH path", transport)
		}
		// Capture Sudo + SudoPassword in the closure so the
		// SSHCommandFunc signature stays stable for test injectors.
		sudo := opts.Sudo
		sudoPassword := opts.SudoPassword // pragma: allowlist secret  (variable, not a secret literal)
		opts.SSHCommandFunc = func(ctx context.Context, user, host, remotePath string) *exec.Cmd {
			return defaultSSHCommand(ctx, sock, user, host, remotePath, sudo, sudoPassword)
		}
	}

	cmd := opts.SSHCommandFunc(ctx, opts.User, host, cachePath)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, nil, fmt.Errorf("dispatcher: StdinPipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, nil, fmt.Errorf("dispatcher: StdoutPipe: %w", err)
	}
	// Stderr from the subprocess goes to our Stderr so
	// operators see agent-side diagnostics (read-frame
	// errors, dispatch failures, etc.) inline.
	cmd.Stderr = opts.Stderr

	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		return nil, nil, fmt.Errorf("dispatcher: start agent subprocess: %w", err)
	}

	// For the `sudo -S` spawn, the remote sudo reads the password from
	// the first line of stdin before exec'ing the agent. Write it now,
	// before the client takes over the pipe for the wire protocol. sudo
	// consumes exactly this line; the agent inherits the rest.
	if opts.SudoPassword != "" {
		if _, err := io.WriteString(stdin, opts.SudoPassword+"\n"); err != nil {
			_ = stdin.Close()
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			return nil, nil, fmt.Errorf("dispatcher: write sudo password to agent stdin: %w", err)
		}
	}

	c, err := client.Open(stdin, stdout)
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, nil, fmt.Errorf("dispatcher: client.Open: %w", err)
	}

	if err := c.Handshake(ctx); err != nil {
		_ = c.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, nil, fmt.Errorf("dispatcher: handshake: %w", err)
	}

	// Spec C-06 announce-line. One stderr line per
	// agent-mode session so operators see the path firing.
	// P-011: agent-mode is now the default (Q1.c ratified
	// 2026-05-12); KENSA_NO_AGENT=1 opts out.
	fmt.Fprintf(opts.Stderr, "kensa: agent mode (default; unset with KENSA_NO_AGENT=1): bootstrap+spawn+handshake completed for host %s\n", host)

	cleanup := func() {
		_ = c.Close()
		// Wait for the subprocess to exit. If the agent
		// exited cleanly via stdin-close (Close above sent
		// EOF), Wait returns nil. If it exited non-zero,
		// Wait returns *exec.ExitError; surface that to
		// stderr but do not panic — engine errors take
		// precedence in the caller.
		if werr := cmd.Wait(); werr != nil {
			var exitErr *exec.ExitError
			if errors.As(werr, &exitErr) {
				fmt.Fprintf(opts.Stderr, "kensa: agent subprocess exited %d\n", exitErr.ExitCode())
			} else {
				fmt.Fprintf(opts.Stderr, "kensa: agent subprocess wait: %v\n", werr)
			}
		}
	}
	return c, cleanup, nil
}

// diagnosticWriter gives one session a single write boundary for parent and
// subprocess diagnostics. It does not own writes made independently by callers.
type diagnosticWriter struct {
	mu  sync.Mutex
	out io.Writer
}

func (w *diagnosticWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.out.Write(p)
}

// controlSocketOf reports the live ControlMaster socket of an ssh transport.
//
// A narrow interface rather than a concrete type assertion, so the dispatcher
// does not import the ssh package and no import cycle is possible.
type controlSocketProvider interface{ ControlSocket() string }

func controlSocketOf(t api.Transport) (string, bool) {
	p, ok := t.(controlSocketProvider)
	if !ok {
		return "", false
	}
	sock := p.ControlSocket()
	// A closed transport returns "", and an empty ControlPath would make ssh
	// dial a fresh connection of its own, which is the bug.
	return sock, sock != ""
}

// defaultSSHCommand builds the production ssh-subprocess
// invocation. The user argument can be empty (ssh uses the
// current user). When sudo is true the remote command is
// prefixed with `sudo -n` so the agent binary at the
// root-owned cache path (/var/cache/kensa/agent-<sha>) can
// be exec'd — the non-root SSH user can't enter that dir
// to exec the binary directly, but sudo elevates before
// path resolution by the remote shell.
//
// controlSocket is the live ControlMaster socket of the transport that already
// bootstrapped the agent binary onto this host, and the session MULTIPLEXES
// over it rather than dialing its own connection.
//
// That is a correctness requirement, not a speed one. This function used to
// build `ssh <target>` with no port, no identity file and no host-key policy,
// so every connection setting the operator passed was silently dropped. Given
// `-H 127.0.0.1 -P 2231` it connected to 127.0.0.1 port 22, which was a
// different machine; it failed there only because authentication happened to
// fail, and with a working key it would have applied the remediation to the
// wrong host and recorded it against the right one. Reusing the master cannot
// drift, because there is no second set of settings to keep in step, and it
// also inherits password authentication, which this path could never perform on
// its own.
//
// `-n` (non-interactive) is the sudoers-NOPASSWD friendly
// form: matches the kensa-rpm sudoers fragment template
// and fails fast if a password would be required.
func defaultSSHCommand(ctx context.Context, controlSocket, user, host, remotePath string, sudo bool, sudoPassword string) *exec.Cmd {
	target := host
	if user != "" {
		target = user + "@" + host
	}
	// -o LogLevel=ERROR suppresses the server's pre-auth login banner
	// (e.g. a USG/DoD consent banner) so it does not leak into the
	// agent subprocess's stderr — which we forward to the operator's
	// stderr for agent-side diagnostics. The transport (direct-SSH /
	// check path) already hides the banner by capturing its
	// ControlMaster stderr into a file; this keeps agent-mode
	// (remediate/rollback) consistent. ERROR (not QUIET/-q) is chosen
	// deliberately: it silences the info-level banner while preserving
	// genuine ssh error diagnostics.
	// sshmux.ClientOptions: with the master socket gone or stale, ssh fails
	// as a transport loss instead of dialing the address on its own, which
	// here would be without Kensa's own port, identity and host-key options
	// (ssh_config still applied).
	base := append([]string{"-o", "LogLevel=ERROR"}, append(sshmux.ClientOptions(controlSocket), target)...)
	if sudo {
		if sudoPassword != "" {
			// `sudo -S -p ''` reads the password from the FIRST line
			// of stdin (OpenAgent writes it before the wire protocol),
			// then execs the agent which inherits the remaining stdin.
			// `-p ''` suppresses the prompt so it never reaches the
			// forwarded stderr; the empty arg is written as the literal
			// two-character token `''` because ssh space-joins these
			// args into one string that the REMOTE shell re-parses — a
			// bare "" would collapse and `-p` would swallow the agent
			// path. The password is NOT in argv (it rides stdin).
			return exec.CommandContext(ctx, "ssh", append(base, "sudo", "-S", "-p", "''", remotePath, "agent", "--stdio")...)
		}
		return exec.CommandContext(ctx, "ssh", append(base, "sudo", "-n", remotePath, "agent", "--stdio")...)
	}
	return exec.CommandContext(ctx, "ssh", append(base, remotePath, "agent", "--stdio")...)
}
