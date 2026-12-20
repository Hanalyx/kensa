// Agent-binary push and verified SHA cache. L-013 deliverable
// per spec agent-bootstrap.
//
// **Why this exists.** Agent-mode requires the kensa binary
// to be present on the target before `<remotePath> agent
// --stdio` can be invoked. EnsureAgent puts it there, caches
// it by SHA, and returns the invocable path.
//
// **Not part of the wire protocol.** The push happens BEFORE
// `kensa agent --stdio` starts. L-010's framed wire is
// uninvolved — the binary travels as raw bytes via
// api.Transport.Put (typically scp under the hood). L-010's
// 16 MiB frame cap does not apply.

package bootstrap

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/Hanalyx/kensa/api"
)

// systemCacheDir is the system-wide cache for the agent binary. The
// per-binary SHA-256 in the file name is the cache key, so different kensa
// versions coexist here. The scripts in host.go check this directory and
// its parents before every use; the constant is repeated in hostHeader.
const systemCacheDir = "/var/cache/kensa"

// EnsureAgent makes sure the target holds a verified copy of the kensa
// binary at localBinaryPath and returns the absolute path of the cache
// entry, /var/cache/kensa/agent-<sha>, for SpawnCommand.
//
// The controller runs that file as root, so nothing about it is assumed:
//
//  1. The local binary's SHA-256 is the expected digest, and its ELF
//     machine must match the target's `uname -m` (C-07).
//  2. A root command verifies the cache directory, its parents and the
//     entry: owners, modes, no symbolic links, and the entry's digest
//     (C-04). A verified entry is a hit and returns at once.
//  3. A missing entry is a miss. The SSH login user creates a private stage
//     directory. Put uploads into it as that user,
//     because scp does not run under sudo; a root command installs the
//     staged file to a root-only temporary name, hashes that copy, and
//     renames it onto the cache name only if the digest matches. The
//     rename replaces the entry in one step, so a concurrent installer can
//     only put another verified file of the same digest there (C-05).
//  4. Step 2 runs again; only its pass returns the path.
//
// Every other result refuses. An entry that fails verification is left in
// place for the operator to inspect, and every later start refuses too;
// Kensa never deletes or replaces it (C-09).
//
// The start re-verifies on its own (SpawnCommand), because it runs in a
// later SSH session.
func EnsureAgent(ctx context.Context, transport api.Transport, localBinaryPath string) (string, error) {
	sha, err := sha256Hex(localBinaryPath)
	if err != nil {
		return "", fmt.Errorf("bootstrap: hash local binary %s: %w", localBinaryPath, err)
	}
	arch, err := elfArch(localBinaryPath)
	if err != nil {
		return "", err
	}
	return ensure(ctx, transport, localBinaryPath, sha, arch)
}

// ensure is EnsureAgent once the digest and architecture are known.
func ensure(ctx context.Context, transport api.Transport, localBinaryPath, sha, arch string) (string, error) {
	if err := checkDigest(sha); err != nil {
		return "", err
	}
	cachePath := systemCacheDir + "/agent-" + sha

	hit, err := verify(ctx, transport, sha, arch)
	if err != nil {
		return "", err
	}
	if hit {
		return cachePath, nil
	}

	stage, err := makeStage(ctx, transport)
	if err != nil {
		return "", err
	}
	stagePath := stage + "/agent"
	if err := transport.Put(ctx, localBinaryPath, stagePath, fs.FileMode(0o755)); err != nil {
		return "", cleanupStage(ctx, transport, stage, fmt.Errorf("bootstrap: stage %s → %s: %w", localBinaryPath, stagePath, err))
	}
	if err := install(ctx, transport, sha, stage); err != nil {
		return "", cleanupStage(ctx, transport, stage, err)
	}

	hit, err = verify(ctx, transport, sha, arch)
	if err != nil {
		return "", fmt.Errorf("bootstrap: the binary installed at %s failed verification: %w", cachePath, err)
	}
	if !hit {
		return "", fmt.Errorf("bootstrap: the binary installed at %s is missing after the install", cachePath)
	}
	return cachePath, nil
}

// verify runs verifyScript and reports a hit. A miss is (false, nil); every
// other result is an error.
func verify(ctx context.Context, transport api.Transport, sha, arch string) (bool, error) {
	cachePath := systemCacheDir + "/agent-" + sha
	res, err := transport.Run(ctx, hostCommand(verifyScript, "kensa-verify", sha))
	if err != nil {
		return false, fmt.Errorf("bootstrap: verify %s: %w", cachePath, err)
	}
	got, perr := markers(res.Stdout, "kensa-arch", "kensa-miss", "kensa-digest")
	if perr == nil {
		if a, ok := got["kensa-arch"]; ok && a != arch {
			return false, fmt.Errorf("bootstrap: the target runs %s and the local kensa binary is built for %s; nothing was uploaded", a, arch)
		}
	}
	if res.ExitCode == exitRefused {
		if r := refusal(res.Stderr); r != "" {
			return false, fmt.Errorf("bootstrap: cached runtime failed verification: %s; nothing was run", r)
		}
	}
	if res.ExitCode != 0 || perr != nil {
		return false, fmt.Errorf("bootstrap: verify %s gave no clear answer (exit %d): %s",
			cachePath, res.ExitCode, brief(res.Stdout, res.Stderr, perr))
	}
	if _, ok := got["kensa-arch"]; !ok {
		return false, fmt.Errorf("bootstrap: verify %s did not report the target architecture", cachePath)
	}
	_, miss := got["kensa-miss"]
	found, hashed := got["kensa-digest"]
	switch {
	case miss && !hashed:
		return false, nil
	case hashed && !miss && found == sha:
		return true, nil
	case hashed && !miss && digestForm.MatchString(found):
		return false, fmt.Errorf("bootstrap: cached runtime failed verification: %s has digest %s, expected %s; "+
			"inspect it, then remove it as root; nothing was run", cachePath, found, sha)
	}
	return false, fmt.Errorf("bootstrap: verify %s gave no clear answer: %s", cachePath, brief(res.Stdout, res.Stderr, nil))
}

// SSH elevates ordinary Run commands but scp always uses the login
// identity. Single-identity transports use Run for both operations.
func runAsLogin(ctx context.Context, tr api.Transport, cmd string) (*api.CommandResult, error) {
	if login, ok := tr.(interface {
		RunAsLogin(context.Context, string) (*api.CommandResult, error)
	}); ok {
		return login.RunAsLogin(ctx, cmd)
	}
	return tr.Run(ctx, cmd)
}

// makeStage runs stageScript and returns the stage directory it made.
func makeStage(ctx context.Context, transport api.Transport) (string, error) {
	res, err := runAsLogin(ctx, transport, hostCommand(stageScript, "kensa-stage"))
	if err != nil {
		return "", fmt.Errorf("bootstrap: make a stage directory: %w", err)
	}
	got, perr := markers(res.Stdout, "kensa-stage")
	stage := got["kensa-stage"]
	if res.ExitCode != 0 || perr != nil || !stageForm.MatchString(stage) {
		return "", fmt.Errorf("bootstrap: make a stage directory under /var/tmp failed (exit %d): %s",
			res.ExitCode, brief(res.Stdout, res.Stderr, perr))
	}
	return stage, nil
}

// cleanupStage covers a partial upload and any install failure, including
// a cancellation or sudo failure before the install script sets its trap.
// The stage already matched stageForm. Removing it again is safe when the
// trap ran. Bound cleanup independently from the failed operation.
func cleanupStage(ctx context.Context, transport api.Transport, stage string, cause error) error {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	res, err := runAsLogin(cleanup, transport, "rm -rf -- "+shellQuote(stage))
	if err != nil {
		return fmt.Errorf("%w; cannot confirm cleanup of %s: %w", cause, stage, err)
	}
	if res == nil || !res.OK() {
		return fmt.Errorf("%w; cannot confirm cleanup of %s", cause, stage)
	}
	return cause
}

// install runs installScript, which also removes the stage directory.
func install(ctx context.Context, transport api.Transport, sha, stage string) error {
	cachePath := systemCacheDir + "/agent-" + sha
	res, err := transport.Run(ctx, hostCommand(installScript, "kensa-install", sha, stage))
	if err != nil {
		return fmt.Errorf("bootstrap: install %s → %s: %w", stage, cachePath, err)
	}
	if res.ExitCode == exitRefused {
		if r := refusal(res.Stderr); r != "" {
			return fmt.Errorf("bootstrap: install %s → %s refused: %s", stage, cachePath, r)
		}
	}
	got, perr := markers(res.Stdout, "kensa-created", "kensa-installed")
	if _, ok := got["kensa-installed"]; res.ExitCode != 0 || perr != nil || !ok {
		return fmt.Errorf("bootstrap: install %s → %s failed (exit %d): %s",
			stage, cachePath, res.ExitCode, brief(res.Stdout, res.Stderr, perr))
	}
	return nil
}

// brief joins a command's output for an error message.
func brief(stdout, stderr string, perr error) string {
	parts := []string{}
	if s := strings.TrimSpace(stderr); s != "" {
		parts = append(parts, s)
	}
	if s := strings.TrimSpace(stdout); s != "" {
		parts = append(parts, "output: "+s)
	}
	if perr != nil {
		parts = append(parts, perr.Error())
	}
	if len(parts) == 0 {
		return "no output"
	}
	return strings.Join(parts, "; ")
}

// sha256Hex computes the lower-hex SHA-256 of a file via
// streaming hash. Matches kensa-keygen + evidence.computeKeyID
// hex format (64 lower-case chars).
func sha256Hex(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// shellQuote returns a single-quoted POSIX-shell string with
// any embedded single-quotes properly escaped. Used to
// construct safe shell commands from path strings that might
// contain spaces or other special characters. We use
// single-quote-end-quote-backslash-quote-start-quote: `O'Brien`
// becomes `'O'\”Brien'`.
//
// Every argument quoted here is a validated digest, a stage directory that
// matched stageForm, or a constant script.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
