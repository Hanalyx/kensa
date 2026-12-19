package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// errInfra marks a failure to prepare the environment, as distinct from a
// verdict that differs from its expectation.
var errInfra = errors.New("infrastructure")

const (
	buildAttempts = 3
	sshTries      = 30
	setupTimeout  = 60 * time.Second
	readerTimeout = 10 * time.Minute
	readerPattern = "ConfigValue|CheckConfigValue"
	// readerNonRootTest runs only as a non-root identity; the non-root
	// reader run must report it passed, not skipped.
	readerNonRootTest = "TestConfigValueDeniedSourcesReal"
)

// Runner runs the fixture cases of one OS.
type Runner struct {
	Repo        string
	Kensa       string
	OS          OSImage
	Controller  Image
	Cases       []*Case
	ScanTimeout time.Duration
	Readers     bool
	Log         io.Writer

	runID      string
	work       string
	targetTag  string
	ctlTag     string
	label      string
	Versions   string
	KensaSHA   string
	Rows       []Row
	Failures   []string
	ReaderRuns []string
	// CaseResults holds each case's id and whether it passed, in run order.
	CaseResults []CaseResult
}

// docker runs one docker command with a timeout and returns its stdout.
func (r *Runner) docker(ctx context.Context, timeout time.Duration, stdin io.Reader, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Stdin = stdin
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return out.Bytes(), fmt.Errorf("timed out after %s", timeout)
	}
	if err != nil {
		msg := strings.TrimSpace(errb.String())
		if len(msg) > 800 {
			msg = msg[len(msg)-800:]
		}
		return out.Bytes(), fmt.Errorf("%v: %s", err, msg)
	}
	return out.Bytes(), nil
}

func installCommand(family string, pkgs []string) string {
	list := strings.Join(pkgs, " ")
	if family == "el" {
		return "dnf install -y --setopt=install_weak_deps=False " + list + " && dnf clean all"
	}
	return "apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends " + list + " && rm -rf /var/lib/apt/lists/*"
}

func targetDockerfile(o OSImage) string {
	return "FROM " + o.Image + "\n" +
		"RUN " + installCommand(o.Family, o.Packages) + "\n" +
		// A booted host's systemd-user-sessions removes nologin; the Rocky 8
		// image ships one, and it refuses every non-root login.
		"RUN rm -f /run/nologin /var/run/nologin /etc/nologin && ssh-keygen -A && useradd -m -s /bin/sh " + userKfx + " && mkdir -p /run/sshd /root/.ssh /home/" + userKfx + "/.ssh\n" +
		"COPY id.pub /root/.ssh/authorized_keys\n" +
		"COPY id.pub /home/" + userKfx + "/.ssh/authorized_keys\n" +
		"RUN chmod 700 /root/.ssh /home/" + userKfx + "/.ssh && chmod 600 /root/.ssh/authorized_keys /home/" + userKfx + "/.ssh/authorized_keys && chown -R " + userKfx + ":" + userKfx + " /home/" + userKfx + "/.ssh\n" +
		"CMD [\"/usr/sbin/sshd\", \"-D\", \"-e\"]\n"
}

func controllerDockerfile(c Image) string {
	return "FROM " + c.Image + "\n" +
		"RUN " + installCommand("ubuntu", c.Packages) + "\n" +
		"RUN useradd -m -u 2000 ctl && mkdir -p /home/ctl/.ssh\n" +
		"COPY id /home/ctl/.ssh/id\n" +
		"RUN chown -R ctl:ctl /home/ctl/.ssh && chmod 700 /home/ctl/.ssh && chmod 600 /home/ctl/.ssh/id\n" +
		"USER ctl\n"
}

// build builds an image, retrying only the build. A build that still fails
// is an infrastructure failure, never a verdict.
func (r *Runner) build(ctx context.Context, tag, dockerfile string) error {
	df := filepath.Join(r.work, "Dockerfile."+tag[strings.LastIndex(tag, "-")+1:])
	if err := os.WriteFile(df, []byte(dockerfile), 0o600); err != nil {
		return err
	}
	var err error
	for i := 1; i <= buildAttempts; i++ {
		_, err = r.docker(ctx, 15*time.Minute, nil, "build", "-q", "--label", r.label, "-t", tag, "-f", df, r.work)
		if err == nil {
			return nil
		}
		fmt.Fprintf(r.Log, "build %s attempt %d failed: %v\n", tag, i, err)
		if ctx.Err() != nil {
			break
		}
		time.Sleep(time.Duration(i*10) * time.Second)
	}
	return fmt.Errorf("%w: install failed: %s: %v", errInfra, tag, err)
}

// Prepare builds the target and controller images and records the installed
// package versions.
func (r *Runner) Prepare(ctx context.Context) error {
	r.runID = fmt.Sprintf("%d-%d", os.Getpid(), time.Now().Unix())
	r.label = "kensa-fixtures=" + r.runID
	r.targetTag = "kensa-fixtures-" + r.runID + "-target"
	r.ctlTag = "kensa-fixtures-" + r.runID + "-ctl"
	w, err := os.MkdirTemp("", "kensa-fixtures-")
	if err != nil {
		return err
	}
	r.work = w
	kb, err := os.ReadFile(r.Kensa)
	if err != nil {
		return fmt.Errorf("kensa binary: %w", err)
	}
	sum := sha256.Sum256(kb)
	r.KensaSHA = hex.EncodeToString(sum[:])
	if out, err := exec.CommandContext(ctx, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "kensa-fixtures", "-f", filepath.Join(w, "id")).CombinedOutput(); err != nil {
		return fmt.Errorf("%w: ssh-keygen: %v: %s", errInfra, err, out)
	}
	if err := r.build(ctx, r.targetTag, targetDockerfile(r.OS)); err != nil {
		return err
	}
	if err := r.build(ctx, r.ctlTag, controllerDockerfile(r.Controller)); err != nil {
		return err
	}
	// --whatprovides: on EL 10 the passwd command comes from shadow-utils.
	query := "rpm -q --whatprovides " + strings.Join(r.OS.Packages, " ")
	if r.OS.Family == "ubuntu" {
		query = "dpkg-query -W " + strings.Join(r.OS.Packages, " ")
	}
	out, err := r.docker(ctx, time.Minute, nil, "run", "--rm", "--network", "none", "--label", r.label, r.targetTag, "sh", "-c", query)
	if err != nil {
		return fmt.Errorf("%w: package query: %v: %s", errInfra, err, bytes.TrimSpace(out))
	}
	r.Versions = strings.TrimSpace(string(out))
	return nil
}

// Cleanup removes every container and image this run created.
func (r *Runner) Cleanup() {
	if r.label == "" {
		return
	}
	ctx := context.Background()
	if out, err := r.docker(ctx, time.Minute, nil, "ps", "-aq", "--filter", "label="+r.label); err == nil {
		if ids := strings.Fields(string(out)); len(ids) > 0 {
			_, _ = r.docker(ctx, 2*time.Minute, nil, append([]string{"rm", "-f"}, ids...)...)
		}
	}
	_, _ = r.docker(ctx, 2*time.Minute, nil, "rmi", "-f", r.targetTag, r.ctlTag)
	if r.work != "" {
		_ = os.RemoveAll(r.work)
	}
}

func (r *Runner) fail(format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	r.Failures = append(r.Failures, msg)
	fmt.Fprintln(r.Log, "FAILURE", msg)
}

// controller runs one command in a controller sharing target's network
// namespace: the loopback of a target that has no outside network.
func (r *Runner) controller(ctx context.Context, timeout time.Duration, target, name string, args ...string) ([]byte, error) {
	base := []string{"run", "--rm", "--name", name, "--label", r.label, "--network", "container:" + target,
		"-v", r.Kensa + ":/k/kensa:ro", "-v", r.Repo + ":/src:ro", r.ctlTag}
	out, err := r.docker(ctx, timeout, nil, append(base, args...)...)
	if err != nil {
		_, _ = r.docker(context.Background(), time.Minute, nil, "rm", "-f", name)
	}
	return out, err
}

const waitSSH = `for i in $(seq %d); do ssh -q -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=2 -i /home/ctl/.ssh/id %s@127.0.0.1 true && exit 0; sleep 1; done; exit 1`

// RunCase runs one case on a fresh target.
func (r *Runner) RunCase(ctx context.Context, idx int, c *Case) {
	fails, rows := len(r.Failures), len(r.Rows)
	defer func() {
		ok := len(r.Failures) == fails && len(r.Rows) > rows
		for _, row := range r.Rows[rows:] {
			ok = ok && row.OK()
		}
		r.CaseResults = append(r.CaseResults, CaseResult{ID: c.ID, OK: ok})
	}()
	target := fmt.Sprintf("kensa-fx-%s-%d", r.runID, idx)
	defer func() { _, _ = r.docker(context.Background(), time.Minute, nil, "rm", "-f", target) }()
	if _, err := r.docker(ctx, time.Minute, nil, "run", "-d", "--rm", "--network", "none", "--label", r.label, "--name", target, r.targetTag); err != nil {
		r.fail("%s: start target: %v", c.ID, err)
		return
	}
	if out, err := r.docker(ctx, setupTimeout, nil, "exec", "-u", "0", target, "sh", "-ec", c.Setup); err != nil {
		r.fail("%s: setup: %v %s", c.ID, err, bytes.TrimSpace(out))
		return
	}
	for _, u := range c.Users() {
		if _, err := r.controller(ctx, time.Duration(sshTries+10)*time.Second, target, target+"-wait-"+u, "sh", "-c", fmt.Sprintf(waitSSH, sshTries, u)); err != nil {
			r.fail("%s: sshd did not accept %s within %ds: %v", c.ID, u, sshTries, err)
			return
		}
		args := []string{"/k/kensa", "check", "-H", "127.0.0.1", "-u", u, "-k", "/home/ctl/.ssh/id", "--no-strict-host-keys"}
		for _, p := range c.Rules {
			args = append(args, "--rule", "/src/"+filepath.ToSlash(p))
		}
		args = append(args, "-o", "json")
		out, err := r.controller(ctx, r.ScanTimeout, target, target+"-scan-"+u, args...)
		if err != nil {
			r.fail("%s: scan as %s: %v", c.ID, u, err)
			continue
		}
		got, err := parseOutcomes(out)
		if err != nil {
			r.fail("%s: scan as %s: %v", c.ID, u, err)
			continue
		}
		want := map[string]string{}
		for id, w := range c.Expect[u] {
			want[id], _ = w.Resolve(r.OS)
		}
		r.Rows = append(r.Rows, compare(c.ID, u, want, got)...)
	}
}

// CaseResult is one case's pass or fail.
type CaseResult struct {
	ID string
	OK bool
}

var readerFail = regexp.MustCompile(`(?m)^\s*--- FAIL`)

// RunReaders runs the internal/check reader tests inside the target image,
// as root and as uid 65534, with no network.
func (r *Runner) RunReaders(ctx context.Context) {
	bin := filepath.Join(r.work, "check.test")
	cmd := exec.CommandContext(ctx, "go", "test", "-c", "-o", bin, "./internal/check")
	cmd.Dir = r.Repo
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		r.fail("reader tests: build: %v: %s", err, out)
		return
	}
	for _, id := range []string{"0:0", "65534:65534"} {
		name := fmt.Sprintf("kensa-fx-%s-readers-%s", r.runID, strings.Split(id, ":")[0])
		out, err := r.docker(ctx, readerTimeout, nil, "run", "--rm", "--network", "none", "--label", r.label, "--name", name,
			"--user", id, "-e", "TMPDIR=/tmp", "-v", bin+":/t/check.test:ro", r.targetTag,
			"/t/check.test", "-test.v", "-test.count=1", "-test.run", readerPattern)
		pass := bytes.Count(out, []byte("--- PASS"))
		line := fmt.Sprintf("reader tests as uid %s: %d passed", strings.Split(id, ":")[0], pass)
		r.ReaderRuns = append(r.ReaderRuns, line)
		fmt.Fprintln(r.Log, line)
		switch {
		case err != nil:
			r.fail("reader tests as %s: %v\n%s", id, err, tail(out, 40))
		case readerFail.Match(out):
			r.fail("reader tests as %s: a test failed\n%s", id, tail(out, 40))
		case pass == 0:
			r.fail("reader tests as %s: no test ran", id)
		case id != "0:0" && !bytes.Contains(out, []byte("--- PASS: "+readerNonRootTest+" ")):
			r.fail("reader tests as %s: %s did not pass", id, readerNonRootTest)
		}
	}
}

func tail(b []byte, n int) string {
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
