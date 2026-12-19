// Command kensa-fixtures runs the check fixtures on one supported OS. For
// each case it starts a fresh container from a pinned image, writes the
// case's state as root, and runs `kensa check` over SSH as root and as the
// non-root user kfx from a controller that shares only the target's
// loopback. Every outcome must equal the case's expectation. It also runs the
// internal/check reader tests inside the image as root and as uid 65534.
//
// The fixtures are data under testdata/check-fixtures. Exit status: 0 when
// every outcome matches, 1 on any mismatch or failed step, 2 on a usage or
// data error, 3 when the environment could not be prepared.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("kensa-fixtures", flag.ContinueOnError)
	fs.SetOutput(stderr)
	osID := fs.String("os", "", "OS id from images.yaml (required)")
	caseRe := fs.String("case", "", "run only cases whose id matches this regular expression")
	kensa := fs.String("kensa", "bin/kensa", "kensa binary to test")
	repo := fs.String("repo", ".", "repository root")
	scanTimeout := fs.Duration("scan-timeout", 120*time.Second, "timeout for each scan")
	readers := fs.Bool("readers", true, "also run the internal/check reader tests")
	list := fs.Bool("list", false, "list the cases that apply to -os and exit")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	root, err := filepath.Abs(*repo)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	data, err := Load(root, filepath.Join(root, "testdata", "check-fixtures"))
	if err != nil {
		fmt.Fprintln(stderr, "fixture data:", err)
		return 2
	}
	o, ok := data.OSByID(*osID)
	if !ok {
		ids := make([]string, 0, len(data.Images.OS))
		for _, x := range data.Images.OS {
			ids = append(ids, x.ID)
		}
		fmt.Fprintf(stderr, "-os must be one of: %s\n", strings.Join(ids, ", "))
		return 2
	}
	var match *regexp.Regexp
	if *caseRe != "" {
		if match, err = regexp.Compile(*caseRe); err != nil {
			fmt.Fprintln(stderr, "-case:", err)
			return 2
		}
	}
	var cases []*Case
	for _, c := range data.Cases {
		if c.AppliesTo(o) && (match == nil || match.MatchString(c.ID)) {
			cases = append(cases, c)
		}
	}
	if len(cases) == 0 {
		fmt.Fprintln(stderr, "no case selected")
		return 2
	}
	if *list {
		for _, c := range cases {
			fmt.Fprintf(stdout, "%s\t%s\t%s\n", c.ID, strings.Join(c.Users(), ","), c.file)
		}
		return 0
	}
	kb, err := filepath.Abs(*kensa)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	r := &Runner{Repo: root, Kensa: kb, OS: o, Controller: data.Images.Controller, Cases: cases,
		ScanTimeout: *scanTimeout, Readers: *readers, Log: stderr}
	defer r.Cleanup()

	start := time.Now()
	if err := r.Prepare(ctx); err != nil {
		if errors.Is(err, errInfra) {
			fmt.Fprintf(stdout, "infrastructure: install failed on %s; no verdict was compared\n%v\n", o.ID, err)
			writeSummary(fmt.Sprintf("### Check fixtures: %s: infrastructure: install failed\n\nNo verdict was compared; the job log has the error.\n", o.ID))
			return 3
		}
		fmt.Fprintln(stderr, err)
		return 2
	}
	for i, c := range cases {
		if ctx.Err() != nil {
			r.fail("run interrupted before case %s", c.ID)
			break
		}
		fmt.Fprintf(stderr, "[%d/%d] %s\n", i+1, len(cases), c.ID)
		r.RunCase(ctx, i, c)
	}
	if *readers && ctx.Err() == nil {
		r.RunReaders(ctx)
	}
	report := Report(r, time.Since(start))
	fmt.Fprint(stdout, report)
	writeSummary(Summary(r))
	if !r.Passed() {
		return 1
	}
	return 0
}

// Passed reports whether every case ran and every outcome matched.
func (r *Runner) Passed() bool {
	if len(r.Failures) > 0 || len(r.Rows) == 0 {
		return false
	}
	for _, row := range r.Rows {
		if !row.OK() {
			return false
		}
	}
	return true
}

func writeSummary(s string) {
	p := os.Getenv("GITHUB_STEP_SUMMARY")
	if p == "" {
		return
	}
	f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.WriteString(s)
}

func cell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > 160 {
		s = s[:160] + "..."
	}
	return s
}

// Report renders the run as Markdown: the result, the installed package
// versions, every mismatch and failure, and the per-identity counts.
// Summary renders the job summary: pass or fail for each case and for the
// reader tests, nothing more. Details stay in the job log.
func Summary(r *Runner) string {
	var b strings.Builder
	verdict := "PASS"
	if !r.Passed() {
		verdict = "FAIL"
	}
	fmt.Fprintf(&b, "### Check fixtures: %s: %s\n\n| case | result |\n|---|---|\n", r.OS.ID, verdict)
	for _, c := range r.CaseResults {
		res := "pass"
		if !c.OK {
			res = "FAIL"
		}
		fmt.Fprintf(&b, "| %s | %s |\n", c.ID, res)
	}
	if r.Readers {
		res := "pass"
		for _, f := range r.Failures {
			if strings.HasPrefix(f, "reader tests") {
				res = "FAIL"
			}
		}
		fmt.Fprintf(&b, "| reader tests | %s |\n", res)
	}
	b.WriteString("\n")
	return b.String()
}

// Report renders the job log: the result, every mismatch and failed step, and
// the installed package versions.
func Report(r *Runner, took time.Duration) string {
	var b strings.Builder
	verdict := "PASS"
	if !r.Passed() {
		verdict = "FAIL"
	}
	mism := 0
	byUser := map[string]int{}
	for _, row := range r.Rows {
		byUser[row.User]++
		if !row.OK() {
			mism++
		}
	}
	fmt.Fprintf(&b, "### Check fixtures: %s: %s\n\n", r.OS.ID, verdict)
	fmt.Fprintf(&b, "- image: `%s`\n- kensa sha256: `%s`\n- cases: %d; outcomes compared: %d (root %d, kfx %d); mismatches: %d; failed steps: %d\n- took: %s\n\n",
		r.OS.Image, r.KensaSHA, len(r.Cases), len(r.Rows), byUser[userRoot], byUser[userKfx], mism, len(r.Failures), took.Round(time.Second))
	for _, l := range r.ReaderRuns {
		fmt.Fprintf(&b, "- %s\n", l)
	}
	if mism > 0 {
		b.WriteString("\n| case | user | rule | want | got | detail |\n|---|---|---|---|---|---|\n")
		for _, row := range r.Rows {
			if !row.OK() {
				fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n", row.Case, row.User, row.Rule, row.Want, row.Got, cell(row.Detail))
			}
		}
	}
	if len(r.Failures) > 0 {
		b.WriteString("\nFailed steps:\n\n```\n")
		for _, f := range r.Failures {
			b.WriteString(f + "\n")
		}
		b.WriteString("```\n")
	}
	fmt.Fprintf(&b, "\n<details><summary>Installed package versions (not pinned; the image is)</summary>\n\n```\n%s\n```\n</details>\n\n", r.Versions)
	return b.String()
}
