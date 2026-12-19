// Command kensa-verdicts records and compares per-OS rule verdict sets taken
// from stock container images. It is a development and review tool, not a
// shipped binary; scripts/verdict-baseline.sh drives the scans.
//
// Usage:
//
//	kensa-verdicts record -os ID -image REF -digest sha256:.. -commit SHA -kensa-version V \
//	    -kensa-source commit|override -config embedded-defaults [-repin-from DIGEST|none] \
//	    -scan kensa.json [-expect-family F] [-expect-version V] -out FILE
//	kensa-verdicts skip   (the same provenance flags, -digest optional) -reason TEXT -out FILE
//	kensa-verdicts pin    DIR OS
//	kensa-verdicts repin-from DIR OS
//	kensa-verdicts diff   [-explain FILE]... [-trailers FILE] [-format text|json]
//	    [-subset | -os ID] [-fail-unused] [-require-scanned] OLD_DIR NEW_DIR
//
// Exit codes for diff: 0 when every change is explained (or there is none),
// 1 when at least one change is unexplained or, with -fail-unused, an
// explanation naming an exact OS covers nothing, 2 for a usage or input
// error. -explain may be repeated; the files' entries are pooled with the
// Verdict-change commit trailers that -trailers lists.
// Input errors include a set missing a matrix OS (without -subset), an
// override or foreign-scanner set, and an OS scanned from different image
// digests without a recorded repin. record, skip and pin exit 0 on success
// and 2 on any error.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func usage(w io.Writer) {
	fmt.Fprint(w, `kensa-verdicts: record and compare stock-image verdict sets

  record  convert one kensa check -o json scan into a verdict file
  skip    write the verdict file of an OS that could not be scanned
  pin     print the image@digest a verdict set used for an OS
  repin-from  print the digest an OS may be re-pinned from, or none
  diff    compare two verdict sets; exit 1 on an unexplained change

Run "kensa-verdicts <command> -h" for the flags of a command.
`)
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "-h", "--help", "help":
		usage(stdout)
		return 0
	case "record", "skip":
		return runWrite(args[0], args[1:], stdout, stderr)
	case "pin":
		return runPin(args[1:], stdout, stderr)
	case "repin-from":
		return runRepinFrom(args[1:], stdout, stderr)
	case "diff":
		return runDiff(args[1:], stdout, stderr)
	}
	fmt.Fprintf(stderr, "kensa-verdicts: unknown command %q\n", args[0])
	usage(stderr)
	return 2
}

func runWrite(cmd string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("kensa-verdicts "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var m Meta
	var scan, reason, out, repinFrom string
	var expect Expect
	fs.StringVar(&m.OS, "os", "", "OS identifier, e.g. rhel-9")
	fs.StringVar(&m.Image, "image", "", "image reference as configured")
	fs.StringVar(&m.ImageDigest, "digest", "", "image digest, sha256:<64 hex>")
	fs.StringVar(&m.Commit, "commit", "", "full commit SHA the scanner was built from")
	fs.StringVar(&m.KensaVersion, "kensa-version", "", "kensa version string of the scanner")
	fs.StringVar(&m.KensaSource, "kensa-source", "", "commit (built from -commit) or override")
	fs.StringVar(&m.Config, "config", "", "configuration the scan used; must be "+ConfigEmbedded)
	fs.StringVar(&repinFrom, "repin-from", "", "digest the pinning set recorded for a re-pinned OS, or none")
	fs.StringVar(&out, "out", "", "verdict file to create (must not exist)")
	if cmd == "record" {
		fs.StringVar(&scan, "scan", "", "kensa check -o json output")
		fs.StringVar(&expect.Family, "expect-family", "", "os-release ID the target must report")
		fs.StringVar(&expect.Version, "expect-version", "", "VERSION_ID, or its major release, the target must report")
	} else {
		fs.StringVar(&reason, "reason", "", "why the OS could not be scanned")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if out == "" || fs.NArg() != 0 {
		fmt.Fprintf(stderr, "kensa-verdicts %s: -out is required and no positional arguments are accepted\n", cmd)
		return 2
	}
	switch repinFrom {
	case "":
	case "none":
		m.Repin = &Repin{}
	default:
		m.Repin = &Repin{PreviousDigest: repinFrom}
	}
	var vf *VerdictFile
	var err error
	if cmd == "record" {
		var b []byte
		if b, err = os.ReadFile(scan); err == nil {
			vf, err = Record(m, b, expect)
		}
	} else {
		vf, err = Skip(m, reason)
	}
	if err == nil {
		err = WriteNew(out, vf)
	}
	if err != nil {
		fmt.Fprintf(stderr, "kensa-verdicts %s: %v\n", cmd, err)
		return 2
	}
	fmt.Fprintf(stdout, "%s: %s, %d verdicts -> %s\n", vf.OS, vf.Status, len(vf.Verdicts), out)
	return 0
}

func runPin(args []string, stdout, stderr io.Writer) int {
	if len(args) != 2 {
		fmt.Fprintln(stderr, "kensa-verdicts pin: usage: pin DIR OS")
		return 2
	}
	s, err := LoadSet(args[0])
	if err != nil {
		fmt.Fprintf(stderr, "kensa-verdicts pin: %v\n", err)
		return 2
	}
	vf, ok := s.ByOS[args[1]]
	if !ok || vf.ImageDigest == "" {
		fmt.Fprintf(stderr, "kensa-verdicts pin: %s records no image digest for %q\n", args[0], args[1])
		return 2
	}
	repo := vf.Image
	if i := strings.LastIndex(repo, "@"); i >= 0 {
		repo = repo[:i]
	} else if i := strings.LastIndex(repo, ":"); i > strings.LastIndex(repo, "/") {
		repo = repo[:i]
	}
	fmt.Fprintf(stdout, "%s@%s\n", repo, vf.ImageDigest)
	return 0
}

// runRepinFrom prints the digest an earlier set recorded for an OS that it
// did not scan, or "none" when it recorded no digest or has no file for the
// OS. It refuses an OS the set scanned, and any set that does not load.
func runRepinFrom(args []string, stdout, stderr io.Writer) int {
	if len(args) != 2 {
		fmt.Fprintln(stderr, "kensa-verdicts repin-from: usage: repin-from DIR OS")
		return 2
	}
	s, err := LoadSet(args[0])
	if err != nil {
		fmt.Fprintf(stderr, "kensa-verdicts repin-from: %v\n", err)
		return 2
	}
	vf, ok := s.ByOS[args[1]]
	switch {
	case ok && vf.Status == StatusScanned:
		fmt.Fprintf(stderr, "kensa-verdicts repin-from: %s scanned %q at %s; only an OS that was not scanned may be re-pinned\n",
			args[0], args[1], vf.ImageDigest)
		return 2
	case ok && vf.ImageDigest != "":
		fmt.Fprintln(stdout, vf.ImageDigest)
	default:
		fmt.Fprintln(stdout, "none")
	}
	return 0
}

func runDiff(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("kensa-verdicts diff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var explain []string
	fs.Func("explain", "explanations file covering expected changes (repeatable)", func(v string) error {
		if v == "" {
			return errors.New("empty path")
		}
		explain = append(explain, v)
		return nil
	})
	trailers := fs.String("trailers", "", "Verdict-change trailers, one COMMIT<TAB>SUBJECT<TAB>VALUE per line")
	format := fs.String("format", "text", "output format: text or json")
	var opt Options
	fs.BoolVar(&opt.Subset, "subset", false, "compare a deliberate subset of the OS matrix (reported loudly)")
	fs.StringVar(&opt.OS, "os", "", "compare only this matrix OS; both sets must hold it")
	fs.BoolVar(&opt.FailUnused, "fail-unused", false, "fail on an unused explanation that names an exact OS")
	fs.BoolVar(&opt.RequireScanned, "require-scanned", false, "refuse a compared OS that was not scanned on both sides")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 2 || (*format != "text" && *format != "json") {
		fmt.Fprintln(stderr, "kensa-verdicts diff: usage: diff [-explain FILE]... [-trailers FILE] [-format text|json] [-subset | -os ID] [-fail-unused] [-require-scanned] OLD_DIR NEW_DIR")
		return 2
	}
	oldSet, err := LoadSet(fs.Arg(0))
	if err == nil {
		var newSet *Set
		if newSet, err = LoadSet(fs.Arg(1)); err == nil {
			var expl, tr []Explanation
			if expl, err = loadAll(explain); err == nil && *trailers != "" {
				if tr, err = LoadTrailers(*trailers); err == nil {
					expl = append(expl, tr...)
				}
			}
			if err == nil {
				var r *Report
				if r, err = DiffWith(oldSet, newSet, expl, opt); err == nil {
					if *format == "json" {
						enc := json.NewEncoder(stdout)
						enc.SetIndent("", "  ")
						err = enc.Encode(r)
					} else {
						writeText(stdout, r)
					}
					if err == nil {
						if r.Failed() {
							return 1
						}
						return 0
					}
				}
			}
		}
	}
	fmt.Fprintf(stderr, "kensa-verdicts diff: %v\n", err)
	return 2
}

func loadAll(paths []string) ([]Explanation, error) {
	var all []Explanation
	for _, p := range paths {
		e, err := LoadExplanations(p)
		if err != nil {
			return nil, err
		}
		all = append(all, e...)
	}
	return all, nil
}

func writeText(w io.Writer, r *Report) {
	if r.Subset {
		fmt.Fprintf(w, "WARNING: SUBSET COMPARISON: matrix coverage not enforced; not compared: %s\n",
			strings.Join(append([]string{}, r.NotCompared...), " "))
	}
	fmt.Fprintf(w, "verdict diff %s -> %s\n", short(r.OldCommit), short(r.NewCommit))
	if r.OS != "" {
		fmt.Fprintf(w, "compared: %s only\n", r.OS)
	}
	cur := ""
	for _, c := range r.Changes {
		if c.OS != cur {
			cur = c.OS
			fmt.Fprintf(w, "\n%s\n", cur)
		}
		tag := "UNEXPLAINED"
		if c.Explained {
			tag = "explained"
		}
		subject := c.RuleID
		if subject == "" {
			subject = "(" + c.Kind + ")"
		}
		fmt.Fprintf(w, "  [%s] %s: %s -> %s", tag, subject, c.From, c.To)
		if c.Detail != "" {
			fmt.Fprintf(w, " (%s)", c.Detail)
		}
		if c.Explained {
			fmt.Fprintf(w, ": %s", c.Explanation)
		}
		fmt.Fprintln(w)
	}
	if len(r.DetailChanges) > 0 {
		fmt.Fprintf(w, "\ndetail changed, verdict held (informational): %d\n", len(r.DetailChanges))
		for _, d := range r.DetailChanges {
			fmt.Fprintf(w, "  %s %s (%s): %s -> %s\n", d.OS, d.RuleID, d.Verdict, d.FromHash, d.ToHash)
		}
	}
	for _, e := range r.Unused {
		note := ""
		switch {
		case e.OS != "*" && r.UnusedFatal > 0:
			note = " [FAILS: covers nothing]"
		case e.OS == "*" && r.OS != "":
			note = " [warning: key " + e.Key() + "; fails in CI unless another OS uses it]"
		}
		fmt.Fprintf(w, "\nunused explanation: os=%s rule=%s to=%s%s\n", e.OS, e.RuleID, e.To, note)
		if e.Reason != "" {
			fmt.Fprintf(w, "  from: %s\n", e.Reason)
		}
	}
	fmt.Fprintf(w, "\n%d change(s), %d unexplained", len(r.Changes), r.Unexplained)
	if r.UnusedFatal > 0 {
		fmt.Fprintf(w, ", %d unused explanation(s) failing", r.UnusedFatal)
	}
	fmt.Fprintln(w)
}

func short(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}
