package check

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/Hanalyx/kensa/api"
)

// config_value reads one key from configuration files and compares its value.
//
// A rule declares how its program reads the files: the read order of the base
// file and its drop-ins, whether the first or last match wins, whether keys
// match regardless of case, the section a key must sit in, inline comments,
// and what may separate a key from its value. A rule that declares none of
// these keeps the original reading: the first match in one file, case-sensitive
// keys, and a colon accepted in place of the delimiter.
//
// Every source is probed with test(1) before it is read, in the same command,
// under LC_ALL=C. A source the scan can't read, or a read that fails, makes the
// check return an error (ERROR), never "key not found" (FAIL). An absent
// source is an answer: it holds no line.

// configValueEnums is the closed value set of each precedence parameter.
var configValueEnums = map[string][]string{
	"read_order":            {"base_first", "dropins_first"},
	"match":                 {"first", "last", "all"},
	"key_case":              {"sensitive", "insensitive"},
	"inline_comment":        {"#"},
	"delimiter_alternative": {"colon", "whitespace", "none"},
	// delimiter reaches a regular-expression bracket expression unescaped
	// in the original pattern, so it is a closed set too.
	"delimiter":           {"=", " ", ":"},
	"dropin_suffix":       {".conf", ".defs"},
	"canonical_delimiter": {" ", "="},
	"base_nonregular":     {"error", "skip"},
}

// configValueSpec is a validated config_value definition.
type configValueSpec struct {
	path, key, expected string
	bare                bool
	delimiter           string
	whitespaceDelim     bool
	delimAlt            string
	dropinDir           string
	scanPattern         string
	dropinsFirst        bool
	matchLast           bool
	matchAll            bool
	canonicalDelim      string
	baseSkip            bool
	dropinSuffix        string
	insensitive         bool
	section             string
	inlineComment       string
	comparator          string
}

// ConfigValueParamProblems reports every invalid precedence parameter or
// combination in a config_value definition. The rule validator calls it at
// load, and the check calls it before it runs a command, so both reject the
// same definitions.
func ConfigValueParamProblems(params api.Params) []string {
	var problems []string
	str := func(name string) (string, bool) {
		v, ok := params[name]
		if !ok {
			return "", false
		}
		s, isStr := v.(string)
		if !isStr {
			problems = append(problems, fmt.Sprintf("param '%s' must be a string, got %T", name, v))
			return "", false
		}
		return s, true
	}
	names := make([]string, 0, len(configValueEnums))
	for name := range configValueEnums {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		v, ok := str(name)
		if !ok {
			continue
		}
		if !valueAllowed(configValueEnums[name], v) {
			problems = append(problems, fmt.Sprintf("param '%s' value %q is not in the allowed set %v", name, v, configValueEnums[name]))
		}
	}
	// grep -e splits a pattern at a newline, so a key holding one would
	// become two patterns; refuse every control character in the key.
	if key, ok := params["key"].(string); ok && strings.ContainsFunc(key, isControlByte) {
		problems = append(problems, fmt.Sprintf("param 'key' value %q holds a control character", key))
	}
	if sec, ok := str("section"); ok {
		if sec == "" || strings.ContainsAny(sec, "]\n\r") {
			problems = append(problems, fmt.Sprintf("param 'section' value %q must be a non-empty name without ']' or a line break", sec))
		}
	}
	dropin, hasDropin := str("dropin_dir")
	hasDropin = hasDropin && dropin != ""
	_, hasOrder := params["read_order"]
	_, hasMatch := params["match"]
	_, hasScan := params["scan_pattern"]
	if hasDropin && !hasOrder {
		problems = append(problems, "dropin_dir requires read_order (base_first or dropins_first)")
	}
	if hasDropin && !hasMatch {
		problems = append(problems, "dropin_dir requires match (first, last or all)")
	}
	if _, hasSuffix := params["dropin_suffix"]; hasSuffix && !hasDropin {
		problems = append(problems, "dropin_suffix is allowed only with dropin_dir")
	}
	_, hasCanon := params["canonical_delimiter"]
	if m, _ := params["match"].(string); m == "all" {
		if !hasCanon {
			problems = append(problems, "match all requires canonical_delimiter")
		}
		if e, _ := params["expected"].(string); e == "" {
			problems = append(problems, "match all needs a non-empty expected value")
		}
	} else if hasCanon {
		problems = append(problems, "canonical_delimiter is allowed only with match all")
	}
	if hasOrder && !hasDropin {
		problems = append(problems, "read_order is allowed only with dropin_dir")
	}
	if hasDropin && hasScan {
		problems = append(problems, "scan_pattern and dropin_dir can't be used together")
	}
	if _, ok := params["delimiter_alternative"]; ok {
		if d, _ := params["delimiter"].(string); d == " " {
			problems = append(problems, "delimiter_alternative is not allowed with delimiter \" \"")
		}
	}
	return problems
}

// isControlByte reports a byte below 0x20 or 0x7f, the set kv_safe refuses
// in names under LC_ALL=C.
func isControlByte(r rune) bool { return r < 0x20 || r == 0x7f }

func valueAllowed(set []string, v string) bool {
	for _, s := range set {
		if s == v {
			return true
		}
	}
	return false
}

func parseConfigValueSpec(params api.Params) (*configValueSpec, error) {
	path, err := stringParam(params, "path")
	if err != nil {
		return nil, err
	}
	key, err := stringParam(params, "key")
	if err != nil {
		return nil, err
	}
	// expected may be "" — meaning the key must be present as a bare
	// directive (no value required), e.g. "audit" in faillock.conf.
	expectedRaw, ok := params["expected"]
	if !ok {
		return nil, fmt.Errorf("check: missing required param \"expected\"")
	}
	expected, _ := expectedRaw.(string)
	problems := ConfigValueParamProblems(params)
	// The reader walks up from a path to its parent directories, so every
	// path must be absolute. Checked here, after variables are substituted.
	for _, name := range []string{"path", "dropin_dir"} {
		if v, _ := params[name].(string); v != "" && !strings.HasPrefix(v, "/") {
			problems = append(problems, fmt.Sprintf("param '%s' must be an absolute path, got %q", name, v))
		}
	}
	if len(problems) > 0 {
		return nil, fmt.Errorf("check config_value: invalid definition: %s", strings.Join(problems, "; "))
	}
	s := &configValueSpec{
		path:           path,
		key:            key,
		expected:       expected,
		bare:           expected == "",
		delimiter:      optionalStringParam(params, "delimiter", "="),
		delimAlt:       optionalStringParam(params, "delimiter_alternative", "colon"),
		dropinDir:      optionalStringParam(params, "dropin_dir", ""),
		scanPattern:    optionalStringParam(params, "scan_pattern", ""),
		dropinsFirst:   optionalStringParam(params, "read_order", "") == "dropins_first",
		matchLast:      optionalStringParam(params, "match", "first") == "last",
		matchAll:       optionalStringParam(params, "match", "first") == "all",
		canonicalDelim: optionalStringParam(params, "canonical_delimiter", ""),
		baseSkip:       optionalStringParam(params, "base_nonregular", "error") == "skip",
		dropinSuffix:   optionalStringParam(params, "dropin_suffix", ".conf"),
		insensitive:    optionalStringParam(params, "key_case", "sensitive") == "insensitive",
		section:        optionalStringParam(params, "section", ""),
		inlineComment:  optionalStringParam(params, "inline_comment", ""),
		comparator:     optionalStringParam(params, "comparator", "=="),
	}
	// A delimiter of " " means the file is WHITESPACE-delimited ("KEY value"
	// or "KEY\tvalue", e.g. /etc/login.defs).
	s.whitespaceDelim = s.delimiter == " "
	return s, nil
}

// keyPattern is the grep -E pattern for a key line. The key is escaped so its
// regular expression characters match only themselves: rsyslog's
// "$FileCreateMode" and limits.conf's "* hard core" are real keys.
func (s *configValueSpec) keyPattern() string {
	keyPat := regexp.QuoteMeta(s.key)
	var pat string
	switch {
	case s.bare && s.inlineComment != "":
		pat = fmt.Sprintf(`^\s*%s\s*(%s.*)?$`, keyPat, regexp.QuoteMeta(s.inlineComment))
	case s.bare:
		pat = fmt.Sprintf(`^\s*%s\s*$`, keyPat)
	case s.whitespaceDelim:
		// Spaces or TABs: a literal-space class would miss "KEY\tvalue".
		pat = fmt.Sprintf(`^\s*%s\s+`, keyPat)
	case s.delimAlt == "whitespace":
		pat = fmt.Sprintf(`^\s*%s(\s*%s|\s+)`, keyPat, regexp.QuoteMeta(s.delimiter))
	case s.delimAlt == "none":
		pat = fmt.Sprintf(`^\s*%s\s*%s`, keyPat, regexp.QuoteMeta(s.delimiter))
	default:
		// The original pattern, unchanged: the delimiter or a colon.
		pat = fmt.Sprintf(`^\s*%s\s*[%s:]\s*`, keyPat, s.delimiter)
	}
	if s.section != "" {
		// Section headers come through too, so the reader can tell which
		// section each key line is in.
		pat = "(" + pat + `)|^\s*\[`
	}
	return pat
}

// The reader prints one marker line per source and the matching lines of each
// file it reads, prefixed with their line numbers by grep -n. A content line
// always starts with a digit, a marker always with "!".
//
//	!B path  base file opened; its matching lines follow
//	!F path  drop-in or scanned file opened; its matching lines follow
//	!O path  directory listed
//	!A path  absent, including when an ancestor is a file, not a directory
//	!S path  drop-in entry skipped: a directory or a dangling symbolic link
//	!D path  denied: the scan can't read it or search its directory
//	!E path  failed: wrong type (a FIFO, socket or device drop-in too), or grep could not read it
//	!C       a source name holds a control character; nothing was read
//	!Z       end of output
//
// A name with a newline could forge a marker or content line, so every name
// passes kv_safe before it is printed. Under LC_ALL=C, [[:cntrl:]] is every
// byte below 0x20 and 0x7f.
//
// Reader shell functions. readerCommand includes only those a check uses.
const (
	kvFuncSafe = `kv_safe() {
case $1 in *[[:cntrl:]]*) printf '!C\n'; return 1 ;; esac
}
`
	kvFuncAbsent = `kv_absent() {
kv_d=${1%/*}; [ -n "$kv_d" ] || kv_d=/
while :; do
if [ -d "$kv_d" ]; then
if [ -x "$kv_d" ]; then printf '!A %s\n' "$1"; else printf '!D %s\n' "$1"; fi
return
fi
if [ "$kv_d" = / ] || [ "${kv_d%/*}" = "$kv_d" ]; then printf '!E %s\n' "$1"; return; fi
kv_d=${kv_d%/*}; [ -n "$kv_d" ] || kv_d=/
done
}
`
	kvFuncRead = `kv_read() {
if [ -r "$1" ]; then
printf '!%s %s\n' "$2" "$1"
grep -a -n $kv_i -E -e "$kv_p" -- "$1"; kv_rc=$?
if [ "$kv_rc" -gt 1 ]; then printf '!E %s\n' "$1"; fi
else printf '!D %s\n' "$1"; fi
}
`
	kvFuncFile = `kv_file() {
kv_safe "$1" || return 0
if [ -f "$1" ]; then kv_read "$1" B
elif [ -e "$1" ] || [ -L "$1" ]; then printf '!E %s\n' "$1"
else kv_absent "$1"; fi
}
`
	kvFuncEntry = `kv_entry() {
kv_safe "$1" || return 0
if [ -f "$1" ]; then kv_read "$1" F
elif [ -d "$1" ]; then printf '!S %s\n' "$1"
elif [ -e "$1" ]; then printf '!E %s\n' "$1"
elif [ -L "$1" ]; then kv_dangling "$1"
fi
}
`
	// kvFuncDangling handles a link test -e can't follow. It is skipped, as
	// the program skips it, only when the reading shell's effective uid is 0
	// (a sudo scan counts) and the target is provably absent: the target is
	// not itself a link, and its nearest existing ancestor is a directory
	// the shell can search. Otherwise the target may exist out of the
	// scan's reach while the program, running as root, reads it, so the read
	// is denied.
	kvFuncDangling = `kv_dangling() {
if [ "$(id -u)" != 0 ]; then printf '!D %s\n' "$1"; return; fi
kv_t=$(readlink "$1") || { printf '!D %s\n' "$1"; return; }
case $kv_t in /*) ;; *) kv_t=${1%/*}/$kv_t ;; esac
if [ -e "$kv_t" ] || [ -L "$kv_t" ]; then printf '!D %s\n' "$1"; return; fi
kv_a=$kv_t
while :; do
kv_up=${kv_a%/*}; [ -n "$kv_up" ] || kv_up=/
if [ "$kv_up" = "$kv_a" ]; then printf '!D %s\n' "$1"; return; fi
kv_a=$kv_up
if [ -d "$kv_a" ]; then
if [ -x "$kv_a" ]; then printf '!S %s\n' "$1"; else printf '!D %s\n' "$1"; fi
return
fi
if [ -e "$kv_a" ] || [ -L "$kv_a" ]; then printf '!D %s\n' "$1"; return; fi
done
}
`
	// kvFuncFileSkip is kv_file for base_nonregular skip: a directory or a
	// dangling link in place of the base file is skipped, as libpwquality
	// skips it and still applies the drop-ins.
	kvFuncFileSkip = `kv_file() {
kv_safe "$1" || return 0
if [ -f "$1" ]; then kv_read "$1" B
elif [ -d "$1" ]; then printf '!S %s\n' "$1"
elif [ -e "$1" ]; then printf '!E %s\n' "$1"
elif [ -L "$1" ]; then kv_dangling "$1"
else kv_absent "$1"; fi
}
`
	kvFuncDropins = `kv_dropins() {
kv_safe "$1" || return 0
if [ -d "$1" ]; then
if [ -r "$1" ] && [ -x "$1" ]; then
printf '!O %s\n' "$1"
for kv_f in "$1"/* "$1"/.*; do
kv_n=${kv_f##*/}
case $kv_n in .|..) continue ;; *.conf) ;; *) continue ;; esac
case ${kv_n%.conf} in *.conf*) continue ;; esac
kv_entry "$kv_f"
done
else printf '!D %s\n' "$1"; fi
elif [ -e "$1" ] || [ -L "$1" ]; then printf '!E %s\n' "$1"
else kv_absent "$1"; fi
}
`
	kvFuncScan = `kv_scan() {
kv_safe "$1" || return 0
if [ -d "$1" ]; then
if [ -r "$1" ] && [ -x "$1" ]; then
printf '!O %s\n' "$1"
for kv_f in "$1"/*; do
case ${kv_f##*/} in *."$2") ;; *) continue ;; esac
kv_entry "$kv_f"
done
else printf '!D %s\n' "$1"; fi
elif [ -e "$1" ] || [ -L "$1" ]; then printf '!E %s\n' "$1"
else kv_absent "$1"; fi
}
`
)

// readerCommand builds the one shell command that probes and reads every
// source. Every value reaches the shell single-quoted.
func (s *configValueSpec) readerCommand() string {
	var b strings.Builder
	b.WriteString("LC_ALL=C; export LC_ALL\n")
	// A login shell's startup file can turn off globbing or make a glob that
	// matches nothing abort its command. Either would skip the drop-in loop
	// silently, so the reader turns both back to the POSIX default.
	b.WriteString("set +f\nif [ -n \"${BASH_VERSION-}\" ]; then shopt -u failglob; fi\n")
	fmt.Fprintf(&b, "kv_p=%s\n", shellQuote(s.keyPattern()))
	if s.insensitive {
		b.WriteString("kv_i=-i\n")
	} else {
		b.WriteString("kv_i=\n")
	}
	b.WriteString(kvFuncSafe + kvFuncAbsent + kvFuncRead + kvFuncDangling)
	file := kvFuncFile
	if s.baseSkip {
		file = kvFuncFileSkip
	}
	switch {
	case s.scanPattern != "":
		b.WriteString(kvFuncEntry + kvFuncScan)
	case s.dropinDir != "":
		b.WriteString(file + kvFuncEntry + s.dropinsFunc())
	default:
		b.WriteString(file)
	}
	switch {
	case s.scanPattern != "":
		fmt.Fprintf(&b, "kv_scan %s %s\n", shellQuote(s.path), shellQuote(s.scanPattern))
	case s.dropinDir != "" && s.dropinsFirst:
		fmt.Fprintf(&b, "kv_dropins %s\nkv_file %s\n", shellQuote(s.dropinDir), shellQuote(s.path))
	case s.dropinDir != "":
		fmt.Fprintf(&b, "kv_file %s\nkv_dropins %s\n", shellQuote(s.path), shellQuote(s.dropinDir))
	default:
		fmt.Fprintf(&b, "kv_file %s\n", shellQuote(s.path))
	}
	b.WriteString("printf '!Z\\n'\n")
	return b.String()
}

// configValueSource is one file the reader opened and its matching lines.
type configValueSource struct {
	path   string
	dropin bool
	lines  []string
}

// parseReaderOutput turns the reader's output into the files it read, in the
// declared read order. A denied or failed source, a missing end marker, or a
// line the reader does not write is an error.
func (s *configValueSpec) parseReaderOutput(res *api.CommandResult) ([]configValueSource, error) {
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("check config_value: read failed: the reader exited %d", res.ExitCode)
	}
	var (
		base    []configValueSource
		dropins []configValueSource
		cur     *configValueSource
		ended   bool
	)
	for _, ln := range strings.Split(strings.TrimSuffix(res.Stdout, "\n"), "\n") {
		if ended {
			return nil, fmt.Errorf("check config_value: read failed: output after the end marker")
		}
		if ln == "!Z" {
			ended = true
			continue
		}
		if ln == "!C" {
			return nil, fmt.Errorf("check config_value: read failed: a source name holds a control character")
		}
		if len(ln) >= 3 && ln[0] == '!' && ln[2] == ' ' {
			p := ln[3:]
			cur = nil
			switch ln[1] {
			case 'B':
				base = append(base, configValueSource{path: p})
				cur = &base[len(base)-1]
			case 'F':
				dropins = append(dropins, configValueSource{path: p, dropin: true})
				cur = &dropins[len(dropins)-1]
			case 'O', 'A', 'S':
			case 'D':
				return nil, fmt.Errorf("check config_value: read denied: the scan can't read %s", p)
			case 'E':
				return nil, fmt.Errorf("check config_value: read failed: %s could not be read", p)
			default:
				return nil, fmt.Errorf("check config_value: read failed: unexpected reader line %q", firstLine(ln))
			}
			continue
		}
		i := strings.IndexByte(ln, ':')
		if cur == nil || i <= 0 || strings.Trim(ln[:i], "0123456789") != "" {
			return nil, fmt.Errorf("check config_value: read failed: unexpected reader line %q", firstLine(ln))
		}
		cur.lines = append(cur.lines, ln[i+1:])
	}
	if !ended {
		return nil, fmt.Errorf("check config_value: read failed: the reader output ended early")
	}
	// Drop-ins are read in byte order of their names, as strcmp sorts them.
	sort.SliceStable(dropins, func(i, j int) bool { return dropins[i].path < dropins[j].path })
	if s.dropinsFirst {
		return append(dropins, base...), nil
	}
	return append(base, dropins...), nil
}

var sectionHeaderRe = regexp.MustCompile(`^\s*\[([^\]]*)\]`)

// candidates returns the key lines that count, in read order: with a section
// declared, only those after a matching header in the same file.
func (s *configValueSpec) candidates(sources []configValueSource) []string {
	var out []string
	for _, src := range sources {
		out = append(out, s.sourceCandidates(src)...)
	}
	return out
}

// sourceCandidates is candidates for one source.
func (s *configValueSpec) sourceCandidates(src configValueSource) []string {
	var out []string
	current := ""
	for _, ln := range src.lines {
		if s.section != "" {
			if m := sectionHeaderRe.FindStringSubmatch(ln); m != nil {
				current = strings.TrimSpace(m[1])
				continue
			}
			if current != s.section {
				continue
			}
		}
		out = append(out, ln)
	}
	return out
}

// value extracts the value from the selected key line.
func (s *configValueSpec) value(line string) (string, bool) {
	if s.inlineComment != "" {
		if i := strings.Index(line, s.inlineComment); i >= 0 {
			line = line[:i]
		}
	}
	if s.whitespaceDelim || s.delimAlt != "colon" {
		// Strip the key itself rather than splitting into fields: a key may
		// hold spaces ("* hard core").
		rest := strings.TrimLeft(line, " \t\r\v\f")
		if len(rest) < len(s.key) {
			return "", false
		}
		head := rest[:len(s.key)]
		if head != s.key && !(s.insensitive && strings.EqualFold(head, s.key)) {
			return "", false
		}
		rest = rest[len(s.key):]
		if s.whitespaceDelim {
			got := strings.TrimSpace(rest)
			return got, got != ""
		}
		// With delimiter_alternative whitespace, the separator is any
		// isspace byte, as libpwquality and pam_faillock read it (a vertical
		// tab or form feed too). With none, only spaces and tabs may surround
		// the delimiter; auditd and dnf reject or ignore a line with another.
		pad := " \t"
		if s.delimAlt == "whitespace" {
			pad = " \t\r\v\f"
		}
		t := strings.TrimLeft(rest, pad)
		switch {
		case strings.HasPrefix(t, s.delimiter):
			t = t[len(s.delimiter):]
		case s.delimAlt == "whitespace" && len(t) < len(rest):
		default:
			return "", false
		}
		return strings.TrimSpace(t), true
	}
	// The original split: on the delimiter, or on a colon.
	sep := s.delimiter
	if !strings.Contains(line, sep) {
		sep = ":"
	}
	parts := strings.SplitN(line, sep, 2)
	if len(parts) < 2 {
		return "", false
	}
	return strings.TrimSpace(parts[1]), true
}

func (s *configValueSpec) where() string {
	switch {
	case s.dropinDir != "":
		return fmt.Sprintf("%s or %s/*%s", s.path, s.dropinDir, s.dropinSuffix)
	case s.scanPattern != "":
		return fmt.Sprintf("%s/*.%s", s.path, s.scanPattern)
	}
	return s.path
}

func checkConfigValue(ctx context.Context, transport api.Transport, params api.Params) (bool, string, error) {
	s, err := parseConfigValueSpec(params)
	if err != nil {
		return false, "", err
	}
	res, err := transport.Run(ctx, s.readerCommand())
	if err != nil {
		return false, "", fmt.Errorf("check config_value: transport error: %w", err)
	}
	if res == nil {
		return false, "", fmt.Errorf("check config_value: %w", errNoResultNoError)
	}
	sources, err := s.parseReaderOutput(res)
	if err != nil {
		return false, "", err
	}
	lines := s.candidates(sources)

	if s.bare {
		if len(lines) == 0 {
			return false, fmt.Sprintf("config_value: bare key %q not found in %s", s.key, s.where()), nil
		}
		return true, fmt.Sprintf("config_value: bare key %q present in %s", s.key, s.where()), nil
	}
	if s.matchAll {
		return s.judgeAll(sources)
	}
	if len(lines) == 0 {
		return false, fmt.Sprintf("config_value: key %q not found in %s", s.key, s.where()), nil
	}
	line := lines[0]
	if s.matchLast {
		line = lines[len(lines)-1]
	}
	got, ok := s.value(line)
	if !ok {
		return false, fmt.Sprintf("config_value: could not parse value from line %q", line), nil
	}
	if !compareValue(got, s.expected, s.comparator, true) {
		return false, fmt.Sprintf("config_value: key %q: got %q, expected %s %q", s.key, got, s.comparator, s.expected), nil
	}
	return true, fmt.Sprintf("config_value: key %q = %q (%s %q)", s.key, got, s.comparator, s.expected), nil
}

// dropinsFunc returns kv_dropins for the declared suffix, which comes from a
// closed set. For ".conf" it keeps libpwquality's filter_conf rule: a name
// with ".conf" earlier in it is skipped. For ".defs" every name that ends in
// ".defs" is read, hidden names included, so no file a reader might take is
// left out.
func (s *configValueSpec) dropinsFunc() string {
	if s.dropinSuffix == ".conf" {
		return kvFuncDropins
	}
	f := strings.Replace(kvFuncDropins, "case ${kv_n%.conf} in *.conf*) continue ;; esac\n", "", 1)
	return strings.ReplaceAll(f, ".conf", s.dropinSuffix)
}

// judgeAll decides match all as an ordered first-match list. A source the
// scan can't read has already returned ERROR (parseReaderOutput).
//  1. Any matching line, in any source, whose value doesn't meet the
//     expectation or can't be parsed gives FAIL: the readers of the file
//     disagree on which line wins, so any of them might be the one used.
//  2. No canonical line in the base file that meets the expectation gives
//     FAIL: a line only a lenient reader takes proves nothing to a strict one.
//  3. Otherwise PASS.
//
// A canonical line has the key in exact case, canonical_delimiter as its
// only separator, and no "#" anywhere.
func (s *configValueSpec) judgeAll(sources []configValueSource) (bool, string, error) {
	n := 0
	for _, src := range sources {
		for _, line := range s.sourceCandidates(src) {
			n++
			got, ok := s.value(line)
			if !ok {
				return false, fmt.Sprintf("config_value: could not parse value from line %q in %s", line, src.path), nil
			}
			if !compareValue(got, s.expected, s.comparator, true) {
				return false, fmt.Sprintf("config_value: key %q: %s holds %q, expected %s %q on every line", s.key, src.path, got, s.comparator, s.expected), nil
			}
		}
	}
	canon := s.canonicalRe()
	for _, src := range sources {
		if src.dropin {
			continue
		}
		for _, line := range s.sourceCandidates(src) {
			m := canon.FindStringSubmatch(line)
			if m != nil && compareValue(m[1], s.expected, s.comparator, true) {
				return true, fmt.Sprintf("config_value: key %q: all %d lines meet %s %q, and %s holds a canonical line", s.key, n, s.comparator, s.expected, src.path), nil
			}
		}
	}
	return false, fmt.Sprintf("config_value: key %q: %s holds no canonical line (exact-case key, %q separator, no \"#\") that meets %s %q", s.key, s.path, s.canonicalDelim, s.comparator, s.expected), nil
}

// canonicalRe matches a canonical line and captures its value.
func (s *configValueSpec) canonicalRe() *regexp.Regexp {
	key := regexp.QuoteMeta(s.key)
	if s.canonicalDelim == "=" {
		return regexp.MustCompile(`^[ \t]*` + key + `[ \t]*=[ \t]*([^#\s][^#]*?)[ \t]*$`)
	}
	return regexp.MustCompile(`^[ \t]*` + key + `[ \t]+([^#\s=][^#]*?)[ \t]*$`)
}
