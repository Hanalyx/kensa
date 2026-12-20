package check

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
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
	// line_rules names a program's line-level reading that the other
	// parameters can't express.
	//   auditd: auditd skips a final line with no newline (audit 3 and 4),
	//     and audit 3 skips a line of auditdMaxLine bytes or more, which
	//     audit 4 reads.
	//   ini: libdnf takes an indented line as a continuation of the line
	//     before it, or refuses the file.
	"line_rules": {"auditd", "ini"},
	// reader systemd reproduces how a systemd daemon finds and reads its
	// configuration: the main file, the drop-in directories, masking by
	// file name, exact section headers and line continuation.
	"reader": {"systemd"},
	// value_case sensitive compares the value in exact case, for a program
	// that ignores a value in another case (systemd's Storage=PERSISTENT).
	"value_case": {"insensitive", "sensitive"},
}

// systemdRoots are the directories a systemd daemon searches, highest
// priority first, for its main file NAME and its NAME.d drop-ins. A test
// points them at a temporary tree.
var systemdRoots = []string{"/etc/systemd", "/run/systemd", "/usr/local/lib/systemd", "/usr/lib/systemd"}

// systemdVersionCommand prints the systemd version as its first line does
// ("systemd 257 (257-33.el10)"). A test replaces it.
var systemdVersionCommand = "systemctl --version"

// systemd 255 and older read only the main file in the first root; systemd
// 257 and newer read the first main file that exists in any root (measured
// on systemd 239, 249, 252, 255, 257 and 259). Between them the reading is
// not known.
const (
	systemdLastEtcOnly  = 255
	systemdFirstAnyRoot = 257
)

// auditdMaxLine is the shortest line, in bytes without its newline, that
// audit 3's get_line skips as too long (measured on audit 3.1.2 and 3.1.5).
const auditdMaxLine = 159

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
	lineRules           string
	systemd             bool
	valueSensitive      bool
	// valueMin, when set, is the lowest value that passes; a value below it
	// or not a whole number fails whatever the comparator says.
	valueMin    int64
	hasValueMin bool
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
	switch lr, _ := params["line_rules"].(string); lr {
	case "auditd":
		if m, _ := params["match"].(string); m != "last" || hasDropin || hasScan {
			problems = append(problems, "line_rules auditd requires match last on one file")
		}
	case "ini":
		if _, ok := params["section"]; !ok {
			problems = append(problems, "line_rules ini requires section")
		}
	}
	if r, _ := params["reader"].(string); r == "systemd" {
		problems = append(problems, systemdReaderProblems(params)...)
	}
	if v, ok := str("value_min"); ok && !strings.Contains(v, "{{") {
		if _, err := strconv.ParseInt(v, 10, 64); err != nil {
			problems = append(problems, fmt.Sprintf("param 'value_min' value %q is not a whole number", v))
		}
	}
	if c, _ := params["comparator"].(string); c == "in" {
		if e, _ := params["expected"].(string); e == "" || strings.Contains("|"+e+"|", "||") {
			problems = append(problems, "comparator in needs expected values separated by \"|\", none of them empty")
		}
	}
	if _, ok := params["delimiter_alternative"]; ok {
		if d, _ := params["delimiter"].(string); d == " " {
			problems = append(problems, "delimiter_alternative is not allowed with delimiter \" \"")
		}
	}
	return problems
}

// systemdReaderProblems reports what reader systemd can't be combined with.
// The reader finds the files itself, so path must name the main file in the
// first systemd root and no other file parameter may be given.
func systemdReaderProblems(params api.Params) []string {
	var problems []string
	if p, _ := params["path"].(string); !strings.Contains(p, "{{") {
		name := strings.TrimPrefix(p, systemdRoots[0]+"/")
		if name == p || name == "" || strings.Contains(name, "/") {
			problems = append(problems, fmt.Sprintf("reader systemd needs path %s/NAME, got %q", systemdRoots[0], p))
		}
	}
	for _, name := range []string{"dropin_dir", "scan_pattern", "read_order", "dropin_suffix", "base_nonregular", "line_rules", "canonical_delimiter", "inline_comment"} {
		if _, ok := params[name]; ok {
			problems = append(problems, fmt.Sprintf("reader systemd can't be used with %s", name))
		}
	}
	if _, ok := params["section"]; !ok {
		problems = append(problems, "reader systemd requires section")
	}
	if m, _ := params["match"].(string); m != "last" {
		problems = append(problems, "reader systemd requires match last")
	}
	if d, _ := params["delimiter_alternative"].(string); d != "none" {
		problems = append(problems, "reader systemd requires delimiter_alternative none")
	}
	if d, ok := params["delimiter"].(string); ok && d != "=" {
		problems = append(problems, "reader systemd requires delimiter \"=\"")
	}
	if k, _ := params["key_case"].(string); k == "insensitive" {
		problems = append(problems, "reader systemd requires key_case sensitive: systemd ignores a key in another case")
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
		lineRules:      optionalStringParam(params, "line_rules", ""),
		systemd:        optionalStringParam(params, "reader", "") == "systemd",
		valueSensitive: optionalStringParam(params, "value_case", "insensitive") == "sensitive",
	}
	if v, ok := params["value_min"].(string); ok {
		s.valueMin, _ = strconv.ParseInt(v, 10, 64)
		s.hasValueMin = true
	}
	// An empty expected value means a bare key, except with "!=", where it
	// means any value that is not empty.
	s.bare = s.bare && s.comparator != "!="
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
	if s.lineRules == "ini" {
		// Every indented line, so a continuation is seen.
		pat += `|^[[:blank:]]+[^[:space:]]`
	}
	if s.systemd {
		// Every line ending in a backslash, which systemd joins to the next.
		pat += `|\\[[:blank:]]*$`
	}
	if s.matchAll {
		// Every line of one word, which libeconf appends to the line before.
		pat = "(" + pat + `)|^[[:blank:]]*[^[:space:]#][^[:space:]]*[[:blank:]]*$`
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
//	!E path  failed: wrong type (a FIFO, socket or device drop-in too), or grep could not read it;
//	         with dropin_suffix ".defs", also a dangling link (libeconf then reads no file)
//	!U n     line_rules auditd: line n of the file just read is its last and has no newline
//	!V v     reader systemd: the systemd version (empty if systemctl gave none)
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
	// kvFuncReadTail is kv_read for line_rules auditd: it also reports a
	// final line with no newline. tail and wc see a NUL byte as any other.
	kvFuncReadTail = `kv_read() {
if [ -r "$1" ]; then
printf '!%s %s\n' "$2" "$1"
grep -a -n $kv_i -E -e "$kv_p" -- "$1"; kv_rc=$?
if [ "$kv_rc" -gt 1 ]; then printf '!E %s\n' "$1"; return; fi
kv_nl=$(tail -c 1 -- "$1" | wc -l) && kv_n=$(wc -l < "$1") || { printf '!E %s\n' "$1"; return; }
if [ -s "$1" ] && [ $kv_nl -eq 0 ]; then printf '!U %s\n' $((kv_n + 1)); fi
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
	// kvFuncSystemd reads a systemd daemon's files: the main file NAME in every
	// root, then the NAME.d drop-ins. A drop-in name ending in ".conf" is read
	// from the highest-priority root that holds it, and the same name in a
	// lower root is skipped. A hidden name is skipped, as systemd skips it. A
	// link to /dev/null, a directory or a dangling link holds the name and
	// contributes nothing, as systemd masks with them. The roots follow the
	// name as arguments.
	kvFuncSystemd = `kv_sd() {
kv_name=$1; shift
for kv_r in "$@"; do kv_file "$kv_r/$kv_name"; done
kv_v=$(kv_sdver 2>/dev/null) || kv_v=
kv_v=${kv_v#systemd }; kv_v=${kv_v%%[!0-9]*}
printf '!V %s\n' "$kv_v"
kv_seen=/
for kv_r in "$@"; do
kv_dd=$kv_r/$kv_name.d
if [ -d "$kv_dd" ]; then
if [ -r "$kv_dd" ] && [ -x "$kv_dd" ]; then
printf '!O %s\n' "$kv_dd"
for kv_f in "$kv_dd"/*.conf; do
if [ ! -e "$kv_f" ] && [ ! -L "$kv_f" ]; then continue; fi
kv_safe "$kv_f" || continue
kv_n=${kv_f##*/}
case $kv_seen in */"$kv_n"/*) continue ;; esac
kv_seen=$kv_seen$kv_n/
if [ -L "$kv_f" ] && [ "$(readlink "$kv_f")" = /dev/null ]; then printf '!S %s\n' "$kv_f"; continue; fi
kv_entry "$kv_f"
done
else printf '!D %s\n' "$kv_dd"; fi
elif [ -e "$kv_dd" ] || [ -L "$kv_dd" ]; then printf '!E %s\n' "$kv_dd"
else kv_absent "$kv_dd"; fi
done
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
	// A login shell's startup file can turn off globbing, make a glob that
	// matches nothing abort its command, hide names with GLOBIGNORE, or make
	// case patterns ignore case. Each would change which drop-ins the loop
	// reads, so the reader turns them back to the POSIX default.
	b.WriteString("set +f\nunset GLOBIGNORE\nif [ -n \"${BASH_VERSION-}\" ]; then shopt -u failglob nocasematch nullglob dotglob nocaseglob; fi\n")
	fmt.Fprintf(&b, "kv_p=%s\n", shellQuote(s.keyPattern()))
	if s.insensitive {
		b.WriteString("kv_i=-i\n")
	} else {
		b.WriteString("kv_i=\n")
	}
	read := kvFuncRead
	if s.lineRules == "auditd" {
		read = kvFuncReadTail
	}
	b.WriteString(kvFuncSafe + kvFuncAbsent + read + kvFuncDangling)
	entry := kvFuncEntry
	if s.dropinSuffix == ".defs" {
		// libeconf reads no file at all when a drop-in is a dangling link
		// (measured on EL10 shadow 4.15), so the link is a failed read.
		entry = strings.Replace(entry, `kv_dangling "$1"`, `printf '!E %s\n' "$1"`, 1)
	}
	file := kvFuncFile
	if s.baseSkip {
		file = kvFuncFileSkip
	}
	switch {
	case s.systemd:
		b.WriteString(file + entry + "kv_sdver() { " + systemdVersionCommand + "; }\n" + kvFuncSystemd)
	case s.scanPattern != "":
		b.WriteString(entry + kvFuncScan)
	case s.dropinDir != "":
		b.WriteString(file + entry + s.dropinsFunc())
	default:
		b.WriteString(file)
	}
	switch {
	case s.systemd:
		b.WriteString("kv_sd " + shellQuote(strings.TrimPrefix(s.path, systemdRoots[0]+"/")))
		for _, r := range systemdRoots {
			b.WriteString(" " + shellQuote(r))
		}
		b.WriteString("\n")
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
	// nums holds the file line number of each entry of lines, and
	// unterminated the number of a final line with no newline (0 if none
	// or not reported).
	nums         []int
	unterminated int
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
		version string
		sawVer  bool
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
		if s.systemd && len(ln) >= 3 && ln[:3] == "!V " {
			version, sawVer, cur = ln[3:], true, nil
			continue
		}
		if len(ln) >= 3 && ln[0] == '!' && ln[1] == 'U' && ln[2] == ' ' && s.lineRules == "auditd" {
			n, err := strconv.Atoi(ln[3:])
			if cur == nil || err != nil || n < 1 {
				return nil, fmt.Errorf("check config_value: read failed: unexpected reader line %q", firstLine(ln))
			}
			cur.unterminated = n
			continue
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
		n, _ := strconv.Atoi(ln[:i])
		cur.lines = append(cur.lines, ln[i+1:])
		cur.nums = append(cur.nums, n)
	}
	if !ended {
		return nil, fmt.Errorf("check config_value: read failed: the reader output ended early")
	}
	if s.systemd {
		if !sawVer {
			return nil, fmt.Errorf("check config_value: read failed: the reader gave no systemd version line")
		}
		main, err := s.systemdMain(base, version)
		if err != nil {
			return nil, err
		}
		// systemd reads drop-ins in byte order of their file names, across
		// every root.
		sort.SliceStable(dropins, func(i, j int) bool { return baseName(dropins[i].path) < baseName(dropins[j].path) })
		return append(main, dropins...), nil
	}
	// Drop-ins are read in byte order of their names, as strcmp sorts them.
	sort.SliceStable(dropins, func(i, j int) bool { return dropins[i].path < dropins[j].path })
	if s.dropinsFirst {
		return append(dropins, base...), nil
	}
	return append(base, dropins...), nil
}

func baseName(p string) string { return p[strings.LastIndexByte(p, '/')+1:] }

// systemdMain picks the main file systemd reads from the main files that
// exist, which the reader returned in root order. The file in the first root
// is read by every version. Without it, systemd 255 and older read no main
// file and systemd 257 and newer read the first one found; for another
// version, or no version, the check can't tell, which is ERROR.
func (s *configValueSpec) systemdMain(base []configValueSource, version string) ([]configValueSource, error) {
	if len(base) == 0 || base[0].path == s.path {
		return base[:min(len(base), 1)], nil
	}
	v, err := strconv.Atoi(version)
	switch {
	case err != nil:
		return nil, fmt.Errorf("check config_value: %s is absent and %s exists, and the systemd version (%q) that decides whether it is read is not known", s.path, base[0].path, version)
	case v <= systemdLastEtcOnly:
		return nil, nil
	case v >= systemdFirstAnyRoot:
		return base[:1], nil
	}
	return nil, fmt.Errorf("check config_value: %s is absent and %s exists, and whether systemd %d reads it has not been measured", s.path, base[0].path, v)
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
		if s.systemd {
			// systemd takes a header only as "[NAME]" after stripping the
			// line, and compares NAME exactly.
			if t := strings.Trim(ln, " \t\r"); strings.HasPrefix(t, "[") {
				current = strings.TrimSuffix(t[1:], "]")
				continue
			}
			if current != s.section {
				continue
			}
			out = append(out, ln)
			continue
		}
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

// applyLineRules applies line_rules to the sources the reader returned.
//
// auditd: a key line that is the file's final line with no newline is
// dropped, as auditd drops it. A key line of auditdMaxLine bytes or more
// gives FAIL: audit 3 skips it and audit 4 reads it, so the check can't
// know which line the host's auditd takes.
//
// ini: an indented line inside the declared section gives ERROR. libdnf
// appends it to the line before it, which makes that value invalid and
// sets the option's default, or, after a blank line or a section header,
// refuses the whole file (measured on dnf 4.7, 4.14 and 4.20).
func (s *configValueSpec) applyLineRules(sources []configValueSource) ([]configValueSource, string, error) {
	if s.systemd {
		return sources, "", systemdLineProblem(sources)
	}
	switch s.lineRules {
	case "auditd":
		out := make([]configValueSource, len(sources))
		for i, src := range sources {
			kept := src
			kept.lines, kept.nums = nil, nil
			for j, ln := range src.lines {
				if len(ln) >= auditdMaxLine {
					return nil, fmt.Sprintf("config_value: %s line %d is %d bytes long: audit 3 skips a line of %d bytes or more and audit 4 reads it", src.path, src.nums[j], len(ln), auditdMaxLine), nil
				}
				if src.unterminated != 0 && src.nums[j] == src.unterminated {
					continue
				}
				kept.lines = append(kept.lines, ln)
				kept.nums = append(kept.nums, src.nums[j])
			}
			out[i] = kept
		}
		return out, "", nil
	case "ini":
		for _, src := range sources {
			current := ""
			for j, ln := range src.lines {
				if m := sectionHeaderRe.FindStringSubmatch(ln); m != nil {
					current = strings.TrimSpace(m[1])
					continue
				}
				if current == s.section && ln != "" && (ln[0] == ' ' || ln[0] == '\t') {
					return nil, "", fmt.Errorf("check config_value: %s line %d in [%s] is indented: dnf reads it as part of the line before it, or refuses the file", src.path, src.nums[j], s.section)
				}
			}
		}
	}
	return sources, "", nil
}

// systemdLineProblem returns ERROR for a line systemd reads differently from
// the check. systemd joins a line ending in a backslash to the next one, so a
// later line may belong to another key, and systemd 239 joins a comment too;
// and a header without its closing "]" is invalid.
func systemdLineProblem(sources []configValueSource) error {
	for _, src := range sources {
		for j, ln := range src.lines {
			t := strings.Trim(ln, " \t\r")
			if strings.HasSuffix(t, "\\") {
				return fmt.Errorf("check config_value: %s line %d ends in a backslash: systemd joins it to the next line", src.path, src.nums[j])
			}
			if strings.HasPrefix(t, "[") && !strings.HasSuffix(t, "]") {
				return fmt.Errorf("check config_value: %s line %d is a section header without a closing \"]\"", src.path, src.nums[j])
			}
		}
	}
	return nil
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
		got := strings.TrimSpace(t)
		if s.lineRules == "auditd" {
			// auditd takes "exec PATH" as the action exec with PATH as its
			// option (measured on audit 3.1.2, 3.1.5 and 4.2.1).
			if f := strings.Fields(got); len(f) == 2 && strings.EqualFold(f[0], "exec") {
				got = f[0]
			}
		}
		return got, true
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
	case s.systemd:
		return fmt.Sprintf("%s or the systemd main file and drop-ins it stands for", s.path)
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
	sources, failDetail, err := s.applyLineRules(sources)
	if err != nil {
		return false, "", err
	}
	if failDetail != "" {
		return false, failDetail, nil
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
	if !s.compare(got) {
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
// scan can't read has already returned ERROR (parseReaderOutput), and so has
// a dangling ".defs" drop-in.
//  1. Any matching line, in any source, whose value doesn't meet the
//     expectation or can't be parsed gives FAIL: the readers of the file
//     disagree on which line wins, so any of them might be the one used.
//  2. Any line of one word, in any source, gives FAIL: libeconf appends it
//     to the line before, so the value there is no longer a number or a
//     name (measured on EL10 shadow 4.15).
//  3. The last line in the base file that classic shadow takes (the key in
//     exact case, then blanks, then a value) gives FAIL unless its whole
//     value meets the expectation, read as shadow reads it: a "#" or a
//     leading "=" stays part of the value, and shadow then uses its
//     default (measured on shadow 4.6, 4.8, 4.9, 4.13 and 4.17).
//  4. No canonical line in the base file that meets the expectation gives
//     FAIL: a line only a lenient reader takes proves nothing to a strict one.
//  5. Otherwise PASS.
//
// A canonical line has the key in exact case, canonical_delimiter as its
// only separator, and no "#" anywhere.
func (s *configValueSpec) judgeAll(sources []configValueSource) (bool, string, error) {
	n := 0
	for _, src := range sources {
		for _, line := range s.sourceCandidates(src) {
			got, ok := s.value(line)
			if !ok && oneWordRe.MatchString(line) {
				continue // a line of one word other than key=value: rule 2
			}
			n++
			if !ok {
				return false, fmt.Sprintf("config_value: could not parse value from line %q in %s", line, src.path), nil
			}
			if !s.compare(got) {
				return false, fmt.Sprintf("config_value: key %q: %s holds %q, expected %s %q on every line", s.key, src.path, got, s.comparator, s.expected), nil
			}
		}
	}
	for _, src := range sources {
		for _, line := range s.sourceCandidates(src) {
			if oneWordRe.MatchString(line) {
				return false, fmt.Sprintf("config_value: %s holds the one-word line %q, which libeconf reads as part of the line before it", src.path, strings.TrimSpace(line)), nil
			}
		}
	}
	shadow := regexp.MustCompile(`^[ \t]*` + regexp.QuoteMeta(s.key) + `[ \t]+(\S.*?)[ \t]*$`)
	for _, src := range sources {
		if src.dropin {
			continue
		}
		last := ""
		for _, line := range s.sourceCandidates(src) {
			if m := shadow.FindStringSubmatch(line); m != nil {
				last = m[1]
			}
		}
		if last != "" && !s.compare(last) {
			return false, fmt.Sprintf("config_value: key %q: the last line in %s that shadow reads has the value %q, which shadow can't use or which does not meet %s %q", s.key, src.path, last, s.comparator, s.expected), nil
		}
	}
	canon := s.canonicalRe()
	for _, src := range sources {
		if src.dropin {
			continue
		}
		for _, line := range s.sourceCandidates(src) {
			m := canon.FindStringSubmatch(line)
			if m != nil && s.compare(m[1]) {
				return true, fmt.Sprintf("config_value: key %q: all %d lines meet %s %q, and %s holds a canonical line", s.key, n, s.comparator, s.expected, src.path), nil
			}
		}
	}
	return false, fmt.Sprintf("config_value: key %q: %s holds no canonical line (exact-case key, %q separator, no \"#\") that meets %s %q", s.key, s.path, s.canonicalDelim, s.comparator, s.expected), nil
}

// compare applies the comparator and value_min to one value.
func (s *configValueSpec) compare(got string) bool {
	if s.hasValueMin {
		n, err := strconv.ParseInt(strings.TrimSpace(got), 10, 64)
		if err != nil || n < s.valueMin {
			return false
		}
	}
	return compareValue(got, s.expected, s.comparator, !s.valueSensitive)
}

// oneWordRe matches a line holding one word and nothing else.
var oneWordRe = regexp.MustCompile(`^[ \t]*[^\s#]\S*[ \t]*$`)

// canonicalRe matches a canonical line and captures its value.
func (s *configValueSpec) canonicalRe() *regexp.Regexp {
	key := regexp.QuoteMeta(s.key)
	if s.canonicalDelim == "=" {
		return regexp.MustCompile(`^[ \t]*` + key + `[ \t]*=[ \t]*([^#\s][^#]*?)[ \t]*$`)
	}
	return regexp.MustCompile(`^[ \t]*` + key + `[ \t]+([^#\s=][^#]*?)[ \t]*$`)
}
