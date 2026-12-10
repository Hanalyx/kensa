package auditruleset

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/kensa/internal/pathguard"
	"github.com/Hanalyx/kensa/internal/restoration"
	"github.com/Hanalyx/kensa/internal/shellcapture"
)

// augenrules --load, when the rules compiled from rules.d differ from
// /etc/audit/audit.rules and the audit config is not immutable, copies the
// old audit.rules to audit.rules.prev (creating it when absent), copies the
// new rules over audit.rules, sets its mode to 0640 and runs restorecon -F on
// it. The shell Apply and the shell Rollback both run it, so both files
// change even though neither is the drop-in the rule names.
//
// Both files are host-wide: audit.rules is compiled from every file in
// rules.d, and any later reload, by another transaction or by an operator,
// rewrites both. So a rollback never writes audit.rules content back: the
// rollback's own reload compiles it from the restored rules.d. The mode and
// label of audit.rules go back when the value just before the reload is the
// captured one or the value an installing reload sets. The bytes of an
// audit.rules.prev go back when its digest just before the reload is the
// captured audit.rules or audit.rules.prev digest and, when the reload
// installed, augenrules --check had confirmed audit.rules; otherwise it is
// left as the reload wrote it, so bytes a later actor put there are lost
// when that reload installs. An audit.rules.prev absent at capture is
// removed under the same digest test, whatever its mode, owner or label.
// The mode, owner and label of one that existed are never written
// (rollbackScript). A read-back then decides the verdict (judgeOutputs):
// clean only when nothing was kept and both files have the sha256, mode,
// owner and label they had at capture.
//
// augenrules' other file is a mktemp file under /tmp. It removes it on the
// mutable path. On an immutable config with changed rules, its
// check_immutable exits before the removal, so the file is left behind.
const (
	compiledRules = "/etc/audit/audit.rules"
	previousRules = compiledRules + ".prev"
)

// augenrulesOutputs are the files augenrules --load writes, in a fixed order.
var augenrulesOutputs = []string{compiledRules, previousRules}

// outputsKey is the pre-state key that records the state of
// augenrulesOutputs at capture. Every capture but a persist_only one records
// it: the netlink path runs no augenrules, but its rollback falls back to the
// shell path when netlink cannot be opened.
const outputsKey = "augenrules_outputs"

// noLabel stands for the label of a file on a host where SELinux is not
// active (selinuxEnforce does not exist). There the label is never read.
const noLabel = "-"

// selinuxEnforce exists exactly when SELinux is active on the host.
const selinuxEnforce = "/sys/fs/selinux/enforce"

// labelFunc defines kensa_label FILE, the one place an augenrules output's
// SELinux label is read, by the capture read and by the rollback script.
// It decides from the SELinux state first: without selinuxEnforce it prints
// noLabel and never runs stat -c %C, whose output there is no label (GNU
// stat fails; uutils stat prints "unsupported for this operating system"
// and exits 0). With selinuxEnforce it prints what stat -c %C prints only
// when that is an SELinux context as validLabel defines it, and otherwise
// returns 1, so the caller refuses before any change.
const labelFunc = `kensa_label() {
  if [ ! -e ` + selinuxEnforce + ` ]; then printf '%s' ` + noLabel + `; return 0; fi
  _klc=$(stat -c %C "$1" 2>/dev/null) || return 1
  case $_klc in *:*:*) ;; *) return 1 ;; esac
  _klu=${_klc%%:*}; _klx=${_klc#*:}
  _klr=${_klx%%:*}; _klx=${_klx#*:}
  _klt=${_klx%%:*}
  case $_klu in ''|*[!A-Za-z0-9_.-]*) return 1 ;; esac
  case $_klr in ''|*[!A-Za-z0-9_.-]*) return 1 ;; esac
  case $_klt in ''|*[!A-Za-z0-9_.-]*) return 1 ;; esac
  case $_klx in *:*) case ${_klx#*:} in ''|*[!A-Za-z0-9_.:,-]*) return 1 ;; esac ;; esac
  printf '%s' "$_klc"
}
`

// labelPattern is an SELinux context: user, role and type, each a
// non-empty run of letters, digits, '_', '.' and '-', then an optional
// level of letters, digits, '_', '.', ':', ',' and '-'. kensa_label
// applies the same grammar in sh.
var labelPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+(:[A-Za-z0-9_.:,-]+)?$`)

// validLabel reports whether l is a label kensa_label can print: noLabel or
// an SELinux context. Only such a label is recorded or put in a script.
func validLabel(l string) bool {
	return l == noLabel || labelPattern.MatchString(l)
}

// absentState is the identity and digest of a file that does not exist.
const absentState = "absent"

// outputsGuard refuses, at either augenrules output, a symbolic link (or an
// unsafe one among the parents) and an existing file that is not a regular
// file. augenrules copies onto audit.rules.prev and audit.rules through
// their names, so a link would have it write the link's target and a
// directory would have it copy into the directory. Every command that runs
// augenrules carries it before the command, so a refusal comes before any
// change.
func outputsGuard() string {
	return pathguard.Leaves(augenrulesOutputs) + "\n" +
		"for _kg_f in " + quoteAll(augenrulesOutputs) + "; do " +
		`if [ -e "$_kg_f" ] && [ ! -f "$_kg_f" ]; then kensa_refuse "$_kg_f is not a regular file"; fi; done`
}

// outputsReadCmd prints the state of each augenrules output, in the order of
// augenrulesOutputs. For an absent file it prints "KENSA_ABSENT". For a
// regular file it prints "KENSA_PRESENT <mode> <uid> <gid> <label>", then the
// file's bytes in base64, then "KENSA_END". It refuses what outputsGuard
// refuses, an /etc/audit it cannot search (where -e would read "absent" for
// a file that exists), and, on a host where SELinux is active, a label that
// kensa_label cannot read as an SELinux context.
var outputsReadCmd = pathguard.Wrap(
	labelFunc+
		"[ ! -e /etc/audit ] || [ -x /etc/audit ] || kensa_refuse 'cannot search /etc/audit'\n"+
		"for _ko in "+quoteAll(augenrulesOutputs)+"; do\n"+
		"  if [ -e \"$_ko\" ]; then\n"+
		"    [ -f \"$_ko\" ] || kensa_refuse \"$_ko is not a regular file\"\n"+
		"    _ks=$(stat -c '%a %u %g' \"$_ko\") || exit 1\n"+
		"    _kl=$(kensa_label \"$_ko\") || kensa_refuse \"cannot read the SELinux label of $_ko as an SELinux context\"\n"+
		"    printf 'KENSA_PRESENT %s %s\\n' \"$_ks\" \"$_kl\"\n"+
		"    base64 \"$_ko\" || exit 1\n"+
		"    printf 'KENSA_END\\n'\n"+
		"  else\n"+
		"    printf 'KENSA_ABSENT\\n'\n"+
		"  fi\n"+
		"done",
	outputsGuard(),
)

func quoteAll(paths []string) string {
	q := make([]string, len(paths))
	for i, p := range paths {
		q[i] = shellEscape(p)
	}
	return strings.Join(q, " ")
}

// outputState is one augenrules output as a read found it or a pre-state
// recorded it. Content is kept for audit.rules.prev only; Sum is the sha256
// of the content.
type outputState struct {
	Path    string
	Existed bool
	Content string
	Sum     string
	Mode    string
	UID     string
	GID     string
	Label   string
}

// identity is "mode uid gid label", or absentState. The rollback script
// prints the same form.
func (s outputState) identity() string {
	if !s.Existed {
		return absentState
	}
	return strings.Join([]string{s.Mode, s.UID, s.GID, s.Label}, " ")
}

// digest is the content's sha256, or absentState.
func (s outputState) digest() string {
	if !s.Existed {
		return absentState
	}
	return s.Sum
}

func (s outputState) describe() string {
	if !s.Existed {
		return absentState
	}
	return fmt.Sprintf("%d bytes sha256 %.12s, mode %s, owner %s:%s, label %s", len(s.Content), s.Sum, s.Mode, s.UID, s.GID, s.Label)
}

// keptNow names each augenrules output as a rollback left it, with its full
// sha256: what an operator accepts with --accept-kept-outputs.
func keptNow(after []outputState) string {
	parts := make([]string, 0, len(augenrulesOutputs))
	for i, name := range augenrulesOutputs {
		if i >= len(after) || !after[i].Existed {
			parts = append(parts, name+" "+absentState)
			continue
		}
		s := after[i]
		parts = append(parts, fmt.Sprintf("%s sha256 %s, mode %s, owner %s:%s, label %s", name, s.Sum, s.Mode, s.UID, s.GID, s.Label))
	}
	return "kept as they are now: " + strings.Join(parts, "; ")
}

func sum(content string) string {
	h := sha256.Sum256([]byte(content))
	return hex.EncodeToString(h[:])
}

// readOutputs reads the state of every augenrules output. Any failure, a
// refusal or output it cannot parse is an error: a caller that cannot read
// the state must not go on to change it.
func readOutputs(ctx context.Context, transport api.Transport) ([]outputState, error) {
	res, err := transport.Run(ctx, outputsReadCmd)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", strings.Join(augenrulesOutputs, ", "), err)
	}
	if !res.OK() {
		return nil, fmt.Errorf("read %s failed (exit %d): %s", strings.Join(augenrulesOutputs, ", "), res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	return parseOutputs(res.Stdout)
}

func parseOutputs(stdout string) ([]outputState, error) {
	lines := strings.Split(strings.TrimRight(stdout, "\n"), "\n")
	var out []outputState
	for i := 0; i < len(lines); i++ {
		if len(out) == len(augenrulesOutputs) {
			return nil, fmt.Errorf("unexpected output after the state of the augenrules outputs: %q", lines[i])
		}
		path := augenrulesOutputs[len(out)]
		f := strings.Fields(lines[i])
		switch {
		case len(f) == 1 && f[0] == "KENSA_ABSENT":
			out = append(out, outputState{Path: path})
		case len(f) == 5 && f[0] == "KENSA_PRESENT":
			if !digits(f[1]) || !digits(f[2]) || !digits(f[3]) || !validLabel(f[4]) {
				return nil, fmt.Errorf("unexpected stat output for %s: %q", path, lines[i])
			}
			var b64 strings.Builder
			j := i + 1
			for ; j < len(lines) && lines[j] != "KENSA_END"; j++ {
				b64.WriteString(lines[j])
			}
			if j == len(lines) {
				return nil, fmt.Errorf("the content of %s was cut short", path)
			}
			content, err := shellcapture.DecodeContent(b64.String())
			if err != nil {
				return nil, fmt.Errorf("decode %s: %w", path, err)
			}
			out = append(out, outputState{Path: path, Existed: true, Content: content, Sum: sum(content),
				Mode: f[1], UID: f[2], GID: f[3], Label: f[4]})
			i = j
		default:
			return nil, fmt.Errorf("unexpected line in the state of the augenrules outputs: %q", lines[i])
		}
	}
	if len(out) != len(augenrulesOutputs) {
		return nil, fmt.Errorf("read the state of %d augenrules outputs, want %d", len(out), len(augenrulesOutputs))
	}
	return out, nil
}

func digits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func hexDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

// outputsData is the pre-state form of states. audit.rules keeps its digest
// and identity, not its content: a rollback never writes that content back.
// audit.rules.prev keeps its content too.
func outputsData(states []outputState) []interface{} {
	out := make([]interface{}, len(states))
	for i, s := range states {
		m := map[string]interface{}{"path": s.Path, "existed": s.Existed}
		if s.Existed {
			m["sha256"], m["mode"], m["uid"], m["gid"], m["label"] = s.Sum, s.Mode, s.UID, s.GID, s.Label
			if s.Path == previousRules {
				m["content"] = s.Content
			}
		}
		out[i] = m
	}
	return out
}

// errNoOutputs means the pre-state does not record the augenrules outputs.
var errNoOutputs = errors.New("the pre-state does not record " + strings.Join(augenrulesOutputs, " or "))

// capturedOutputs reads outputsKey from a pre-state, in-process or after a
// JSON round trip. A missing key is errNoOutputs. A record that is present
// but malformed is another error, never a silent "absent".
func capturedOutputs(data map[string]interface{}) ([]outputState, error) {
	v, ok := data[outputsKey]
	if !ok {
		return nil, errNoOutputs
	}
	list, ok := v.([]interface{})
	if !ok {
		return nil, fmt.Errorf("%s has type %T", outputsKey, v)
	}
	if len(list) != len(augenrulesOutputs) {
		return nil, fmt.Errorf("%s records %d files, want %d", outputsKey, len(list), len(augenrulesOutputs))
	}
	out := make([]outputState, 0, len(list))
	for i, e := range list {
		m, ok := e.(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("%s entry has type %T", outputsKey, e)
		}
		var s outputState
		var okP, okE bool
		s.Path, okP = m["path"].(string)
		s.Existed, okE = m["existed"].(bool)
		if !okP || !okE || s.Path != augenrulesOutputs[i] {
			return nil, fmt.Errorf("%s entry %d is not a record of %s", outputsKey, i, augenrulesOutputs[i])
		}
		if s.Existed {
			var oks [5]bool
			s.Sum, oks[0] = m["sha256"].(string)
			s.Mode, oks[1] = m["mode"].(string)
			s.UID, oks[2] = m["uid"].(string)
			s.GID, oks[3] = m["gid"].(string)
			s.Label, oks[4] = m["label"].(string)
			for _, k := range oks {
				if !k {
					return nil, fmt.Errorf("%s entry for %s is incomplete", outputsKey, s.Path)
				}
			}
			if s.Path == previousRules {
				c, ok := m["content"].(string)
				if !ok {
					return nil, fmt.Errorf("%s entry for %s has no content", outputsKey, s.Path)
				}
				if sum(c) != s.Sum {
					return nil, fmt.Errorf("%s entry for %s: the content does not match its sha256", outputsKey, s.Path)
				}
				s.Content = c
			}
			if !hexDigest(s.Sum) || !digits(s.Mode) || !digits(s.UID) || !digits(s.GID) || !validLabel(s.Label) {
				return nil, fmt.Errorf("%s entry for %s holds an invalid digest, mode, owner or label", outputsKey, s.Path)
			}
		}
		out = append(out, s)
	}
	return out, nil
}

// prevAsApplied is the set of digests for which the rollback writes back the
// captured audit.rules.prev: the captured audit.rules (what an Apply whose
// augenrules installed new rules copies there) and the captured
// audit.rules.prev (what an Apply whose augenrules found no change, or
// stopped on an immutable config, or a netlink Apply, leaves). The digest
// alone does not show which Apply, if any, left it, so another reload that
// leaves one of these digests is accepted too; the read-back of audit.rules
// is what keeps such a rollback from being clean when the host differs from
// the capture. An absent audit.rules is never copied, so it adds nothing.
func prevAsApplied(want []outputState) []string {
	set := []string{want[1].digest()}
	if want[0].Existed && want[0].Sum != want[1].digest() {
		set = append(set, want[0].Sum)
	}
	return set
}

// rollbackScript wraps the rollback's drop-in restore and reload (main) with
// the handling of the augenrules outputs. Before main, with nothing changed
// yet, it reads the mode, owner, label and sha256 of audit.rules and of
// audit.rules.prev, refusing when it cannot, and runs augenrules --check to
// learn whether audit.rules is what rules.d, with the drop-in as the Apply
// left it, compiles to. main runs as an if condition, so its failure does
// not stop the script under set -e. After it, each field it writes is
// guarded by asApplied, which gives the field its captured value only when
// the value found matches one of a fixed set of shell words, and otherwise
// keeps it and marks it kept:
//
//   - audit.rules: its bytes and its owner and group are never written (the
//     reload compiled the bytes from the restored rules.d; augenrules never
//     changes the owner or group). Its mode and label: the Apply can have
//     left the captured value, or, when it installed new rules, the value
//     an install sets, which is the value the rollback's own reload set
//     when that reload installed too.
//   - audit.rules.prev, bytes (or its removal when it was absent at
//     capture): accepted when its digest before the reload is the captured
//     audit.rules (an install copies it there) or the captured
//     audit.rules.prev (prevAsApplied). When the rollback's reload
//     installed, it copied audit.rules over audit.rules.prev, which counts
//     only when augenrules --check had reported no change; otherwise the
//     file is left as the reload wrote it, and what was there before that
//     reload is gone. A removal does not look at the file's mode, owner or
//     label.
//   - audit.rules.prev, mode, owner and label, when it existed at capture:
//     augenrules copies onto an existing file, which keeps them, so the
//     Apply left the captured ones. They are never written; a difference
//     before the reload is kept.
//
// It prints "KENSA_OUT <audit.rules identity before>|<after the reload>|<audit.rules.prev sha256 before>|<audit.rules sha256 before>|<after the reload>|<audit.rules.prev identity before>|<check>",
// where check is yes when augenrules --check reported no change, then a
// "KENSA_KEPT <field>" line for each field asApplied kept and "KENSA_DONE",
// for judgeOutputs. It ends with main's exit status through a subshell, so
// it never calls exit outside a guard's refusal.
func rollbackScript(main string, want []outputState) string {
	r, p := shellEscape(compiledRules), shellEscape(previousRules)
	var b strings.Builder
	b.WriteString(labelFunc + `kensa_oid() {
  if [ -e "$1" ]; then
    _ki=$(stat -c '%a %u %g' "$1") || return 1
    _kl=$(kensa_label "$1") || return 1
    printf '%s %s' "$_ki" "$_kl"
  else printf ` + absentState + `; fi
}
kensa_osum() {
  if [ -e "$1" ]; then _ks=$(sha256sum < "$1") || return 1; printf '%s' "${_ks%% *}"
  else printf ` + absentState + `; fi
}
`)
	fmt.Fprintf(&b, "_kr_pre=$(kensa_oid %s) || kensa_refuse \"cannot read the mode, owner and label of %s\"\n", r, compiledRules)
	fmt.Fprintf(&b, "_krs_pre=$(kensa_osum %s) || kensa_refuse \"cannot read %s\"\n", r, compiledRules)
	fmt.Fprintf(&b, "_kp_pre=$(kensa_osum %s) || kensa_refuse \"cannot read %s\"\n", p, previousRules)
	fmt.Fprintf(&b, "_kpi_pre=$(kensa_oid %s) || kensa_refuse \"cannot read the mode, owner and label of %s\"\n", p, previousRules)
	b.WriteString("_kac=$(augenrules --check 2>&1) || _kac=failed\n")
	b.WriteString(`case "$_kac" in *": No change"*) _kas=yes ;; *) _kas=no ;; esac` + "\n")
	b.WriteString("if " + main + "; then _krc=0; else _krc=$?; fi\n")
	fmt.Fprintf(&b, "_kr_post=$(kensa_oid %s) || _kr_post=unreadable\n", r)
	fmt.Fprintf(&b, "_krs_post=$(kensa_osum %s) || _krs_post=unreadable\n", r)
	b.WriteString(`printf 'KENSA_OUT %s|%s|%s|%s|%s|%s|%s\n' "$_kr_pre" "$_kr_post" "$_kp_pre" "$_krs_pre" "$_krs_post" "$_kpi_pre" "$_kas"` + "\n")
	if w := want[0]; w.Existed {
		cm, cl := shellEscape(w.Mode), shellEscape(w.Label)
		// $1 is the mode and $4 the label, in kensa_oid's form. _kim and
		// _kil are the mode and label an install sets, as the rollback's
		// own reload set them, or none when that reload did not install.
		fmt.Fprintf(&b, `if [ -f %[1]s ] && [ "$_kr_pre" != %[2]s ] && [ "$_kr_post" != %[2]s ] && [ "$_kr_post" != unreadable ]; then
  set -- $_kr_pre; _kpm=$1; _kpl=$4
  set -- $_kr_post; _kqm=$1; _kql=$4
  if [ "$_krs_pre" != "$_krs_post" ]; then _kim=$_kqm; _kil=$_kql; else _kim=none; _kil=none; fi
`, r, absentState)
		b.WriteString(asApplied("mode", `"$_kpm"`, []string{cm, `"$_kim"`},
			fmt.Sprintf(`[ "$_kqm" = %[1]s ] || chmod %[1]s %[2]s`, cm, r),
			fmt.Sprintf(`[ "$_kqm" = "$_kpm" ] || chmod "$_kpm" %s`, r)))
		b.WriteString(asApplied("label", `"$_kpl"`, []string{cl, `"$_kil"`},
			fmt.Sprintf(`[ "$_kql" = %[1]s ] || [ %[1]s = %[3]s ] || chcon --no-dereference %[1]s %[2]s`, cl, r, noLabel),
			fmt.Sprintf(`[ "$_kql" = "$_kpl" ] || [ "$_kpl" = %[2]s ] || chcon --no-dereference "$_kpl" %[1]s`, r, noLabel)))
		b.WriteString("fi\n")
	}
	// _kpf is the digest asApplied judges audit.rules.prev's bytes by: its
	// own before the reload, unless the reload installed and so copied in an
	// audit.rules that augenrules --check did not find as rules.d compiles it.
	b.WriteString(`_kpf=$_kp_pre
if [ "$_krs_pre" != "$_krs_post" ] && [ "$_kas" != yes ]; then _kpf=unchecked; fi
`)
	var pats []string
	for _, d := range prevAsApplied(want) {
		pats = append(pats, shellEscape(d))
	}
	w := want[1]
	restore := "rm -f -- " + p
	if w.Existed {
		// Written onto the existing file, which keeps its mode, owner and
		// label; umask 077 covers a file that is gone by then.
		restore = fmt.Sprintf("(umask 077 && printf '%%s' %s > %s)", shellEscape(w.Content), p)
	}
	b.WriteString(asApplied("prev-content", `"$_kpf"`, pats, restore, ":"))
	if w.Existed {
		b.WriteString(asApplied("prev-identity", `"$_kpi_pre"`, []string{shellEscape(w.identity())}, ":", ":"))
	}
	b.WriteString("printf 'KENSA_DONE\\n'\n")
	b.WriteString(`(exit "$_krc")`)
	return b.String()
}

// asApplied emits the guarded write rollbackScript uses for each field. found
// is a shell word for the value the field holds before the write (for a
// value the rollback's own reload wrote, a word that matches nothing when
// the reload's input was not as the Apply left it); applied are shell words
// for the values this transaction's Apply can have left in the field. It
// runs write, which gives the field its captured value, only when found is
// one of them. Otherwise it runs keep, which at most undoes what the
// rollback's own reload did to the field, and prints "KENSA_KEPT <field>".
func asApplied(field, found string, applied []string, write, keep string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "case %s in\n", found)
	if len(applied) > 0 {
		fmt.Fprintf(&b, "  %s) { %s; } || : ;;\n", strings.Join(applied, "|"), write)
	}
	fmt.Fprintf(&b, "  *) { %s; } || :; printf 'KENSA_KEPT %%s\\n' %s ;;\nesac\n", keep, field)
	return b.String()
}

// scriptMarks is what rollbackScript printed: the identity of audit.rules
// just before and just after the reload, the digest of audit.rules.prev
// just before it, the digest of audit.rules just before and after it, the
// identity of audit.rules.prev just before it, whether augenrules --check
// found audit.rules as rules.d compiles it, the fields asApplied kept, and
// whether it got to the end.
type scriptMarks struct {
	rulesPre, rulesPost, prevPre, rulesSumPre, rulesSumPost, prevIDPre, checked string
	kept                                                                        map[string]bool
	done                                                                        bool
}

func parseMarks(stdout string) (scriptMarks, bool) {
	var f []string
	m := scriptMarks{kept: map[string]bool{}}
	for _, l := range strings.Split(stdout, "\n") {
		switch {
		case strings.HasPrefix(l, "KENSA_OUT "):
			f = strings.Split(strings.TrimPrefix(l, "KENSA_OUT "), "|")
		case strings.HasPrefix(l, "KENSA_KEPT "):
			m.kept[strings.TrimPrefix(l, "KENSA_KEPT ")] = true
		case l == "KENSA_DONE":
			m.done = true
		}
	}
	if len(f) != 7 {
		return scriptMarks{}, false
	}
	m.rulesPre, m.rulesPost, m.prevPre, m.rulesSumPre, m.rulesSumPost, m.prevIDPre, m.checked = f[0], f[1], f[2], f[3], f[4], f[5], f[6]
	return m, true
}

// identityField returns field i (0 mode, 1 uid, 2 gid, 3 label) of an
// identity in kensa_oid's form, or "" when it has no such field.
func identityField(id string, i int) string {
	f := strings.Fields(id)
	if len(f) != 4 {
		return ""
	}
	return f[i]
}

// judgeOutputs reads what rollbackScript did and what the files hold now
// (after, or afterErr when the read failed), and says whether the outputs
// are where a rollback should leave them. ok is true only when the script
// got to its end and kept nothing, audit.rules has its captured sha256,
// mode, owner and label, and audit.rules.prev its captured state; it is
// false for anything this rollback could not put back or show it put back.
func judgeOutputs(stdout string, want, after []outputState, afterErr error) (detail string, ok, kept bool) {
	m, marked := parseMarks(stdout)
	if !marked {
		return "the rollback stopped before it handled " + strings.Join(augenrulesOutputs, " and "), false, false
	}
	if afterErr != nil {
		return fmt.Sprintf("%s could not be read back after the reload: %v", strings.Join(augenrulesOutputs, " and "), afterErr), false, false
	}
	var bad, good []string
	if !m.done {
		bad = append(bad, "the rollback stopped before it finished with "+strings.Join(augenrulesOutputs, " and "))
	}

	rw, ra := want[0], after[0]
	switch {
	case !rw.Existed && ra.Existed:
		bad = append(bad, fmt.Sprintf("%s did not exist before this transaction; the reload compiled it from rules.d and it is kept", compiledRules))
	case !rw.Existed:
	case !ra.Existed:
		bad = append(bad, fmt.Sprintf("%s is absent, want %s", compiledRules, rw.describe()))
	default:
		before := len(bad)
		if ra.Sum != rw.Sum {
			how := "the reload compiled it from the restored rules.d"
			if m.rulesSumPre == m.rulesSumPost {
				how = "the rollback's reload did not rewrite it"
			}
			bad = append(bad, fmt.Sprintf("%s holds sha256 %.12s, not its captured %.12s (%s)", compiledRules, ra.Sum, rw.Sum, how))
		}
		if ra.UID != rw.UID || ra.GID != rw.GID {
			bad = append(bad, fmt.Sprintf("the owner of %s is %s:%s, not its captured %s:%s; augenrules never changes it, so something other than this transaction did, and it is kept",
				compiledRules, ra.UID, ra.GID, rw.UID, rw.GID))
		}
		for _, f := range []struct {
			name, captured, now string
			i                   int
		}{{"mode", rw.Mode, ra.Mode, 0}, {"label", rw.Label, ra.Label, 3}} {
			switch kept := identityField(m.rulesPre, f.i); {
			case m.kept[f.name]:
				bad = append(bad, fmt.Sprintf("the %s of %s was %s just before the reload, which neither its capture (%s) nor an augenrules install accounts for, so it was kept",
					f.name, compiledRules, kept, f.captured))
				if f.now != kept {
					bad = append(bad, fmt.Sprintf("the %s of %s is now %s, want %s", f.name, compiledRules, f.now, kept))
				}
			case f.now != f.captured:
				bad = append(bad, fmt.Sprintf("the %s of %s is %s, want its captured %s", f.name, compiledRules, f.now, f.captured))
			}
		}
		if len(bad) == before {
			good = append(good, fmt.Sprintf("%s with its captured sha256, mode, owner and label", compiledRules))
		}
	}

	pw, pa := want[1], after[1]
	before := len(bad)
	switch {
	case m.kept["prev-content"] && m.rulesSumPre != m.rulesSumPost && m.checked != "yes":
		bad = append(bad, fmt.Sprintf("augenrules --check did not confirm that %s was what rules.d compiles to (it reported a change, or it could not run, for example without cmp); the reload copied that file to %s, which is kept as the reload wrote it (%s), not given its captured state (%s)",
			compiledRules, previousRules, pa.describe(), pw.describe()))
	case m.kept["prev-content"]:
		bad = append(bad, fmt.Sprintf("%s was not as this transaction's Apply left it (sha256 %.12s before the reload); it was left as the reload wrote it (%s), not given back its captured state (%s)",
			previousRules, m.prevPre, pa.describe(), pw.describe()))
	}
	if m.kept["prev-identity"] {
		bad = append(bad, fmt.Sprintf("the mode, owner and label of %s were %s just before the reload, not its captured %s; augenrules keeps them when it copies onto the file, so something other than this transaction changed them, and they are kept",
			previousRules, m.prevIDPre, pw.identity()))
	}
	if len(bad) == before && (pa.Existed != pw.Existed || pa.digest() != pw.digest() || pa.identity() != pw.identity()) {
		bad = append(bad, fmt.Sprintf("%s is %s, want %s", previousRules, pa.describe(), pw.describe()))
	}
	if len(bad) == before {
		good = append(good, fmt.Sprintf("%s as captured", previousRules))
	}

	if len(bad) > 0 {
		// The script finished and both outputs were read back: the
		// detail ends naming each as it is, so an operator can accept it.
		if m.done {
			return strings.Join(bad, "; ") + "; " + keptNow(after), false, true
		}
		return strings.Join(bad, "; "), false, false
	}
	return strings.Join(good, ", ") + " (verified)", true, false
}

// withOutputs folds the handling of the augenrules outputs into a rollback
// result. A clean result whose outputs were not restored becomes a partial
// restore; a partial or failed one keeps its verdict and gains the detail.
// Outputs not restored are state on disk, so it also records that (see
// package restoration): such a partial is never runtime residue, even
// after the restore of the drop-in said only running state was left. kept
// says the detail names each output as it is (kept, or not given back, as
// read back after a finished script, or not judged for a pre-state from
// before the record): that is recorded as OutputsKept, which an operator
// may accept. Anything else is recorded as DiskNotRestored.
func withOutputs(ctx context.Context, res *api.RollbackResult, detail string, ok, kept bool) *api.RollbackResult {
	if detail == "" || res == nil {
		return res
	}
	out := *res
	if ok {
		out.Detail = res.Detail + "; " + detail
		return &out
	}
	if kept {
		restoration.OutputsKept(ctx)
	} else {
		restoration.DiskNotRestored(ctx)
	}
	if out.Success {
		out.Success = false
		out.PartialRestore = true
	}
	out.Detail = res.Detail + "; but " + detail
	if out.ExecutedAt.IsZero() {
		out.ExecutedAt = time.Now().UTC()
	}
	return &out
}
