package check

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// For each file below, the persistent grub parser either gives the words
// that sh and bash --posix leave in GRUB_CMDLINE_LINUX and
// GRUB_CMDLINE_LINUX_DEFAULT after sourcing the file, or reports that it
// cannot evaluate the file. A file outside the constructs it reads is
// refused, not guessed.
//
// @spec check-outcome-contract
// @ac AC-22
func TestGrubCmdlineTokens_AgreesWithShell(t *testing.T) {
	t.Run("check-outcome-contract/AC-22", func(t *testing.T) {})
	shells := [][]string{{"sh"}, {"bash", "--posix"}}
	for _, sh := range shells {
		if _, err := exec.LookPath(sh[0]); err != nil {
			t.Skipf("needs %s", sh[0])
		}
	}
	const evaluates, refuses = false, true
	for _, c := range []struct {
		name string
		file string
		err  bool
	}{
		{"double quotes", `GRUB_CMDLINE_LINUX="audit=1 quiet"`, evaluates},
		{"single quotes", `GRUB_CMDLINE_LINUX='audit=1 quiet'`, evaluates},
		{"bare word and a comment", "GRUB_CMDLINE_LINUX=audit=1 # note", evaluates},
		{"empty value", "GRUB_CMDLINE_LINUX=\nGRUB_CMDLINE_LINUX_DEFAULT=\"\"", evaluates},
		{"export", `export GRUB_CMDLINE_LINUX="audit=1"`, evaluates},
		{"export alone", "GRUB_CMDLINE_LINUX=\"audit=1\"\nexport GRUB_CMDLINE_LINUX GRUB_CMDLINE_LINUX_DEFAULT", evaluates},
		{"last assignment wins", "GRUB_CMDLINE_LINUX=\"audit=1\"\nGRUB_CMDLINE_LINUX=\"audit=0\"", evaluates},
		{"self reference", "GRUB_CMDLINE_LINUX=\"rhgb\"\nGRUB_CMDLINE_LINUX=\"$GRUB_CMDLINE_LINUX audit=1\"", evaluates},
		{"braced self reference", "GRUB_CMDLINE_LINUX=\"rhgb\"\nGRUB_CMDLINE_LINUX=\"${GRUB_CMDLINE_LINUX} audit=1\"", evaluates},
		{"reference before assignment", `GRUB_CMDLINE_LINUX_DEFAULT="$GRUB_CMDLINE_LINUX audit=1"`, evaluates},
		{"both variables", "GRUB_CMDLINE_LINUX=\"a=1\"\nGRUB_CMDLINE_LINUX_DEFAULT=\"b=2\"", evaluates},
		{"a hash inside a bare word", "GRUB_CMDLINE_LINUX=audit=1#x", evaluates},
		{"other lines", "GRUB_TIMEOUT=5\nGRUB_DISTRIBUTOR=\"$(echo x)\"\n# GRUB_CMDLINE_LINUX=\"audit=0\"\nGRUB_CMDLINE_LINUX=\"audit=1\"", evaluates},
		{"another variable with the name as a prefix", "GRUB_CMDLINE_LINUX=\"audit=1 \"\nGRUB_CMDLINE_LINUX=\"$GRUB_CMDLINE_LINUX_STIG\"", refuses},
		{"a default-value expansion", "GRUB_CMDLINE_LINUX=\"audit=0\"\nGRUB_CMDLINE_LINUX=\"${GRUB_CMDLINE_LINUX:-x audit=1 }\"", refuses},
		{"a hash glued to a quoted word", `GRUB_CMDLINE_LINUX="audit=1"#"audit=0"`, refuses},
		{"two quoted words glued", `GRUB_CMDLINE_LINUX="audit=1"" audit=0"`, refuses},
		{"append", "GRUB_CMDLINE_LINUX=\"audit=1\"\nGRUB_CMDLINE_LINUX+=\" audit=0\"", refuses},
		{"another variable", `GRUB_CMDLINE_LINUX="$EXTRA audit=1"`, refuses},
		{"command substitution", "GRUB_CMDLINE_LINUX=\"$(echo audit=0)\"", refuses},
		{"backquotes", "GRUB_CMDLINE_LINUX=\"`echo audit=0`\"", refuses},
		{"an escape", `GRUB_CMDLINE_LINUX="audit=1 \$x"`, refuses},
		{"a condition", "if true; then GRUB_CMDLINE_LINUX=\"audit=0\"; fi", refuses},
		{"two commands on a line", `GRUB_CMDLINE_LINUX="audit=1"; GRUB_CMDLINE_LINUX="audit=0"`, refuses},
		{"another assignment first", `X=1; GRUB_CMDLINE_LINUX="audit=0"`, refuses},
		{"an assignment before a command", "GRUB_CMDLINE_LINUX= audit=0", refuses},
		{"a tilde", "GRUB_CMDLINE_LINUX=~", refuses},
		{"unclosed quote", "GRUB_CMDLINE_LINUX=\"audit=1\naudit=0\"", refuses},
		{"a block comment", "GRUB_CMDLINE_LINUX=\"audit=0\"\n: '\nGRUB_CMDLINE_LINUX=\"audit=1\"\n'", refuses},
		{"another variable's multi-line string", "GRUB_CMDLINE_LINUX=\"audit=0\"\nGRUB_X=\"\nGRUB_CMDLINE_LINUX=\"audit=1\"\n\"", refuses},
		{"a here-document", "GRUB_CMDLINE_LINUX=\"audit=0\"\ncat >/dev/null <<X\nGRUB_CMDLINE_LINUX=\"audit=1\"\nX", refuses},
		{"a continued line", "GRUB_CMDLINE_LINUX=\"audit=0\"\ntrue \\\nGRUB_CMDLINE_LINUX=\"audit=1\"", refuses},
		{"a function body", "GRUB_CMDLINE_LINUX=\"audit=0\"\nf() {\nGRUB_CMDLINE_LINUX=\"audit=1\"\n}", refuses},
		{"Ubuntu's distributor line", "GRUB_DISTRIBUTOR=`( . /etc/os-release; echo ${NAME:-Ubuntu} ) 2>/dev/null || echo Ubuntu`\nGRUB_CMDLINE_LINUX_DEFAULT=\"quiet splash\"\nGRUB_CMDLINE_LINUX=\"audit=1\"", evaluates},
		{"an apostrophe in a comment", "# don't edit by hand\nGRUB_CMDLINE_LINUX=\"audit=1\" # it's set", evaluates},
		{"a multi-line if", "GRUB_CMDLINE_LINUX=\"audit=0\"\nif false; then\nGRUB_CMDLINE_LINUX=\"audit=1\"\nfi", refuses},
		{"a multi-line case", "GRUB_CMDLINE_LINUX=\"audit=0\"\ncase x in y)\nGRUB_CMDLINE_LINUX=\"audit=1\"\n;; esac", refuses},
		{"a multi-line while", "GRUB_CMDLINE_LINUX=\"audit=0\"\nwhile false; do\nGRUB_CMDLINE_LINUX=\"audit=1\"\ndone", refuses},
		{"a subshell", "GRUB_CMDLINE_LINUX=\"audit=0\"\n(\nGRUB_CMDLINE_LINUX=\"audit=1\"\n)", refuses},
		{"a multi-line command substitution", "GRUB_CMDLINE_LINUX=\"audit=0\"\nX=$(\nGRUB_CMDLINE_LINUX=\"audit=1\"\n)", refuses},
		{"a multi-line backquote", "GRUB_CMDLINE_LINUX=\"audit=0\"\nX=`\nGRUB_CMDLINE_LINUX=\"audit=1\"\n`", refuses},
		{"a line ending in &&", "GRUB_CMDLINE_LINUX=\"audit=0\"\nfalse &&\nGRUB_CMDLINE_LINUX=\"audit=1\"", refuses},
		{"a line ending in a pipe", "GRUB_CMDLINE_LINUX=\"audit=0\"\ntrue |\nGRUB_CMDLINE_LINUX=\"audit=1\"", refuses},
		{"eval with a split name", "GRUB_CMDLINE_LINUX=\"audit=1\"\neval \"GRUB_CMDLINE_\"\"LINUX=audit=0\"", refuses},
		{"the EL installer distributor line", "GRUB_TIMEOUT=5\nGRUB_DISTRIBUTOR=\"$(sed 's, release .*$,,g' /etc/system-release)\"\nGRUB_CMDLINE_LINUX=\"crashkernel=auto rhgb quiet audit=1\"", evaluates},
		// Captured from a Rocky Linux 9.8 cloud guest (template image, 291 bytes).
		{"Rocky 9.8 stock file", "GRUB_DEFAULT=saved\nGRUB_CMDLINE_LINUX_DEFAULT=\"console=ttyS0,115200n8 no_timer_check crashkernel=1G-4G:192M,4G-64G:256M,64G-:512M net.ifnames=0\"\nGRUB_ENABLE_BLSCFG=true\nGRUB_GFXMODE=auto\nGRUB_TERMINAL_INPUT=\"console\"\nGRUB_TERMINAL_OUTPUT=\"gfxterm\"\nGRUB_TIMEOUT=1\nGRUB_DISABLE_OS_PROBER=true", evaluates}, // pragma: allowlist secret
	} {
		t.Run(c.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "grub")
			if err := os.WriteFile(path, []byte(c.file+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			got, err := grubCmdlineTokens(strings.Split(c.file, "\n"))
			if c.err {
				if err == nil {
					t.Fatalf("got %q, want an error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("want words, got %v", err)
			}
			for _, sh := range shells {
				args := append(append([]string{}, sh[1:]...), "-c", `. "$1"; printf '%s' "$GRUB_CMDLINE_LINUX $GRUB_CMDLINE_LINUX_DEFAULT"`, "grub", path)
				cmd := exec.Command(sh[0], args...)
				cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
				out, err := cmd.Output()
				if err != nil {
					t.Fatalf("%s: %v", sh[0], err)
				}
				if want := strings.Join(strings.Fields(string(out)), " "); strings.Join(got, " ") != want {
					t.Errorf("%v gives %q, Kensa gives %q", sh, want, strings.Join(got, " "))
				}
			}
		})
	}
}
