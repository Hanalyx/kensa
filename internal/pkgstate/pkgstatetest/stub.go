// Package pkgstatetest runs package handlers' real shell commands against
// stand-ins for rpm, dpkg-query and dpkg. Each stand-in reproduces the
// output, the stream and the exit status measured on rpm 4.14.3 (Rocky 8),
// rpm 4.16.1.3 (Rocky 9) and dpkg 1.22.6 (Ubuntu 24.04) for the states a
// test selects, so a test exercises the handler's own command text and its
// reading of the answer, not a fake keyed on one command string.
package pkgstatetest

import (
	"bytes"
	"context"
	"errors"
	"github.com/Hanalyx/kensa/internal/targetenv"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Hanalyx/kensa/api"
)

// DB selects how the package database answers.
type DB string

const (
	// DBOK answers from the listed packages.
	DBOK DB = "ok"
	// DBCorrupt is a damaged database. rpm prints errors on stderr, then
	// "package NAME is not installed" on stdout, and exits 1. dpkg-query
	// prints a parse error on stderr and exits 2.
	DBCorrupt DB = "corrupt"
	// DBUnreadable is a database the caller may not read. rpm behaves as
	// for DBCorrupt; dpkg-query reports the open failure and exits 2.
	DBUnreadable DB = "unreadable"
	// DBEmpty is a database holding no packages: rpm prints "package NAME
	// is not installed", nothing on stderr, exit 1. A missing rpm database
	// reads the same, because rpm run as root recreates it empty at the
	// first query; that query writes to the host. For dpkg it is a status
	// database holding no packages.
	DBEmpty DB = "empty"
)

// RPM is one installed rpm package. Provides lists the capabilities it
// provides besides its own name, such as "mailx" for s-nail on EL10; each
// is a plain name without spaces or commas.
type RPM struct {
	Name, Version, Release, Arch string
	Provides                     []string
	// Epoch and InstallTID are %{EPOCHNUM} and %{INSTALLTID}; empty reads
	// as 0 and 1700000000.
	Epoch, InstallTID string
}

// Deb is one dpkg status entry. Abbrev is the three-character
// ${db:Status-Abbrev}, such as "ii ", "hi ", "rc ", "iU " or "iHR".
// Provides is the ${Provides} field as dpkg-query prints it, such as
// "telnet, telnet-client". Summary is the description's first line; it may
// hold any bytes but newline and "|".
type Deb struct{ Abbrev, Package, Version, Provides, Summary, Arch string }

// Host is the package state of one stand-in host.
type Host struct {
	DB DB
	// NoRPM and NoDpkg leave that tool off PATH, as on a host without it.
	NoRPM, NoDpkg bool
	RPMs          []RPM
	Debs          []Deb
	// Locale, when set, is the caller's LC_ALL, as a login shell would
	// export it.
	Locale string
	// Etc holds the local account files (passwd, group, shadow, gshadow,
	// subuid, subgid) by name; a file not listed does not exist. Nil holds
	// DefaultEtc. A query that reads /etc/$f reads these instead.
	Etc map[string]string
}

// DefaultEtc is a host's account files with root, a daemon user and the
// mail and adm groups, and no subordinate IDs.
func DefaultEtc() map[string]string {
	return map[string]string{
		"passwd":  "root:x:0:0:root:/root:/bin/bash\ndaemon:x:2:2:daemon:/sbin:/sbin/nologin\n",
		"group":   "root:x:0:\nadm:x:4:daemon\nmail:x:12:\n",
		"shadow":  "root:$6$salt$hash:19000:0:99999:7:::\ndaemon:*:19000:0:99999:7:::\n",
		"gshadow": "root:::\nadm:::daemon\nmail:::\n",
		"subuid":  "",
		"subgid":  "",
	}
}

// etcQuery is the account files' path in a query that reads them.
const etcQuery = "p=/etc/$f"

// Shell is an api.Transport that runs each command with sh -c on the test
// machine, with PATH holding only the stand-ins and grep. It records every
// command so a test can assert that nothing that changes a host was sent.
type Shell struct {
	dir  string
	host Host
	mu   sync.Mutex
	runs []string
}

// New writes the stand-ins for host into a temporary directory.
func New(t *testing.T, host Host) *Shell {
	t.Helper()
	if host.DB == "" {
		host.DB = DBOK
	}
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if !host.NoRPM {
		write("rpm", rpmScript)
	}
	if !host.NoDpkg {
		write("dpkg-query", dpkgQueryScript)
		write("dpkg", dpkgScript)
	}
	grep, err := exec.LookPath("grep")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(grep, filepath.Join(dir, "grep")); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"sha256sum", "cut"} {
		path, err := exec.LookPath(tool)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(path, filepath.Join(dir, tool)); err != nil {
			t.Fatal(err)
		}
	}
	return &Shell{dir: dir, host: host}
}

func (s *Shell) env() []string {
	var rpms, debs []string
	for _, r := range s.host.RPMs {
		epoch, tid := r.Epoch, r.InstallTID
		if epoch == "" {
			epoch = "0"
		}
		if tid == "" {
			tid = "1700000000"
		}
		rpms = append(rpms, strings.Join([]string{r.Name, r.Version, r.Release, r.Arch, epoch, tid, strings.Join(r.Provides, ",")}, "|"))
	}
	for _, d := range s.host.Debs {
		summary := d.Summary
		if summary == "" {
			summary = "stand-in package"
		}
		arch := d.Arch
		if arch == "" {
			arch = "amd64"
		}
		debs = append(debs, strings.Join([]string{strings.ReplaceAll(d.Abbrev, " ", "_"), d.Package, d.Version, d.Provides, arch, summary}, "|"))
	}
	env := []string{
		"PATH=" + s.dir,
		"KENSA_STUB_DB=" + string(s.host.DB),
		"KENSA_STUB_RPMS=" + strings.Join(rpms, " "),
		"KENSA_STUB_DEBS=" + strings.Join(debs, "\n"),
	}
	if s.host.Locale != "" {
		env = append(env, "LC_ALL="+s.host.Locale)
	}
	return env
}

// UseInProcess puts the stand-ins first on this process's PATH and exports
// the host's state, until the test ends, so a real Kensa transport that
// runs sh from PATH, such as the agent's local transport, reaches them.
// The test must not run in parallel.
func (s *Shell) UseInProcess(t *testing.T) {
	t.Helper()
	var extra []string
	for _, kv := range s.env() {
		k, v, _ := strings.Cut(kv, "=")
		if k == "PATH" {
			v += string(os.PathListSeparator) + os.Getenv("PATH")
		}
		t.Setenv(k, v)
		if k == "PATH" {
			// A transport starts scripts from a clean environment; pass
			// the stand-ins' PATH and state into it.
			targetenv.UseTestPath(t, v)
		} else {
			extra = append(extra, k+"="+v)
		}
	}
	targetenv.UseTestEnv(t, extra...)
}

// Run runs cmd and returns its streams and exit status as a transport would.
func (s *Shell) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	s.mu.Lock()
	s.runs = append(s.runs, cmd)
	s.mu.Unlock()
	if strings.Contains(cmd, etcQuery) {
		etc, err := s.writeEtc()
		if err != nil {
			return nil, err
		}
		cmd = strings.ReplaceAll(cmd, etcQuery, "p="+etc+"/$f")
	}
	c := exec.CommandContext(ctx, "/bin/sh", "-c", cmd)
	c.Env = s.env()
	c.Dir = s.dir
	var stdout, stderr bytes.Buffer
	c.Stdout, c.Stderr = &stdout, &stderr
	err := c.Run()
	res := &api.CommandResult{
		Stdout: strings.TrimRight(stdout.String(), "\n"),
		Stderr: strings.TrimRight(stderr.String(), "\n"),
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		res.ExitCode = exitErr.ExitCode()
		return res, nil
	}
	return res, err
}

// writeEtc writes the host's account files to a fresh directory.
func (s *Shell) writeEtc() (string, error) {
	files := s.host.Etc
	if files == nil {
		files = DefaultEtc()
	}
	etc := filepath.Join(s.dir, "etc")
	if err := os.RemoveAll(etc); err != nil {
		return "", err
	}
	if err := os.Mkdir(etc, 0o755); err != nil {
		return "", err
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(etc, name), []byte(body), 0o644); err != nil {
			return "", err
		}
	}
	return etc, nil
}

// Runs returns every command sent so far.
func (s *Shell) Runs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.runs...)
}

// Put is not used by package handlers.
func (s *Shell) Put(context.Context, string, string, fs.FileMode) error {
	return errors.New("pkgstatetest: Put not supported")
}

// Get is not used by package handlers.
func (s *Shell) Get(context.Context, string, string) error {
	return errors.New("pkgstatetest: Get not supported")
}

// ControlChannelSensitive reports false.
func (s *Shell) ControlChannelSensitive() bool { return false }

// Close does nothing.
func (s *Shell) Close() error { return nil }

// rpmScript stands in for `rpm -q [--whatprovides] [--qf FORMAT] [--] NAME...`,
// `rpm -qa [--qf FORMAT]` and `rpm -V --nomtime --nodeps --noscripts
// [--configfiles] -- NEVRA...` of unchanged packages.
const rpmScript = `#!/bin/sh
fmt=''
prov=0
all=0
verify=0
while [ $# -gt 0 ]; do
  case $1 in
    -q) shift ;;
    -qa) all=1; shift ;;
    --whatprovides) prov=1; shift ;;
    -V) verify=1; shift ;;
    --nomtime|--nodeps|--noscripts|--configfiles) shift ;;
    --qf|--queryformat) fmt=$2; shift 2 ;;
    --) shift; break ;;
    -*) echo "rpm: $1: unknown option" >&2; exit 1 ;;
    *) break ;;
  esac
done
case $KENSA_STUB_DB in
  corrupt)
    echo "error: rpmdb: BDB0196 Encrypted checksum: no encryption key specified" >&2
    echo "error: cannot open Packages index using db5 - Input/output error (5)" >&2
    echo "error: cannot open Packages database in /var/lib/rpm" >&2 ;;
  unreadable)
    echo "error: cannot open Packages index using db5 - Permission denied (13)" >&2
    echo "error: cannot open Packages database in /var/lib/rpm" >&2 ;;
esac
split() {
  n=${rec%%|*}; rest=${rec#*|}; v=${rest%%|*}; rest=${rest#*|}; r=${rest%%|*}; rest=${rest#*|}; a=${rest%%|*}; rest=${rest#*|}; e=${rest%%|*}; rest=${rest#*|}; tid=${rest%%|*}; pv=${rest#*|}
}
show() {
  if [ -n "$fmt" ]; then
    line=$(printf '%s' "$fmt" | /bin/sed -e "s#%{NAME}#$n#g" -e "s#%{VERSION}#$v#g" -e "s#%{RELEASE}#$r#g" -e "s#%{ARCH}#$a#g" -e "s#%{EPOCHNUM}#$e#g" -e "s#%{INSTALLTID}#$tid#g")
    printf '%b' "$line"
  else
    printf '%s-%s-%s.%s\n' "$n" "$v" "$r" "$a"
  fi
}
if [ $all = 1 ]; then
  # Not measured on a damaged database: the stand-in prints the -q errors
  # above and exits 1, as rpm -q does.
  [ "$KENSA_STUB_DB" = ok ] || exit 1
  for rec in $KENSA_STUB_RPMS; do
    split
    show
  done
  exit 0
fi
miss=0
if [ $verify = 1 ]; then
  # rpm -V of a package the database lists, whose configuration files are
  # as packaged, prints nothing and exits 0.
  [ "$KENSA_STUB_DB" = ok ] || exit 1
  for name in "$@"; do
    hit=0
    for rec in $KENSA_STUB_RPMS; do
      split
      case $name in "$n"|"$n-$v-$r.$a") hit=1 ;; esac
    done
    [ $hit = 1 ] || { echo "package $name is not installed"; miss=$((miss + 1)); }
  done
  exit $miss
fi
for name in "$@"; do
  hit=0
  if [ "$KENSA_STUB_DB" = ok ]; then
    for rec in $KENSA_STUB_RPMS; do
      split
      if [ $prov = 1 ]; then
        case ",$n,$pv," in
          *",$name,"*) ;;
          *) continue ;;
        esac
      else
        case $name in
          "$n"|"$n.$a"|"$n-$v"|"$n-$v-$r"|"$n-$v-$r.$a") ;;
          *) continue ;;
        esac
      fi
      hit=1
      show
    done
  fi
  if [ $hit = 0 ]; then
    if [ $prov = 1 ]; then
      echo "no package provides $name"
    else
      echo "package $name is not installed"
    fi
    miss=$((miss + 1))
  fi
done
exit $miss
`

// dpkgQueryScript stands in for `dpkg-query -W [-f=FORMAT] [--] NAME...`.
const dpkgQueryScript = `#!/bin/sh
fmt='${Package}\t${Version}\n'
while [ $# -gt 0 ]; do
  case $1 in
    -W|--show) shift ;;
    -f=*|--showformat=*) fmt=${1#*=}; shift ;;
    -f|--showformat) fmt=$2; shift 2 ;;
    --) shift; break ;;
    -*) echo "dpkg-query: error: unknown option $1" >&2; exit 2 ;;
    *) break ;;
  esac
done
case $KENSA_STUB_DB in
  corrupt)
    echo "dpkg-query: error: parsing file '/var/lib/dpkg/status' near line 0:" >&2
    echo " newline in field name 'garbage'" >&2
    exit 2 ;;
  unreadable)
    echo "dpkg-query: error: failed to open package info file '/var/lib/dpkg/status' for reading: Permission denied" >&2
    exit 2 ;;
esac
show() {
  ab=$(printf '%s' "$ab" | /bin/sed 's/_/ /g')
  line=$(printf '%s' "$fmt" | /bin/sed -e "s#\\\${db:Status-Abbrev}#$ab#g" -e "s#\\\${Package}#$p#g" -e "s#\\\${Version}#$v#g" -e "s#\\\${Provides}#$pv#g" -e "s#\\\${Architecture}#$arch#g" -e "s#\\\${binary:Summary}#$sum#g")
  printf '%b' "$line"
}
split() {
  ab=${rec%%|*}; rest=${rec#*|}; p=${rest%%|*}; rest=${rest#*|}; v=${rest%%|*}; rest=${rest#*|}; pv=${rest%%|*}; rest=${rest#*|}; arch=${rest%%|*}; sum=${rest#*|}
}
if [ $# = 0 ]; then
  # No name lists every package in the database.
  if [ "$KENSA_STUB_DB" = ok ] && [ -n "$KENSA_STUB_DEBS" ]; then
    while IFS= read -r rec; do
      split
      show
    done <<END
$KENSA_STUB_DEBS
END
  fi
  exit 0
fi
rc=0
for name in "$@"; do
  pkg=${name%%:*}
  hit=0
  if [ "$KENSA_STUB_DB" = ok ] && [ -n "$KENSA_STUB_DEBS" ]; then
    while IFS= read -r rec; do
      split
      [ "$p" = "$pkg" ] || continue
      hit=1
      show
    done <<END
$KENSA_STUB_DEBS
END
  fi
  if [ $hit = 0 ]; then
    echo "dpkg-query: no packages found matching $name" >&2
    rc=1
  fi
done
exit $rc
`

// dpkgScript stands in for `dpkg -l NAME`, the listing older captures read.
const dpkgScript = `#!/bin/sh
[ "$1" = -l ] || { echo "dpkg: error: unsupported stand-in call" >&2; exit 2; }
shift
case $KENSA_STUB_DB in
  corrupt)
    echo "dpkg-query: error: parsing file '/var/lib/dpkg/status' near line 0:" >&2
    echo " newline in field name 'garbage'" >&2
    exit 2 ;;
  unreadable)
    echo "dpkg-query: error: failed to open package info file '/var/lib/dpkg/status' for reading: Permission denied" >&2
    exit 2 ;;
esac
out=''
rc=0
for name in "$@"; do
  hit=0
  if [ "$KENSA_STUB_DB" = ok ] && [ -n "$KENSA_STUB_DEBS" ]; then
    while IFS= read -r rec; do
      ab=${rec%%|*}; rest=${rec#*|}; p=${rest%%|*}; rest=${rest#*|}; v=${rest%%|*}; rest=${rest#*|}; rest=${rest#*|}; rest=${rest#*|}; sum=${rest#*|}
      [ "$p" = "${name%%:*}" ] || continue
      hit=1
      ab=$(printf '%s' "$ab" | /bin/sed 's/_/ /g')
      out="$out$(printf '%s %-14s %-15s %-12s %s' "$ab" "$p" "$v" amd64 "$sum")
"
    done <<END
$KENSA_STUB_DEBS
END
  fi
  if [ $hit = 0 ]; then
    echo "dpkg-query: no packages found matching $name" >&2
    rc=1
  fi
done
if [ -n "$out" ]; then
  echo "Desired=Unknown/Install/Remove/Purge/Hold"
  echo "| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend"
  echo "|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)"
  echo "||/ Name           Version         Architecture Description"
  echo "+++-==============-===============-============-================================="
  printf '%s' "$out"
fi
exit $rc
`

// Through returns inner, a real transport for a test that runs the
// stand-ins in process (UseInProcess), except that a query that reads the
// account files at /etc/$f reads this host's Etc instead: a test machine's
// own /etc/gshadow is not readable without root.
func (s *Shell) Through(inner api.Transport) api.Transport {
	return &through{Transport: inner, s: s}
}

type through struct {
	api.Transport
	s *Shell
}

func (t *through) Run(ctx context.Context, cmd string) (*api.CommandResult, error) {
	if strings.Contains(cmd, etcQuery) {
		etc, err := t.s.writeEtc()
		if err != nil {
			return nil, err
		}
		cmd = strings.ReplaceAll(cmd, etcQuery, "p="+etc+"/$f")
	}
	return t.Transport.Run(ctx, cmd)
}
