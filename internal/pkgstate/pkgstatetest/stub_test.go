package pkgstatetest

import (
	"context"
	"strings"
	"testing"
)

// missingTool stands for the shell's own "command not found" message.
const missingTool = "\x00missing tool"

// The stand-ins print what the real tools printed for the same query and
// state, measured in disposable containers: rpm 4.14.3 on Rocky 8, rpm
// 4.16.1.3 on Rocky 9, rpm 4.19.1.1 on Rocky 10 (provides only) and dpkg
// 1.22.6 on Ubuntu 24.04, with LC_ALL=C. Stdout and exit status below are
// copied from those runs, except where marked. Two expectations are
// abbreviated, not copied:
//   - the corrupt rpm database's stderr is three representative lines. The
//     real rpm 4.14.3 prints dozens of BDB0196 lines, then BDB0210 and
//     "Invalid argument (22)", twice; rpm 4.16.1.3 prints sqlite errors.
//     Both put the errors on stderr, print "package NAME is not installed"
//     on stdout and exit 1, as the stand-in does.
//   - the dpkg -l row ends in the stand-in's own description, "stand-in
//     package", where the real row ends in the package's description.
//
// The stand-in's corrupt and unreadable states print the -q errors for
// --whatprovides too; that query was not measured on a damaged database,
// and Capture refuses on the database probe before it reads that answer.
// A missing tool is reported by the shell, so its message depends on which
// shell /bin/sh is: missingTool lists the dash and bash wordings.
func TestStandInsMatchTheMeasuredTools(t *testing.T) {
	bash := RPM{Name: "bash", Version: "5.1.8", Release: "9.el9", Arch: "x86_64"}
	snail := RPM{Name: "s-nail", Version: "14.9.24", Release: "12.el10", Arch: "x86_64", Provides: []string{"mailx"}}
	deb := func(ab string) Deb { return Deb{Abbrev: ab, Package: "hostname", Version: "3.23+nmu2ubuntu2"} }
	cases := []struct {
		name   string
		host   Host
		cmd    string
		exit   int
		stdout string
		stderr string
	}{
		{"rpm installed", Host{RPMs: []RPM{bash}}, "rpm -q bash", 0, "bash-5.1.8-9.el9.x86_64", ""},
		{"rpm installed by name.arch", Host{RPMs: []RPM{bash}}, "rpm -q bash.x86_64", 0, "bash-5.1.8-9.el9.x86_64", ""},
		{"rpm not installed", Host{RPMs: []RPM{bash}}, "rpm -q nosuchpkg", 1, "package nosuchpkg is not installed", ""},
		{"rpm two names", Host{RPMs: []RPM{bash}}, "rpm -q bash nosuchpkg", 1, "bash-5.1.8-9.el9.x86_64\npackage nosuchpkg is not installed", ""},
		{"rpm glob is literal", Host{RPMs: []RPM{bash}}, "rpm -q 'bas*'", 1, "package bas* is not installed", ""},
		{"rpm option-like name after --", Host{}, "rpm -q -- -x", 1, "package -x is not installed", ""},
		{"rpm unknown option", Host{}, "rpm -q -x", 1, "", "rpm: -x: unknown option"},
		{"rpm queryformat", Host{RPMs: []RPM{bash}}, `rpm -q --qf '%{NAME}|%{VERSION}-%{RELEASE}.%{ARCH}\n' bash`, 0, "bash|5.1.8-9.el9.x86_64", ""},
		{"rpm queryformat not installed", Host{}, `rpm -q --qf '%{NAME}\n' nosuchpkg`, 1, "package nosuchpkg is not installed", ""},
		{"rpm corrupt database", Host{DB: DBCorrupt, RPMs: []RPM{bash}}, "rpm -q bash", 1, "package bash is not installed",
			"error: rpmdb: BDB0196 Encrypted checksum: no encryption key specified\nerror: cannot open Packages index using db5 - Input/output error (5)\nerror: cannot open Packages database in /var/lib/rpm"},
		{"rpm unreadable database", Host{DB: DBUnreadable, RPMs: []RPM{bash}}, "rpm -q bash", 1, "package bash is not installed",
			"error: cannot open Packages index using db5 - Permission denied (13)\nerror: cannot open Packages database in /var/lib/rpm"},
		{"rpm empty database", Host{DB: DBEmpty, RPMs: []RPM{bash}}, "rpm -q bash", 1, "package bash is not installed", ""},
		{"rpm missing", Host{NoRPM: true}, "rpm -q bash", 127, "", missingTool},
		{"rpm whatprovides a provide", Host{RPMs: []RPM{bash, snail}}, `rpm -q --whatprovides --qf 'kensa-prov %{NAME}\n' -- mailx`, 0, "kensa-prov s-nail", ""},
		{"rpm whatprovides own name", Host{RPMs: []RPM{bash, snail}}, `rpm -q --whatprovides --qf 'kensa-prov %{NAME}\n' -- bash`, 0, "kensa-prov bash", ""},
		{"rpm list every package (measured on Rocky 8.10)", Host{RPMs: []RPM{{Name: "apr", Version: "1.6.3", Release: "12.el8", Arch: "x86_64", InstallTID: "1797656241"}}},
			`rpm -qa --qf '%{INSTALLTID} %{NAME}-%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\n'`, 0, "1797656241 apr-0:1.6.3-12.el8.x86_64", ""},
		{"dpkg-query list with architecture (measured on Ubuntu 24.04)", Host{Debs: []Deb{{Abbrev: "ii ", Package: "adduser", Version: "3.137ubuntu1", Arch: "all"}}},
			`dpkg-query -W -f='${db:Status-Abbrev}|${Package}:${Architecture}|${Version}\n'`, 0, "ii |adduser:all|3.137ubuntu1", ""},
		{"rpm whatprovides nothing", Host{RPMs: []RPM{bash}}, `rpm -q --whatprovides --qf 'kensa-prov %{NAME}\n' -- nosuchpkg`, 1, "no package provides nosuchpkg", ""},

		{"dpkg-query installed", Host{Debs: []Deb{deb("ii ")}}, `dpkg-query -W -f='${db:Status-Abbrev}|${Package}|${Version}\n' -- hostname`, 0, "ii |hostname|3.23+nmu2ubuntu2", ""},
		{"dpkg-query unknown", Host{}, `dpkg-query -W -f='${db:Status-Abbrev}\n' -- nosuchpkg`, 1, "", "dpkg-query: no packages found matching nosuchpkg"},
		{"dpkg-query option-like name", Host{}, `dpkg-query -W -f='${Package}\n' -- -x`, 1, "", "dpkg-query: no packages found matching -x"},
		{"dpkg-query arch-qualified", Host{Debs: []Deb{deb("ii ")}}, `dpkg-query -W -f='${db:Status-Abbrev}|${Package}\n' -- hostname:amd64`, 0, "ii |hostname", ""},
		{"dpkg-query held", Host{Debs: []Deb{deb("hi ")}}, `dpkg-query -W -f='${db:Status-Abbrev}\n' -- hostname`, 0, "hi ", ""},
		{"dpkg-query config-files", Host{Debs: []Deb{deb("rc ")}}, `dpkg-query -W -f='${db:Status-Abbrev}\n' -- hostname`, 0, "rc ", ""},
		{"dpkg-query half-configured", Host{Debs: []Deb{deb("iF ")}}, `dpkg-query -W -f='${db:Status-Abbrev}\n' -- hostname`, 0, "iF ", ""},
		{"dpkg-query reinstall required", Host{Debs: []Deb{deb("iHR")}}, `dpkg-query -W -f='${db:Status-Abbrev}\n' -- hostname`, 0, "iHR", ""},
		{"dpkg-query corrupt", Host{DB: DBCorrupt, Debs: []Deb{deb("ii ")}}, `dpkg-query -W -f='${db:Status-Abbrev}\n' -- hostname`, 2, "",
			"dpkg-query: error: parsing file '/var/lib/dpkg/status' near line 0:\n newline in field name 'garbage'"},
		{"dpkg-query unreadable", Host{DB: DBUnreadable}, `dpkg-query -W -f='${db:Status-Abbrev}\n' -- bash`, 2, "",
			"dpkg-query: error: failed to open package info file '/var/lib/dpkg/status' for reading: Permission denied"},
		{"dpkg-query missing", Host{NoDpkg: true}, "dpkg-query -W -- bash", 127, "", missingTool},
		{"dpkg-query lists every package with Provides", Host{Debs: []Deb{
			{Abbrev: "ii ", Package: "inetutils-telnet", Version: "2:2.5-3ubuntu4", Provides: "telnet, telnet-client"},
			{Abbrev: "ii ", Package: "apt", Version: "2.8.4ubuntu0.1", Provides: "apt-transport-https (= 2.8.4ubuntu0.1)"},
			{Abbrev: "ii ", Package: "hostname", Version: "3.23+nmu2ubuntu2"},
		}}, `dpkg-query -W -f='${db:Status-Abbrev}|${Package}|${Provides}\n'`, 0,
			"ii |inetutils-telnet|telnet, telnet-client\nii |apt|apt-transport-https (= 2.8.4ubuntu0.1)\nii |hostname|", ""},
		{"dpkg -l unknown", Host{}, "dpkg -l nosuchpkg", 1, "", "dpkg-query: no packages found matching nosuchpkg"},
		{"dpkg -l held row", Host{Debs: []Deb{deb("hi ")}}, "dpkg -l hostname | grep -a '^h'", 0, "hi  hostname       3.23+nmu2ubuntu2 amd64        stand-in package", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res, err := New(t, c.host).Run(context.Background(), c.cmd)
			if err != nil {
				t.Fatal(err)
			}
			stderrOK := res.Stderr == c.stderr
			if c.stderr == missingTool {
				tool := strings.Fields(c.cmd)[0]
				stderrOK = res.Stderr == "/bin/sh: 1: "+tool+": not found" ||
					res.Stderr == "/bin/sh: line 1: "+tool+": command not found"
			}
			if res.ExitCode != c.exit || res.Stdout != c.stdout || !stderrOK {
				t.Fatalf("got exit %d stdout %q stderr %q\nwant exit %d stdout %q stderr %q",
					res.ExitCode, res.Stdout, res.Stderr, c.exit, c.stdout, c.stderr)
			}
		})
	}
}
