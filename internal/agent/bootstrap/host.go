package bootstrap

import (
	"debug/elf"
	"fmt"
	"regexp"
	"strings"
)

// The host side of the agent cache. Kensa runs the cached binary as root, so
// every use checks it on the host first. Each command below is a constant
// script run as `sh -c <script> <name> <args>`; its only arguments are the
// digest, checked against digestForm before any command is built, and the
// stage directory Kensa made itself. The scripts build every path from those.
//
// Threat model: a local user other than root and other than the SSH login
// user, who holds sudo and is trusted. Root on the target is out of scope.

// exitRefused is the exit status of a script that refused. It is outside the
// range a shell gives for its own failures (1, 2, 126, 127 and 128+n).
const exitRefused = 97

// refusePrefix starts the one stderr line a refusing script prints.
const refusePrefix = "kensa-refuse: "

// digestForm is the only digest a host command accepts: the full lower-hex
// SHA-256 (C-02).
var digestForm = regexp.MustCompile(`^[0-9a-f]{64}$`)

// stageForm is the stage directory the stage script prints. Anything else is
// refused before it reaches another command.
var stageForm = regexp.MustCompile(`^/var/tmp/kensa-stage\.[A-Za-z0-9]{6,}$`)

func checkDigest(d string) error {
	if !digestForm.MatchString(d) {
		return fmt.Errorf("bootstrap: refusing digest %q: it is not 64 lowercase hex characters", d)
	}
	return nil
}

// hostHeader holds the values the scripts check against. Tests swap this
// exact text for a temporary tree owned by the test user, so it holds no
// single quote and appears once per script.
const hostHeader = `LC_ALL=C; export LC_ALL
kensa_root_uid=0
kensa_root_gid=0
kensa_cache=/var/cache/kensa
kensa_parents="/ /var /var/cache"
kensa_stage_parent=/var/tmp
`

// hostLib holds the checks the scripts share.
//
// kensa_check PATH KIND GID: PATH must not be a symbolic link, must be a
// directory (KIND d) or a regular file (KIND f), must be owned by root, by
// root's group too when GID is yes, and must have no group or other write
// bit. stat's %a prints the mode in octal without leading zeros, so the
// last digit is other and the one before it group; 2, 3, 6 and 7 carry the
// write bit.
const hostLib = `kensa_refuse() { printf 'kensa-refuse: %s\n' "$*" >&2; exit 97; }
kensa_digest_ok() {
	case $1 in *[!0-9a-f]*|"") kensa_refuse "digest $1 is not lowercase hex";; esac
	[ ${#1} -eq 64 ] || kensa_refuse "digest $1 is not 64 characters"
}
kensa_check() {
	[ -L "$1" ] && kensa_refuse "$1 is a symbolic link"
	kensa_st=$(stat -c '%F|%u|%g|%a' -- "$1" 2>/dev/null) || kensa_refuse "cannot read the owner and mode of $1"
	kensa_ty=${kensa_st%%|*}; kensa_r=${kensa_st#*|}
	kensa_u=${kensa_r%%|*}; kensa_r=${kensa_r#*|}
	kensa_g=${kensa_r%%|*}; kensa_m=${kensa_r#*|}
	case $2:$kensa_ty in
	d:directory|f:"regular file"|f:"regular empty file") ;;
	*) kensa_refuse "$1 is a $kensa_ty, not the expected type";;
	esac
	[ "$kensa_u" = "$kensa_root_uid" ] || kensa_refuse "$1 is owned by uid $kensa_u, not root"
	if [ "$3" = yes ] && [ "$kensa_g" != "$kensa_root_gid" ]; then
		kensa_refuse "$1 belongs to gid $kensa_g, not root"
	fi
	case $kensa_m in *[2367]?|*[2367]) kensa_refuse "$1 is writable by its group or by others (mode $kensa_m)";; esac
	return 0
}
kensa_tree() { for kensa_p in $kensa_parents; do kensa_check "$kensa_p" d no; done; }
kensa_absent() { [ ! -e "$1" ] && [ ! -L "$1" ]; }
`

// verifyScript reads the target architecture and verifies the cache entry
// for the digest in $1 (C-04). Output: "kensa-arch <uname -m>", then
// "kensa-miss" or "kensa-digest <sha256 of the entry>". A tree condition
// refuses.
const verifyScript = hostHeader + hostLib + `kensa_digest_ok "$1"
printf 'kensa-arch %s\n' "$(uname -m)"
kensa_tree
if kensa_absent "$kensa_cache"; then echo kensa-miss; exit 0; fi
kensa_check "$kensa_cache" d yes
kensa_f=$kensa_cache/agent-$1
if kensa_absent "$kensa_f"; then echo kensa-miss; exit 0; fi
kensa_check "$kensa_f" f yes
kensa_h=$(sha256sum -- "$kensa_f") || kensa_refuse "cannot hash $kensa_f"
printf 'kensa-digest %s\n' "${kensa_h%% *}"
`

// stageScript makes the private stage directory and gives it to the SSH
// login user (C-05 step 1). Under sudo that user is SUDO_UID. Output:
// "kensa-stage <dir>".
const stageScript = hostHeader + hostLib + `kensa_u=${SUDO_UID:-$(id -u)}
kensa_s=$(mktemp -d "$kensa_stage_parent/kensa-stage.XXXXXX") || kensa_refuse "cannot make a stage directory in $kensa_stage_parent"
if ! chown -- "$kensa_u" "$kensa_s"; then rmdir -- "$kensa_s"; kensa_refuse "cannot give $kensa_s to uid $kensa_u"; fi
printf 'kensa-stage %s\n' "$kensa_s"
`

// installScript installs the staged binary for the digest in $1 from the
// stage directory in $2 (C-05 step 3). It hashes the root-owned copy, so a
// swap of the staged file is caught, and renames only a verified file onto
// the cache name. The stage directory is removed whatever happens. A
// concurrent installer may create the cache directory between the absence
// check and mkdir; mkdir then fails, and the install goes on when the
// directory exists, which kensa_check validates. Output: "kensa-created"
// when it made the cache directory, then "kensa-installed".
const installScript = hostHeader + hostLib + `kensa_digest_ok "$1"
kensa_s=$2
case $kensa_s in "$kensa_stage_parent"/kensa-stage.*) ;; *) kensa_refuse "unexpected stage directory $kensa_s";; esac
trap 'rm -rf -- "$kensa_s"' EXIT
kensa_tree
if kensa_absent "$kensa_cache"; then
	if mkdir -m 0700 -- "$kensa_cache"; then
		echo kensa-created
	elif kensa_absent "$kensa_cache"; then
		kensa_refuse "cannot create $kensa_cache"
	fi
fi
kensa_check "$kensa_cache" d yes
kensa_t=$(mktemp "$kensa_cache/.agent-$1.XXXXXX") || kensa_refuse "cannot make a temporary file in $kensa_cache"
if ! install -o "$kensa_root_uid" -g "$kensa_root_gid" -m 0755 -- "$kensa_s/agent" "$kensa_t"; then
	rm -f -- "$kensa_t"; kensa_refuse "cannot install the staged binary from $kensa_s"
fi
if ! kensa_h=$(sha256sum -- "$kensa_t"); then rm -f -- "$kensa_t"; kensa_refuse "cannot hash $kensa_t"; fi
kensa_h=${kensa_h%% *}
if [ "$kensa_h" != "$1" ]; then
	rm -f -- "$kensa_t"
	kensa_refuse "the staged binary has digest $kensa_h, expected $1; nothing was installed"
fi
if ! mv -f -- "$kensa_t" "$kensa_cache/agent-$1"; then
	rm -f -- "$kensa_t"; kensa_refuse "cannot rename $kensa_t onto $kensa_cache/agent-$1"
fi
echo kensa-installed
`

// spawnScript starts the agent from the cache entry for the digest in $1
// (C-08). It copies the entry to a root-only file, opens that file on fd 3,
// unlinks it, hashes fd 3 and runs fd 3, so the bytes hashed are the bytes
// run. It reads nothing from stdin before the exec: under sudo -S the
// password line is already consumed, and the rest is the agent's.
const spawnScript = hostHeader + hostLib + `kensa_digest_ok "$1"
kensa_tree
kensa_check "$kensa_cache" d yes
kensa_f=$kensa_cache/agent-$1
kensa_check "$kensa_f" f yes
umask 077
kensa_t=$(mktemp "$kensa_cache/.agent-$1.run.XXXXXX") || kensa_refuse "cannot make a temporary file in $kensa_cache"
if ! cat -- "$kensa_f" >"$kensa_t" || ! chmod 0700 -- "$kensa_t" || [ ! -r "$kensa_t" ]; then
	rm -f -- "$kensa_t"; kensa_refuse "cannot copy $kensa_f to $kensa_t"
fi
exec 3<"$kensa_t"
rm -f -- "$kensa_t"
kensa_h=$(sha256sum <&3) || kensa_refuse "cannot hash the copy of $kensa_f"
kensa_h=${kensa_h%% *}
[ "$kensa_h" = "$1" ] || kensa_refuse "cached runtime failed verification: $kensa_f has digest $kensa_h, expected $1; inspect it, then remove it as root"
exec /proc/self/fd/3 agent --stdio
`

// hostCommand builds `sh -c <script> <name> <args>`. Every argument must
// already be validated: a digest by checkDigest, a stage directory by
// stageForm.
func hostCommand(script, name string, args ...string) string {
	parts := []string{"sh", "-c", shellQuote(script), name}
	for _, a := range args {
		parts = append(parts, shellQuote(a))
	}
	return strings.Join(parts, " ")
}

// SpawnCommand returns the remote command that verifies the cache entry at
// cachePath and runs it as `agent --stdio` (C-08). cachePath must be exactly
// what EnsureAgent returns; the digest is taken from it and checked before
// the command is built. The caller adds the sudo form.
func SpawnCommand(cachePath string) (string, error) {
	d, ok := strings.CutPrefix(cachePath, systemCacheDir+"/agent-")
	if !ok {
		return "", fmt.Errorf("bootstrap: refusing to start %q: it is not a cache entry under %s", cachePath, systemCacheDir)
	}
	if err := checkDigest(d); err != nil {
		return "", err
	}
	return hostCommand(spawnScript, "kensa-agent", d), nil
}

// IsRefusedStart reports whether an exit status is the start script's
// refusal (C-08).
func IsRefusedStart(code int) bool { return code == exitRefused }

// elfArch returns the `uname -m` name of the architecture the ELF file at
// path is built for (C-07): the two the release builds.
func elfArch(path string) (string, error) {
	f, err := elf.Open(path)
	if err != nil {
		return "", fmt.Errorf("bootstrap: %s is not an ELF binary, so its architecture can't be checked: %w", path, err)
	}
	defer f.Close()
	switch {
	case f.Class == elf.ELFCLASS64 && f.Machine == elf.EM_X86_64:
		return "x86_64", nil
	case f.Class == elf.ELFCLASS64 && f.Machine == elf.EM_AARCH64:
		return "aarch64", nil
	}
	return "", fmt.Errorf("bootstrap: %s is built for %v (%v), which Kensa doesn't push", path, f.Machine, f.Class)
}

// refusal returns the reason from a refusing script's stderr, or "" when
// stderr holds none.
func refusal(stderr string) string {
	for _, line := range strings.Split(stderr, "\n") {
		if r, ok := strings.CutPrefix(strings.TrimRight(line, "\r"), refusePrefix); ok {
			return r
		}
	}
	return ""
}

// markers splits stdout into lines and returns the value after each known
// marker. A line with no known marker is an error: the scripts print nothing
// else.
func markers(stdout string, known ...string) (map[string]string, error) {
	got := map[string]string{}
	for _, line := range strings.Split(strings.TrimRight(stdout, "\n"), "\n") {
		if line == "" {
			continue
		}
		key, val, _ := strings.Cut(line, " ")
		ok := false
		for _, k := range known {
			if k == key {
				ok = true
			}
		}
		if _, dup := got[key]; !ok || dup {
			return nil, fmt.Errorf("unexpected line %q", line)
		}
		got[key] = val
	}
	return got, nil
}
