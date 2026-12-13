// Package sshmux holds the ssh options every client of a Kensa
// ControlMaster passes, so no command meant for the master's machine can
// open a connection of its own.
//
// A client given only ControlPath falls back to a fresh direct connection
// when the master socket is gone, stale or not a master, or when a live
// master refuses a new session (for example at sshd's MaxSessions limit).
// That connection resolves the address again, without Kensa's own identity
// and host-key options (ssh_config still applies), and can reach another
// machine than the one the master reached. A ProxyCommand that always fails
// is used only on that fallback; a session the master accepts never runs it.
// The failed client exits nonzero: 255 for ssh and SFTP-mode scp, 1 for
// legacy-protocol scp. The SSH transport returns ssh's 255 from Run as a
// lost connection, never as the command's exit code, and treats any failed
// scp as a failed transfer; in a transaction both leave remote completion
// unknown. Options given on the command line take precedence over the
// operator's ssh_config, ProxyJump included.
package sshmux

// NoDirectConnection is the ProxyCommand a client runs instead of
// connecting on its own. It contains no % tokens.
const NoDirectConnection = `sh -c "echo kensa: the SSH control connection is gone or expired, or it refused this session, as at the sshd MaxSessions limit, and Kensa does not open a direct connection in its place >&2; exit 1"`

// ClientOptions returns the options a client of the master at socket
// passes: it never becomes a master, and it never connects directly.
func ClientOptions(socket string) []string {
	return []string{
		"-o", "ControlMaster=no",
		"-o", "ControlPath=" + socket,
		"-o", "ProxyCommand=" + NoDirectConnection,
	}
}
