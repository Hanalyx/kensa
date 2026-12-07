package auditnl_test

import (
	"encoding/binary"
	"strings"
	"syscall"
	"testing"

	libaudit "github.com/elastic/go-libaudit/v2"

	"github.com/Hanalyx/kensa/internal/agent/auditnl"
)

// ackNetlink is a netlink socket stand-in for go-libaudit's real client. It
// answers each request with the reply set in reply, or with no reply.
type ackNetlink struct {
	seq   uint32
	reply func(seq uint32) []syscall.NetlinkMessage
}

func (n *ackNetlink) Send(msg syscall.NetlinkMessage) (uint32, error) {
	n.seq++
	return n.seq, nil
}

func (n *ackNetlink) SendNoWait(msg syscall.NetlinkMessage) (uint32, error) { return n.Send(msg) }

func (n *ackNetlink) Receive(bool, libaudit.NetlinkParser) ([]syscall.NetlinkMessage, error) {
	if n.reply == nil {
		return nil, nil
	}
	return n.reply(n.seq), nil
}

func (n *ackNetlink) Close() error { return nil }

// errnoAck is the kernel's NLMSG_ERROR answer carrying -errno.
func errnoAck(errno syscall.Errno) func(uint32) []syscall.NetlinkMessage {
	return func(seq uint32) []syscall.NetlinkMessage {
		data := make([]byte, 4)
		binary.NativeEndian.PutUint32(data, uint32(-int32(errno)))
		return []syscall.NetlinkMessage{{
			Header: syscall.NlMsghdr{Type: syscall.NLMSG_ERROR, Seq: seq},
			Data:   data,
		}}
	}
}

// shortAck is an NLMSG_ERROR too short to hold an errno.
func shortAck(seq uint32) []syscall.NetlinkMessage {
	return []syscall.NetlinkMessage{{
		Header: syscall.NlMsghdr{Type: syscall.NLMSG_ERROR, Seq: seq},
		Data:   []byte{0, 0},
	}}
}

// go-libaudit v2.6.2's real AddRule, fed the kernel's answers: EEXIST comes
// back as a plain "rule exists", and another errno as "error adding audit
// rule: <errno>". Both are refusals, so the rule was not loaded. No reply,
// and an NLMSG_ERROR too short to hold an errno, are not refusals: the
// kernel may have loaded the rule.
//
// @spec auditnl-rule-set
// @ac AC-23
func TestAddRuleRefusedOnTheRealClient(t *testing.T) {
	t.Run("auditnl-rule-set/AC-23", func(t *testing.T) {})
	wire, err := auditnl.BuildRule("-w /etc/passwd -p wa -k identity")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name        string
		reply       func(uint32) []syscall.NetlinkMessage
		exists      bool
		refused     bool
		errContains string
	}{
		{"EEXIST", errnoAck(syscall.EEXIST), true, true, "rule exists"},
		{"EINVAL", errnoAck(syscall.EINVAL), false, true, "error adding audit rule: invalid argument"},
		{"no reply", nil, false, false, "no reply received"},
		{"truncated NLMSG_ERROR", shortAck, false, false, "data too short to read errno"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			client := &libaudit.AuditClient{Netlink: &ackNetlink{reply: c.reply}}
			aerr := client.AddRule(wire)
			if aerr == nil || aerr.Error() == "" {
				t.Fatalf("AddRule returned %v, want an error", aerr)
			}
			if got := aerr.Error(); !strings.Contains(got, c.errContains) {
				t.Errorf("error = %q, want it to contain %q", got, c.errContains)
			}
			if got := auditnl.IsRuleExists(aerr); got != c.exists {
				t.Errorf("IsRuleExists = %v, want %v", got, c.exists)
			}
			if got := auditnl.AddRuleRefused(aerr); got != c.refused {
				t.Errorf("AddRuleRefused = %v, want %v", got, c.refused)
			}
		})
	}
}
