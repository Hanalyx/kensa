package ssh

import (
	"context"
	"os"
	"strconv"
	"testing"
	"time"
)

// probeMark returns a connection mark no process carries.
func probeMark(what string) string {
	return "kensa-connect-" + what + "-" + strconv.Itoa(os.Getpid()) + "-" + strconv.FormatInt(time.Now().UnixNano(), 10)
}

// A reclaim keeps a slot whose mark either of its two scans finds: a master
// the first scan saw and the second missed, or one the first missed and the
// second saw, may still be alive. Only a slot neither scan sees is released.
//
// @spec ssh-connection
// @ac AC-18
func TestReclaimKeepsASlotEitherScanFinds(t *testing.T) {
	t.Log("// @spec ssh-connection\n// @ac AC-18")
	for _, seenBy := range []int{1, 2} {
		t.Run("seen only by scan "+strconv.Itoa(seenBy), func(t *testing.T) {
			seen, unseen := probeMark("seen"), probeMark("unseen")
			kept := retainProbeSlot(t, seen)
			freed := retainProbeSlot(t, unseen)
			scans := 0
			reclaimBindSlots(context.Background(), func(_ context.Context, match func([]string) bool) ([]int, error) {
				scans++
				if scans == seenBy {
					match([]string{"ssh", "-fN", "-oLocalCommand=#" + seen})
				}
				match([]string{"ssh", "-fN", "-oLocalCommand=#kensa-connect-someone-else"})
				return nil, nil
			})
			if scans != 2 {
				t.Fatalf("reclaim ran %d scans, want 2", scans)
			}
			if _, ok := retainedSlots.Load(kept); !ok {
				t.Errorf("slot released although scan %d found a process carrying its mark", seenBy)
			}
			if _, ok := retainedSlots.Load(freed); ok {
				t.Errorf("slot whose mark neither scan found is still reserved")
			}
		})
	}
}
