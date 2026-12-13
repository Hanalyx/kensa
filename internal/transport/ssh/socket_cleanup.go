package ssh

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// OpenSSH unlinks its configured ControlPath on graceful exit and on
// SIGTERM. Even an exit sent through a pinned socket can therefore
// remove a replacement installed while the exit client is running.
//
// Let the master bind through a temporary descriptor alias to the
// private directory. Once ssh has started, replace the alias with a
// non-directory and keep that slot reserved until the master ends.
// Clients continue to use the socket in the private directory.
func (t *Transport) prepareBind() error {
	fd, err := unix.Open(t.socketDir, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	t.dir = os.NewFile(uintptr(fd), t.socketDir)
	slot, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return err
	}
	t.bindSlot = slot
	t.bindPath = fmt.Sprintf("/proc/%d/fd/%d/%s", os.Getpid(), slot, filepath.Base(t.socketPath))
	if len(t.bindPath) > ControlPathLimit {
		return fmt.Errorf("ssh: control socket alias exceeds %d bytes", ControlPathLimit)
	}
	return nil
}

func (t *Transport) releasePins() {
	if t.bindSlot > 0 {
		_ = unix.Close(t.bindSlot)
	}
	if t.dir != nil {
		_ = t.dir.Close()
	}
	if t.socket != nil {
		_ = t.socket.Close()
	}
}

// A surviving master may still attempt its own unlink. Do not let its
// alias name a newly opened directory. Later connections recheck these
// slots without signaling anyone. A clean pair of scans is required,
// just as in endSelected. Process exit also releases all reservations.
var retainedSlots sync.Map // descriptor -> connection mark

func (t *Transport) retainBindSlot() {
	if t.bindSlot > 0 {
		retainedSlots.Store(t.bindSlot, t.mark)
		t.bindSlot = 0
	}
}

// Batch all reservations into at most two scans, regardless of how
// many prior cleanups were interrupted. On cancellation or timeout no
// unconfirmed slot is released.
func reclaimBindSlots(parent context.Context, scan func(context.Context, func([]string) bool) ([]int, error)) {
	ctx, cancel := context.WithTimeout(parent, 100*time.Millisecond)
	defer cancel()
	pending := make(map[string]int)
	retainedSlots.Range(func(key, value any) bool {
		pending[value.(string)] = key.(int)
		return ctx.Err() == nil
	})
	for i := 0; i < 2; i++ {
		if len(pending) == 0 || ctx.Err() != nil {
			return
		}
		if i != 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
		_, err := scan(ctx, func(args []string) bool {
			for _, arg := range args {
				delete(pending, processMark(arg))
			}
			return false
		})
		if err != nil {
			return
		}
	}
	for mark, slot := range pending {
		if ctx.Err() != nil {
			return
		}
		if retainedSlots.CompareAndDelete(slot, mark) {
			_ = unix.Close(slot)
		}
	}
}

func matchesPin(path string, pin *os.File) (bool, error) {
	if pin == nil {
		return false, errors.New("ownership descriptor unavailable")
	}
	info, err := pin.Stat()
	if err != nil {
		return false, err
	}
	current, err := os.Lstat(path)
	if err != nil {
		return false, err
	}
	return info.Mode()&os.ModeSymlink == 0 && os.SameFile(info, current), nil
}

// Claim a verified entry under a fresh name before removing it. Check it
// again after the move, so a swap between the first check and rename
// cannot trick cleanup into unlinking the replacement. Restore a foreign
// or nonempty entry without ever overwriting a new arrival.
func removePinned(path string, pin *os.File, directory bool) error {
	same, err := matchesPin(path, pin)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !same {
		return errors.New("control path replaced")
	}
	var token [16]byte
	if _, err := rand.Read(token[:]); err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(path), ".kensa-clean-"+hex.EncodeToString(token[:]))
	move := func(from, to string) error {
		return unix.Renameat2(unix.AT_FDCWD, from, unix.AT_FDCWD, to, unix.RENAME_NOREPLACE)
	}
	if err := move(path, tmp); err != nil {
		return err
	}
	same, err = matchesPin(tmp, pin)
	if err == nil {
		switch {
		case !same:
			err = errors.New("control path changed during cleanup")
		case directory:
			err = unix.Rmdir(tmp)
		default:
			err = unix.Unlink(tmp)
		}
	}
	if err != nil {
		if back := move(tmp, path); back != nil {
			return errors.Join(err, fmt.Errorf("cannot restore %s from %s: %w", path, tmp, back))
		}
	}
	return err
}
