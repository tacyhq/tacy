package runner

import (
	"errors"
	"fmt"
	"syscall"

	"golang.org/x/sys/unix"
)

// Development and tests only (the CVM runs Linux): macOS's LOCAL_PEERCRED, so the peer uid checks run on a laptop.

// checkPeer refuses a connection whose peer process doesn't run as uid (LOCAL_PEERCRED: the kernel's answer).
func checkPeer(c syscall.Conn, uid int) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var cred *unix.Xucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return err
	}
	if cerr != nil {
		return cerr
	}
	if int(cred.Uid) != uid {
		return fmt.Errorf("peer uid %d not allowed", cred.Uid)
	}
	return nil
}

// peerClosed returns a channel closed once the peer has shut down its sending side of c (or closed it): kqueue's
// EV_EOF on the read filter, set whatever data is still unread. Watching ends when stop closes.
func peerClosed(c syscall.Conn, stop <-chan struct{}) (<-chan struct{}, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return nil, err
	}
	kq, err := unix.Kqueue()
	if err != nil {
		return nil, err
	}
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		ev := unix.Kevent_t{}
		unix.SetKevent(&ev, int(fd), unix.EVFILT_READ, unix.EV_ADD|unix.EV_CLEAR) // edge: no spinning on unread data
		_, cerr = unix.Kevent(kq, []unix.Kevent_t{ev}, nil, nil)
	}); err != nil || cerr != nil {
		unix.Close(kq)
		return nil, errors.Join(err, cerr)
	}
	closed := make(chan struct{})
	go func() {
		defer unix.Close(kq)
		events := make([]unix.Kevent_t, 1)
		timeout := unix.NsecToTimespec(int64(200e6))
		for {
			select {
			case <-stop:
				return
			default:
			}
			n, err := unix.Kevent(kq, nil, events, &timeout)
			if err != nil && err != unix.EINTR {
				return
			}
			if n > 0 && events[0].Flags&unix.EV_EOF != 0 {
				close(closed)
				return
			}
		}
	}()
	return closed, nil
}
