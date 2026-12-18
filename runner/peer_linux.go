package runner

import (
	"errors"
	"syscall"

	"golang.org/x/sys/unix"
)

// peerClosed returns a channel closed once the peer has shut down its sending side of c (or closed it): epoll's
// EPOLLRDHUP, a state of the socket, reported whatever data is still unread (a stopped child doesn't hide it).
// Watching ends when stop closes.
func peerClosed(c syscall.Conn, stop <-chan struct{}) (<-chan struct{}, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return nil, err
	}
	ep, err := unix.EpollCreate1(unix.EPOLL_CLOEXEC)
	if err != nil {
		return nil, err
	}
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cerr = unix.EpollCtl(ep, unix.EPOLL_CTL_ADD, int(fd), &unix.EpollEvent{Events: unix.EPOLLRDHUP | unix.EPOLLET, Fd: int32(fd)})
	}); err != nil || cerr != nil {
		unix.Close(ep)
		return nil, errors.Join(err, cerr)
	}
	closed := make(chan struct{})
	go func() {
		defer unix.Close(ep)
		events := make([]unix.EpollEvent, 1)
		for {
			select {
			case <-stop:
				return
			default:
			}
			n, err := unix.EpollWait(ep, events, 200)
			if err != nil && err != unix.EINTR {
				return
			}
			if n > 0 && events[0].Events&(unix.EPOLLRDHUP|unix.EPOLLHUP|unix.EPOLLERR) != 0 {
				close(closed)
				return
			}
		}
	}()
	return closed, nil
}
