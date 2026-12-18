//go:build !linux && !darwin

package runner

import (
	"errors"
	"syscall"
)

func checkPeer(syscall.Conn, int) error {
	return errors.New("the peer uid check needs linux; use uid -1")
}

func peerClosed(syscall.Conn, <-chan struct{}) (<-chan struct{}, error) {
	return nil, errors.New("watching a peer's close needs linux")
}
