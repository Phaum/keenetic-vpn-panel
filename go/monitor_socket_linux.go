//go:build linux

package main

import "syscall"

func ispSocketControl(device string) func(string, string, syscall.RawConn) error {
	return func(network, address string, conn syscall.RawConn) error {
		var err error
		if e := conn.Control(func(fd uintptr) {
			err = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, device)
		}); e != nil {
			return e
		}
		return err
	}
}

func probeSocketControl(mark int) func(string, string, syscall.RawConn) error {
	return func(network, address string, conn syscall.RawConn) error {
		var err error
		if e := conn.Control(func(fd uintptr) { err = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, 36, mark) }); e != nil {
			return e
		}
		return err
	}
}
