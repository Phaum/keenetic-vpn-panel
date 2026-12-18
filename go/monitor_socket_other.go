//go:build !linux

package main

import (
	"fmt"
	"syscall"
)

func probeSocketControl(mark int) func(string, string, syscall.RawConn) error {
	return func(string, string, syscall.RawConn) error {
		return fmt.Errorf("Изолированные прямой и nfqws пути доступны только на Linux")
	}
}

func ispSocketControl(device string) func(string, string, syscall.RawConn) error {
	return func(string, string, syscall.RawConn) error {
		return fmt.Errorf("Проверка ISP доступна только на Linux")
	}
}
