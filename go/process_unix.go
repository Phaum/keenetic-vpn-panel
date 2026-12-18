//go:build !windows

package main

import "syscall"

func processAlive(pid int) bool                { return pid > 0 && syscall.Kill(pid, 0) == nil }
func detachedAttributes() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setsid: true} }
