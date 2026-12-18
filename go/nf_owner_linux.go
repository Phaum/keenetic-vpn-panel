package main

import (
	"os"
	"syscall"
)

func preserveNFSource(f *os.File, st os.FileInfo) error {
	owner := st.Sys().(*syscall.Stat_t)
	return f.Chown(int(owner.Uid), int(owner.Gid))
}
