//go:build !linux

package main

import "os"

func preserveNFSource(f *os.File, st os.FileInfo) error { return nil }
