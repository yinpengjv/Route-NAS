//go:build !linux
// +build !linux

package main

func diskFree(path string) (free, total uint64, err error) {
	return 0, 0, nil
}

func lowerPriority() {}
