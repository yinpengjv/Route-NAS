//go:build linux
// +build linux

package main

import "syscall"

func diskFree(path string) (free, total uint64, err error) {
	var st syscall.Statfs_t
	if err = syscall.Statfs(path, &st); err != nil {
		return 0, 0, err
	}
	free = uint64(st.Bavail) * uint64(st.Bsize)
	total = uint64(st.Blocks) * uint64(st.Bsize)
	return free, total, nil
}

// lowerPriority keeps this service from starving the ONT's own voice/IPTV
// workloads when a large upload or download saturates the single ARM core.
// Built into the binary so it also applies to installs started by an older
// start.sh; a failure here is harmless and must never abort startup.
func lowerPriority() {
	_ = syscall.Setpriority(syscall.PRIO_PROCESS, 0, 10)
}
