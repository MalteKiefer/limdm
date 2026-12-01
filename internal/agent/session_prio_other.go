//go:build !linux

package agent

func resetPriority(int) {}
