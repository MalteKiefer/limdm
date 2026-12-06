//go:build !linux

package agent

import "syscall"

// hookCgroup is Linux only (hookcg_linux.go): elsewhere the process group
// kill stays.
type hookCgroup struct{}

func newHookCgroup() *hookCgroup                  { return nil }
func (c *hookCgroup) attach(*syscall.SysProcAttr) {}
func (c *hookCgroup) add(int)                     {}
func (c *hookCgroup) kill()                       {}
func (c *hookCgroup) end() (bool, error)          { return false, nil }
