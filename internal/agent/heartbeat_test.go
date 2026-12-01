package agent

import "testing"

// A slow cycle is named by the innermost agent functions of the cycle
// goroutine, not by another goroutine's.
func TestStackWhere(t *testing.T) {
	const stack = `goroutine 1 [select]:
github.com/maltekiefer/limdm/internal/agent.(*Agent).Run(0x1)
	/src/agent.go:800 +0x1

goroutine 17 [syscall]:
syscall.Syscall6(0x101, 0x1)
	/go/syscall.go:1 +0x1
os.ReadFile({0xc0, 0x1a})
	/go/file.go:1 +0x1
github.com/maltekiefer/limdm/internal/agent.readFile({0xc0, 0x1a})
	/src/system.go:142 +0x1
github.com/maltekiefer/limdm/internal/agent.dconfProfileOverrides(0xc0)
	/src/screenlock_dconf.go:86 +0x1
github.com/maltekiefer/limdm/internal/agent.(*Agent).screenlockStatus(0x1)
	/src/screenlock.go:340 +0x1
github.com/maltekiefer/limdm/internal/agent.(*Agent).collectStatus(0x1)
	/src/agent.go:1 +0x1
github.com/maltekiefer/limdm/internal/agent.(*Agent).cycle(0x1, {0x2}, 0x0)
	/src/agent.go:953 +0x1`
	if got, want := stackWhere(stack), "readFile < dconfProfileOverrides < (*Agent).screenlockStatus"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if got := stackWhere("goroutine 1 [running]:\nmain.main()"); got != "unknown" {
		t.Errorf("no cycle: got %q", got)
	}
}
