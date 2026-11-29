package agent

import (
	"slices"
	"strings"
	"testing"

	"github.com/maltekiefer/limdm/internal/api"
)

func TestTPM2EnrollArgs(t *testing.T) {
	got := strings.Join(tpm2EnrollArgs("/dev/nvme0n1p3", &api.TPM2Binding{}), " ")
	want := "--tpm2-device=auto --tpm2-pcrs=7 --wipe-slot=tpm2 /dev/nvme0n1p3"
	if got != want {
		t.Fatalf("\n%s\n%s", got, want)
	}
	got = strings.Join(tpm2EnrollArgs("/dev/sda2", &api.TPM2Binding{PCRs: []int{0, 7}, PIN: true}), " ")
	if !strings.Contains(got, "--tpm2-pcrs=0+7") || !strings.Contains(got, "--tpm2-with-pin=yes") || !strings.HasSuffix(got, " /dev/sda2") {
		t.Fatal(got)
	}
	a := &Agent{}
	if st, _ := runTPMBinding(a); st != na {
		t.Fatal(st)
	}
}

// A TPM slot only satisfies the declaration with its PCRs and PIN setting.
func TestTPMBoundAs(t *testing.T) {
	dump := "Keyslots:\n  0: luks2\n\tKey:        512 bits\n  1: luks2\nTokens:\n  0: systemd-tpm2\n" +
		"\ttpm2-hash-pcrs:   7\n\ttpm2-pcr-bank:    sha256\n\ttpm2-pin:         false\n\tKeyslot:    1\nDigests:\n  0: pbkdf2\n"
	for _, c := range []struct {
		b            api.TPM2Binding
		bound, match bool
	}{
		{api.TPM2Binding{}, true, true},
		{api.TPM2Binding{PCRs: []int{7, 11}}, true, false},
		{api.TPM2Binding{PIN: true}, true, false},
	} {
		if bound, ok := tpmBoundAs(dump, &c.b); bound != c.bound || ok != c.match {
			t.Errorf("%+v: bound %v match %v", c.b, bound, ok)
		}
	}
	pin := strings.Replace(strings.Replace(dump, "hash-pcrs:   7", "hash-pcrs:   7+11", 1), "pin:         false", "pin:         true", 1)
	if _, ok := tpmBoundAs(pin, &api.TPM2Binding{PCRs: []int{7, 11}, PIN: true}); !ok {
		t.Error("PIN binding to 7+11 not recognised")
	}
	if bound, _ := tpmBoundAs("Keyslots:\n  0: luks2\nTokens:\n", &api.TPM2Binding{}); bound {
		t.Error("no token reported as bound")
	}
}

// Lost mode keeps the slot of a key rotated in the same check in.
func TestLostKeys(t *testing.T) {
	pending := []pendingKey{{RecoveryKey: api.RecoveryKey{UUID: "u1", Key: "new"}, OldKey: "old"}, {RecoveryKey: api.RecoveryKey{UUID: "u2", Key: "other"}}}
	if got := lostKeys("u1", "old", pending); !slices.Equal(got, []string{"old", "new"}) {
		t.Fatal(got)
	}
	if got := lostKeys("u3", "k", pending); !slices.Equal(got, []string{"k"}) {
		t.Fatal(got)
	}
}
