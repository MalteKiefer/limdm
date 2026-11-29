package server

import (
	"context"
	"strings"
	"testing"
	"time"
)

// The reason and owner limits count characters, as the console does, not bytes.
func TestCheckExceptionCountsCharacters(t *testing.T) {
	expires := time.Now().AddDate(0, 1, 0).Format(time.DateOnly)
	e := riskException{CheckID: "ssh.root", Mode: "exclude", Reason: strings.Repeat("ж", 600), Owner: strings.Repeat("ж", 120)}
	if err := (&Server{}).checkException(context.Background(), session{}, &e, expires, false); err != nil {
		t.Fatalf("600 Cyrillic characters rejected: %v", err)
	}
	e = riskException{CheckID: "ssh.root", Mode: "exclude", Reason: strings.Repeat("ж", 1001), Owner: "o"}
	if err := (&Server{}).checkException(context.Background(), session{}, &e, expires, false); err == nil {
		t.Fatal("1001 characters accepted")
	}
}
