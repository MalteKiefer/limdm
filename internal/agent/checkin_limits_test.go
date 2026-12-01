package agent

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/maltekiefer/limdm/internal/api"
)

// A refused check in is not sent again unchanged: results keep their
// outcome without the bulk, the other queues go to a file, and a second
// refusal drops the results too.
func TestQuarantineCheckin(t *testing.T) {
	rejectedCheckinFile = filepath.Join(t.TempDir(), "rejected.json")
	defer func() { rejectedCheckinFile = stateDir + "/rejected-checkin.json" }()
	big := strings.Repeat("x", 600<<10)
	a := &Agent{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	a.state.Results = []api.CommandResult{{ID: 1, OK: true, Diagnostics: big}, {ID: 2, Output: big}}
	a.state.Events = []string{"e1"}
	a.state.ScriptResults = []api.ScriptResult{{Name: "s"}}
	req := api.CheckinRequest{Results: a.state.Results[:1], Events: []string{"e1"}, ScriptResults: a.state.ScriptResults}
	a.quarantineCheckin(req, errMalformed)
	if len(a.state.Results) != 2 || a.state.Results[0].ID != 1 || a.state.Results[0].Diagnostics != "" || !a.state.Results[0].OK ||
		a.state.Results[1].ID != 2 || len(a.state.ScriptResults) != 0 || len(a.state.Events) != 1 || !strings.Contains(a.state.Events[0], "check in refused") {
		t.Fatalf("after the first refusal: %d results, %v", len(a.state.Results), a.state.Events)
	}
	if b, err := os.ReadFile(rejectedCheckinFile); err != nil || !strings.Contains(string(b), big) {
		t.Fatalf("refused check in not kept: %v", err)
	}
	a.quarantineCheckin(api.CheckinRequest{Results: a.state.Results[:1]}, errMalformed)
	if len(a.state.Results) != 1 || a.state.Results[0].ID != 2 {
		t.Fatalf("trimmed result refused again must go: %d", len(a.state.Results))
	}

	// a batch fits the server's body limit, at least one result goes out
	many := make([]api.CommandResult, 40)
	for i := range many {
		many[i] = api.CommandResult{ID: int64(i), Diagnostics: strings.Repeat("d", 512<<10)}
	}
	if n := len(resultsBatch(many)); n == 0 || n >= 40 || n*(512<<10) > maxResultBytes {
		t.Fatalf("batch of %d results", n)
	}
	if n := len(resultsBatch([]api.CommandResult{{Output: strings.Repeat("o", maxResultBytes+1)}})); n != 1 {
		t.Fatalf("an oversized single result must still go: %d", n)
	}
}
