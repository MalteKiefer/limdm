package agent

import (
	"encoding/json"
	"errors"
	"os"
	"slices"

	"github.com/maltekiefer/limdm/internal/api"
)

// errMalformed is a check in the server refused as malformed or too big
// (400, 413). Sent again unchanged it fails forever, and no command (lock,
// wipe) would reach the device any more.
var errMalformed = errors.New("the server refused the request as malformed")

// rejectedCheckinFile keeps the queues of a refused check in for support,
// readable by root only.
var rejectedCheckinFile = stateDir + "/rejected-checkin.json"

// Check in limits below what the server takes (16 MiB body, 64 recovery
// keys): results queue up while a device is offline, diagnostics bundles
// are up to 512 KiB each. What does not fit goes in the next check in.
const (
	maxResultBytes = 8 << 20
	maxSentKeys    = 64
)

// resultsBatch is the prefix of the queued results that fits one check in,
// at least one result.
func resultsBatch(results []api.CommandResult) []api.CommandResult {
	size := 0
	for i, r := range results {
		size += len(r.Output) + len(r.Diagnostics)
		if r.Script != nil {
			size += len(r.Script.Stdout) + len(r.Script.Stderr)
		}
		if size > maxResultBytes && i > 0 {
			return results[:i]
		}
	}
	return results
}

// trimResult keeps what tells the server how a command ended, without the
// bulk (output, script streams, log bundles).
func trimResult(r api.CommandResult) api.CommandResult {
	r.Output, r.Diagnostics = truncate(r.Output, 4<<10), ""
	if r.Script != nil {
		s := *r.Script
		s.Stdout, s.Stderr = truncate(s.Stdout, 4<<10), truncate(s.Stderr, 4<<10)
		r.Script = &s
	}
	return r
}

// quarantineCheckin handles a check in the server refused: it keeps what
// the check in carried in rejectedCheckinFile, trims the sent command
// results to their outcome (dropping them when they were trimmed already)
// and drops the other queues it sent, so the next check in gets through and
// commands flow again. Recovery keys stay queued: they are capped and
// checked before sending, and losing one loses the escrow.
func (a *Agent) quarantineCheckin(req api.CheckinRequest, err error) {
	b, _ := json.Marshal(struct {
		Error         string              `json:"error"`
		Results       []api.CommandResult `json:"results,omitempty"`
		ScriptResults []api.ScriptResult  `json:"script_results,omitempty"`
		Events        []string            `json:"events,omitempty"`
		AppRequests   []api.AppRequest    `json:"app_requests,omitempty"`
	}{err.Error(), req.Results, req.ScriptResults, req.Events, req.AppRequests})
	if werr := os.WriteFile(rejectedCheckinFile, b, 0o600); werr != nil {
		a.log.Error("keep refused check in", "err", werr)
	}
	sent := a.state.Results[:len(req.Results)]
	trimmed := make([]api.CommandResult, 0, len(sent))
	changed := false
	for _, r := range sent {
		t := trimResult(r)
		changed = changed || len(t.Output) != len(r.Output) || r.Diagnostics != "" ||
			r.Script != nil && (len(t.Script.Stdout) != len(r.Script.Stdout) || len(t.Script.Stderr) != len(r.Script.Stderr))
		trimmed = append(trimmed, t)
	}
	if !changed {
		trimmed = nil
	}
	a.dropSent(req)
	a.state.Results = append(trimmed, a.state.Results...)
	a.event("check in refused (%v), queues set aside in %s", err, rejectedCheckinFile)
}

// dropSent removes from the queues what req carried. Entries added meanwhile
// (unlock events, desktop requests) stay.
func (a *Agent) dropSent(req api.CheckinRequest) {
	a.state.Results = a.state.Results[len(req.Results):]
	a.state.ScriptResults = a.state.ScriptResults[len(req.ScriptResults):]
	a.evMu.Lock()
	defer a.evMu.Unlock()
	// by content, not by count: a full queue drops its oldest routine line
	// while the check in runs, so the sent lines are no longer a prefix
	for _, sent := range req.Events {
		if i := slices.Index(a.state.Events, sent); i >= 0 {
			a.state.Events = slices.Delete(a.state.Events, i, i+1)
		}
	}
	a.state.AppRequests = a.state.AppRequests[len(req.AppRequests):]
}
