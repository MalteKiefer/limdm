package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"

	"github.com/jackc/pgx/v5"

	"github.com/maltekiefer/limdm/internal/api"
)

// seenKept is how many item hashes a device keeps (devices.checkin_seen):
// more than a full agent queue (500 events, 50 script results), so a whole
// resent check in is recognized.
const seenKept = 1024

// itemHash is the 8 byte hash of a queued item that checkin_seen holds.
func itemHash(kind string, b []byte) []byte {
	sum := sha256.Sum256(append([]byte(kind+"\x00"), b...))
	return sum[:8]
}

// dropReplayed removes the events and recurring script results this device
// delivered in an earlier check in: the agent resends its queues until it
// gets an answer, so a check in whose answer was lost after the commit (or
// replayed on the other network path) arrives again. Events carry their
// time and script results their start and end, so equal items are repeats.
func dropReplayed(ctx context.Context, tx pgx.Tx, id string, req *api.CheckinRequest) error {
	req.Events = req.Events[:min(len(req.Events), 500)] // what storeEvents takes
	if len(req.Events) == 0 && len(req.ScriptResults) == 0 {
		return nil
	}
	var seen []byte
	if err := tx.QueryRow(ctx, `SELECT checkin_seen FROM devices WHERE id=$1`, id).Scan(&seen); err != nil {
		return err
	}
	known := map[string]bool{}
	for i := 0; i+8 <= len(seen); i += 8 {
		known[string(seen[i:i+8])] = true
	}
	var added bytes.Buffer
	fresh := func(h []byte) bool {
		if known[string(h)] {
			return false
		}
		added.Write(h)
		return true
	}
	events := req.Events[:0:0]
	for _, ev := range req.Events {
		if fresh(itemHash("event", []byte(ev))) {
			events = append(events, ev)
		}
	}
	scripts := req.ScriptResults[:0:0]
	for _, r := range req.ScriptResults {
		b, _ := json.Marshal(r)
		if fresh(itemHash("script", b)) {
			scripts = append(scripts, r)
		}
	}
	req.Events, req.ScriptResults = events, scripts
	if added.Len() == 0 {
		return nil
	}
	seen = append(seen, added.Bytes()...)
	seen = seen[max(0, len(seen)-seenKept*8):]
	_, err := tx.Exec(ctx, `UPDATE devices SET checkin_seen=$2 WHERE id=$1`, id, seen)
	return err
}

// sentResults keeps the results of commands whose result this check in
// recorded (accepted holds their IDs): a resent result of a finished command
// must not add its script output again.
func sentResults(results []api.CommandResult, accepted map[int64]bool) []api.CommandResult {
	var out []api.CommandResult
	for _, r := range results {
		if accepted[r.ID] {
			out = append(out, r)
		}
	}
	return out
}
