package server

import (
	"context"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// releaseClaimSuffix ends the tamper reports in which the device says the
// console released it (removal, release by hand, a new enrollment).
const releaseClaimSuffix = "with release from the console"

// checkReleaseClaim marks a tamper report that claims a console release the
// server never delivered: root on the device can make the agent say so, the
// server knows whether an allow_uninstall went out (within two hours before
// the report, as the agent accepts it).
func checkReleaseClaim(ctx context.Context, tx pgx.Tx, id string, at time.Time, msg string) (string, error) {
	if !strings.HasSuffix(msg, releaseClaimSuffix) {
		return msg, nil
	}
	var sent bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM commands WHERE device_id=$1 AND type='allow_uninstall'
		AND status IN ('sent','ok') AND created_at BETWEEN $2::timestamptz - interval '2 hours' AND $2::timestamptz + interval '1 hour')`,
		id, at).Scan(&sent)
	if err != nil || sent {
		return msg, err
	}
	return msg + ", but the console sent no uninstall release to this device", nil
}
