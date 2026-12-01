package server

import (
	"context"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/maltekiefer/limdm/internal/api"
)

// identityChange compares the machine ID and serial a check in reports with
// the enrolled machine ID and the serial of the stored inventory. A change
// means a cloned identity (/etc/limdm copied to a second machine), a moved
// disk or a swapped board: it comes back as a tamper event line, so it is
// audited, flags the device and notifies. Neither value proves anything (root
// sets both), they are a cheap alarm. The new machine ID is stored, so a
// one time hardware change alerts once while two machines sharing one
// identity alert at every alternation.
func identityChange(ctx context.Context, tx pgx.Tx, id string, inv api.Inventory) (string, error) {
	var mid, serial string
	if err := tx.QueryRow(ctx, `SELECT COALESCE(machine_id, ''), COALESCE(inventory->>'serial', '') FROM devices WHERE id=$1`, id).Scan(&mid, &serial); err != nil {
		return "", err
	}
	var changes []string
	newMID := truncate(strings.TrimSpace(inv.MachineID), 64)
	if newMID != "" && newMID != mid {
		if mid != "" {
			changes = append(changes, fmt.Sprintf("machine ID %s, enrolled with %s", newMID, mid))
		}
		if _, err := tx.Exec(ctx, `UPDATE devices SET machine_id=$2 WHERE id=$1`, id, newMID); err != nil {
			return "", err
		}
	}
	if s := strings.TrimSpace(inv.Serial); s != "" && serial != "" && s != serial {
		changes = append(changes, fmt.Sprintf("serial %s, before %s", truncate(s, 128), truncate(serial, 128)))
	}
	if len(changes) == 0 {
		return "", nil
	}
	return "tamper: the server saw another device identity: " + strings.Join(changes, "; "), nil
}
