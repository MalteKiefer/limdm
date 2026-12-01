package agent

import (
	"bytes"
	"encoding/json"
	"math"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// Hardware health for the inventory: battery wear from sysfs and NVMe wear
// and errors from nvme-cli. Values that move at every check in (charge,
// temperature, power on hours) are left out, so the status hash stays.

// batteries reads the batteries below dir (/sys/class/power_supply).
func batteries(dir string) []api.Battery {
	list, _ := filepath.Glob(filepath.Join(dir, "*"))
	var out []api.Battery
	for _, p := range list {
		if strings.TrimSpace(readFile(filepath.Join(p, "type"))) != "Battery" || strings.TrimSpace(readFile(filepath.Join(p, "scope"))) == "Device" {
			continue // mains, USB and the batteries of mice and headsets
		}
		num := func(name string) int64 {
			n, _ := strconv.ParseInt(strings.TrimSpace(readFile(filepath.Join(p, name))), 10, 64)
			return n
		}
		b := api.Battery{Name: filepath.Base(p), Model: strings.TrimSpace(readFile(filepath.Join(p, "model_name"))), CycleCount: clampInt(num("cycle_count"))}
		full, design := num("energy_full"), num("energy_full_design")
		if design <= 0 { // batteries that report charge (µAh) instead of energy
			full, design = num("charge_full"), num("charge_full_design")
		}
		if design > 0 && full > 0 {
			b.HealthPct = clampInt(full * 100 / design)
		}
		out = append(out, b)
	}
	return out
}

// nvmeHealth adds the SMART health of NVMe disks (nvme-cli installed).
func nvmeHealth(disks []api.Disk) {
	if !hasCmd("nvme") {
		return
	}
	for i := range disks {
		if disks[i].Type != "nvme" {
			continue
		}
		if out, err := run(20*time.Second, "nvme", "smart-log", disks[i].Name, "-o", "json"); err == nil {
			disks[i].Health = parseNVMeSmart([]byte(out))
		}
	}
}

// parseNVMeSmart reads nvme smart-log -o json; key names and number types
// differ a little between nvme-cli versions. A deprecation warning on
// stderr (combined output) is cut off around the JSON object.
func parseNVMeSmart(b []byte) *api.DiskHealth {
	if i, j := bytes.IndexByte(b, '{'), bytes.LastIndexByte(b, '}'); i >= 0 && j > i {
		b = b[i : j+1]
	}
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return nil
	}
	num := func(keys ...string) (int64, bool) {
		for _, k := range keys {
			switch v := m[k].(type) {
			case float64:
				return int64(v), true
			case string:
				if n, err := strconv.ParseInt(v, 10, 64); err == nil {
					return n, true
				}
			case map[string]any: // verbose output: {"value": n, ...}
				if f, ok := v["value"].(float64); ok {
					return int64(f), true
				}
			}
		}
		return 0, false
	}
	used, ok := num("percent_used", "percentage_used")
	if !ok {
		return nil
	}
	cw, _ := num("critical_warning")
	spare, _ := num("avail_spare")
	media, _ := num("media_errors")
	return &api.DiskHealth{CriticalWarning: clampInt(cw), PercentUsed: clampInt(used), AvailSpare: clampInt(spare), MediaErrors: media}
}

// clampInt converts a sysfs or nvme counter to int within the int32 range,
// so a bogus value cannot overflow on 32 bit platforms.
func clampInt(v int64) int {
	if v > math.MaxInt32 {
		return math.MaxInt32
	}
	if v < math.MinInt32 {
		return math.MinInt32
	}
	return int(v)
}
