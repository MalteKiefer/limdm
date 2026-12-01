package agent

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
)

// loadConfig reads the agent configuration and the pinned CA.
func loadConfig(cfgPath, caPath string) (*Config, *tls.Config, error) {
	var cfg Config
	b, err := os.ReadFile(cfgPath)
	if err != nil {
		return nil, nil, err
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", cfgPath, err)
	}
	if err := validServerURL(cfg.Server); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", cfgPath, err)
	}
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return nil, nil, err
	}
	tc, err := pinnedTLS(caPEM, cfg.Server)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", caPath, err)
	}
	return &cfg, tc, nil
}

// loadConfigBackup reads the configuration and keeps a copy of a good one
// beside it (.bak). When the files do not load (a damaged file system, a
// broken edit by hand) it runs from the copies instead of failing at every
// restart: the config is nil only when neither loads, and err tells why
// the files themselves failed.
func loadConfigBackup(log *slog.Logger, cfgPath, caPath string) (*Config, *tls.Config, error) {
	cfg, tc, err := loadConfig(cfgPath, caPath)
	if err == nil {
		for _, p := range []string{cfgPath, caPath} {
			if b, rerr := os.ReadFile(p); rerr == nil {
				if _, werr := writeIfChanged(p+".bak", string(b), 0o600); werr != nil {
					log.Error("configuration backup", "err", werr)
				}
			}
		}
		return cfg, tc, nil
	}
	bcfg, btc, berr := loadConfig(cfgPath+".bak", caPath+".bak")
	if berr != nil {
		return nil, nil, err
	}
	log.Error("agent configuration unusable, running from its backup", "err", err)
	return bcfg, btc, err
}
