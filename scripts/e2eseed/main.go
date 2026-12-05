// Command e2eseed runs a SQL file against the end to end test database
// (LIMDM_E2E_DATABASE_URL), so the console app tests have devices to show.
// It refuses a database whose name does not contain "e2e". Catalog apps
// named after the file are then signed like a save in the console does,
// with the command key of the test server (web/test-results/e2e).
package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/maltekiefer/limdm/internal/server"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "e2eseed:", err)
		os.Exit(1)
	}
}

func run() error {
	dsn := os.Getenv("LIMDM_E2E_DATABASE_URL")
	u, err := url.Parse(dsn)
	if err != nil || !strings.Contains(u.Path, "e2e") {
		return fmt.Errorf("LIMDM_E2E_DATABASE_URL must name a database containing e2e")
	}
	if len(os.Args) < 2 {
		return fmt.Errorf("usage: e2eseed <file.sql> [catalog app ...]")
	}
	sql, err := os.ReadFile(os.Args[1]) //nolint:gosec // a test helper reads the file its caller names
	if err != nil {
		return err
	}
	ctx := context.Background()
	c, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close(ctx) }()
	if _, err := c.Exec(ctx, string(sql)); err != nil {
		return err
	}
	if len(os.Args) == 2 {
		return nil
	}
	// the directory web/e2e/global-setup.ts gives the test server
	dir := filepath.Join("web", "test-results", "e2e")
	raw, err := os.ReadFile(filepath.Join(dir, "session.key"))
	if err != nil {
		return err
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return fmt.Errorf("session.key: %w", err)
	}
	srv, err := server.OpenKeys(ctx, server.Config{DatabaseURL: dsn, CADir: filepath.Join(dir, "ca"), SessionKey: key},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		return err
	}
	defer srv.Close()
	return srv.SignCatalogApps(ctx, os.Args[2:]...)
}
