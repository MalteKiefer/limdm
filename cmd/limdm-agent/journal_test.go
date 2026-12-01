package main

import (
	"bytes"
	"log/slog"
	"testing"
)

func TestLevelWriter(t *testing.T) {
	for _, tc := range []struct {
		level slog.Level
		want  string
	}{
		{slog.LevelError, "<3>{"},
		{slog.LevelWarn, "<4>{"},
		{slog.LevelInfo, "<6>{"},
		{slog.LevelDebug, "<7>{"},
	} {
		var buf bytes.Buffer
		log := slog.New(slog.NewJSONHandler(levelWriter{&buf}, &slog.HandlerOptions{Level: slog.LevelDebug}))
		log.Log(t.Context(), tc.level, "x", "detail", `"level":"ERROR"`) // a message field never decides
		if !bytes.HasPrefix(buf.Bytes(), []byte(tc.want)) {
			t.Errorf("%v: %q", tc.level, buf.String())
		}
	}
}
