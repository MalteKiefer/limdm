package main

import (
	"bytes"
	"io"
)

// levelWriter prefixes every slog JSON record with the sd-daemon level
// (<3> error, <4> warning, <6> info, <7> debug). journald parses the prefix
// (SyslogLevelPrefix=yes, the default) and stores the line with that
// PRIORITY, so journalctl -p, the diagnostics bundle and log shipping see
// agent errors as errors. The JSON body is unchanged. slog writes a record
// with one Write call.
type levelWriter struct{ w io.Writer }

func (l levelWriter) Write(b []byte) (int, error) {
	prefix := "<6>"
	head := b[:min(len(b), 128)]
	if i := bytes.Index(head, []byte(`"level":"`)); i >= 0 {
		lvl := head[i+len(`"level":"`):]
		switch {
		case bytes.HasPrefix(lvl, []byte("ERROR")):
			prefix = "<3>"
		case bytes.HasPrefix(lvl, []byte("WARN")):
			prefix = "<4>"
		case bytes.HasPrefix(lvl, []byte("DEBUG")):
			prefix = "<7>"
		}
	}
	if _, err := l.w.Write(append([]byte(prefix), b...)); err != nil {
		return 0, err
	}
	return len(b), nil
}
