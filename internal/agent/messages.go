package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/maltekiefer/limdm/internal/api"
)

// Messages from IT: one sent while nobody is signed in to a graphical
// session waits for the next one (up to messageKeep), and the last ones
// shown stay readable (limdm messages), so a dialog closed by mistake is
// not lost.

const (
	messageKeep    = 7 * 24 * time.Hour
	messageHistory = 10
)

// messagesFile is root's; tests point it elsewhere.
var messagesFile = stateDir + "/messages.json"

// DesktopMessage is one message from IT.
type DesktopMessage struct {
	Title string    `json:"title,omitempty"`
	Text  string    `json:"text"`
	At    time.Time `json:"at"`
}

type messageStore struct {
	Pending []DesktopMessage `json:"pending,omitempty"`
	History []DesktopMessage `json:"history,omitempty"` // newest last
}

var msgMu sync.Mutex

// withMessages loads the store, lets fn change it and saves it when fn
// reports a change.
func withMessages(fn func(*messageStore) bool) error {
	msgMu.Lock()
	defer msgMu.Unlock()
	var s messageStore
	if b, err := os.ReadFile(messagesFile); err == nil {
		_ = json.Unmarshal(b, &s) // a broken file starts empty
	}
	if !fn(&s) {
		return nil
	}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(messagesFile), ".messages-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), messagesFile)
}

// queueMessage keeps m for the next graphical login.
func queueMessage(m api.Message, now time.Time) error {
	return withMessages(func(s *messageStore) bool {
		s.Pending = append(s.Pending, DesktopMessage{Title: m.Title, Text: m.Text, At: now})
		return true
	})
}

// recordMessage adds a shown message to the history.
func recordMessage(m DesktopMessage) {
	_ = withMessages(func(s *messageStore) bool {
		s.History = append(s.History, m)
		if len(s.History) > messageHistory {
			s.History = slices.Clone(s.History[len(s.History)-messageHistory:])
		}
		return true
	})
}

// messageHistoryList is the history for the desktop clients, newest first.
func messageHistoryList() []DesktopMessage {
	var h []DesktopMessage
	_ = withMessages(func(s *messageStore) bool {
		h = slices.Clone(s.History)
		return false
	})
	slices.Reverse(h)
	return h
}

// takePending removes the messages waiting for a session; expired ones
// are dropped.
func takePending(now time.Time) []DesktopMessage {
	var out []DesktopMessage
	_ = withMessages(func(s *messageStore) bool {
		if len(s.Pending) == 0 {
			return false
		}
		for _, m := range s.Pending {
			if now.Sub(m.At) < messageKeep {
				out = append(out, m)
			}
		}
		s.Pending = nil
		return true
	})
	return out
}
