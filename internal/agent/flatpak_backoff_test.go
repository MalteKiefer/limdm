package agent

import (
	"path/filepath"
	"testing"
	"time"
)

func TestRemoteBackoff(t *testing.T) {
	old := remoteFailFile
	remoteFailFile = filepath.Join(t.TempDir(), "fails.json")
	defer func() { remoteFailFile = old }()
	now := time.Now()
	saveRemoteFails(map[string]remoteFail{"flatpark": {URL: "https://a.example/repo", At: now.Add(-time.Hour).Round(0), Err: "public key not found"}})
	m := loadRemoteFails() // kept across an agent restart
	for _, c := range []struct {
		name, url string
		at        time.Time
		want      bool
	}{
		{"flatpark", "https://a.example/repo", now, true},
		{"flatpark", "https://b.example/repo", now, false},                     // the URL changed: try at once
		{"flatpark", "https://a.example/repo", now.Add(6 * time.Hour), false},  // retry time
		{"flatpark", "https://a.example/repo", now.Add(-2 * time.Hour), false}, // clock went back
		{"other", "https://a.example/repo", now, false},
	} {
		if f, got := remoteBackedOff(m, c.name, c.url, c.at); got != c.want || got && f.Err != "public key not found" {
			t.Errorf("%+v: %v %+v", c, got, f)
		}
	}
	saveRemoteFails(nil)
	if len(loadRemoteFails()) != 0 {
		t.Fatal("cleared")
	}
}
