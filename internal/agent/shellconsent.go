package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os/user"
	"slices"
	"strconv"
	"sync"
	"time"
)

// Consent of the person at the device before a remote shell. A session in
// a person's own account shows their files, browser profile and keys, so
// it needs their yes in a dialog of their local desktop session (the
// desktop helper, limdm-desktop --shell-consent). The support account and
// root need it only with remote_shell_consent "always", and only while
// somebody is signed in; headless servers keep working without a dialog.

// shellConsentWait is how long the dialog waits for an answer; no answer
// is a no.
const shellConsentWait = 60 * time.Second

type consentHub struct {
	mu   sync.Mutex
	open map[string]*consentReq
}

type consentReq struct {
	uids   []string  // the users asked; only they may answer
	answer chan bool // buffered, the first answer wins
}

func (h *consentHub) add(uids []string) (string, *consentReq) {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	tok := hex.EncodeToString(b)
	r := &consentReq{uids: uids, answer: make(chan bool, 1)}
	h.mu.Lock()
	if h.open == nil {
		h.open = map[string]*consentReq{}
	}
	h.open[tok] = r
	h.mu.Unlock()
	return tok, r
}

func (h *consentHub) remove(tok string) {
	h.mu.Lock()
	delete(h.open, tok)
	h.mu.Unlock()
}

// answer delivers the answer of uid; false when no such request waits or
// uid was not asked.
func (h *consentHub) answer(tok, uid string, allow bool) bool {
	h.mu.Lock()
	r := h.open[tok]
	h.mu.Unlock()
	if r == nil || !slices.Contains(r.uids, uid) {
		return false
	}
	select {
	case r.answer <- allow:
	default: // answered already from another session
	}
	return true
}

// personAccount: a person's account, not root, the support account or a
// system account.
func personAccount(name string) bool {
	u, err := user.Lookup(name)
	if err != nil {
		return false
	}
	uid, err := strconv.Atoi(u.Uid)
	return err == nil && uid >= 1000 && uid != 65534 && name != supportUser
}

// consentTargets decides whose consent a shell as account needs under mode
// (api.ShellConsent): the unlocked local desktop sessions to ask (nil: no
// dialog), or why the session is refused because nobody can agree.
func consentTargets(mode, account string, person bool, sessions []graphicalSession) (ask []graphicalSession, refuse string) {
	if mode == "never" {
		return nil, ""
	}
	var locked bool
	for _, s := range sessions {
		if person && s.user != account {
			continue
		}
		if s.locked {
			locked = true
			continue
		}
		ask = append(ask, s)
	}
	switch {
	case len(ask) > 0 && (person || mode == "always"):
		return ask, ""
	case person && locked:
		return nil, "the screen of " + account + " is locked, so nobody can agree to the session"
	case person:
		return nil, account + " is not signed in at the device's screen, so nobody can agree to a session in that account; use the support account"
	case mode == "always" && locked:
		return nil, "every desktop session is locked, so nobody can agree to the session"
	}
	return nil, ""
}

// askShellConsent shows the consent dialog in every session of ask and
// waits for the first answer. by is the console user, minutes the maximum
// duration.
func (a *Agent) askShellConsent(ctx context.Context, ask []graphicalSession, by, account string, minutes int) error {
	var uids []string
	for _, s := range ask {
		uids = append(uids, s.uid)
	}
	tok, req := a.consent.add(uids)
	defer a.consent.remove(tok)
	started := 0
	for _, s := range ask {
		// in the user's service manager like the reboot dialog: the answer
		// is a sign in op, refused from the seatless session runuser opens
		unit := "limdm-shell-consent-" + strconv.FormatInt(time.Now().UnixNano(), 10)
		if err := launchInManagerFor(s.user, unit, s.env, shellConsentWait+15*time.Second, "/usr/bin/limdm-desktop",
			"--shell-consent="+tok, "--shell-by="+by, "--shell-account="+account, "--shell-minutes="+strconv.Itoa(minutes)); err != nil {
			a.log.Warn("showing the remote shell consent dialog failed", "user", s.user, "err", err)
			continue
		}
		started++
	}
	if started == 0 {
		return errors.New("the consent dialog could not be shown on the device")
	}
	t := time.NewTimer(shellConsentWait)
	defer t.Stop()
	select {
	case ok := <-req.answer:
		if !ok {
			return errors.New("the user declined the session")
		}
		return nil
	case <-t.C:
		return fmt.Errorf("nobody agreed within %d seconds", int(shellConsentWait.Seconds()))
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}
