package server

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"io"
	"log/slog"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/maltekiefer/limdm/internal/api"
)

// a case or Unicode variant of client_secret decodes on devices but would
// never be sealed; a sealed value this server cannot open is refused
func TestLoginItemSecretChecks(t *testing.T) {
	for _, k := range []string{"CLIENT_SECRET", "Client_Secret", "client_ſecret"} {
		if loginSecretKey(api.TypeLogin, []byte(`{"issuer":"https://idp","client_id":"c","`+k+`":"x"}`)) == nil {
			t.Errorf("%s accepted", k)
		}
	}
	if err := loginSecretKey(api.TypeLogin, []byte(`{"issuer":"https://idp","client_id":"c","client_secret":"x"}`)); err != nil {
		t.Fatal(err)
	}
	s := &Server{cfg: Config{SessionKey: bytes.Repeat([]byte{7}, 32)}}
	prev := itemSecrets
	var err error
	if itemSecrets, err = s.aead(infoItems); err != nil {
		t.Fatal(err)
	}
	defer func() { itemSecrets = prev }()
	it := api.LibraryItem{Name: "sso", Type: api.TypeLogin,
		Payload: []byte(`{"issuer":"https://accounts.google.com","client_id":"c","client_secret":"` + sealedPrefix + `AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`)}
	err = s.storeItem(context.Background(), "a@x.de", "library.save", "save", &it, false, nil)
	if err == nil || !strings.Contains(err.Error(), "does not open") {
		t.Fatalf("foreign sealed secret stored: %v", err)
	}
}

type failSigner struct{ crypto.Signer }

func (failSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("hsm gone")
}

// TestLoginServerFixes covers, against PostgreSQL: a login item that does
// not verify keeps the agent's declarations; tenant blueprints keep a
// shared item shared; entries bound to a person who left stay off for the
// next holder of the address; the poll wakes for list changes and for
// directory deactivations without timestamps; a failed signature rolls
// the list save back.
func TestLoginServerFixes(t *testing.T) {
	db := loadTestDB(t, 4)
	ctx := context.Background()
	s := &Server{db: db, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	must := func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	must(`INSERT INTO devices(id, cert_serial, cert_not_after, hostname) VALUES ('d1','s',now(),'pc1')`)

	// ---- login item withheld ----
	prevKey, prevOld := itemKey, itemPrevKey
	itemKey, itemPrevKey = testCmdKey, nil
	t.Cleanup(func() { itemKey, itemPrevKey = prevKey, prevOld })
	var loginID, pkgID int64
	db.QueryRow(ctx, `INSERT INTO library_items(name, type, payload, signature) VALUES ('sso', $1, '{"issuer":"https://idp","client_id":"c"}', 'bad') RETURNING id`, api.TypeLogin).Scan(&loginID)
	db.QueryRow(ctx, `INSERT INTO library_items(name, type, payload, signature) VALUES ('pk', $1, '{"install":[]}', 'bad') RETURNING id`, api.TypePackages).Scan(&pkgID)
	must(`UPDATE blueprints SET tree=$1 WHERE name='default'`, `[{"kind":"assign","items":[`+strconv.FormatInt(pkgID, 10)+`]}]`)
	resolve := func() resolved {
		t.Helper()
		tx, _ := db.Begin(ctx)
		defer tx.Rollback(ctx)
		r, err := resolveDevice(ctx, tx, "d1")
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if resolve().LoginWithheld {
		t.Fatal("another item type set LoginWithheld")
	}
	must(`UPDATE blueprints SET tree=$1 WHERE name='default'`, `[{"kind":"assign","items":[`+strconv.FormatInt(loginID, 10)+`]}]`)
	if r := resolve(); !r.LoginWithheld || len(r.Items) != 0 {
		t.Fatalf("invalid login item: %+v", r)
	}

	// ---- shared items in tenant blueprints ----
	must(`INSERT INTO tenants(id, name) VALUES (2, 'two')`)
	must(`UPDATE library_items SET shared=true WHERE id=$1`, loginID)
	must(`INSERT INTO blueprints(name, tree, tenant_id) VALUES ('t2', $1, 2)`, `[{"kind":"assign","items":[`+strconv.FormatInt(loginID, 10)+`]}]`)
	sess := session{Email: "g@x.de", Role: "admin"}
	if err := s.setShared(ctx, sess, []int64{}, []int64{}); err == nil || !strings.Contains(err.Error(), "two/t2") {
		t.Fatalf("unshared an item tenant blueprints use: %v", err)
	}
	if err := s.setShared(ctx, sess, []int64{}, []int64{loginID}); err != nil {
		t.Fatal(err)
	}
	must(`DELETE FROM blueprints WHERE tenant_id=2`)
	if err := s.setShared(ctx, sess, []int64{}, []int64{}); err != nil {
		t.Fatal(err)
	}

	// ---- device user bindings ----
	active := func() []string {
		t.Helper()
		tx, _ := db.Begin(ctx)
		defer tx.Rollback(ctx)
		us, err := activeUsers(ctx, tx, "d1", []api.User{{Username: "alice", Email: "Alice@x.de"}, {Username: "bob", Email: "bob@x.de"}, {Username: "loc", Email: "loc@x.de"}})
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, u := range us {
			out = append(out, u.Username)
		}
		return out
	}
	setUsers := func() {
		t.Helper()
		must(`UPDATE devices SET users=$1::jsonb, users_bind=device_users_bind($1::jsonb, users_bind) WHERE id='d1'`,
			`[{"username":"alice","email":"Alice@x.de"},{"username":"bob","email":"bob@x.de"},{"username":"loc","email":"loc@x.de"}]`)
	}
	must(`INSERT INTO dir_users(source, external_id, user_name, email) VALUES ('scim','a1','alice','alice@x.de'), ('google','g-bob','bob','bob@x.de')`)
	setUsers()
	if got := strings.Join(active(), ","); got != "alice,bob,loc" {
		t.Fatalf("bound users: %s", got)
	}
	// alice leaves (SCIM DELETE), a new alice gets the address
	must(`DELETE FROM dir_users WHERE email='alice@x.de'`)
	must(`INSERT INTO dir_users(source, external_id, user_name, email) VALUES ('scim','a2','alice','alice@x.de')`)
	// bob leaves in Google, the sync gives the address to a new person on the same row
	must(`UPDATE dir_users SET external_id='g-bob2' WHERE email='bob@x.de'`)
	setUsers() // saving the list again keeps the bindings
	if got := strings.Join(active(), ","); got != "loc" {
		t.Fatalf("entries of people who left came back: %s", got)
	}
	// an admin removes and adds the entry again: bound to the new person
	must(`UPDATE devices SET users='[]', users_bind=device_users_bind('[]', users_bind) WHERE id='d1'`)
	setUsers()
	if got := strings.Join(active(), ","); got != "alice,bob,loc" {
		t.Fatalf("entries added again: %s", got)
	}

	// ---- poll ----
	pollOf := func() bool {
		t.Helper()
		rec := httptest.NewRecorder()
		s.poll(rec, httptest.NewRequest("POST", "/api/v1/poll", nil).WithContext(context.WithValue(ctx, deviceKey, "d1")))
		return strings.Contains(rec.Body.String(), `"pending":true`)
	}
	must(`UPDATE devices SET agent_version='0.29.1', last_seen=now(), users_disabled='{}', users_seq_sent=users_seq WHERE id='d1'`)
	if pollOf() {
		t.Fatal("nothing should be pending")
	}
	// a long sync: the deactivation is older than the last check in
	must(`UPDATE dir_users SET active=false, updated_at=now() - interval '1 minute' WHERE email='bob@x.de'`)
	if !pollOf() {
		t.Fatal("deactivation missed")
	}
	// a list with an invalid signature is not delivered: a check in cannot apply it
	must(`UPDATE devices SET users_sig_bad=true WHERE id='d1'`)
	if pollOf() {
		t.Fatal("an undeliverable list keeps the poll pending")
	}
	must(`UPDATE devices SET users_sig_bad=false WHERE id='d1'`)
	must(`UPDATE devices SET users_disabled='{bob}' WHERE id='d1'`)
	if pollOf() {
		t.Fatal("a locked user keeps the poll pending")
	}
	tx, _ := db.Begin(ctx)
	if err := signDeviceUsers(ctx, tx, "d1"); err != nil {
		t.Fatal(err)
	}
	tx.Commit(ctx)
	if !pollOf() {
		t.Fatal("list change missed")
	}

	// ---- signing failure ----
	itemKey = failSigner{testCmdKey}
	tx, _ = db.Begin(ctx)
	defer tx.Rollback(ctx)
	if signDeviceUsers(ctx, tx, "d1") == nil {
		t.Fatal("empty signature committed")
	}
}
