package server

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
)

// Data at rest is sealed with AES-256-GCM. Each purpose gets its own key,
// derived with HKDF from LIMDM_SESSION_KEY, and every ciphertext is bound to
// its field or record through the additional data, so sealed values cannot
// be swapped between fields or rows. During a session key rotation values
// are sealed with the first key and opened with any (keys.go).

func (s *Server) aead(info string) (cipher.AEAD, error) {
	m := multiAEAD{}
	for _, k := range append([][]byte{s.cfg.SessionKey}, s.cfg.OldSessionKeys...) {
		a, err := aeadFor(k, info)
		if err != nil {
			return nil, err
		}
		m = append(m, a)
	}
	return m, nil
}

func aeadFor(sessionKey []byte, info string) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, sessionKey, nil, info, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func seal(a cipher.AEAD, plain, ad []byte) []byte {
	nonce := make([]byte, a.NonceSize())
	rand.Read(nonce) // never fails since Go 1.24
	return a.Seal(nonce, nonce, plain, ad)
}

func open(a cipher.AEAD, sealed, ad []byte) ([]byte, error) {
	if len(sealed) < a.NonceSize() {
		return nil, errors.New("sealed value too short")
	}
	return a.Open(nil, sealed[:a.NonceSize()], sealed[a.NonceSize():], ad)
}

const (
	infoTOTP     = "limdm totp seeds v1"
	infoSettings = "limdm settings secrets v1"
	infoRecovery = "limdm recovery keys v1"
	// legacyAD was used for every settings secret before per field binding.
	legacyAD = "oidc_client_secret"
)

// totpSealed marks a TOTP seed sealed with infoTOTP; seeds stored before
// are plain base32 and still accepted (sealed again at the next sign in).
const totpSealed = "s1:"

// sealTOTP seals the TOTP seed of local account name with the first of keys
// (LIMDM_SESSION_KEY); the account name is bound as additional data.
func sealTOTP(keys [][]byte, name, seed string) (string, error) {
	if len(keys) == 0 {
		return "", errors.New("LIMDM_SESSION_KEY is needed to seal TOTP seeds")
	}
	a, err := aeadFor(keys[0], infoTOTP)
	if err != nil {
		return "", err
	}
	return totpSealed + base64.StdEncoding.EncodeToString(seal(a, []byte(seed), []byte("local_admins|"+name))), nil
}

// openTOTP opens a stored TOTP seed with any of keys; a plain legacy seed
// is returned as it is, with plain true.
func openTOTP(keys [][]byte, name, stored string) (seed string, plain bool, err error) {
	enc, ok := strings.CutPrefix(stored, totpSealed)
	if !ok {
		return stored, true, nil
	}
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return "", false, err
	}
	for _, k := range keys {
		a, err := aeadFor(k, infoTOTP)
		if err != nil {
			return "", false, err
		}
		if b, err := open(a, raw, []byte("local_admins|"+name)); err == nil {
			return string(b), false, nil
		}
	}
	return "", false, errors.New("no session key opens the TOTP seed")
}

// sessionKeys are the current and the retiring session keys.
func (s *Server) sessionKeys() [][]byte {
	return append([][]byte{s.cfg.SessionKey}, s.cfg.OldSessionKeys...)
}

// sealField seals a settings secret for the named field ("" stays "").
func (s *Server) sealField(field, plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	a, err := s.aead(infoSettings)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(seal(a, []byte(plain), []byte(field))), nil
}

// openField opens a settings secret; values sealed before per field binding
// are still accepted and get the new binding on their next save.
func (s *Server) openField(field, enc string) (string, error) {
	if enc == "" {
		return "", nil
	}
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return "", err
	}
	a, err := s.aead(infoSettings)
	if err != nil {
		return "", err
	}
	plain, err := open(a, raw, []byte(field))
	if err != nil {
		plain, err = open(a, raw, []byte(legacyAD))
	}
	return string(plain), err
}
