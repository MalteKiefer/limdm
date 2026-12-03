package api

import (
	"regexp"
	"strings"
)

// DomainAllowed decides whether a verified identity belongs to the allowed
// domain. Google sets the hd claim only for Workspace accounts; a consumer
// account can carry a verified address of the company domain, so for Google
// hd must match. Other providers are checked by the email domain: hd is a
// Google claim, which other providers may let users or mappers set.
// Case is folded in ASCII only: Unicode folding maps U+212A to k.
func DomainAllowed(issuer, email, hd, domain string) bool {
	if domain == "" {
		return true
	}
	if strings.TrimRight(issuer, "/") == "https://accounts.google.com" {
		return asciiLower(hd) == asciiLower(domain)
	}
	return strings.HasSuffix(asciiLower(email), "@"+asciiLower(domain))
}

// SameEmail compares two addresses: equal, or both ASCII and equal without
// regard to ASCII case. strings.EqualFold folds U+017F to s and U+212A to k.
func SameEmail(a, b string) bool {
	return a == b || isASCII(a) && isASCII(b) && asciiLower(a) == asciiLower(b)
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// LowerEmail lowers an address in ASCII only, as the key of an account:
// strings.ToLower would map U+212A (Kelvin) to k and U+0130 to i, so two
// different addresses of an identity provider would name one account.
func LowerEmail(s string) string { return asciiLower(s) }

func asciiLower(s string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}

// IDClaims are the ID token claims VerifiedEmail reads.
type IDClaims struct {
	Email             string `json:"email"`
	EmailVerified     bool   `json:"email_verified"`
	PreferredUsername string `json:"preferred_username"`
	XMSEdov           bool   `json:"xms_edov"` // Entra: the email domain is verified by the tenant (optional claim)
	HD                string `json:"hd"`
}

var entraIssuer = regexp.MustCompile(`^https://login\.microsoftonline\.com/([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})/v2\.0$`)

// VerifiedEmail returns the address an ID token proves. Google, Okta,
// Keycloak and other providers need email_verified=true. Microsoft Entra ID
// sends no email_verified: for a tenant specific issuer the tenant
// controlled preferred_username counts, or email with xms_edov=true. The
// multi tenant issuers (/common, /organizations, /consumers) are refused:
// any tenant could name any address there.
func VerifiedEmail(issuer string, c IDClaims) (string, bool) {
	issuer = strings.TrimRight(issuer, "/")
	if strings.HasPrefix(issuer, "https://login.microsoftonline.com/") {
		if !entraIssuer.MatchString(issuer) {
			return "", false
		}
		if strings.Contains(c.PreferredUsername, "@") {
			return c.PreferredUsername, true
		}
		if c.XMSEdov && c.Email != "" {
			return c.Email, true
		}
		return "", false
	}
	if !c.EmailVerified || c.Email == "" {
		return "", false
	}
	return c.Email, true
}
