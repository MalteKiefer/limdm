package api

import "testing"

func TestVerifiedEmail(t *testing.T) {
	const tenant = "https://login.microsoftonline.com/72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0"
	for _, c := range []struct {
		name, issuer string
		claims       IDClaims
		want         string
		ok           bool
	}{
		{"google verified", "https://accounts.google.com", IDClaims{Email: "a@corp.com", EmailVerified: true, HD: "corp.com"}, "a@corp.com", true},
		{"google unverified", "https://accounts.google.com", IDClaims{Email: "a@corp.com"}, "", false},
		{"okta verified", "https://corp.okta.com", IDClaims{Email: "a@corp.com", EmailVerified: true}, "a@corp.com", true},
		{"keycloak unverified", "https://kc.corp.com/realms/corp", IDClaims{Email: "a@corp.com", PreferredUsername: "a@corp.com"}, "", false},
		{"verified without email", "https://kc.corp.com/realms/corp", IDClaims{EmailVerified: true}, "", false},
		{"entra upn", tenant, IDClaims{Email: "x@other.com", PreferredUsername: "a@corp.com"}, "a@corp.com", true},
		{"entra upn trailing slash", tenant + "/", IDClaims{PreferredUsername: "a@corp.com"}, "a@corp.com", true},
		{"entra email edov", tenant, IDClaims{Email: "a@corp.com", XMSEdov: true}, "a@corp.com", true},
		{"entra email without edov", tenant, IDClaims{Email: "a@corp.com"}, "", false},
		{"entra email_verified ignored", tenant, IDClaims{Email: "a@corp.com", EmailVerified: true}, "", false},
		{"entra upn without @", tenant, IDClaims{PreferredUsername: "+4912345"}, "", false},
		{"entra common", "https://login.microsoftonline.com/common/v2.0", IDClaims{PreferredUsername: "a@corp.com", Email: "a@corp.com", XMSEdov: true}, "", false},
		{"entra organizations", "https://login.microsoftonline.com/organizations/v2.0", IDClaims{PreferredUsername: "a@corp.com"}, "", false},
		{"entra consumers", "https://login.microsoftonline.com/consumers/v2.0", IDClaims{PreferredUsername: "a@corp.com"}, "", false},
		{"entra v1", "https://login.microsoftonline.com/72f988bf-86f1-41af-91ab-2d7cd011db47", IDClaims{PreferredUsername: "a@corp.com"}, "", false},
	} {
		got, ok := VerifiedEmail(c.issuer, c.claims)
		if got != c.want || ok != c.ok {
			t.Errorf("%s: got %q %v, want %q %v", c.name, got, ok, c.want, c.ok)
		}
	}
}

func TestSameEmailASCII(t *testing.T) {
	if !SameEmail("Steve@Corp.com", "steve@corp.com") {
		t.Error("ASCII case")
	}
	if SameEmail("ſteve@corp.com", "steve@corp.com") || SameEmail("Kate@corp.com", "kate@corp.com") {
		t.Error("Unicode folding")
	}
	if !SameEmail("jürgen@corp.com", "jürgen@corp.com") {
		t.Error("explicit non ASCII mapping")
	}
	if DomainAllowed("https://idp", "a@corp.Kom", "", "corp.kom") {
		t.Error("domain folded")
	}
}

func TestDomainAndLowerEmail(t *testing.T) {
	if DomainAllowed("https://idp", "a@other.com", "corp.com", "corp.com") {
		t.Error("hd of a provider other than Google decided the domain")
	}
	if !DomainAllowed("https://accounts.google.com", "a@corp.com", "corp.com", "corp.com") || DomainAllowed("https://accounts.google.com", "a@corp.com", "", "corp.com") {
		t.Error("Google must match hd")
	}
	if LowerEmail("Kate@Corp.com") != "Kate@corp.com" || LowerEmail("Steve@Corp.COM") != "steve@corp.com" {
		t.Error("LowerEmail must fold ASCII only")
	}
}
