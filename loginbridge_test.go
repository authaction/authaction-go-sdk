package authaction

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	lbDomain   = "acme.eu.authaction.com"
	lbClientID = "https://" + lbDomain
	lbTokenURL = "https://app.example.com/authaction/token"
	lbRevoke   = "https://app.example.com/authaction/revoke"
	lbCallback = lbClientID + "/oauth2/login/callback"
)

var (
	lbBridgeKey = mustKey()
	lbTenantKey = mustKey()
	lbOtherKey  = mustKey()
	lbUser      = BridgeUser{Sub: "user-42", Email: "p@example.com", EmailVerified: true, Name: "Pat"}
)

func mustKey() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
}

func pemOf(k *rsa.PrivateKey) string {
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func tenantJWKS() []byte {
	data, _ := json.Marshal(map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "kid": "tenant-1", "alg": "RS256", "use": "sig",
		"n": base64.RawURLEncoding.EncodeToString(lbTenantKey.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(lbTenantKey.E)).Bytes()),
	}}})
	return data
}

func newBridge(t *testing.T, mod func(*LoginBridgeConfig)) *LoginBridge {
	t.Helper()
	var mu sync.Mutex
	seen := map[string]bool{}
	cfg := LoginBridgeConfig{
		Domain: lbDomain, Issuer: "https://app.example.com", PrivateKeyPEM: pemOf(lbBridgeKey),
		TokenURL: lbTokenURL, RevokeURL: lbRevoke, TenantJWKS: tenantJWKS(),
		UseOnce: func(_ context.Context, id string, _ time.Time) bool {
			mu.Lock()
			defer mu.Unlock()
			if seen[id] {
				return false
			}
			seen[id] = true
			return true
		},
	}
	if mod != nil {
		mod(&cfg)
	}
	b, err := NewLoginBridge(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type assertionOpts struct {
	aud, iss, sub string
	key           *rsa.PrivateKey
	exp           time.Time
}

func clientAssertion(t *testing.T, o assertionOpts) string {
	t.Helper()
	if o.aud == "" {
		o.aud = lbTokenURL
	}
	if o.iss == "" {
		o.iss = lbClientID
	}
	if o.sub == "" {
		o.sub = o.iss
	}
	if o.key == nil {
		o.key = lbTenantKey
	}
	if o.exp.IsZero() {
		o.exp = time.Now().Add(time.Minute)
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": o.iss, "sub": o.sub, "aud": o.aud, "jti": randomID(), "iat": time.Now().Unix(), "exp": o.exp.Unix(),
	})
	tok.Header["kid"] = "tenant-1"
	s, err := tok.SignedString(o.key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func challengeOf(v string) string {
	sum := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func authorizeQuery(verifier string, over map[string]string) url.Values {
	q := url.Values{
		"client_id": {lbClientID}, "redirect_uri": {lbCallback}, "response_type": {"code"},
		"state": {"st-1"}, "code_challenge": {challengeOf(verifier)}, "code_challenge_method": {"S256"},
	}
	for k, v := range over {
		q.Set(k, v)
	}
	return q
}

var issued []BridgeUser

var lbHandlers = BridgeHandlers{
	Issue: func(_ context.Context, u BridgeUser) (BridgeCredential, error) {
		issued = append(issued, u)
		return BridgeCredential{AccessToken: "api-at-1", ExpiresIn: 900, RefreshToken: "api-rt-1"}, nil
	},
	Refresh: func(_ context.Context, rt string) (*BridgeRefresh, error) {
		if rt != "api-rt-1" {
			return nil, nil
		}
		return &BridgeRefresh{User: lbUser, Credential: BridgeCredential{AccessToken: "api-at-2", RefreshToken: "api-rt-2"}}, nil
	},
}

func signIn(t *testing.T, b *LoginBridge, user BridgeUser) (verifier, code string, redirect *url.URL) {
	t.Helper()
	verifier = randomID() + randomID()
	req, err := b.ParseAuthorize(authorizeQuery(verifier, nil))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := b.CompleteAuthorize(req, user)
	if err != nil {
		t.Fatal(err)
	}
	redirect, _ = url.Parse(raw)
	return verifier, redirect.Query().Get("code"), redirect
}

func exchange(t *testing.T, b *LoginBridge, code, verifier string, over map[string]string) (BridgeResponse, map[string]any) {
	t.Helper()
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier},
		"redirect_uri": {lbCallback}, "client_id": {lbClientID},
		"client_assertion_type": {jwtBearer}, "client_assertion": {clientAssertion(t, assertionOpts{})},
	}
	for k, v := range over {
		form.Set(k, v)
	}
	res := b.Token(context.Background(), form, lbHandlers)
	var body map[string]any
	_ = json.Unmarshal(res.Body, &body)
	return res, body
}

func TestLoginBridgeEndToEnd(t *testing.T) {
	issued = nil
	b := newBridge(t, nil)
	verifier, code, redirect := signIn(t, b, lbUser)
	if redirect.Scheme+"://"+redirect.Host+redirect.Path != lbCallback || redirect.Query().Get("state") != "st-1" {
		t.Fatalf("redirect %s", redirect)
	}
	res, body := exchange(t, b, code, verifier, nil)
	if res.Status != 200 || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %s", res.Status, res.Body)
	}
	cred := body["credential"].(map[string]any)
	if cred["access_token"] != "api-at-1" || cred["refresh_token"] != "api-rt-1" || len(issued) != 1 || issued[0] != lbUser {
		t.Fatalf("%v %v", cred, issued)
	}
	// What AuthAction checks, with the JWKS the bridge publishes.
	jwks, _ := json.Marshal(b.JWKS())
	var set jwkSet
	_ = json.Unmarshal(jwks, &set)
	pub, _ := rsaPublicKeyFromJWK(set.Keys[0])
	claims := jwt.MapClaims{}
	if _, err := jwt.ParseWithClaims(body["assertion"].(string), claims, func(*jwt.Token) (any, error) { return pub, nil },
		jwt.WithIssuer("https://app.example.com"), jwt.WithAudience(lbClientID), jwt.WithValidMethods([]string{"RS256"})); err != nil {
		t.Fatal(err)
	}
	if claims["sub"] != "user-42" || claims["email_verified"] != true || claims["jti"] == "" {
		t.Fatalf("%v", claims)
	}
	if claims["exp"].(float64)-claims["iat"].(float64) > 300 {
		t.Fatal("assertion lives too long")
	}
}

func TestLoginBridgeJWKSIsPublicOnly(t *testing.T) {
	keys := newBridge(t, nil).JWKS()["keys"].([]map[string]string)
	if len(keys[0]) != 6 || keys[0]["d"] != "" {
		t.Fatalf("%v", keys[0])
	}
	k2 := newBridge(t, func(c *LoginBridgeConfig) { c.PrivateKeyPEM = ""; c.PrivateKey = lbBridgeKey }).JWKS()["keys"].([]map[string]string)
	if k2[0]["kid"] != keys[0]["kid"] {
		t.Fatal("same key, different kid")
	}
}

func TestLoginBridgeRefusesBadAuthorize(t *testing.T) {
	b := newBridge(t, nil)
	for name, over := range map[string]map[string]string{
		"client":   {"client_id": "https://evil.example.com"},
		"host":     {"redirect_uri": "https://evil.example.com/oauth2/login/callback"},
		"path":     {"redirect_uri": lbClientID + "/somewhere"},
		"http":     {"redirect_uri": "http://" + lbDomain + "/oauth2/login/callback"},
		"plain":    {"code_challenge_method": "plain"},
		"no state": {"state": ""},
		"type":     {"response_type": "token"},
	} {
		if _, err := b.ParseAuthorize(authorizeQuery(strings.Repeat("v", 43), over)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	custom := newBridge(t, func(c *LoginBridgeConfig) { c.CallbackHosts = []string{"login.acme.com"} })
	if _, err := custom.ParseAuthorize(authorizeQuery("v", map[string]string{"redirect_uri": "https://login.acme.com/oauth2/login/callback"})); err != nil {
		t.Fatal(err)
	}
	req, _ := b.ParseAuthorize(authorizeQuery("v", nil))
	if u, _ := url.Parse(b.DenyAuthorize(req, "")); u.Query().Get("error") != "access_denied" || u.Query().Get("state") != "st-1" {
		t.Fatal(u)
	}
}

func TestLoginBridgeRefusesBadCodes(t *testing.T) {
	issued = nil
	b := newBridge(t, nil)
	_, code, _ := signIn(t, b, lbUser)
	if res, _ := exchange(t, b, code, strings.Repeat("x", 43), nil); res.Status != 400 {
		t.Fatal("wrong verifier accepted")
	}
	verifier, code, _ := signIn(t, b, lbUser)
	if res, _ := exchange(t, b, code, verifier, nil); res.Status != 200 {
		t.Fatal(string(res.Body))
	}
	if res, body := exchange(t, b, code, verifier, nil); res.Status != 400 || body["error"] != "invalid_grant" {
		t.Fatal("reused code accepted")
	}
	verifier, code, _ = signIn(t, b, lbUser)
	if res, _ := exchange(t, b, code, verifier, map[string]string{"redirect_uri": "https://login.acme.com/oauth2/login/callback"}); res.Status != 400 {
		t.Fatal("redirect change accepted")
	}
	other := newBridge(t, func(c *LoginBridgeConfig) { c.PrivateKeyPEM = pemOf(lbOtherKey) })
	verifier, code, _ = signIn(t, other, lbUser)
	if res, _ := exchange(t, b, code, verifier, nil); res.Status != 400 {
		t.Fatal("foreign code accepted")
	}
	if len(issued) != 1 {
		t.Fatalf("issued %d", len(issued))
	}
}

func TestLoginBridgeRefusesExpiredCode(t *testing.T) {
	b := newBridge(t, nil)
	verifier, _, redirect := signIn(t, b, lbUser)
	// Re-seal the same code with an expiry in the past.
	raw, _ := base64.RawURLEncoding.DecodeString(redirect.Query().Get("code"))
	ns := b.aead.NonceSize()
	plain, _ := b.aead.Open(nil, raw[:ns], raw[ns:], []byte(b.clientID))
	var c bridgeCode
	_ = json.Unmarshal(plain, &c)
	c.Expires = time.Now().Add(-time.Second).Unix()
	plain, _ = json.Marshal(c)
	sealed := b.aead.Seal(append([]byte{}, raw[:ns]...), raw[:ns], plain, []byte(b.clientID))
	if res, body := exchange(t, b, base64.RawURLEncoding.EncodeToString(sealed), verifier, nil); res.Status != 400 || body["error"] != "invalid_grant" {
		t.Fatalf("%d %v", res.Status, body)
	}
}

func TestLoginBridgeRefusesBadClientAssertions(t *testing.T) {
	for name, o := range map[string]*assertionOpts{
		"none":     nil,
		"audience": {aud: "https://elsewhere.example.com"},
		"key":      {key: lbOtherKey},
		"tenant":   {iss: "https://other.eu.authaction.com"},
		"issuer":   {iss: "https://other.eu.authaction.com", sub: lbClientID},
		"subject":  {iss: lbClientID, sub: "https://other.eu.authaction.com"},
		"expired":  {exp: time.Now().Add(-10 * time.Second)},
	} {
		issued = nil
		b := newBridge(t, nil)
		verifier, code, _ := signIn(t, b, lbUser)
		assertion := ""
		if o != nil {
			assertion = clientAssertion(t, *o)
		}
		res, body := exchange(t, b, code, verifier, map[string]string{"client_assertion": assertion})
		if res.Status != 401 || body["error"] != "invalid_client" || len(issued) != 0 {
			t.Errorf("%s: %d %v", name, res.Status, body)
		}
	}
}

func TestLoginBridgeRefusesReplayedClientAssertion(t *testing.T) {
	b := newBridge(t, nil)
	a := clientAssertion(t, assertionOpts{})
	v, c, _ := signIn(t, b, lbUser)
	if res, _ := exchange(t, b, c, v, map[string]string{"client_assertion": a}); res.Status != 200 {
		t.Fatal(string(res.Body))
	}
	v, c, _ = signIn(t, b, lbUser)
	if res, _ := exchange(t, b, c, v, map[string]string{"client_assertion": a}); res.Status != 401 {
		t.Fatal("replay accepted")
	}
}

func TestLoginBridgeRefresh(t *testing.T) {
	b := newBridge(t, nil)
	form := func(rt string) url.Values {
		return url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {lbClientID},
			"client_assertion_type": {jwtBearer}, "client_assertion": {clientAssertion(t, assertionOpts{})}}
	}
	ok := b.Token(context.Background(), form("api-rt-1"), lbHandlers)
	var body map[string]any
	_ = json.Unmarshal(ok.Body, &body)
	if ok.Status != 200 || body["credential"].(map[string]any)["access_token"] != "api-at-2" {
		t.Fatal(string(ok.Body))
	}
	gone := b.Token(context.Background(), form("api-rt-old"), lbHandlers)
	if gone.Status != 400 || !strings.Contains(string(gone.Body), "invalid_grant") {
		t.Fatal(string(gone.Body))
	}
	f := form("api-rt-1")
	f.Set("grant_type", "password")
	if r := b.Token(context.Background(), f, lbHandlers); !strings.Contains(string(r.Body), "unsupported_grant_type") {
		t.Fatal(string(r.Body))
	}
}

func TestLoginBridgeRevokeAndHandlers(t *testing.T) {
	b := newBridge(t, nil)
	var revoked []string
	revoke := func(_ context.Context, rt string) error { revoked = append(revoked, rt); return nil }
	mux := http.NewServeMux()
	mux.Handle("/revoke", b.RevokeHandler(revoke))
	mux.Handle("/jwks", b.JWKSHandler())
	srv := httptest.NewServer(mux)
	defer srv.Close()
	post := func(aud string) int {
		res, err := http.PostForm(srv.URL+"/revoke", url.Values{"token": {"api-rt-1"}, "client_id": {lbClientID},
			"client_assertion_type": {jwtBearer}, "client_assertion": {clientAssertion(t, assertionOpts{aud: aud})}})
		if err != nil {
			t.Fatal(err)
		}
		return res.StatusCode
	}
	if post(lbTokenURL) != 401 || len(revoked) != 0 {
		t.Fatal("revoke with the token URL audience accepted")
	}
	if post(lbRevoke) != 200 || len(revoked) != 1 || revoked[0] != "api-rt-1" {
		t.Fatal(revoked)
	}
	res, _ := http.Get(srv.URL + "/jwks")
	if res.Header.Get("Content-Type") != "application/json" {
		t.Fatal(res.Header)
	}
}

func TestLoginBridgeEmailVerifiedOnlyWhenSaid(t *testing.T) {
	b := newBridge(t, nil)
	v, c, _ := signIn(t, b, BridgeUser{Sub: "u", Email: "x@example.com"})
	_, body := exchange(t, b, c, v, nil)
	claims := jwt.MapClaims{}
	_, _, _ = jwt.NewParser().ParseUnverified(body["assertion"].(string), claims)
	if claims["email_verified"] != false {
		t.Fatalf("%v", claims)
	}
}
