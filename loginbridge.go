package authaction

import (
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// A login bridge lets an AuthAction hosted MCP server sign people in with
// your own login and call your API with the credential it already accepts.
// You add two routes (authorize and token, revoke optional); LoginBridge
// does the protocol: it checks AuthAction's requests, makes the one-time
// code, signs the identity assertion and shapes every answer.
//
// It keeps no state, so it runs on serverless functions. Set UseOnce to
// also refuse a code or client assertion used twice.

const (
	jwtBearer              = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	bridgeCodeLifetime     = 60 * time.Second
	bridgeAssertionTTL     = 120 * time.Second
	clientAssertionMaxAge  = 5 * time.Minute
	bridgeCallbackPath     = "/oauth2/login/callback"
	bridgeCodeKeyInfo      = "authaction login bridge code"
	pkceChallengeLength    = 43
	bridgeTenantJWKSTTL    = time.Hour
	bridgeTenantJWKSTimout = 10 * time.Second
)

// LoginBridgeConfig configures a login bridge.
type LoginBridgeConfig struct {
	// Domain is your AuthAction tenant domain, e.g. acme.eu.authaction.com.
	Domain string
	// Issuer of the identity assertions you sign. Add it in AuthAction as a
	// trusted issuer, with the JWKS URL where you serve JWKS().
	Issuer string
	// PrivateKeyPEM is your RSA private key (PKCS#8 or PKCS#1 PEM). Or set PrivateKey.
	PrivateKeyPEM string
	PrivateKey    *rsa.PrivateKey
	// KeyID in assertion headers and your JWKS. Defaults to the key's thumbprint.
	KeyID string
	// TokenURL is your token route's public URL, exactly as entered in AuthAction.
	TokenURL string
	// RevokeURL is your revoke route's public URL, if you have one.
	RevokeURL string
	// CallbackHosts AuthAction may send people back to. Defaults to Domain;
	// add your tenant's custom domain if it has one.
	CallbackHosts []string
	// UseOnce is called with every code and client assertion id and its
	// expiry; return false when the id was already seen.
	UseOnce func(ctx context.Context, id string, expiresAt time.Time) bool
	// TenantJWKS is your tenant's JWKS document, instead of fetching it. For tests.
	TenantJWKS []byte
	// HTTPClient fetches the tenant's JWKS. Defaults to a client with a timeout.
	HTTPClient *http.Client
}

// BridgeUser is the person your login signed in.
type BridgeUser struct {
	// Sub is your stable id for the person. Never reuse it for someone else.
	Sub   string `json:"sub"`
	Email string `json:"email,omitempty"`
	// EmailVerified only when your app has verified the email.
	EmailVerified bool   `json:"email_verified,omitempty"`
	Name          string `json:"name,omitempty"`
}

// BridgeCredential is the credential your API accepts, as AuthAction will send it.
type BridgeCredential struct {
	AccessToken  string `json:"access_token"`
	ExpiresIn    int    `json:"expires_in,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
}

// BridgeRefresh is what Refresh returns for a valid refresh token.
type BridgeRefresh struct {
	User       BridgeUser
	Credential BridgeCredential
}

// BridgeHandlers are your app's side of the token route.
type BridgeHandlers struct {
	// Issue your API credential for someone who just signed in.
	Issue func(ctx context.Context, user BridgeUser) (BridgeCredential, error)
	// Refresh one of your refresh tokens; return nil when it is no longer
	// valid (AuthAction then ends the person's MCP session).
	Refresh func(ctx context.Context, refreshToken string) (*BridgeRefresh, error)
}

// AuthorizeRequest is a checked authorize request, to keep while the person signs in.
type AuthorizeRequest struct {
	RedirectURI   string
	State         string
	CodeChallenge string
}

// BridgeResponse is an answer to send back to AuthAction.
type BridgeResponse struct {
	Status int
	Header http.Header
	Body   []byte
}

// Write sends the response.
func (r BridgeResponse) Write(w http.ResponseWriter) {
	for k, v := range r.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(r.Status)
	_, _ = w.Write(r.Body)
}

// LoginBridgeError is a request the bridge refuses.
type LoginBridgeError struct {
	Code    string
	Message string
	Status  int
}

func (e *LoginBridgeError) Error() string { return e.Message }

func bridgeErr(code, message string, status int) *LoginBridgeError {
	return &LoginBridgeError{Code: code, Message: message, Status: status}
}

// LoginBridge is the protocol side of a login bridge.
type LoginBridge struct {
	cfg           LoginBridgeConfig
	clientID      string
	callbackHosts map[string]bool
	key           *rsa.PrivateKey
	jwk           map[string]string
	aead          cipher.AEAD
	tenantKey     func(ctx context.Context, kid string) (*rsa.PublicKey, error)
}

// NewLoginBridge checks the configuration and returns a bridge.
func NewLoginBridge(cfg LoginBridgeConfig) (*LoginBridge, error) {
	domain := strings.TrimRight(cfg.Domain, "/")
	if i := strings.Index(domain, "://"); i >= 0 {
		domain = domain[i+3:]
	}
	if domain == "" || cfg.Issuer == "" || cfg.TokenURL == "" {
		return nil, errors.New("authaction: Domain, Issuer and TokenURL are required")
	}
	key := cfg.PrivateKey
	if key == nil {
		var err error
		if key, err = parseRSAPrivateKey(cfg.PrivateKeyPEM); err != nil {
			return nil, err
		}
	}
	b := &LoginBridge{cfg: cfg, clientID: "https://" + domain, key: key, callbackHosts: map[string]bool{strings.ToLower(domain): true}}
	for _, h := range cfg.CallbackHosts {
		b.callbackHosts[strings.ToLower(h)] = true
	}

	n := base64.RawURLEncoding.EncodeToString(key.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())
	kid := cfg.KeyID
	if kid == "" {
		sum := sha256.Sum256([]byte(`{"e":"` + e + `","kty":"RSA","n":"` + n + `"}`))
		kid = base64.RawURLEncoding.EncodeToString(sum[:])
	}
	b.jwk = map[string]string{"kty": "RSA", "n": n, "e": e, "kid": kid, "alg": "RS256", "use": "sig"}

	// The code is encrypted with a key derived from the signing key, so
	// there is no second secret to keep.
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(hkdfSHA256(der, []byte(b.clientID), []byte(bridgeCodeKeyInfo), 32))
	if err != nil {
		return nil, err
	}
	if b.aead, err = cipher.NewGCM(block); err != nil {
		return nil, err
	}

	if cfg.TenantJWKS != nil {
		var set jwkSet
		if err := json.Unmarshal(cfg.TenantJWKS, &set); err != nil {
			return nil, fmt.Errorf("authaction: TenantJWKS: %w", err)
		}
		keys := map[string]*rsa.PublicKey{}
		for _, k := range set.Keys {
			if pub, err := rsaPublicKeyFromJWK(k); err == nil && k.Kty == "RSA" {
				keys[k.Kid] = pub
			}
		}
		b.tenantKey = func(_ context.Context, kid string) (*rsa.PublicKey, error) {
			if k, ok := keys[kid]; ok {
				return k, nil
			}
			return nil, fmt.Errorf("signing key %q not found", kid)
		}
	} else {
		hc := cfg.HTTPClient
		if hc == nil {
			hc = &http.Client{Timeout: bridgeTenantJWKSTimout}
		}
		cache := newJWKSCache(b.clientID+"/.well-known/jwks.json", bridgeTenantJWKSTTL, hc)
		b.tenantKey = cache.getKey
	}
	return b, nil
}

// ClientID is the client_id AuthAction uses: your tenant's URL.
func (b *LoginBridge) ClientID() string { return b.clientID }

// ParseAuthorize checks the request AuthAction sent to your authorize route.
func (b *LoginBridge) ParseAuthorize(q url.Values) (*AuthorizeRequest, error) {
	if q.Get("client_id") != b.clientID {
		return nil, bridgeErr("invalid_request", "Unknown client_id", 400)
	}
	redirect := q.Get("redirect_uri")
	u, err := url.Parse(redirect)
	if err != nil || u.Scheme != "https" || !b.callbackHosts[strings.ToLower(u.Host)] || u.Path != bridgeCallbackPath || u.RawQuery != "" || u.Fragment != "" {
		return nil, bridgeErr("invalid_request", "redirect_uri is not an AuthAction callback for this tenant", 400)
	}
	if q.Get("response_type") != "code" {
		return nil, bridgeErr("unsupported_response_type", "response_type must be code", 400)
	}
	challenge := q.Get("code_challenge")
	if q.Get("code_challenge_method") != "S256" || !isPKCEChallenge(challenge) {
		return nil, bridgeErr("invalid_request", "PKCE with S256 is required", 400)
	}
	if q.Get("state") == "" {
		return nil, bridgeErr("invalid_request", "state is required", 400)
	}
	return &AuthorizeRequest{RedirectURI: redirect, State: q.Get("state"), CodeChallenge: challenge}, nil
}

type bridgeCode struct {
	User      BridgeUser `json:"user"`
	Challenge string     `json:"cc"`
	Redirect  string     `json:"ru"`
	Audience  string     `json:"aud"`
	ID        string     `json:"jti"`
	Expires   int64      `json:"exp"`
}

// CompleteAuthorize returns, after your login, the URL to redirect the
// person to, with a one-time code.
func (b *LoginBridge) CompleteAuthorize(req *AuthorizeRequest, user BridgeUser) (string, error) {
	if user.Sub == "" {
		return "", errors.New("authaction: user Sub is required")
	}
	plain, err := json.Marshal(bridgeCode{
		User: user, Challenge: req.CodeChallenge, Redirect: req.RedirectURI, Audience: b.clientID,
		ID: randomID(), Expires: time.Now().Add(bridgeCodeLifetime).Unix(),
	})
	if err != nil {
		return "", err
	}
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := b.aead.Seal(nonce, nonce, plain, []byte(b.clientID))
	return withParams(req.RedirectURI, "code", base64.RawURLEncoding.EncodeToString(sealed), "state", req.State), nil
}

// DenyAuthorize is where to send the person when your login fails or they cancel.
func (b *LoginBridge) DenyAuthorize(req *AuthorizeRequest, code string) string {
	if code == "" {
		code = "access_denied"
	}
	return withParams(req.RedirectURI, "error", code, "state", req.State)
}

// Token answers your token route: pass the parsed form body.
func (b *LoginBridge) Token(ctx context.Context, form url.Values, h BridgeHandlers) BridgeResponse {
	resp, err := b.token(ctx, form, h)
	if err != nil {
		return failure(err)
	}
	return resp
}

func (b *LoginBridge) token(ctx context.Context, form url.Values, h BridgeHandlers) (BridgeResponse, error) {
	if err := b.authenticateClient(ctx, form, b.cfg.TokenURL); err != nil {
		return BridgeResponse{}, err
	}
	switch form.Get("grant_type") {
	case "authorization_code":
		code, err := b.openCode(form.Get("code"))
		if err != nil {
			return BridgeResponse{}, err
		}
		sum := sha256.Sum256([]byte(form.Get("code_verifier")))
		challenge := base64.RawURLEncoding.EncodeToString(sum[:])
		if subtle.ConstantTimeCompare([]byte(challenge), []byte(code.Challenge)) != 1 || form.Get("redirect_uri") != code.Redirect {
			return BridgeResponse{}, bridgeErr("invalid_grant", "PKCE or redirect_uri does not match", 400)
		}
		if err := b.once(ctx, "code:"+code.ID, time.Unix(code.Expires, 0)); err != nil {
			return BridgeResponse{}, err
		}
		cred, err := h.Issue(ctx, code.User)
		if err != nil {
			return BridgeResponse{}, err
		}
		return b.answer(code.User, cred)
	case "refresh_token":
		result, err := h.Refresh(ctx, form.Get("refresh_token"))
		if err != nil {
			return BridgeResponse{}, err
		}
		if result == nil {
			return BridgeResponse{}, bridgeErr("invalid_grant", "The refresh token is no longer valid", 400)
		}
		return b.answer(result.User, result.Credential)
	default:
		return BridgeResponse{}, bridgeErr("unsupported_grant_type", "Use authorization_code or refresh_token", 400)
	}
}

// Revoke answers your revoke route (optional): revoke the refresh token in your app.
func (b *LoginBridge) Revoke(ctx context.Context, form url.Values, revoke func(ctx context.Context, refreshToken string) error) BridgeResponse {
	if b.cfg.RevokeURL == "" {
		return failure(bridgeErr("invalid_request", "RevokeURL is not configured", 400))
	}
	if err := b.authenticateClient(ctx, form, b.cfg.RevokeURL); err != nil {
		return failure(err)
	}
	if t := form.Get("token"); t != "" {
		if err := revoke(ctx, t); err != nil {
			return failure(err)
		}
	}
	return BridgeResponse{Status: 200, Header: http.Header{"Cache-Control": {"no-store"}}}
}

// JWKS is your public key: serve it as JSON at your trusted issuer's JWKS URL.
func (b *LoginBridge) JWKS() map[string]any {
	k := map[string]string{}
	for key, v := range b.jwk {
		k[key] = v
	}
	return map[string]any{"keys": []map[string]string{k}}
}

// TokenHandler, RevokeHandler and JWKSHandler are ready-made net/http handlers.
func (b *LoginBridge) TokenHandler(h BridgeHandlers) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			failure(bridgeErr("invalid_request", "Malformed form body", 400)).Write(w)
			return
		}
		b.Token(r.Context(), r.PostForm, h).Write(w)
	})
}

func (b *LoginBridge) RevokeHandler(revoke func(ctx context.Context, refreshToken string) error) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			failure(bridgeErr("invalid_request", "Malformed form body", 400)).Write(w)
			return
		}
		b.Revoke(r.Context(), r.PostForm, revoke).Write(w)
	})
}

func (b *LoginBridge) JWKSHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(b.JWKS())
	})
}

// authenticateClient: RFC 7523, AuthAction signs with your tenant's key, for this URL.
func (b *LoginBridge) authenticateClient(ctx context.Context, form url.Values, audience string) error {
	assertion := form.Get("client_assertion")
	if form.Get("client_assertion_type") != jwtBearer || assertion == "" {
		return bridgeErr("invalid_client", "A client assertion is required", 401)
	}
	if id, ok := form["client_id"]; ok && (len(id) != 1 || id[0] != b.clientID) {
		return bridgeErr("invalid_client", "Unknown client", 401)
	}
	refuse := func(err error) error {
		return bridgeErr("invalid_client", "Client assertion refused: "+err.Error(), 401)
	}
	claims := jwt.MapClaims{}
	_, err := jwt.ParseWithClaims(assertion, claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		return b.tenantKey(ctx, kid)
	},
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithIssuer(b.clientID),
		jwt.WithSubject(b.clientID),
		jwt.WithAudience(audience),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
	)
	if err != nil {
		return refuse(err)
	}
	iat, err := claims.GetIssuedAt()
	if err != nil || iat == nil || time.Since(iat.Time) > clientAssertionMaxAge {
		return refuse(errors.New("iat is missing or too old"))
	}
	jti, _ := claims["jti"].(string)
	exp, _ := claims.GetExpirationTime()
	if jti == "" {
		return refuse(errors.New("jti is required"))
	}
	if err := b.once(ctx, "client:"+jti, exp.Time); err != nil {
		return refuse(err)
	}
	return nil
}

func (b *LoginBridge) once(ctx context.Context, id string, expiresAt time.Time) error {
	if b.cfg.UseOnce != nil && !b.cfg.UseOnce(ctx, id, expiresAt) {
		return bridgeErr("invalid_grant", "Already used", 400)
	}
	return nil
}

func (b *LoginBridge) openCode(code string) (*bridgeCode, error) {
	invalid := bridgeErr("invalid_grant", "The code is invalid or expired", 400)
	raw, err := base64.RawURLEncoding.DecodeString(code)
	ns := b.aead.NonceSize()
	if err != nil || len(raw) < ns {
		return nil, invalid
	}
	plain, err := b.aead.Open(nil, raw[:ns], raw[ns:], []byte(b.clientID))
	if err != nil {
		return nil, invalid
	}
	var c bridgeCode
	if json.Unmarshal(plain, &c) != nil || c.Audience != b.clientID || time.Now().Unix() > c.Expires {
		return nil, invalid
	}
	return &c, nil
}

func (b *LoginBridge) answer(user BridgeUser, cred BridgeCredential) (BridgeResponse, error) {
	now := time.Now()
	claims := jwt.MapClaims{
		"iss": b.cfg.Issuer, "aud": b.clientID, "sub": user.Sub, "jti": randomID(),
		"iat": now.Unix(), "exp": now.Add(bridgeAssertionTTL).Unix(),
	}
	if user.Email != "" {
		claims["email"] = user.Email
		claims["email_verified"] = user.EmailVerified
	}
	if user.Name != "" {
		claims["name"] = user.Name
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = b.jwk["kid"]
	signed, err := token.SignedString(b.key)
	if err != nil {
		return BridgeResponse{}, err
	}
	return jsonResponse(200, map[string]any{"assertion": signed, "credential": cred}), nil
}

func failure(err error) BridgeResponse {
	var be *LoginBridgeError
	if errors.As(err, &be) {
		return jsonResponse(be.Status, map[string]string{"error": be.Code, "error_description": be.Message})
	}
	return jsonResponse(500, map[string]string{"error": "server_error"})
}

func jsonResponse(status int, body any) BridgeResponse {
	data, _ := json.Marshal(body)
	return BridgeResponse{Status: status, Body: data, Header: http.Header{
		"Content-Type": {"application/json"}, "Cache-Control": {"no-store"},
	}}
}

func parseRSAPrivateKey(pemText string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		return nil, errors.New("authaction: PrivateKeyPEM is not PEM")
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("authaction: PrivateKeyPEM: %w", err)
	}
	k, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("authaction: the login bridge key must be an RSA key (RS256)")
	}
	return k, nil
}

func isPKCEChallenge(s string) bool {
	if len(s) != pkceChallengeLength {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func withParams(raw string, kv ...string) string {
	u, _ := url.Parse(raw)
	q := u.Query()
	for i := 0; i+1 < len(kv); i += 2 {
		q.Set(kv[i], kv[i+1])
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func randomID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// hkdfSHA256 is RFC 5869 HKDF with SHA-256.
func hkdfSHA256(secret, salt, info []byte, length int) []byte {
	extract := hmac.New(crypto.SHA256.New, salt)
	extract.Write(secret)
	prk := extract.Sum(nil)
	var out, prev []byte
	for i := byte(1); len(out) < length; i++ {
		m := hmac.New(crypto.SHA256.New, prk)
		m.Write(prev)
		m.Write(info)
		m.Write([]byte{i})
		prev = m.Sum(nil)
		out = append(out, prev...)
	}
	return out[:length]
}
