package adminapi

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bropines/rdpanel/internal/httpx"
	"github.com/bropines/rdpanel/internal/loginlog"
	"github.com/bropines/rdpanel/internal/metrics"
	"github.com/bropines/rdpanel/internal/store"
	"github.com/bropines/rdpanel/internal/telegram"
)

const (
	telegramOIDCIssuer   = "https://oauth.telegram.org"
	telegramOIDCAuthURL  = "https://oauth.telegram.org/auth"
	telegramOIDCTokenURL = "https://oauth.telegram.org/token"
	telegramOIDCJWKSURL  = "https://oauth.telegram.org/.well-known/jwks.json"
	telegramOIDCStateTTL = 10 * time.Minute
	telegramOIDCJWKSTTL  = 1 * time.Hour
)

// Variables overridable in tests.
var (
	tgOIDCAuthEndpoint  = telegramOIDCAuthURL
	tgOIDCTokenEndpoint = telegramOIDCTokenURL
	tgOIDCJWKSEndpoint  = telegramOIDCJWKSURL
	tgOIDCIssuerExpect  = telegramOIDCIssuer
)

type tgOIDCState struct {
	purpose   string // "login" or "link"
	userID    int64  // set for "link"
	verifier  string
	redirect  string
	clientID  string
	expiresAt time.Time
}

type tgOIDCJWK struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
}

type tgOIDCJWKS struct {
	Keys []tgOIDCJWK `json:"keys"`
}

type tgOIDCManager struct {
	mu     sync.Mutex
	states map[string]*tgOIDCState

	jwksMu    sync.Mutex
	jwksKeys  map[string]*rsa.PublicKey
	jwksUntil time.Time
}

var tgOIDCManagers sync.Map // *store.Store -> *tgOIDCManager

func getTGOIDCManager(d Deps) *tgOIDCManager {
	if d.Store == nil {
		return &tgOIDCManager{states: map[string]*tgOIDCState{}}
	}
	if v, ok := tgOIDCManagers.Load(d.Store); ok {
		return v.(*tgOIDCManager)
	}
	m := &tgOIDCManager{states: map[string]*tgOIDCState{}}
	actual, _ := tgOIDCManagers.LoadOrStore(d.Store, m)
	return actual.(*tgOIDCManager)
}

func (m *tgOIDCManager) putState(now time.Time, st *tgOIDCState) (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	key := base64.RawURLEncoding.EncodeToString(b)
	st.expiresAt = now.Add(telegramOIDCStateTTL)
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, v := range m.states {
		if now.After(v.expiresAt) {
			delete(m.states, k)
		}
	}
	m.states[key] = st
	return key, nil
}

func (m *tgOIDCManager) takeState(now time.Time, key string) *tgOIDCState {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.states[key]
	if !ok {
		return nil
	}
	delete(m.states, key)
	if now.After(st.expiresAt) {
		return nil
	}
	return st
}

func (c *authCore) telegramOIDCConfig(ctx context.Context) (enabled bool, clientID, clientSecret string) {
	en, err := store.GetOr(ctx, c.d.Store.Settings, SettingTelegramOIDCEnabled, false)
	if err != nil || !en {
		return false, "", ""
	}
	cid, secret := c.d.rt().TelegramOIDC(ctx)
	if cid == "" {
		if tok, _, _ := c.d.rt().Telegram(ctx); tok != "" {
			cid = telegramBotID(tok)
		}
	}
	if cid == "" || secret == "" {
		return false, "", ""
	}
	return true, cid, secret
}

func (c *authCore) telegramOIDCCallbackURL(r *http.Request) string {
	base := strings.TrimRight(c.d.Config.PublicURL, "/")
	if c.d.Config.AdminURL != "" {
		base = strings.TrimRight(c.d.Config.AdminURL, "/")
	}
	if base == "" {
		scheme := "https"
		if r.TLS == nil && !strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
			scheme = "http"
		}
		base = scheme + "://" + r.Host
	}
	return base + "/api/v1/admin/auth/telegram/oidc/callback"
}

func generatePKCE() (verifier, challenge string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	verifier = base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge, nil
}

func (c *authCore) startTelegramOIDC(w http.ResponseWriter, r *http.Request, purpose string, userID int64) {
	ctx := r.Context()
	enabled, clientID, _ := c.telegramOIDCConfig(ctx)
	if !enabled {
		httpx.WriteError(w, http.StatusConflict, "telegram_oidc_disabled", "Telegram OIDC login is not enabled or configured")
		return
	}
	verifier, challenge, err := generatePKCE()
	if err != nil {
		internalError(w)
		return
	}
	redirectURI := c.telegramOIDCCallbackURL(r)
	mgr := getTGOIDCManager(c.d)
	state, err := mgr.putState(c.d.Store.Now(), &tgOIDCState{
		purpose:  purpose,
		userID:   userID,
		verifier: verifier,
		redirect: redirectURI,
		clientID: clientID,
	})
	if err != nil {
		internalError(w)
		return
	}
	q := url.Values{}
	q.Set("client_id", clientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("response_type", "code")
	q.Set("scope", "openid profile")
	q.Set("state", state)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	httpx.WriteJSON(w, http.StatusOK, map[string]string{"auth_url": tgOIDCAuthEndpoint + "?" + q.Encode()})
}

func (c *authCore) handleTelegramOIDCLoginStart(w http.ResponseWriter, r *http.Request) {
	c.startTelegramOIDC(w, r, "login", 0)
}

func (c *authCore) handleTelegramOIDCLinkStart(w http.ResponseWriter, r *http.Request) {
	s := CurrentSession(r.Context())
	c.startTelegramOIDC(w, r, "link", s.User.ID)
}

func (m *tgOIDCManager) jwksKey(ctx context.Context, proxyURL, kid string, now time.Time) (*rsa.PublicKey, error) {
	m.jwksMu.Lock()
	if now.Before(m.jwksUntil) && m.jwksKeys != nil {
		if k, ok := m.jwksKeys[kid]; ok {
			m.jwksMu.Unlock()
			return k, nil
		}
		if kid == "" && len(m.jwksKeys) == 1 {
			for _, k := range m.jwksKeys {
				m.jwksMu.Unlock()
				return k, nil
			}
		}
	}
	m.jwksMu.Unlock()

	hc, err := telegram.NewHTTPClient(proxyURL, 10*time.Second)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, tgOIDCJWKSEndpoint, nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks status %d", resp.StatusCode)
	}
	var jwks tgOIDCJWKS
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&jwks); err != nil {
		return nil, err
	}
	keys := map[string]*rsa.PublicKey{}
	for _, k := range jwks.Keys {
		if k.Kty != "RSA" || k.N == "" || k.E == "" {
			continue
		}
		nb, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			continue
		}
		eb, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			continue
		}
		n := new(big.Int).SetBytes(nb)
		e := int(new(big.Int).SetBytes(eb).Int64())
		if e <= 0 {
			continue
		}
		keys[k.Kid] = &rsa.PublicKey{N: n, E: e}
	}
	m.jwksMu.Lock()
	m.jwksKeys = keys
	m.jwksUntil = now.Add(telegramOIDCJWKSTTL)
	m.jwksMu.Unlock()
	if k, ok := keys[kid]; ok {
		return k, nil
	}
	if kid == "" && len(keys) == 1 {
		for _, k := range keys {
			return k, nil
		}
	}
	return nil, errors.New("matching JWKS key not found")
}

type tgOIDCClaims struct {
	Iss               string `json:"iss"`
	Sub               string `json:"sub"`
	Aud               any    `json:"aud"`
	Exp               int64  `json:"exp"`
	Iat               int64  `json:"iat"`
	PreferredUsername string `json:"preferred_username"`
	Name              string `json:"name"`
	ID                int64  `json:"id"`
}

func audienceMatches(aud any, want string) bool {
	switch v := aud.(type) {
	case string:
		return v == want
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && s == want {
				return true
			}
		}
	}
	return false
}

func verifyTelegramOIDCIDToken(ctx context.Context, mgr *tgOIDCManager, proxyURL, rawToken, clientID string, now time.Time) (*tgOIDCClaims, error) {
	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed id_token")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("bad id_token header")
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, errors.New("bad id_token header json")
	}
	if hdr.Alg != "RS256" {
		return nil, fmt.Errorf("unsupported id_token alg %q", hdr.Alg)
	}
	pub, err := mgr.jwksKey(ctx, proxyURL, hdr.Kid, now)
	if err != nil {
		return nil, err
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("bad id_token signature encoding")
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err != nil {
		return nil, errors.New("invalid id_token signature")
	}
	claimBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("bad id_token claims encoding")
	}
	var claims tgOIDCClaims
	if err := json.Unmarshal(claimBytes, &claims); err != nil {
		return nil, errors.New("bad id_token claims json")
	}
	if claims.Iss != tgOIDCIssuerExpect {
		return nil, fmt.Errorf("unexpected issuer %q", claims.Iss)
	}
	if !audienceMatches(claims.Aud, clientID) {
		return nil, errors.New("id_token audience mismatch")
	}
	if claims.Exp <= now.Add(-1*time.Minute).Unix() {
		return nil, errors.New("id_token expired")
	}
	return &claims, nil
}

func (c *authCore) handleTelegramOIDCCallback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := c.d.Store.Now()
	mgr := getTGOIDCManager(c.d)
	stateKey := strings.TrimSpace(r.URL.Query().Get("state"))
	st := mgr.takeState(now, stateKey)
	if st == nil {
		http.Redirect(w, r, "/login?error=oidc_state", http.StatusFound)
		return
	}
	redirectErr := func(code string) {
		if st.purpose == "link" {
			http.Redirect(w, r, "/profile?tab=connections&error="+url.QueryEscape(code), http.StatusFound)
			return
		}
		http.Redirect(w, r, "/login?error="+url.QueryEscape(code), http.StatusFound)
	}
	if r.URL.Query().Get("error") != "" {
		redirectErr("oidc_denied")
		return
	}
	code := strings.TrimSpace(r.URL.Query().Get("code"))
	if code == "" {
		redirectErr("oidc_failed")
		return
	}
	enabled, clientID, clientSecret := c.telegramOIDCConfig(ctx)
	if !enabled || clientID != st.clientID {
		redirectErr("telegram_oidc_disabled")
		return
	}
	proxyURL := c.d.rt().TelegramProxy(ctx)
	hc, err := telegram.NewHTTPClient(proxyURL, 10*time.Second)
	if err != nil {
		redirectErr("oidc_failed")
		return
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", st.redirect)
	form.Set("client_id", clientID)
	form.Set("client_secret", clientSecret)
	form.Set("code_verifier", st.verifier)

	tokReq, err := http.NewRequestWithContext(ctx, http.MethodPost, tgOIDCTokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		redirectErr("oidc_failed")
		return
	}
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokResp, err := hc.Do(tokReq)
	if err != nil {
		redirectErr("oidc_failed")
		return
	}
	defer tokResp.Body.Close()
	if tokResp.StatusCode != http.StatusOK {
		redirectErr("oidc_failed")
		return
	}
	var tokBody struct {
		IDToken string `json:"id_token"`
	}
	if err := json.NewDecoder(io.LimitReader(tokResp.Body, 1<<20)).Decode(&tokBody); err != nil || tokBody.IDToken == "" {
		redirectErr("oidc_failed")
		return
	}
	claims, err := verifyTelegramOIDCIDToken(ctx, mgr, proxyURL, tokBody.IDToken, clientID, now)
	if err != nil {
		redirectErr("oidc_failed")
		return
	}
	tgID := strings.TrimSpace(claims.Sub)
	if tgID == "" && claims.ID != 0 {
		tgID = strconv.FormatInt(claims.ID, 10)
	}
	if tgID == "" {
		redirectErr("oidc_failed")
		return
	}
	tgUsername := strings.TrimSpace(claims.PreferredUsername)

	if st.purpose == "link" {
		err := c.d.Store.Users.SetTelegram(ctx, st.userID, tgID, tgUsername)
		if errors.Is(err, store.ErrConflict) {
			redirectErr("telegram_already_linked")
			return
		}
		if err != nil {
			redirectErr("oidc_failed")
			return
		}
		c.audit(ctx, r, "user.telegram_link", "user", strconv.FormatInt(st.userID, 10),
			map[string]any{"telegram_username": tgUsername, "via": "oidc"})
		http.Redirect(w, r, "/profile?tab=connections", http.StatusFound)
		return
	}

	user, err := c.d.Store.Users.GetByTelegramID(ctx, tgID)
	if errors.Is(err, store.ErrNotFound) {
		c.record(ctx, r, loginlog.Event{Method: "telegram_oidc", UsernameAttempted: tgUsername, FailureReason: "unknown_user"})
		redirectErr("telegram_not_linked")
		return
	}
	if err != nil {
		redirectErr("oidc_failed")
		return
	}
	if !user.CanSignIn() {
		c.record(ctx, r, loginlog.Event{UserID: &user.ID, Method: "telegram_oidc", UsernameAttempted: user.Username, FailureReason: "disabled"})
		redirectErr("user_disabled")
		return
	}
	enrolled, err := c.totp.enrolled(ctx, user.ID)
	if err != nil {
		redirectErr("oidc_failed")
		return
	}
	if enrolled {
		if _, _, err := c.sess.create(ctx, w, r, user, true); err != nil {
			redirectErr("oidc_failed")
			return
		}
		http.Redirect(w, r, "/login?mfa=1", http.StatusFound)
		return
	}
	need, err := c.emailFactorRequired(r, user)
	if err != nil {
		redirectErr("oidc_failed")
		return
	}
	if need {
		if err := c.mail.SendLoginCode(ctx, user, httpx.ClientIPString(r)); err != nil {
			redirectErr("oidc_failed")
			return
		}
		if _, _, err := c.sess.create(ctx, w, r, user, true); err != nil {
			redirectErr("oidc_failed")
			return
		}
		http.Redirect(w, r, "/login?mfa=email", http.StatusFound)
		return
	}
	if _, _, err := c.sess.create(ctx, w, r, user, false); err != nil {
		redirectErr("oidc_failed")
		return
	}
	c.d.Telemetry.Login(metrics.SurfacePanel, metrics.MethodOther, metrics.ResultSuccess)
	c.record(ctx, r, loginlog.Event{UserID: &user.ID, Method: "telegram_oidc", UsernameAttempted: user.Username})
	http.Redirect(w, r, "/", http.StatusFound)
}
