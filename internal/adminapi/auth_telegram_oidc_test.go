package adminapi

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bropines/rdpanel/internal/store"
)

func signTestJWT(t *testing.T, key *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	hdrJSON, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": kid})
	clJSON, _ := json.Marshal(claims)
	signed := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(clJSON)
	sum := sha256.Sum256([]byte(signed))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return signed + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestTelegramOIDCLoginFlow(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const kid = "tg-test-key"
	const botID = "123456789"
	const secret = "tg-oidc-secret-xyz"
	const tgUserID = "987654321"

	e := newREnv(t, false)
	_, alice := e.login("alice", store.RoleUser)
	if err := e.st.Users.SetTelegram(t.Context(), alice.ID, tgUserID, "alice_tg"); err != nil {
		t.Fatal(err)
	}

	var idToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/jwks":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{{
					"kty": "RSA",
					"kid": kid,
					"alg": "RS256",
					"use": "sig",
					"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
				}},
			})
		case "/token":
			if err := r.ParseForm(); err != nil {
				t.Errorf("parse form: %v", err)
			}
			if r.FormValue("client_id") != botID || r.FormValue("client_secret") != secret {
				t.Errorf("unexpected client creds: %q / %q", r.FormValue("client_id"), r.FormValue("client_secret"))
			}
			if r.FormValue("code_verifier") == "" {
				t.Error("missing PKCE code_verifier")
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id_token": idToken})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	oldAuth, oldTok, oldJWKS, oldIss := tgOIDCAuthEndpoint, tgOIDCTokenEndpoint, tgOIDCJWKSEndpoint, tgOIDCIssuerExpect
	tgOIDCAuthEndpoint = srv.URL + "/auth"
	tgOIDCTokenEndpoint = srv.URL + "/token"
	tgOIDCJWKSEndpoint = srv.URL + "/jwks"
	tgOIDCIssuerExpect = "https://oauth.telegram.org"
	t.Cleanup(func() {
		tgOIDCAuthEndpoint, tgOIDCTokenEndpoint, tgOIDCJWKSEndpoint, tgOIDCIssuerExpect = oldAuth, oldTok, oldJWKS, oldIss
	})

	// Disabled by default.
	anon := e.client()
	if code, m, _ := anon.do("POST", "/auth/telegram/oidc/start", nil); code != 409 || errCode(m) != "telegram_oidc_disabled" {
		t.Fatalf("expected disabled 409, got %d %v", code, m)
	}

	// Configure via settings PATCH (explicit client_id + write-only secret).
	if code, m, _ := e.admin.do("PATCH", "/settings", map[string]any{
		"telegram": map[string]any{
			"oidc_enabled":       true,
			"oidc_client_id":     botID,
			"oidc_client_secret": secret,
		},
	}); code != 200 {
		t.Fatalf("enable telegram oidc: %d %v", code, m)
	}
	code, gotSet, _ := e.admin.do("GET", "/settings", nil)
	if code != 200 {
		t.Fatalf("get settings: %d", code)
	}
	tgSet, _ := gotSet["telegram"].(map[string]any)
	if tgSet["oidc_enabled"] != true || tgSet["oidc_client_id"] != botID || tgSet["oidc_has_secret"] != true {
		t.Fatalf("unexpected telegram settings: %v", tgSet)
	}
	if _, leaked := tgSet["oidc_client_secret"]; leaked {
		t.Fatalf("oidc_client_secret leaked in GET /settings: %v", tgSet)
	}

	// Providers endpoint advertises oidc_enabled.
	code, prov, _ := anon.do("GET", "/auth/providers", nil)
	if code != 200 {
		t.Fatalf("providers: %d", code)
	}
	tgOpt, _ := prov["telegram"].(map[string]any)
	if tgOpt["oidc_enabled"] != true {
		t.Fatalf("expected telegram.oidc_enabled=true, got %v", tgOpt)
	}

	// Start login flow.
	code, startResp, _ := anon.do("POST", "/auth/telegram/oidc/start", nil)
	if code != 200 {
		t.Fatalf("start: %d %v", code, startResp)
	}
	rawAuthURL, _ := startResp["auth_url"].(string)
	u, err := url.Parse(rawAuthURL)
	if err != nil {
		t.Fatal(err)
	}
	state := u.Query().Get("state")
	if state == "" || u.Query().Get("code_challenge_method") != "S256" || u.Query().Get("client_id") != botID {
		t.Fatalf("unexpected auth_url: %s", rawAuthURL)
	}

	// Sign valid id_token and call callback.
	now := e.clk.now()
	idToken = signTestJWT(t, key, kid, map[string]any{
		"iss":                "https://oauth.telegram.org",
		"aud":                botID,
		"sub":                tgUserID,
		"preferred_username": "alice_tg",
		"iat":                now.Unix(),
		"exp":                now.Add(5 * time.Minute).Unix(),
	})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/auth/telegram/oidc/callback?code=abc&state="+url.QueryEscape(state), nil)
	rec := httptest.NewRecorder()
	e.srv.Config.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/" {
		t.Fatalf("callback redirect: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if !strings.Contains(strings.Join(rec.Header().Values("Set-Cookie"), ";"), "rdpanel_session=") {
		t.Fatalf("expected session cookie, got %v", rec.Header().Values("Set-Cookie"))
	}
}
