package api

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/cases"
	"github.com/hbriffaux/dfir-orc/backend/internal/casestest"
	"github.com/hbriffaux/dfir-orc/backend/internal/config"
	"github.com/hbriffaux/dfir-orc/backend/internal/sso"
)

// fakeIdP plays Microsoft Entra ID: discovery, keys, and a token endpoint
// that checks PKCE and signs the ID token decided by the test.
type fakeIdP struct {
	*httptest.Server
	key  *rsa.PrivateKey
	mu   sync.Mutex
	next map[string]any // claims of the next ID token
	// challenge sent with the authorization request, by code.
	challenges map[string]string
}

func newFakeIdP(t *testing.T) *fakeIdP {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIdP{key: key, challenges: map[string]string{}}
	mux := http.NewServeMux()
	f.Server = httptest.NewServer(mux)
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": f.URL, "authorization_endpoint": f.URL + "/authorize",
			"token_endpoint": f.URL + "/token", "jwks_uri": f.URL + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}})
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.mu.Lock()
		challenge, claims := f.challenges[r.Form.Get("code")], f.next
		f.mu.Unlock()
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if challenge == "" || base64.RawURLEncoding.EncodeToString(sum[:]) != challenge {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
			return
		}
		signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "k1"}},
			(&jose.SignerOptions{}).WithType("JWT"))
		payload, _ := json.Marshal(claims)
		sig, _ := signer.Sign(payload)
		tok, _ := sig.CompactSerialize()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "x", "token_type": "Bearer", "expires_in": 3600, "id_token": tok})
	})
	t.Cleanup(f.Close)
	return f
}

func TestIntegrationSSO(t *testing.T) {
	m := casestest.New(t)
	hash, _ := auth.HashPassword("motdepasse-test")
	casestest.User(t, m, "chef", hash, "admin")
	casestest.User(t, m, "alice@contoso.example", hash, "analyst")
	idp := newFakeIdP(t)
	ts, _ := ssoServer(t, m, idp, "on")

	browser, me := ssoBrowser, func(cl *http.Client) (int, auth.User) { return ssoMe(t, ts, cl) }
	signIn := func(cl *http.Client, claims func(string) map[string]any, tamper func(url.Values)) string {
		return ssoSignIn(t, ts, idp, cl, claims, tamper)
	}
	token := idp.token

	// The sign-in page learns about the provider.
	res, _ := http.Get(ts.URL + "/api/auth/config")
	var cfg struct{ OIDC *struct{ Label string } }
	_ = json.NewDecoder(res.Body).Decode(&cfg)
	res.Body.Close()
	if cfg.OIDC == nil || cfg.OIDC.Label != "Entra" {
		t.Fatalf("config: %+v", cfg)
	}

	// First sign-in: the account is created with the default role.
	b := browser()
	if to := signIn(b, token("sub-bob", "Bob@Contoso.example"), nil); to != "/" {
		t.Fatalf("sign-in: %s", to)
	}
	st, u := me(b)
	if st != 200 || u.Username != "bob@contoso.example" || u.Role != "viewer" || !u.SSO || u.HasPassword || u.DisplayName != "Nom Bob@Contoso.example" {
		t.Fatalf("me: %d %+v", st, u)
	}
	// Again, with another name: same account, found by its subject.
	if to := signIn(browser(), token("sub-bob", "robert@contoso.example"), nil); to != "/" {
		t.Fatalf("second sign-in: %s", to)
	}
	if n := casestest.Int(t, m.DB, `SELECT count(*) FROM users WHERE username LIKE '%contoso%'`); n != 2 {
		t.Fatalf("%d accounts", n)
	}
	// No password to guess.
	body := strings.NewReader(`{"username":"bob@contoso.example","password":""}`)
	req, _ := http.NewRequest("POST", ts.URL+"/api/auth/login", body)
	req.Header.Set(auth.CSRFHeader, "x")
	if res, _ := http.DefaultClient.Do(req); res.StatusCode != 401 {
		t.Errorf("password sign-in of an SSO account: %d", res.StatusCode)
	}

	refused := []struct {
		name   string
		claims func(string) map[string]any
		tamper func(url.Values)
		want   string
	}{
		{"nonce", token("sub-x", "x@c", func(c map[string]any) { c["nonce"] = "autre" }), nil, sso.ErrInvalid},
		{"audience", token("sub-x", "x@c", func(c map[string]any) { c["aud"] = "autre" }), nil, sso.ErrInvalid},
		{"issuer", token("sub-x", "x@c", func(c map[string]any) { c["iss"] = "https://ailleurs" }), nil, sso.ErrInvalid},
		{"expired", token("sub-x", "x@c", func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() }), nil, sso.ErrInvalid},
		{"state", token("sub-x", "x@c"), func(q url.Values) { q.Set("state", "forge") }, sso.ErrExpired},
		{"pkce", token("sub-x", "x@c"), func(q url.Values) { q.Set("code", "inconnu") }, sso.ErrInvalid},
		{"denied", token("sub-x", "x@c"), func(q url.Values) { q.Set("error", "access_denied") }, sso.ErrDenied},
		{"local account", token("sub-alice", "alice@contoso.example"), nil, sso.ErrCollision},
	}
	for _, x := range refused {
		cl := browser()
		if to := signIn(cl, x.claims, x.tamper); to != "/?sso_error="+x.want {
			t.Errorf("%s: %s, want %s", x.name, to, x.want)
		}
		if st, _ := me(cl); st != 401 {
			t.Errorf("%s: session opened (%d)", x.name, st)
		}
	}

	// A state serves once.
	cl := browser()
	res, _ = cl.Get(ts.URL + "/api/auth/oidc/login")
	res.Body.Close()
	to, _ := url.Parse(res.Header.Get("Location"))
	state := to.Query().Get("state")
	casestest.Exec(t, m.DB, `DELETE FROM oidc_logins`)
	res, _ = cl.Get(ts.URL + "/api/auth/oidc/callback?state=" + state + "&code=c")
	res.Body.Close()
	if loc := res.Header.Get("Location"); loc != "/?sso_error="+sso.ErrExpired {
		t.Errorf("replay: %s", loc)
	}

	// A disabled account does not sign in.
	casestest.Exec(t, m.DB, `UPDATE users SET disabled=true WHERE username='bob@contoso.example'`)
	if to := signIn(browser(), token("sub-bob", "bob@contoso.example"), nil); to != "/?sso_error="+sso.ErrDisabled {
		t.Errorf("disabled: %s", to)
	}
	if n := casestest.Int(t, m.DB, `SELECT count(*) FROM audit_log WHERE action='login.oidc'`); n != 2 {
		t.Errorf("%d sign-ins in the log", n)
	}
}

func ssoBrowser() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// ssoSignIn runs the flow and returns where the platform sends the browser.
func ssoSignIn(t *testing.T, ts *httptest.Server, idp *fakeIdP, cl *http.Client, claims func(nonce string) map[string]any, tamper func(q url.Values)) string {
	t.Helper()
	res, err := cl.Get(ts.URL + "/api/auth/oidc/login")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	to, _ := url.Parse(res.Header.Get("Location"))
	q := to.Query()
	if res.StatusCode != 302 || !strings.HasPrefix(to.String(), idp.URL+"/authorize") || q.Get("code_challenge_method") != "S256" ||
		q.Get("nonce") == "" || q.Get("state") == "" || q.Get("client_id") != "dfirlab" {
		t.Fatalf("login: %d %s", res.StatusCode, to)
	}
	code := rand.Text()
	idp.mu.Lock()
	idp.challenges[code] = q.Get("code_challenge")
	idp.next = claims(q.Get("nonce"))
	idp.mu.Unlock()
	back := url.Values{"code": {code}, "state": {q.Get("state")}}
	if tamper != nil {
		tamper(back)
	}
	res, err = cl.Get(ts.URL + "/api/auth/oidc/callback?" + back.Encode())
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	return res.Header.Get("Location")
}

// token gives the claims of an ID token for sub, as Entra ID would.
func (f *fakeIdP) token(sub, name string, mods ...func(map[string]any)) func(string) map[string]any {
	return func(nonce string) map[string]any {
		c := map[string]any{"iss": f.URL, "aud": "dfirlab", "sub": sub, "nonce": nonce, "iat": time.Now().Unix(),
			"exp": time.Now().Add(time.Hour).Unix(), "preferred_username": name, "name": "Nom " + name, "email": name}
		for _, m := range mods {
			m(c)
		}
		return c
	}
}

func ssoMe(t *testing.T, ts *httptest.Server, cl *http.Client) (int, auth.User) {
	t.Helper()
	res, err := cl.Get(ts.URL + "/api/auth/me")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var u auth.User
	_ = json.NewDecoder(res.Body).Decode(&u)
	return res.StatusCode, u
}

// ssoServer serves the API with the fake provider.
func ssoServer(t *testing.T, m *cases.Manager, idp *fakeIdP, localLogin string) (*httptest.Server, *Server) {
	srv := testServer(t, m)
	srv.Auth.LocalLogin = localLogin
	srv.SSO = &sso.Provider{DB: m.DB, Auth: srv.Auth, Cfg: config.OIDC{Issuer: idp.URL, ClientID: "dfirlab", ClientSecret: "s",
		RedirectURL: "http://localhost/api/auth/oidc/callback", Scopes: []string{"openid", "profile"}, UsernameClaim: "preferred_username",
		DefaultRole: "viewer", Label: "Entra", GroupsClaim: "groups"}}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, srv
}
