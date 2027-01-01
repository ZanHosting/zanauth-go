package zanauth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestSignInStartFinishAndRefusals(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	kp := makeTestKeyPair(t, "EdDSA", "k1")
	fi := newFakeIssuer(t, kp.jwk)
	c := newTestClient(t, fi, "app-1", SecretCredential("s3cr3t"), WithClock(fixedClock(now)))
	ctx := context.Background()

	res, err := c.SignIn.Start(ctx, "https://app.example.test/callback", &SignInOptions{Scopes: []string{"openid", "email"}})
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(res.URL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	forAPI, err := c.SignIn.Start(ctx, "https://app.example.test/callback", &SignInOptions{Resource: "urn:api"})
	if err != nil {
		t.Fatal(err)
	}
	if asked, err := url.Parse(forAPI.URL); err != nil || asked.Query().Get("resource") != "urn:api" || asked.Query().Has("audience") {
		t.Fatal("an API is asked for as its resource", forAPI.URL)
	}
	if q.Get("code_challenge_method") != "S256" {
		t.Fatalf("expected S256, got %q", q.Get("code_challenge_method"))
	}
	if q.Get("code_challenge") != pkceS256Challenge(res.Pending.CodeVerifier) {
		t.Fatal("PKCE challenge does not match verifier")
	}
	if q.Get("state") != res.Pending.State || q.Get("nonce") != res.Pending.Nonce {
		t.Fatal("state or nonce mismatch")
	}
	if res.Pending.ExpiresAt != now.Unix()+7500 {
		t.Fatalf("expected a 7500-second pending expiry, got %d", res.Pending.ExpiresAt-now.Unix())
	}

	// Refuse missing RFC 9207 iss.
	cbNoIss := "https://app.example.test/callback?code=secret-code&state=" + url.QueryEscape(res.Pending.State)
	_, err = c.SignIn.Finish(ctx, cbNoIss, res.Pending)
	assertErrorCode(t, err, ErrInvalidIssuer)

	// Refuse wrong RFC 9207 iss.
	cbBadIss := cbNoIss + "&iss=" + url.QueryEscape("https://wrong.example.test")
	_, err = c.SignIn.Finish(ctx, cbBadIss, res.Pending)
	assertErrorCode(t, err, ErrInvalidIssuer)

	// Refuse wrong state.
	cbBadState := "https://app.example.test/callback?code=secret-code&state=bad&iss=" + url.QueryEscape(fi.server.URL)
	_, err = c.SignIn.Finish(ctx, cbBadState, res.Pending)
	assertErrorCode(t, err, ErrInvalidState)

	// Refuse OAuth error without leaking code.
	cbErr := "https://app.example.test/callback?error=access_denied&error_description=You+refused&state=" + url.QueryEscape(res.Pending.State) + "&iss=" + url.QueryEscape(fi.server.URL)
	_, err = c.SignIn.Finish(ctx, cbErr, res.Pending)
	ze := assertErrorCode(t, err, ErrInvalidCallback)
	if !strings.Contains(ze.Message, "access_denied: You refused") {
		t.Fatalf("callback error lost ZanAuth's words: %q", ze.Message)
	}
	if strings.Contains(ze.Error(), "secret-code") {
		t.Fatal("error leaked code")
	}

	// Happy path finish.
	idTok := mintToken(t, kp, "JWT", map[string]any{
		"iss":   fi.server.URL,
		"sub":   "user-99",
		"aud":   "app-1",
		"nonce": res.Pending.Nonce,
		"iat":   now.Unix(), "exp": now.Unix() + 300,
	})
	sessionExp := now.Unix() + 3600
	fi.tokenFn = func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		if r.Form.Get("code_verifier") != res.Pending.CodeVerifier {
			t.Errorf("code_verifier mismatch")
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":   "at-login",
			"expires_in":     600,
			"refresh_token":  "rt-login",
			"id_token":       idTok,
			"za_session_exp": sessionExp,
		})
	}
	cbOK := "https://app.example.test/callback?code=secret-code&state=" + url.QueryEscape(res.Pending.State) + "&iss=" + url.QueryEscape(fi.server.URL)
	sess, err := c.SignIn.Finish(ctx, cbOK, res.Pending)
	if err != nil {
		t.Fatalf("unexpected finish error: %v", err)
	}
	if sess.AccessToken != "at-login" || sess.RefreshToken != "rt-login" || sess.Claims == nil || sess.Subject != sess.Claims.Subject || sess.Issuer != fi.server.URL || sess.ExpiresAt != sessionExp {
		t.Fatalf("unexpected session: %+v", sess)
	}

	// Refuse token response missing za_session_exp.
	fi.tokenFn = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "at-login",
			"expires_in":   600,
			"id_token":     idTok,
		})
	}
	_, err = c.SignIn.Finish(ctx, cbOK, res.Pending)
	assertErrorCode(t, err, ErrInvalidToken)

	// SignOut URL rejects dangerous/relative returnTo.
	_, err = c.SignOut.URL(ctx, sess, "javascript:alert(1)")
	assertErrorCode(t, err, ErrInvalidConfig)
	_, err = c.SignOut.URL(ctx, sess, "/relative")
	assertErrorCode(t, err, ErrInvalidConfig)
	if _, err2 := c.SignOut.URL(ctx, sess, "http://localhost:8765/"); err2 != nil {
		t.Fatalf("an http address on this machine should be allowed: %v", err2)
	}
	if _, err2 := c.SignOut.URL(ctx, sess, "http://app.example.test/"); err2 == nil {
		t.Fatal("an http address elsewhere should be refused")
	}

	// NewClient rejects plaintext http:// issuer.
	_, err = NewClient("http://auth.example.test", "app-1", nil)
	assertErrorCode(t, err, ErrInvalidConfig)

	// SignOut URL and Account URL.
	logoutURL, err := c.SignOut.URL(ctx, sess, "https://app.example.test/")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logoutURL, "/oauth/logout") || !strings.Contains(logoutURL, "post_logout_redirect_uri=") {
		t.Fatalf("unexpected logout URL: %s", logoutURL)
	}
	acctURL, err := c.Account.URL(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if acctURL != fi.server.URL+"/account" {
		t.Fatalf("unexpected account URL: %s", acctURL)
	}
}

func TestSignOutSendsNoHintWithoutAnIDToken(t *testing.T) {
	fi := newFakeIssuer(t)
	c := newTestClient(t, fi, "app-1", nil)
	out, err := c.SignOut.URL(context.Background(), &Session{Subject: "user-1"}, "https://app.example.test/")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	if q := u.Query(); q.Get("client_id") != "app-1" || q.Has("id_token_hint") {
		t.Fatalf("unexpected sign-out query: %s", u.RawQuery)
	}
}

func TestAPublicAppKeepsTheIDTokenForSignOut(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	kp := makeTestKeyPair(t, "EdDSA", "k1")
	fi := newFakeIssuer(t, kp.jwk)
	ctx := context.Background()
	idToken := func(jti, nonce string) string {
		return mintToken(t, kp, "JWT", map[string]any{
			"iss": fi.server.URL, "sub": "user-7", "aud": "app-1", "nonce": nonce, "jti": jti, "iat": now.Unix(), "exp": now.Unix() + 300,
		})
	}
	answer := map[string]any{}
	fi.tokenFn = func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(answer) }
	finish := func(c *Client) *Session {
		t.Helper()
		start, err := c.SignIn.Start(ctx, "https://app.example.test/callback", nil)
		if err != nil {
			t.Fatal(err)
		}
		first := idToken("first", start.Pending.Nonce)
		answer = map[string]any{
			"access_token": "at-1", "expires_in": 600, "refresh_token": "rt-1", "id_token": first, "za_session_exp": now.Unix() + 3600,
		}
		callback := "https://app.example.test/callback?code=c&state=" + url.QueryEscape(start.Pending.State) + "&iss=" + url.QueryEscape(fi.server.URL)
		session, err := c.SignIn.Finish(ctx, callback, start.Pending)
		if err != nil {
			t.Fatal(err)
		}
		return session
	}
	hint := func(c *Client, session *Session) (string, bool) {
		t.Helper()
		out, err := c.SignOut.URL(ctx, session, "https://app.example.test/")
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(out)
		if err != nil {
			t.Fatal(err)
		}
		return u.Query().Get("id_token_hint"), u.Query().Has("id_token_hint")
	}

	key := randKey(t)
	public := newTestClient(t, fi, "app-1", nil, WithClock(fixedClock(now)), WithSessionKeys(key))
	session := finish(public)
	first := session.IDToken
	if first == "" {
		t.Fatal("a public app's session keeps the ID token")
	}
	if got, _ := hint(public, session); got != first {
		t.Fatal("sign-out sends the ID token as id_token_hint")
	}

	newer := idToken("newer", "")
	answer = map[string]any{"access_token": "at-2", "expires_in": 600, "id_token": newer}
	refreshed, err := public.Session.Refresh(ctx, session)
	if err != nil || refreshed.IDToken != newer {
		t.Fatalf("a refresh replaces it: %v", err)
	}
	answer = map[string]any{"access_token": "at-3", "expires_in": 600}
	kept, err := public.Session.Refresh(ctx, session)
	if err != nil || kept.IDToken != first {
		t.Fatalf("a refresh without one keeps it: %v", err)
	}

	sealed, err := public.Session.Seal(session)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := public.Session.OpenCookies(sealed.Cookies)
	if err != nil || opened.IDToken != "" || opened.RefreshToken != "rt-1" {
		t.Fatalf("the seal leaves it out: %v", err)
	}
	if _, has := hint(public, opened); has {
		t.Fatal("a reopened session sends no hint")
	}

	// An app that stores the session itself as JSON keeps the token through a round trip.
	stored, err := json.Marshal(session)
	if err != nil {
		t.Fatal(err)
	}
	var restored Session
	if err := json.Unmarshal(stored, &restored); err != nil {
		t.Fatal(err)
	}
	if got, _ := hint(public, &restored); got != first {
		t.Fatal("a session stored as JSON still sends the hint")
	}
	if session.IDToken != first {
		t.Fatal("sealing leaves the caller's session as it was")
	}

	elsewhere := *session
	elsewhere.Issuer = "https://auth.other.test"
	if _, has := hint(public, &elsewhere); has {
		t.Fatal("another issuer's token is not sent")
	}

	confidential := newTestClient(t, fi, "app-1", SecretCredential("s3cr3t"), WithClock(fixedClock(now)))
	withSecret := finish(confidential)
	if withSecret.IDToken != "" {
		t.Fatal("an app with a secret keeps no ID token")
	}
	if _, has := hint(confidential, withSecret); has {
		t.Fatal("an app with a secret sends no hint")
	}
}

func TestSignInScopesAndExtraParameters(t *testing.T) {
	fi := newFakeIssuer(t)
	c := newTestClient(t, fi, "app-1", nil)
	query := func(opts *SignInOptions) url.Values {
		start, err := c.SignIn.Start(context.Background(), "https://app.example.test/callback", opts)
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(start.URL)
		if err != nil {
			t.Fatal(err)
		}
		return u.Query()
	}
	if got := query(nil).Get("scope"); got != "openid profile email" {
		t.Fatalf("default scopes: %q", got)
	}
	// An invite key is sent, counts over one among the extra parameters, and an empty one is left out.
	invited := query(&SignInOptions{InviteKey: "k1", ExtraParameters: map[string]string{"za_invite_key": "k0"}})
	if got := invited.Get("za_invite_key"); got != "k1" {
		t.Fatalf("za_invite_key: %q", got)
	}
	if query(&SignInOptions{}).Has("za_invite_key") {
		t.Fatal("an empty invite key is sent")
	}
	if got := query(&SignInOptions{ExtraParameters: map[string]string{"max_age": "60"}}).Get("max_age"); got != "60" {
		t.Fatalf("max_age: %q", got)
	}
}

func TestSignInRefusesExtraParametersTheSDKSets(t *testing.T) {
	fi := newFakeIssuer(t)
	c := newTestClient(t, fi, "app-1", nil)
	ctx := context.Background()
	const callback = "https://app.example.test/callback"
	for _, name := range []string{
		"response_type", "client_id", "redirect_uri", "scope", "state", "nonce",
		"code_challenge", "code_challenge_method", "prompt", "login_hint", "ui_locales", "resource",
	} {
		opts := &SignInOptions{ExtraParameters: map[string]string{name: "mine"}}
		_, direct := c.SignIn.Start(ctx, callback, opts)
		_, initiated := StartFromInitiateLogin(ctx, fi.server.URL, "", func(string) *Client { return c }, callback, opts)
		for _, err := range []error{direct, initiated} {
			if refusal := assertErrorCode(t, err, ErrInvalidConfig); !strings.Contains(refusal.Message, name) {
				t.Fatalf("the message does not name %s: %s", name, refusal.Message)
			}
		}
	}
}
