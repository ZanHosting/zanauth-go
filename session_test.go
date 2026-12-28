package zanauth

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func randKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func TestSessionCookieFormatAndRotation(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	oldKey := randKey(t)
	newKey := randKey(t)

	c, err := NewClient("https://auth.example.test", "app-1", nil,
		WithClock(fixedClock(now)),
		WithSessionKeys(oldKey),
	)
	if err != nil {
		t.Fatal(err)
	}

	sess := &Session{
		AccessToken:          "at-1",
		AccessTokenExpiresAt: now.Unix() + 300,
		RefreshToken:         "rt-1",
		Subject:              "user-1",
		Issuer:               "https://auth.example.test",
		ExpiresAt:            now.Unix() + 3600,
	}
	kept, err := c.Session.Seal(sess)
	if err != nil {
		t.Fatal(err)
	}
	if len(kept.Cookies) != 1 || len(kept.Clear) != 1 || kept.Clear[0] != "za_session.1" {
		t.Fatalf("a small session is one cookie that clears the second: %+v", kept)
	}
	sealed := kept.Cookies["za_session"]
	if strings.Contains(sealed, "=") {
		t.Fatalf("expected unpadded base64url, got %q", sealed)
	}
	raw, err := decodeBase64URLStrict(sealed)
	if err != nil {
		t.Fatal(err)
	}
	if raw[0] != 0x01 {
		t.Fatalf("expected version byte 0x01, got 0x%02x", raw[0])
	}
	if len(raw) < 1+12+16 {
		t.Fatalf("sealed payload too short: %d", len(raw))
	}

	// Open with rotated keys [newKey, oldKey] must succeed.
	opened, err := c.Session.Open(sealed, newKey, oldKey)
	if err != nil {
		t.Fatalf("expected rotation open to succeed, got %v", err)
	}
	if *opened != *sess {
		t.Fatalf("round-trip mismatch: got %+v want %+v", opened, sess)
	}

	// Open with wrong key only must fail.
	_, err = c.Session.Open(sealed, newKey)
	assertErrorCode(t, err, ErrInvalidSession)

	// AAD binding: cannot move session cookie into pending cookie slot.
	_, err = c.Session.OpenPending(sealed, oldKey)
	assertErrorCode(t, err, ErrInvalidSession)

	// Key length check.
	_, err = c.Session.Seal(sess, bytes.Repeat([]byte{1}, 16))
	assertErrorCode(t, err, ErrInvalidConfig)

	// Pending round-trip and expiry.
	p := &PendingSignIn{
		State:        "st",
		Nonce:        "no",
		CodeVerifier: "cv",
		RedirectURI:  "https://app.example.test/cb",
		ExpiresAt:    now.Unix() + 600,
	}
	keptPending, err := c.Session.Seal(p)
	if err != nil {
		t.Fatal(err)
	}
	ps := keptPending.Cookies["za_pending"]
	po, err := c.Session.OpenPending(ps)
	if err != nil {
		t.Fatal(err)
	}
	if *po != *p {
		t.Fatalf("pending round-trip mismatch: got %+v want %+v", po, p)
	}

	// Expired session rejected.
	cExp, _ := NewClient("https://auth.example.test", "app-1", nil,
		WithClock(fixedClock(now.Add(2*time.Hour))),
		WithSessionKeys(oldKey),
	)
	_, err = cExp.Session.Open(sealed)
	assertErrorCode(t, err, ErrTokenExpired)

	// Zero/missing Ends must be rejected as expired (never treated as immortal).
	zeroSealed, err := c.Session.Seal(&Session{
		AccessToken: "at-zero",
		ExpiresAt:   0,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Session.OpenCookies(zeroSealed.Cookies)
	assertErrorCode(t, err, ErrTokenExpired)
}

func TestSessionRefresh(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	fi := newFakeIssuer(t)
	fi.tokenFn = func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		if r.Form.Get("grant_type") != "refresh_token" {
			t.Errorf("unexpected grant_type: %q", r.Form.Get("grant_type"))
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":   "at-2",
			"expires_in":     600,
			"refresh_token":  "rt-2",
			"za_session_exp": now.Unix() + 7200, // larger than original sess.ExpiresAt (3600)
		})
	}
	c := newTestClient(t, fi, "app-1", SecretCredential("s3cr3t"), WithClock(fixedClock(now)))
	next, err := c.Session.Refresh(context.Background(), &Session{
		AccessToken:  "at-1",
		RefreshToken: "rt-1",
		Subject:      "user-1",
		ExpiresAt:    now.Unix() + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	if next.AccessToken != "at-2" || next.RefreshToken != "rt-2" || next.Subject != "user-1" || next.Claims != nil {
		t.Fatalf("unexpected refreshed session: %+v", next)
	}
	// Server returns a later za_session_exp -> Refresh adopts it as given.
	if next.ExpiresAt != now.Unix()+7200 {
		t.Fatalf("refresh should adopt server za_session_exp: got %d want %d", next.ExpiresAt, now.Unix()+7200)
	}

	// Server returns an earlier za_session_exp -> Refresh adopts it too.
	fi.tokenFn = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":   "at-3",
			"expires_in":     600,
			"za_session_exp": now.Unix() + 1800,
		})
	}
	shorter, err := c.Session.Refresh(context.Background(), next)
	if err != nil {
		t.Fatal(err)
	}
	if shorter.ExpiresAt != now.Unix()+1800 {
		t.Fatalf("refresh should adopt earlier za_session_exp: got %d want %d", shorter.ExpiresAt, now.Unix()+1800)
	}

	// Server omits za_session_exp -> keep the previous expiration.
	fi.tokenFn = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "at-4",
			"expires_in":   600,
		})
	}
	kept, err := c.Session.Refresh(context.Background(), shorter)
	if err != nil || kept.ExpiresAt != shorter.ExpiresAt {
		t.Fatalf("expected the earlier end to be kept: %v", err)
	}
}

func TestSessionRefreshChecksIDToken(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	kp := makeTestKeyPair(t, "EdDSA", "k1")
	other := makeTestKeyPair(t, "EdDSA", "k1")
	fi := newFakeIssuer(t, kp.jwk)
	c := newTestClient(t, fi, "app-1", SecretCredential("s3cr3t"), WithClock(fixedClock(now)))
	idToken := func(key testKeyPair, sub, aud string, exp int64) string {
		return mintToken(t, key, "JWT", map[string]any{"iss": fi.server.URL, "sub": sub, "aud": aud, "iat": now.Unix(), "exp": exp})
	}
	sess := &Session{RefreshToken: "rt-1", Subject: "user-1", Issuer: fi.server.URL, ExpiresAt: now.Unix() + 3600}

	for _, tc := range []struct {
		name    string
		idToken string
		want    ErrorCode
	}{
		{"same subject", idToken(kp, "user-1", "app-1", now.Unix()+600), ""},
		{"another subject", idToken(kp, "user-2", "app-1", now.Unix()+600), ErrSubjectMismatch},
		{"another audience", idToken(kp, "user-1", "app-2", now.Unix()+600), ErrInvalidAudience},
		{"bad signature", idToken(other, "user-1", "app-1", now.Unix()+600), ErrInvalidSignature},
	} {
		fi.mu.Lock()
		fi.tokenFn = func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "at-2", "expires_in": 600, "id_token": tc.idToken, "za_session_exp": now.Unix() + 3600,
			})
		}
		fi.mu.Unlock()
		next, err := c.Session.Refresh(context.Background(), sess)
		if tc.want != "" {
			assertErrorCode(t, err, tc.want)
		} else if err != nil || next.Claims == nil || next.Claims.Subject != "user-1" {
			t.Fatalf("%s: err=%v", tc.name, err)
		}
	}

	// A session without sub cannot prove the refreshed ID token belongs to the same user.
	fi.mu.Lock()
	fi.tokenFn = func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "at-2", "expires_in": 600, "id_token": idToken(kp, "user-1", "app-1", now.Unix()+600),
		})
	}
	fi.mu.Unlock()
	_, err := c.Session.Refresh(context.Background(), &Session{RefreshToken: "rt-1", Issuer: fi.server.URL, ExpiresAt: now.Unix() + 3600})
	assertErrorCode(t, err, ErrSubjectMismatch)

	// A refreshed ID token with an empty sub is refused before any comparison.
	fi.mu.Lock()
	fi.tokenFn = func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "at-2", "expires_in": 600, "id_token": idToken(kp, "", "app-1", now.Unix()+600),
		})
	}
	fi.mu.Unlock()
	_, err = c.Session.Refresh(context.Background(), &Session{RefreshToken: "rt-1", Issuer: fi.server.URL, ExpiresAt: now.Unix() + 3600})
	assertErrorCode(t, err, ErrInvalidToken)
}

func TestSessionRefreshPublicApp(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	fi := newFakeIssuer(t)
	fi.tokenFn = func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("client_id") != "public-1" || r.FormValue("client_secret") != "" || r.Header.Get("Authorization") != "" {
			t.Errorf("a public app sends its client_id and no credential")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at-2", "expires_in": 600, "za_session_exp": now.Unix() + 3600})
	}
	c := newTestClient(t, fi, "public-1", nil, WithClock(fixedClock(now)))
	if _, err := c.Session.Refresh(context.Background(), &Session{RefreshToken: "rt-1", ExpiresAt: now.Unix() + 3600}); err != nil {
		t.Fatal(err)
	}
}

func TestSessionCookieSplit(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	key := randKey(t)
	c, err := NewClient("https://auth.example.test", "app-1", nil, WithClock(fixedClock(now)), WithSessionKeys(key))
	if err != nil {
		t.Fatal(err)
	}
	sess := &Session{AccessToken: strings.Repeat("a", 4000), Subject: "user-1", ExpiresAt: now.Unix() + 60}
	kept, err := c.Session.Seal(sess)
	if err != nil {
		t.Fatal(err)
	}
	if len(kept.Cookies) != 2 || len(kept.Clear) != 0 || kept.Cookies["za_session.1"] == "" || len(kept.Cookies["za_session"]) != maxCookieValue {
		t.Fatalf("expected two cookies: %d set, %v cleared", len(kept.Cookies), kept.Clear)
	}

	// After being written to a response and sent back, the two cookies reassemble into the session.
	rec := httptest.NewRecorder()
	kept.Write(rec, http.Cookie{Path: "/", Secure: true, HttpOnly: true})
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, cookie := range rec.Result().Cookies() {
		if !cookie.Secure || !cookie.HttpOnly || cookie.Path != "/" {
			t.Fatalf("attributes lost on %s", cookie.Name)
		}
		req.AddCookie(cookie)
	}
	opened, err := c.Session.OpenCookies(Cookies(req))
	if err != nil || opened.AccessToken != sess.AccessToken || opened.Subject != "user-1" {
		t.Fatalf("join failed: %v", err)
	}
	_, err = c.Session.Open(kept.Cookies["za_session"])
	assertErrorCode(t, err, ErrInvalidSession)

	// A session that shrinks back to one cookie expires name.1.
	small, err := c.Session.Seal(&Session{AccessToken: "a", ExpiresAt: now.Unix() + 60})
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	small.Write(rec, http.Cookie{Path: "/"})
	out := rec.Result().Cookies()
	if len(out) != 2 || out[1].Name != "za_session.1" || out[1].MaxAge >= 0 || out[1].Value != "" {
		t.Fatalf("name.1 was not cleared: %v", out)
	}

	// A session requiring more than two cookies is rejected and never written.
	_, err = c.Session.Seal(&Session{AccessToken: strings.Repeat("a", 6000), ExpiresAt: now.Unix() + 60})
	assertErrorCode(t, err, ErrInvalidConfig)
}
