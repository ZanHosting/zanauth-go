package zanauth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRequestAuthenticateAndMiddleware(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	key := randKey(t)
	kp := makeTestKeyPair(t, "EdDSA", "k1")
	fi := newFakeIssuer(t, kp.jwk)
	c := newTestClient(t, fi, "app-1", nil,
		WithClock(fixedClock(now)),
		WithSessionKeys(key),
	)
	aud := "https://api.example.test"
	validAT := mintToken(t, kp, "at+jwt", map[string]any{
		"iss": fi.server.URL,
		"sub": "user-7",
		"aud": aud,
		"iat": now.Unix(), "exp": now.Unix() + 300,
	})

	// No credentials.
	req := httptest.NewRequest(http.MethodGet, "/me", nil)
	res := c.Request.Authenticate(context.Background(), req, aud)
	if res.SignedIn || res.Code != ErrMissingCredential {
		t.Fatalf("expected missing credential, got %+v", res)
	}

	// Bearer token.
	req = httptest.NewRequest(http.MethodGet, "/me", nil)
	req.Header.Set("Authorization", "Bearer "+validAT)
	res = c.Request.Authenticate(context.Background(), req, aud)
	if !res.SignedIn || res.Claims == nil || res.Claims.Subject != "user-7" {
		t.Fatalf("expected signed in via Bearer, got %+v", res)
	}

	// Session cookie.
	sealed, err := c.Session.Seal(&Session{
		AccessToken:          validAT,
		AccessTokenExpiresAt: now.Unix() + 300,
		ExpiresAt:            now.Unix() + 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodGet, "/me", nil)
	req.AddCookie(&http.Cookie{Name: defaultSessionCookie, Value: sealed.Cookies[defaultSessionCookie]})
	res = c.Request.Authenticate(context.Background(), req, aud)
	if !res.SignedIn || res.Claims == nil || res.Session == nil || res.Claims.Subject != "user-7" {
		t.Fatalf("expected signed in via cookie, got %+v", res)
	}

	// RequireAuth middleware: 401 without creds, 200 with creds.
	h := c.Request.RequireAuth(aud)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ar, ok := AuthFromContext(r.Context())
		if !ok || !ar.SignedIn {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/me", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}

	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/me", nil)
	req.Header.Set("Authorization", "Bearer "+validAT)
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
}

func TestRequestAuthenticateStaticKeyIntrospection(t *testing.T) {
	fi := newFakeIssuer(t)
	fi.introFn = func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		tok := r.Form.Get("token")
		w.Header().Set("Content-Type", "application/json")
		switch tok {
		case "zanauth_dev_static_key_good":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"active": true,
				"sub":    "svc-static-1",
				"aud":    "https://api.example.test",
				"scope":  "read",
			})
		case "zanauth_dev_static_key_wrong_aud":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"active": true,
				"sub":    "svc-static-1",
				"aud":    "https://other.example.test",
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"active": false})
		}
	}
	c := newTestClient(t, fi, "app-1", SecretCredential("s3cr3t"))
	aud := "https://api.example.test"

	// Active static key with matching aud -> SignedIn.
	req := httptest.NewRequest(http.MethodGet, "/api", nil)
	req.Header.Set("Authorization", "Bearer zanauth_dev_static_key_good")
	res := c.Request.Authenticate(context.Background(), req, aud)
	if !res.SignedIn || res.Token != "zanauth_dev_static_key_good" || res.Claims == nil || res.Claims.Subject != "svc-static-1" || res.Claims.Scope != "read" {
		t.Fatalf("expected signed in via static key, got %+v", res)
	}

	// Active static key with wrong aud -> refused with ErrInvalidAudience.
	req = httptest.NewRequest(http.MethodGet, "/api", nil)
	req.Header.Set("Authorization", "Bearer zanauth_dev_static_key_wrong_aud")
	res = c.Request.Authenticate(context.Background(), req, aud)
	if res.SignedIn || res.Code != ErrInvalidAudience {
		t.Fatalf("expected invalid_audience, got %+v", res)
	}

	// Inactive static key -> refused with ErrInvalidToken.
	req = httptest.NewRequest(http.MethodGet, "/api", nil)
	req.Header.Set("Authorization", "Bearer zanauth_dev_static_key_bad")
	res = c.Request.Authenticate(context.Background(), req, aud)
	if res.SignedIn || res.Code != ErrInvalidToken {
		t.Fatalf("expected invalid_token, got %+v", res)
	}

	// Empty expected audience fails closed with ErrInvalidConfig.
	req = httptest.NewRequest(http.MethodGet, "/api", nil)
	req.Header.Set("Authorization", "Bearer zanauth_dev_static_key_good")
	res = c.Request.Authenticate(context.Background(), req, "")
	if res.SignedIn || res.Code != ErrInvalidConfig {
		t.Fatalf("expected invalid_config on empty audience, got %+v", res)
	}
}

func TestDiscoveryRefusesPlainHTTPAndAnotherIssuer(t *testing.T) {
	var doc discoveryDocument
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(doc)
	}))
	defer server.Close()
	for _, bad := range []discoveryDocument{
		{Issuer: server.URL, JWKSURI: "http://issuer.example.test/jwks.json"},
		{Issuer: "https://other.example.test"},
	} {
		doc = bad
		c, err := NewClient(server.URL, "app-1", nil, WithHTTPClient(server.Client()))
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Account.URL(context.Background())
		assertErrorCode(t, err, ErrDiscoveryFailed)
	}
}

// A resource server without a client credential cannot introspect, so a non-JWT Bearer value
// is rejected as an invalid token rather than a missing credential.
func TestRequestAuthenticateGarbageWithoutCredential(t *testing.T) {
	kp := makeTestKeyPair(t, "EdDSA", "k1")
	fi := newFakeIssuer(t, kp.jwk)
	c := newTestClient(t, fi, "app-1", nil)
	for _, value := range []string{"a.b", "plainkey"} {
		req := httptest.NewRequest(http.MethodGet, "/me", nil)
		req.Header.Set("Authorization", "Bearer "+value)
		res := c.Request.Authenticate(context.Background(), req, "https://api.example.test")
		if res.SignedIn || res.Code == ErrMissingCredential {
			t.Fatalf("%q: expected a bad-token refusal, got %+v", value, res)
		}
	}
}
