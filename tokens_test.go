package zanauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestTokensVerifyAndRefusals(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	kp := makeTestKeyPair(t, "EdDSA", "k1")
	fi := newFakeIssuer(t, kp.jwk)
	c := newTestClient(t, fi, "app-1", SecretCredential("s3cr3t"), WithClock(fixedClock(now)))
	ctx := context.Background()

	// Valid access token.
	validAT := mintToken(t, kp, "at+jwt", map[string]any{
		"iss": fi.server.URL,
		"sub": "user-1",
		"aud": "https://api.example.test",
		"exp": now.Unix() + 300,
		"iat": now.Unix(),
		"nbf": now.Unix(),
		"jti": "j1",
	})
	claims, err := c.Tokens.VerifyAccessToken(ctx, validAT, "https://api.example.test")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if claims.Subject != "user-1" || claims.TokenID != "j1" {
		t.Fatalf("unexpected claims: %+v", claims)
	}

	// Wrong iss.
	tok := mintToken(t, kp, "at+jwt", map[string]any{
		"iss": "https://evil.example.test",
		"sub": "user-1",
		"aud": "https://api.example.test",
		"iat": now.Unix(), "exp": now.Unix() + 300,
	})
	_, err = c.Tokens.VerifyAccessToken(ctx, tok, "https://api.example.test")
	assertErrorCode(t, err, ErrInvalidIssuer)

	// Wrong aud.
	tok = mintToken(t, kp, "at+jwt", map[string]any{
		"iss": fi.server.URL,
		"sub": "user-1",
		"aud": "https://other-api.example.test",
		"iat": now.Unix(), "exp": now.Unix() + 300,
	})
	_, err = c.Tokens.VerifyAccessToken(ctx, tok, "https://api.example.test")
	assertErrorCode(t, err, ErrInvalidAudience)

	// Strict exp: now == exp must be rejected.
	tok = mintToken(t, kp, "at+jwt", map[string]any{
		"iss": fi.server.URL,
		"sub": "user-1",
		"aud": "https://api.example.test",
		"iat": now.Unix(), "exp": now.Unix(),
	})
	_, err = c.Tokens.VerifyAccessToken(ctx, tok, "https://api.example.test")
	assertErrorCode(t, err, ErrTokenExpired)

	// Leeway on nbf / iat: +30s allowed, +31s refused.
	tok = mintToken(t, kp, "at+jwt", map[string]any{
		"iss": fi.server.URL,
		"sub": "user-1",
		"aud": "https://api.example.test",
		"exp": now.Unix() + 300,
		"nbf": now.Unix() + 30,
		"iat": now.Unix() + 30,
	})
	if _, err := c.Tokens.VerifyAccessToken(ctx, tok, "https://api.example.test"); err != nil {
		t.Fatalf("expected +30s leeway to pass, got %v", err)
	}
	tok = mintToken(t, kp, "at+jwt", map[string]any{
		"iss": fi.server.URL,
		"sub": "user-1",
		"aud": "https://api.example.test",
		"iat": now.Unix(), "exp": now.Unix() + 300,
		"nbf": now.Unix() + 31,
	})
	_, err = c.Tokens.VerifyAccessToken(ctx, tok, "https://api.example.test")
	assertErrorCode(t, err, ErrTokenNotYetValid)

	tok = mintToken(t, kp, "at+jwt", map[string]any{
		"iss": fi.server.URL,
		"sub": "user-1",
		"aud": "https://api.example.test",
		"exp": now.Unix() + 300,
		"iat": now.Unix() + 31,
	})
	_, err = c.Tokens.VerifyAccessToken(ctx, tok, "https://api.example.test")
	assertErrorCode(t, err, ErrTokenNotYetValid)

	// Wrong typ: ID token offered as access token.
	idTok := mintToken(t, kp, "JWT", map[string]any{
		"iss": fi.server.URL,
		"sub": "user-1",
		"aud": "app-1",
		"iat": now.Unix(), "exp": now.Unix() + 300,
		"nonce": "n-123",
	})
	_, err = c.Tokens.VerifyAccessToken(ctx, idTok, "app-1")
	assertErrorCode(t, err, ErrInvalidTokenType)

	// Access token offered as ID token.
	_, err = c.Tokens.VerifyIDToken(ctx, validAT, "n-123")
	assertErrorCode(t, err, ErrInvalidTokenType)

	// Valid access token with RFC 9068 media type typ: application/at+jwt.
	appAT := mintToken(t, kp, "application/at+jwt", map[string]any{
		"iss": fi.server.URL,
		"sub": "user-1",
		"aud": "https://api.example.test",
		"iat": now.Unix(), "exp": now.Unix() + 300,
	})
	if _, err := c.Tokens.VerifyAccessToken(ctx, appAT, "https://api.example.test"); err != nil {
		t.Fatalf("expected application/at+jwt access token to verify, got %v", err)
	}
	_, err = c.Tokens.VerifyIDToken(ctx, appAT, "n-123")
	assertErrorCode(t, err, ErrInvalidTokenType)

	// Valid ID token + wrong nonce refusal.
	idClaims, err := c.Tokens.VerifyIDToken(ctx, idTok, "n-123")
	if err != nil || idClaims.Subject != "user-1" {
		t.Fatalf("expected valid ID token, got claims=%+v err=%v", idClaims, err)
	}
	_, err = c.Tokens.VerifyIDToken(ctx, idTok, "wrong-nonce")
	assertErrorCode(t, err, ErrInvalidNonce)

	// Multi-audience ID token requires matching azp (OIDC Core 3.1.3.7).
	multiNoAzp := mintToken(t, kp, "JWT", map[string]any{
		"iss": fi.server.URL,
		"sub": "user-1",
		"aud": []string{"app-1", "app-2"},
		"iat": now.Unix(), "exp": now.Unix() + 300,
		"nonce": "n-123",
	})
	_, err = c.Tokens.VerifyIDToken(ctx, multiNoAzp, "n-123")
	assertErrorCode(t, err, ErrInvalidAudience)

	multiBadAzp := mintToken(t, kp, "JWT", map[string]any{
		"iss": fi.server.URL,
		"sub": "user-1",
		"aud": []string{"app-1", "app-2"},
		"azp": "app-2",
		"iat": now.Unix(), "exp": now.Unix() + 300,
		"nonce": "n-123",
	})
	_, err = c.Tokens.VerifyIDToken(ctx, multiBadAzp, "n-123")
	assertErrorCode(t, err, ErrInvalidAudience)

	multiGoodAzp := mintToken(t, kp, "JWT", map[string]any{
		"iss": fi.server.URL,
		"sub": "user-1",
		"aud": []string{"app-1", "app-2"},
		"azp": "app-1",
		"iat": now.Unix(), "exp": now.Unix() + 300,
		"nonce": "n-123",
	})
	if _, err := c.Tokens.VerifyIDToken(ctx, multiGoodAzp, "n-123"); err != nil {
		t.Fatalf("expected multi-audience ID token with matching azp to pass, got %v", err)
	}

	// alg: none refused.
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"at+jwt"}`))
	pay := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"` + fi.server.URL + `","aud":"a","exp":1900000000}`))
	_, err = c.Tokens.VerifyAccessToken(ctx, hdr+"."+pay+".", "a")
	assertErrorCode(t, err, ErrTokenMalformed)

	hdrNone := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"at+jwt"}`))
	sigDummy := base64.RawURLEncoding.EncodeToString([]byte("x"))
	_, err = c.Tokens.VerifyAccessToken(ctx, hdrNone+"."+pay+"."+sigDummy, "a")
	assertErrorCode(t, err, ErrAlgorithmNotAllowed)

	// Algorithm not listed in discovery refused.
	fi.mu.Lock()
	fi.algs = []string{"RS256"}
	fi.mu.Unlock()
	c2 := newTestClient(t, fi, "app-1", nil, WithClock(fixedClock(now)))
	_, err = c2.Tokens.VerifyAccessToken(ctx, validAT, "https://api.example.test")
	assertErrorCode(t, err, ErrAlgorithmNotAllowed)

	// Token exceeding maxTokenBytes (64 KiB) is refused before parsing.
	oversized := strings.Repeat("a", maxTokenBytes+1)
	_, err = c.Tokens.VerifyAccessToken(ctx, oversized, "https://api.example.test")
	assertErrorCode(t, err, ErrTokenMalformed)

	// Discovery fetched once per client.
	if fi.discoveryCalls.Load() != 2 {
		t.Fatalf("expected 2 discovery calls across 2 clients, got %d", fi.discoveryCalls.Load())
	}
}

func TestJWKSUnknownKidRateLimited(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	curNow := now
	kp1 := makeTestKeyPair(t, "EdDSA", "k1")
	kp2 := makeTestKeyPair(t, "EdDSA", "k2")
	fi := newFakeIssuer(t, kp1.jwk)
	c := newTestClient(t, fi, "app-1", nil, WithClock(func() time.Time { return curNow }))
	ctx := context.Background()

	// Warm JWKS cache with k1.
	tok1 := mintToken(t, kp1, "at+jwt", map[string]any{
		"iss": fi.server.URL,
		"aud": "api",
		"iat": now.Unix(), "sub": "user-1", "exp": now.Unix() + 600,
	})
	if _, err := c.Tokens.VerifyAccessToken(ctx, tok1, "api"); err != nil {
		t.Fatal(err)
	}
	if fi.jwksCalls.Load() != 1 {
		t.Fatalf("expected 1 JWKS fetch, got %d", fi.jwksCalls.Load())
	}

	// Rotate k2 onto server, but within 1 minute cooldown -> must NOT refetch.
	fi.mu.Lock()
	fi.keys = []jsonWebKey{kp1.jwk, kp2.jwk}
	fi.mu.Unlock()
	tok2 := mintToken(t, kp2, "at+jwt", map[string]any{
		"iss": fi.server.URL,
		"aud": "api",
		"iat": now.Unix(), "sub": "user-1", "exp": now.Unix() + 600,
	})
	curNow = now.Add(30 * time.Second)
	_, err := c.Tokens.VerifyAccessToken(ctx, tok2, "api")
	assertErrorCode(t, err, ErrUnknownKeyID)
	if fi.jwksCalls.Load() != 1 {
		t.Fatalf("expected cooldown to prevent refetch, got %d calls", fi.jwksCalls.Load())
	}

	// After 1 minute -> refetches and succeeds.
	curNow = now.Add(61 * time.Second)
	if _, err := c.Tokens.VerifyAccessToken(ctx, tok2, "api"); err != nil {
		t.Fatalf("expected k2 to verify after cooldown, got %v", err)
	}
	if fi.jwksCalls.Load() != 2 {
		t.Fatalf("expected 2 JWKS fetches, got %d", fi.jwksCalls.Load())
	}
}

func TestJWKSUnknownKidConcurrentCooldown(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	kp := makeTestKeyPair(t, "EdDSA", "k-missing")
	fi := newFakeIssuer(t)
	c := newTestClient(t, fi, "app-1", nil, WithClock(fixedClock(now)))
	tok := mintToken(t, kp, "at+jwt", map[string]any{
		"iss": fi.server.URL,
		"aud": "api",
		"iat": now.Unix(), "sub": "user-1", "exp": now.Unix() + 600,
	})

	const workers = 16
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			_, err := c.Tokens.VerifyAccessToken(context.Background(), tok, "api")
			assertErrorCode(t, err, ErrUnknownKeyID)
		}()
	}
	wg.Wait()

	if got := fi.jwksCalls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 JWKS fetch across %d concurrent unknown-kid calls, got %d", workers, got)
	}
}

func TestJWKSDuplicateKidRejected(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	kp1 := makeTestKeyPair(t, "EdDSA", "dup-k")
	kp2 := makeTestKeyPair(t, "EdDSA", "dup-k")
	fi := newFakeIssuer(t, kp1.jwk, kp2.jwk)
	c := newTestClient(t, fi, "app-1", nil, WithClock(fixedClock(now)))
	tok := mintToken(t, kp1, "at+jwt", map[string]any{
		"iss": fi.server.URL,
		"aud": "api",
		"iat": now.Unix(), "sub": "user-1", "exp": now.Unix() + 600,
	})
	_, err := c.Tokens.VerifyAccessToken(context.Background(), tok, "api")
	assertErrorCode(t, err, ErrJWKSFailed)
}

func TestTokensIntrospect(t *testing.T) {
	fi := newFakeIssuer(t)
	fi.introFn = func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("User-Agent"), "zanauth-go/") {
			t.Errorf("unexpected User-Agent: %q", r.Header.Get("User-Agent"))
		}
		w.Header().Set("X-Request-Id", "req-intro-1")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"active": true,
			"sub":    "user-42",
			"aud":    "https://api.example.test",
		})
	}
	c := newTestClient(t, fi, "app-1", SecretCredential("s3cr3t"))
	in, err := c.Tokens.Introspect(context.Background(), "opaque-token-value")
	if err != nil {
		t.Fatal(err)
	}
	if !in.Active || in.Subject != "user-42" || in.Raw["aud"] != "https://api.example.test" {
		t.Fatalf("unexpected introspection result: %+v", in)
	}
}

func TestIssuerComparedExactly(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	kp := makeTestKeyPair(t, "EdDSA", "k1")
	fi := newFakeIssuer(t, kp.jwk)
	c := newTestClient(t, fi, "app-1", nil, WithClock(fixedClock(now)))
	for _, iss := range []string{fi.server.URL + "/", " " + fi.server.URL, fi.server.URL + " ", fi.server.URL + "\n"} {
		tok := mintToken(t, kp, "at+jwt", map[string]any{"iss": iss, "aud": "api", "iat": now.Unix(), "sub": "user-1", "exp": now.Unix() + 600})
		_, err := c.Tokens.VerifyAccessToken(context.Background(), tok, "api")
		assertErrorCode(t, err, ErrInvalidIssuer)
	}
}

// failingTransport lets a test make the fake issuer unreachable.
type failingTransport struct {
	next http.RoundTripper
	fail atomic.Bool
}

func (f *failingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if f.fail.Load() {
		return nil, errors.New("issuer unreachable")
	}
	return f.next.RoundTrip(r)
}

func TestCacheMaximumAge(t *testing.T) {
	start := time.Unix(1_800_000_000, 0)
	cur := start
	kp1 := makeTestKeyPair(t, "EdDSA", "k1")
	kp2 := makeTestKeyPair(t, "EdDSA", "k2")
	fi := newFakeIssuer(t, kp1.jwk, kp2.jwk)
	transport := &failingTransport{next: fi.server.Client().Transport}
	c := newTestClient(t, fi, "app-1", nil,
		WithHTTPClient(&http.Client{Transport: transport}),
		WithClock(func() time.Time { return cur }))
	tok := mintToken(t, kp1, "at+jwt", map[string]any{"iss": fi.server.URL, "aud": "api", "iat": start.Unix(), "sub": "user-1", "exp": start.Unix() + 7200})
	verify := func() error {
		_, err := c.Tokens.VerifyAccessToken(context.Background(), tok, "api")
		return err
	}
	if err := verify(); err != nil {
		t.Fatal(err)
	}

	// k1 was removed from the JWKS, but stays cached until cacheMaxAge elapses.
	fi.mu.Lock()
	fi.keys = []jsonWebKey{kp2.jwk}
	fi.mu.Unlock()
	cur = start.Add(cacheMaxAge - time.Second)
	if err := verify(); err != nil || fi.jwksCalls.Load() != 1 {
		t.Fatalf("within the maximum age: err=%v jwks reads=%d", err, fi.jwksCalls.Load())
	}

	// A failed refetch keeps serving the cached copy and retries at most once per minute.
	transport.fail.Store(true)
	cur = start.Add(cacheMaxAge)
	if err := verify(); err != nil {
		t.Fatalf("failed read must keep the cached copy: %v", err)
	}
	transport.fail.Store(false)
	cur = cur.Add(refetchCooldown - time.Second)
	if err := verify(); err != nil || fi.jwksCalls.Load() != 1 {
		t.Fatalf("within the cooldown: err=%v jwks reads=%d", err, fi.jwksCalls.Load())
	}

	cur = cur.Add(time.Second)
	assertErrorCode(t, verify(), ErrUnknownKeyID)
	if fi.jwksCalls.Load() != 2 || fi.discoveryCalls.Load() != 2 {
		t.Fatalf("expected both to be read again: jwks=%d discovery=%d", fi.jwksCalls.Load(), fi.discoveryCalls.Load())
	}
}

func TestJWKSColdStartConcurrent(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	kp := makeTestKeyPair(t, "EdDSA", "k1")
	fi := newFakeIssuer(t, kp.jwk)
	c := newTestClient(t, fi, "app-1", nil, WithClock(fixedClock(now)))
	tok := mintToken(t, kp, "at+jwt", map[string]any{"iss": fi.server.URL, "aud": "api", "iat": now.Unix(), "sub": "user-1", "exp": now.Unix() + 600})

	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if _, err := c.Tokens.VerifyAccessToken(context.Background(), tok, "api"); err != nil {
				t.Errorf("a known kid was refused while the first read ran: %v", err)
			}
		})
	}
	wg.Wait()
	if got := fi.jwksCalls.Load(); got != 1 {
		t.Fatalf("expected 1 JWKS read, got %d", got)
	}
}

func TestClaimsHasScope(t *testing.T) {
	c := &Claims{Scope: "items:read items:write"}
	if !c.HasScope("items:write") || c.HasScope("items") || c.HasScope("") {
		t.Fatal("HasScope must match whole scope names only")
	}
}

func TestGenerateSessionKey(t *testing.T) {
	a, b := GenerateSessionKey(), GenerateSessionKey()
	if validateKeys([][]byte{a, b}) != nil || string(a) == string(b) {
		t.Fatal("expected two different 32-byte keys")
	}
}

func TestTokensWithoutSubOrIatAreRefused(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	kp := makeTestKeyPair(t, "EdDSA", "k1")
	fi := newFakeIssuer(t, kp.jwk)
	c := newTestClient(t, fi, "app-1", nil, WithClock(fixedClock(now)))
	ctx := context.Background()
	for _, change := range []struct {
		claim string
		value any
	}{{"sub", nil}, {"sub", ""}, {"iat", nil}} {
		claims := map[string]any{
			"iss": fi.server.URL, "sub": "user-1", "aud": "app-1", "nonce": "n",
			"iat": now.Unix(), "exp": now.Unix() + 300,
		}
		if change.value == nil {
			delete(claims, change.claim)
		} else {
			claims[change.claim] = change.value
		}
		_, err := c.Tokens.VerifyAccessToken(ctx, mintToken(t, kp, "at+jwt", claims), "app-1")
		assertErrorCode(t, err, ErrInvalidToken)
		_, err = c.Tokens.VerifyIDToken(ctx, mintToken(t, kp, "JWT", claims), "n")
		assertErrorCode(t, err, ErrInvalidToken)
	}
}
