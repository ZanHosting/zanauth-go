package zanauth

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestMachineTokenSecretCachingAndDrop(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var mu sync.Mutex
	curNow := now
	var calls atomic.Int32

	fi := newFakeIssuer(t)
	fi.tokenFn = func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "m2m-tok-" + string(rune('0'+n)),
			"token_type":   "Bearer",
			"expires_in":   100,
			"scope":        "read write",
		})
	}

	c := newTestClient(t, fi, "svc-1", SecretCredential("s3cr3t"), WithClock(func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return curNow
	}))
	ctx := context.Background()

	t1, err := c.Machine.Token(ctx, []string{"write", "read"}, "urn:api:1")
	if err != nil {
		t.Fatal(err)
	}
	// Cache hit even with scopes in different order.
	t2, err := c.Machine.Token(ctx, []string{"read", "write"}, "urn:api:1")
	if err != nil {
		t.Fatal(err)
	}
	if t1.Token != t2.Token || calls.Load() != 1 {
		t.Fatalf("expected cache hit: calls=%d t1=%q t2=%q", calls.Load(), t1.Token, t2.Token)
	}

	// Within 20s refresh margin -> fetches new token.
	mu.Lock()
	curNow = now.Add(81 * time.Second)
	mu.Unlock()
	t3, err := c.Machine.Token(ctx, []string{"read", "write"}, "urn:api:1")
	if err != nil {
		t.Fatal(err)
	}
	if t3.Token == t1.Token || calls.Load() != 2 {
		t.Fatalf("expected refresh near expiry: calls=%d", calls.Load())
	}

	// Drop forces refetch.
	c.Machine.drop([]string{"read", "write"}, "urn:api:1", t3.Token)
	t4, err := c.Machine.Token(ctx, []string{"read", "write"}, "urn:api:1")
	if err != nil {
		t.Fatal(err)
	}
	if t4.Token == t3.Token || calls.Load() != 3 {
		t.Fatalf("expected refetch after Drop: calls=%d", calls.Load())
	}
}

func TestMachineTokenPrivateKeyJWT(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	kp := makeTestKeyPair(t, "EdDSA", "m2m-k1")
	fi := newFakeIssuer(t, kp.jwk)
	fi.tokenFn = func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		if r.Form.Get("client_assertion_type") != jwtBearerAssertionType {
			t.Errorf("unexpected client_assertion_type: %q", r.Form.Get("client_assertion_type"))
		}
		assertion := r.Form.Get("client_assertion")
		parsed, err := parseCompactJWT(assertion)
		if err != nil {
			t.Fatalf("invalid assertion JWT: %v", err)
		}
		ok, err := verifySignature(parsed.header.Alg, &kp.jwk, parsed.signingInput, parsed.signature)
		if err != nil || !ok {
			t.Fatalf("assertion signature failed: ok=%v err=%v", ok, err)
		}
		if claimString(parsed.claims, "iss") != "svc-jwt" || claimString(parsed.claims, "sub") != "svc-jwt" {
			t.Errorf("unexpected iss/sub in assertion: %+v", parsed.claims)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "m2m-pkj-tok",
			"expires_in":   300,
		})
	}

	c := newTestClient(t, fi, "svc-jwt", PrivateKeyCredential(kp.signer, "", kp.kid), WithClock(fixedClock(now)))
	tok, err := c.Machine.Token(context.Background(), []string{"solar:read"}, "urn:zanauth:api")
	if err != nil {
		t.Fatal(err)
	}
	if tok.Token != "m2m-pkj-tok" {
		t.Fatalf("unexpected token: %+v", tok)
	}
}
