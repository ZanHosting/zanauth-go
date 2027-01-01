package zanauth

import (
	"context"
	"testing"
	"time"
)

func TestCritHeaderIsRefusedBeforeAnyKeyIsFetched(t *testing.T) {
	key := makeTestKeyPair(t, "EdDSA", "k1")
	issuer := newFakeIssuer(t, key.jwk)
	client := newTestClient(t, issuer, "app-1", nil)
	claims := map[string]any{"iss": issuer.server.URL, "aud": "api", "sub": "u1", "nonce": "n",
		"iat": time.Now().Unix(), "exp": time.Now().Unix() + 300}
	signed := func(header map[string]any, audience string) string {
		claims["aud"] = audience
		token, err := signJWT(key.alg, key.kid, key.signer, header, claims)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}

	for _, crit := range []any{[]any{"x-unknown"}, []any{}, nil, "x"} {
		_, err := client.Tokens.VerifyAccessToken(context.Background(), signed(map[string]any{"typ": "at+jwt", "crit": crit}, "api"), "api")
		assertErrorCode(t, err, ErrInvalidToken)
		_, err = client.Tokens.VerifyIDToken(context.Background(), signed(map[string]any{"crit": crit}, "app-1"), "n")
		assertErrorCode(t, err, ErrInvalidToken)
	}
	if calls := issuer.jwksCalls.Load(); calls != 0 {
		t.Fatalf("keys were fetched %d times for refused headers", calls)
	}
	if _, err := client.Tokens.VerifyAccessToken(context.Background(), signed(map[string]any{"typ": "at+jwt"}, "api"), "api"); err != nil {
		t.Fatalf("a right token was refused: %v", err)
	}
}
