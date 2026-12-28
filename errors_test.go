package zanauth

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNetworkAndHTTPErrorCodes(t *testing.T) {
	answer := func(status int, body string) *httptest.Server {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	code := func(srv *httptest.Server, want ErrorCode) {
		t.Helper()
		c, err := NewClient(srv.URL, "app-1", nil, WithHTTPClient(srv.Client()))
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Account.URL(context.Background())
		assertErrorCode(t, err, want)
	}

	code(answer(http.StatusBadGateway, "down"), ErrHTTPError)
	code(answer(http.StatusOK, string(make([]byte, maxWellKnownBytes+1))), ErrHTTPError)
	code(answer(http.StatusOK, "not json"), ErrDiscoveryFailed)

	closed := answer(http.StatusOK, "")
	closed.Close()
	code(closed, ErrNetworkError)
}

func TestTokenEndpointErrorCodes(t *testing.T) {
	fi := newFakeIssuer(t)
	c := newTestClient(t, fi, "svc-1", SecretCredential("s3cr3t"))
	fi.tokenFn = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }
	_, err := c.Machine.Token(context.Background(), nil, "api")
	assertErrorCode(t, err, ErrHTTPError)

	fi.server.Close() // discovery is cached; the token endpoint is now unreachable
	_, err = c.Machine.Token(context.Background(), nil, "api")
	assertErrorCode(t, err, ErrNetworkError)
}

func TestCodesOfTheSharedTable(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	kp := makeTestKeyPair(t, "EdDSA", "k1")
	fi := newFakeIssuer(t, kp.jwk)
	c := newTestClient(t, fi, "app-1", nil, WithClock(fixedClock(now)))
	ctx := context.Background()
	verify := func(token, audience string, want ErrorCode) {
		t.Helper()
		_, err := c.Tokens.VerifyAccessToken(ctx, token, audience)
		assertErrorCode(t, err, want)
	}
	claims := map[string]any{"iss": fi.server.URL, "aud": "api", "iat": now.Unix(), "sub": "user-1", "exp": now.Unix() + 600}
	noKid := kp
	noKid.kid = ""
	signed := mintToken(t, kp, "at+jwt", claims)
	noAlg := base64.RawURLEncoding.EncodeToString([]byte(`{"typ":"at+jwt","kid":"k1"}`)) + signed[strings.Index(signed, "."):]

	verify("", "api", ErrTokenMalformed)
	verify("a.b", "api", ErrTokenMalformed)
	verify("!.!.!", "api", ErrTokenMalformed)
	verify(strings.Repeat("a", maxTokenBytes+1), "api", ErrTokenMalformed)
	verify(noAlg, "api", ErrTokenMalformed)
	verify(mintToken(t, noKid, "at+jwt", claims), "api", ErrTokenMalformed)
	verify(signed, "", ErrInvalidConfig)

	_, err := c.Tokens.VerifyIDToken(ctx, signed, "")
	assertErrorCode(t, err, ErrInvalidConfig)
	_, err = c.Session.Seal(&Session{ExpiresAt: now.Unix() + 60})
	assertErrorCode(t, err, ErrInvalidConfig)
	_, err = c.Session.Seal(&Session{ExpiresAt: now.Unix() + 60}, []byte("short"))
	assertErrorCode(t, err, ErrInvalidConfig)

	key := make([]byte, sessionKeySize)
	sealed, err := sealPayload([]byte("not json"), defaultPendingCookie, [][]byte{key})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Session.OpenPending(sealed, key)
	assertErrorCode(t, err, ErrInvalidSession)
}
