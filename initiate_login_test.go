package zanauth

import (
	"context"
	"net/url"
	"testing"
)

func TestStartFromInitiateLogin(t *testing.T) {
	kp := makeTestKeyPair(t, "EdDSA", "k1")
	fi := newFakeIssuer(t, kp.jwk)
	c := newTestClient(t, fi, "app-1", nil)
	ctx := context.Background()
	issuer := fi.server.URL
	clients := map[string]*Client{issuer: c}
	mapped := func(iss string) *Client { return clients[iss] }
	sloppy := func(string) *Client { return c } // even a lookup that answers anything
	const redirect = "https://app.example.test/callback"

	for _, iss := range []string{"", "/", issuer + "//", issuer + "/x", "HTTPS" + issuer[5:], issuer[:len(issuer)-1], "__proto__"} {
		for _, lookup := range []func(string) *Client{mapped, sloppy} {
			_, err := StartFromInitiateLogin(ctx, iss, "a", lookup, redirect, nil)
			assertErrorCode(t, err, ErrUnknownIssuer)
		}
	}
	if n := fi.discoveryCalls.Load(); n != 0 {
		t.Fatalf("an unknown issuer read discovery %d times", n)
	}

	opts := &SignInOptions{Scopes: []string{"openid"}}
	for _, iss := range []string{issuer, issuer + "/"} {
		res, err := StartFromInitiateLogin(ctx, iss, "a@b.test", mapped, redirect, opts)
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(res.URL)
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		if q.Get("login_hint") != "a@b.test" || q.Get("scope") != "openid" || q.Get("state") != res.Pending.State ||
			q.Get("nonce") != res.Pending.Nonce || q.Get("code_challenge") != pkceS256Challenge(res.Pending.CodeVerifier) {
			t.Fatalf("unexpected authorization URL %s", res.URL)
		}
	}
	if opts.LoginHint != "" {
		t.Fatal("the caller's options were changed")
	}

	// A map entry keyed with a trailing slash should also match.
	slashed := map[string]*Client{issuer + "/": c}
	if _, err := StartFromInitiateLogin(ctx, issuer, "", func(iss string) *Client { return slashed[iss] }, redirect, nil); err != nil {
		t.Fatal(err)
	}
}
