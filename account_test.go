package zanauth

import (
	"context"
	"net/http"
	"reflect"
	"testing"
)

func TestAccount(t *testing.T) {
	fi := newFakeIssuer(t)
	var seen [][]string
	rest := fi.server.Config.Handler
	fi.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == discoveryPath {
			rest.ServeHTTP(w, r)
			return
		}
		key := ""
		if r.Header.Get("Idempotency-Key") != "" {
			key = "key"
		}
		seen = append(seen, []string{r.Method, r.URL.EscapedPath(), r.Header.Get("Authorization"), key})
		w.Write([]byte(`{"rows":[],"pagination":{"next_page":null},"sub":"7"}`))
	})
	client := newTestClient(t, fi, "app", nil,
		WithAPIToken(func(context.Context) (string, error) { return "api-key", nil }))
	ctx := context.Background()
	account := client.Account

	account.Get(ctx, "person")
	account.Credentials.Create(ctx, "person", map[string]any{"kind": "client_secret", "name": "x"})
	account.Credentials.ListPage(ctx, "person", nil)
	for _, err := range account.Credentials.List(ctx, "person", nil) {
		t.Fatal("a row or an error", err)
	}
	account.Credentials.Delete(ctx, "person", "c/1")
	account.RoleInvites.Accept(ctx, "person", "r")
	account.RoleInvites.Decline(ctx, "person", "r")
	account.DeleteSatellite(ctx, "person", "s")
	want := [][]string{
		{"GET", "/account", "Bearer person", ""},
		{"POST", "/account/credentials", "Bearer person", "key"},
		{"POST", "/account/credentials/search", "Bearer person", ""},
		{"POST", "/account/credentials/search", "Bearer person", ""},
		{"DELETE", "/account/credentials/c%2F1", "Bearer person", "key"},
		{"POST", "/account/role_invites/r/accept", "Bearer person", "key"},
		{"POST", "/account/role_invites/r/decline", "Bearer person", "key"},
		{"DELETE", "/account/satellites/s", "Bearer person", "key"},
	}
	if !reflect.DeepEqual(seen, want) {
		t.Fatal(seen)
	}

	seen = nil
	claims, err := account.Userinfo(ctx, "access")
	if err != nil || claims["sub"] != "7" || !reflect.DeepEqual(seen, [][]string{{"GET", "/oauth/userinfo", "Bearer access", ""}}) {
		t.Fatal(claims, err, seen)
	}
	_, err = account.Get(ctx, "")
	assertErrorCode(t, err, ErrMissingCredential)
	_, err = account.Userinfo(ctx, "")
	assertErrorCode(t, err, ErrMissingCredential)
	if len(seen) != 1 {
		t.Fatal(seen)
	}
}
