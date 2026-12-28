package zanauth

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// testdata/js-session.json contains a two-cookie session sealed by the JavaScript
// SDK along with the throwaway key used to encrypt it.
func TestOpensASessionSealedByJavaScript(t *testing.T) {
	raw, err := os.ReadFile("testdata/js-session.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Key     string            `json:"key"`
		Cookies map[string]string `json:"cookies"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	key, err := base64.StdEncoding.DecodeString(fixture.Key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewClient("https://auth.example.test", "app-1", nil, WithClock(fixedClock(time.Unix(1_800_000_000, 0))))
	if err != nil {
		t.Fatal(err)
	}
	if len(fixture.Cookies) != 2 {
		t.Fatalf("expected two cookies, got %d", len(fixture.Cookies))
	}
	sess, err := c.Session.OpenCookies(fixture.Cookies, key)
	if err != nil {
		t.Fatal(err)
	}
	if sess.AccessToken != strings.Repeat("a", 4000) || sess.RefreshToken != "rt <&>" || sess.Subject != "user-1" ||
		sess.Issuer != "https://auth.example.test" || sess.AccessTokenExpiresAt != 4_000_000_000 || sess.ExpiresAt != 4_100_000_000 {
		t.Fatalf("session differs: sub=%q ends=%d", sess.Subject, sess.ExpiresAt)
	}
}
