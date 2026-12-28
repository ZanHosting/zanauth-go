package zanauth

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestPrintingShowsNoToken(t *testing.T) {
	session := Session{AccessToken: "secret-a", RefreshToken: "secret-r", IDToken: "secret-i", ExpiresAt: 2, AccessTokenExpiresAt: 1}
	pending := PendingSignIn{State: "secret-s", Nonce: "secret-n", CodeVerifier: "secret-v", ExpiresAt: 3}
	token := AccessToken{Token: "secret-t", ExpiresAt: 4}
	result := AuthResult{SignedIn: true, Claims: &Claims{Subject: "being-1"}, Session: &session, Token: "secret-b"}
	for _, value := range []any{session, &session, pending, &pending, token, &token, result, &result,
		SignInStart{Pending: &pending}, struct{ S Session }{session}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			if printed := fmt.Sprintf(verb, value); strings.Contains(printed, "secret-") {
				t.Errorf("%s of %T shows a secret", verb, value)
			}
		}
	}
	stored, err := json.Marshal(session)
	if err != nil || !strings.Contains(string(stored), "secret-r") {
		t.Errorf("a session marshaled to JSON keeps its tokens: %v", err)
	}
}
