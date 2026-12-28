package zanauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// anotherSpelling is the same bytes, with a bit set in the last character that no byte takes.
func anotherSpelling(part string) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	return part[:len(part)-1] + string(alphabet[strings.IndexByte(alphabet, part[len(part)-1])^1])
}

// TestBrokenTokens runs testdata/broken-tokens.json, the list all seven SDKs refuse with the same codes.
func TestBrokenTokens(t *testing.T) {
	text, err := os.ReadFile("testdata/broken-tokens.json")
	if err != nil {
		t.Fatal(err)
	}
	var entries []struct {
		Name   string   `json:"name"`
		Token  string   `json:"token"`
		Header string   `json:"header"`
		Code   []string `json:"code"`
		IDCode []string `json:"id_code"`
	}
	if err := json.Unmarshal(text, &entries); err != nil {
		t.Fatal(err)
	}
	key := makeTestKeyPair(t, "EdDSA", "k1")
	issuer := newFakeIssuer(t, key.jwk)
	cookieKey := GenerateSessionKey()
	client := newTestClient(t, issuer, "app-1", nil, WithSessionKeys(cookieKey))
	claims := map[string]any{"iss": issuer.server.URL, "aud": "api", "sub": "u1", "iat": time.Now().Unix(), "exp": time.Now().Unix() + 300}
	access := mintToken(t, key, "at+jwt", claims)
	claims["aud"], claims["nonce"] = "app-1", "nonce"
	identity := mintToken(t, key, "", claims)
	parts := regexp.MustCompile(`\{A\}|\{([HPS])(-\d+|~\d+|8|!)?\}`)
	codeOf := func(err error) string {
		var failure *Error
		if errors.As(err, &failure) {
			return string(failure.Code)
		}
		return "no SDK error"
	}

	for _, entry := range entries {
		filled := func(source string) string {
			real := strings.Split(source, ".")
			header := base64.RawURLEncoding.EncodeToString([]byte(strings.Replace(entry.Header, "{alg}", "EdDSA", 1)))
			template := strings.Replace(entry.Token, "{header}", header, 1)
			if header != "" {
				template = strings.Replace(template, "{header!}", anotherSpelling(header), 1)
			}
			return parts.ReplaceAllStringFunc(template, func(found string) string {
				if found == "{A}" {
					return strings.Repeat("a", 20000)
				}
				match := parts.FindStringSubmatch(found)
				value := real[strings.Index("HPS", match[1])]
				switch match[2] {
				case "":
					return value
				case "8":
					return value[:8]
				case "!":
					return anotherSpelling(value)
				}
				if last, ok := strings.CutPrefix(match[2], "~"); ok {
					count, _ := strconv.Atoi(last)
					return value[len(value)-count:]
				}
				cut, _ := strconv.Atoi(match[2])
				return value[:len(value)+cut]
			})
		}
		token := filled(access)
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		request.Header.Set("Authorization", "Bearer "+token)
		result := client.Request.Authenticate(context.Background(), request, "api")
		if result.SignedIn || !slices.Contains(entry.Code, string(result.Code)) {
			t.Errorf("%s: bearer answered %+v", entry.Name, result)
		}
		want := entry.IDCode
		if want == nil {
			want = entry.Code
		}
		_, err = client.Tokens.VerifyIDToken(context.Background(), filled(identity), "nonce")
		if got := codeOf(err); !slices.Contains(want, got) {
			t.Errorf("%s: ID token answered %s", entry.Name, got)
		}
		half := len(token) / 2
		for _, cookie := range []string{"za_session", "za_pending"} {
			for _, jar := range []map[string]string{{cookie: token}, {cookie: token[:half], cookie + ".1": token[half:]}} {
				if cookie == "za_session" {
					_, err = client.Session.OpenCookies(jar)
				} else {
					_, err = client.Session.OpenPending(jar[cookie] + jar[cookie+".1"])
				}
				if got := codeOf(err); got != "invalid_session" {
					t.Errorf("%s: %s answered %s", entry.Name, cookie, got)
				}
			}
		}
	}
}
