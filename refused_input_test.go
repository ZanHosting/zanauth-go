package zanauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// TestRefusedInput runs testdata/refused-input.json, the answer all seven SDKs make the same message from.
func TestRefusedInput(t *testing.T) {
	text, err := os.ReadFile("testdata/refused-input.json")
	if err != nil {
		t.Fatal(err)
	}
	var refused struct {
		Answer  json.RawMessage `json:"answer"`
		Message string          `json:"message"`
	}
	if err := json.Unmarshal(text, &refused); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write(refused.Answer)
	}))
	defer server.Close()
	client, err := NewClient("https://auth.test.zanauth.com", "app", nil, WithAPIURL(server.URL),
		WithAPIToken(func(context.Context) (string, error) { return "key", nil }))
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.API.Galaxies.Update(context.Background(), "g", map[string]any{"client_secret": "a-secret-nobody-repeats"})
	var failure *Error
	if !errors.As(err, &failure) || failure.Message != refused.Message || strings.Contains(failure.Message, "a-secret-nobody-repeats") {
		t.Fatal(err)
	}
}
