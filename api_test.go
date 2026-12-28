package zanauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAPI(t *testing.T) {
	var seen []*http.Request
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Page int `json:"page"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		seen = append(seen, r)
		switch r.URL.EscapedPath() {
		case "/galaxies/g/solar_systems/s/roles/search":
			next := "null"
			if body.Page < 3 {
				next = string(rune('1' + body.Page))
			}
			w.Write([]byte(`{"rows":[` + string(rune('0'+body.Page)) + `],"pagination":{"next_page":` + next + `}}`))
		case "/galaxies/g/solar_systems":
			w.Header().Set("Location", "/galaxies/77")
			w.WriteHeader(http.StatusCreated)
		case "/galaxies/gone":
			w.WriteHeader(http.StatusNoContent)
		case "/galaxies/moved":
			w.Header().Set("Location", "http://elsewhere.invalid/x")
			w.WriteHeader(http.StatusTemporaryRedirect)
		case "/galaxies":
			w.WriteHeader(http.StatusUnprocessableEntity)
			w.Write([]byte(`{"title":"Unprocessable Entity","detail":"Fix this."}`))
		default:
			w.Write([]byte(`{}`))
		}
	}))
	defer server.Close()
	client, err := NewClient("https://auth.test.zanauth.com", "app", nil, WithAPIURL(server.URL),
		WithAPIToken(func(context.Context) (string, error) { return "key", nil }))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	planets := client.API.Galaxies.SolarSystems.Planets

	if _, err := planets.Update(ctx, "g/1", "s", "p", map[string]any{"display_name": "x"}); err != nil {
		t.Fatal(err)
	}
	if _, err := planets.Get(ctx, "g", "s", "p"); err != nil {
		t.Fatal(err)
	}
	if got := seen[0].URL.EscapedPath(); got != "/galaxies/g%2F1/solar_systems/s/planets/p" {
		t.Fatal(got)
	}
	if seen[0].Header.Get("Authorization") != "Bearer key" || seen[0].Header.Get("Idempotency-Key") == "" || seen[1].Header.Get("Idempotency-Key") != "" {
		t.Fatal("wrong headers")
	}
	var failure *Error
	if _, err := client.API.Galaxies.Get(ctx, ".."); !errors.As(err, &failure) || failure.Code != ErrInvalidConfig {
		t.Fatal(err)
	}

	rows := ""
	for row, err := range client.API.Galaxies.SolarSystems.Roles.List(ctx, "g", "s", nil) {
		if err != nil {
			t.Fatal(err)
		}
		rows += string(row)
	}
	if rows != "123" {
		t.Fatal(rows)
	}

	if made, err := client.API.Galaxies.SolarSystems.Create(ctx, "g", map[string]any{}); err != nil || string(made) != `{"id":"77","location":"`+server.URL+`/galaxies/77"}` {
		t.Fatal(string(made), err)
	}
	if answer, err := client.API.Galaxies.Delete(ctx, "gone"); err != nil || answer != nil {
		t.Fatal(answer, err)
	}
	if _, err := client.API.Galaxies.Create(ctx, map[string]any{}); !errors.As(err, &failure) || failure.Status != 422 || failure.Message != "Fix this." || failure.Problem == nil {
		t.Fatal(err)
	}
	if _, err := client.API.Galaxies.Get(ctx, "moved"); !errors.As(err, &failure) || failure.Status != 307 {
		t.Fatal(err)
	}
}
