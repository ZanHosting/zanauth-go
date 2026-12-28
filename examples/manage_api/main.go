// Example: list an organization's apps and fetch the first one using the customer-area API.
//
//	ZANAUTH_KEY=...  ZANAUTH_GALAXY_ID=...  ZANAUTH_SOLAR_SYSTEM_ID=...  go run ./examples/manage_api
//
// ZANAUTH_KEY is a static API key from your ZanAuth account, not an application secret.
// ZANAUTH_API_URL overrides the API base URL (defaults to https://zanauth.com).
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"

	zanauth "github.com/zanhosting/zanauth-go"
)

func main() {
	key := env("ZANAUTH_KEY")
	galaxyID := env("ZANAUTH_GALAXY_ID")
	solarSystemID := env("ZANAUTH_SOLAR_SYSTEM_ID")
	options := []zanauth.Option{
		zanauth.WithAPIToken(func(context.Context) (string, error) { return key, nil }),
	}
	if url := os.Getenv("ZANAUTH_API_URL"); url != "" {
		options = append(options, zanauth.WithAPIURL(url))
	}
	client, err := zanauth.NewClient("https://auth.zanauth.com", "manage", nil, options...)
	if err != nil {
		log.Fatal(err)
	}

	ctx := context.Background()
	planets := client.API.Galaxies.SolarSystems.Planets
	for row, err := range planets.List(ctx, galaxyID, solarSystemID, nil) {
		if err != nil {
			log.Fatal(err)
		}
		var app struct {
			ID   string `json:"planet_id"`
			Name string `json:"display_name"`
		}
		if err := json.Unmarshal(row, &app); err != nil {
			log.Fatal(err)
		}
		fmt.Println(app.ID, app.Name)
		one, err := planets.Get(ctx, galaxyID, solarSystemID, app.ID)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(string(one))
		break
	}
}

// env returns a required environment variable or exits naming the missing one.
func env(name string) string {
	v := os.Getenv(name)
	if v == "" {
		log.Fatalf("set %s (see the README)", name)
	}
	return v
}
