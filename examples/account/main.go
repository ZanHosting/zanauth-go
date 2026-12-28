// Example: read a service's own account and list its client secrets using an account token.
//
//	ZANAUTH_ISSUER=...  ZANAUTH_CLIENT_ID=...  ZANAUTH_CLIENT_SECRET=...  go run ./examples/account
//
// ZANAUTH_CLIENT_ID and ZANAUTH_CLIENT_SECRET are a service's here: a web app's do not open the account.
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
	client, err := zanauth.NewClient(
		env("ZANAUTH_ISSUER"),
		env("ZANAUTH_CLIENT_ID"),
		zanauth.SecretCredential(env("ZANAUTH_CLIENT_SECRET")),
	)
	if err != nil {
		log.Fatal(err)
	}
	ctx := context.Background()

	// A machine token for the account page's address. Never pass the organization's API key here.
	page, err := client.Account.URL(ctx)
	if err != nil {
		log.Fatal(err)
	}
	token, err := client.Machine.Token(ctx, nil, page)
	if err != nil {
		log.Fatal(err)
	}

	answer, err := client.Account.Get(ctx, token.Token)
	if err != nil {
		log.Fatal(err)
	}
	var account struct {
		Username     string `json:"username"`
		Organization string `json:"solar_system_name"`
	}
	if err := json.Unmarshal(answer, &account); err != nil {
		log.Fatal(err)
	}
	fmt.Println("Account", account.Username, "in", account.Organization)

	for row, err := range client.Account.Credentials.List(ctx, token.Token, map[string]any{"kind": "client_secret"}) {
		if err != nil {
			log.Fatal(err)
		}
		var credential struct {
			ID   string `json:"credential_id"`
			Name string `json:"name"`
		}
		if err := json.Unmarshal(row, &credential); err != nil {
			log.Fatal(err)
		}
		fmt.Println(credential.ID, credential.Name)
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
