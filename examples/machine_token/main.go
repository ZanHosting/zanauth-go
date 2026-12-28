// Example: obtain a machine-to-machine access token with a client secret or a key (client_credentials grant).
// ZANAUTH_KEY_FILE, in place of the secret, names the private key (PEM); ZanAuth holds the public one.
//
//	ZANAUTH_ISSUER=...  ZANAUTH_CLIENT_ID=...  ZANAUTH_CLIENT_SECRET=...  ZANAUTH_AUDIENCE=...  go run ./examples/machine_token
//
// Prints when the token expires, never the token itself.
package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"time"

	zanauth "github.com/zanhosting/zanauth-go"
)

func main() {
	client, err := zanauth.NewClient(
		env("ZANAUTH_ISSUER"),
		env("ZANAUTH_CLIENT_ID"),
		credential(),
	)
	if err != nil {
		log.Fatal(err)
	}

	// The SDK caches the token until shortly before it expires, so repeated calls are cheap.
	tok, err := client.Machine.Token(context.Background(), nil, env("ZANAUTH_AUDIENCE"))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Got a token for %s that ends at %s\n", tok.Resource, time.Unix(tok.ExpiresAt, 0).UTC().Format(time.RFC3339))

	// Set EXAMPLE_API_URL to the address of an API, such as the protect_api example's http://localhost:8081/hello, to
	// send it the token. Never log or print the token.
	api := os.Getenv("EXAMPLE_API_URL")
	if api == "" {
		return
	}
	req, err := http.NewRequest(http.MethodGet, api, nil)
	if err != nil {
		log.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tok.Token)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		log.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s answered %d: %s\n", api, res.StatusCode, body)
}

// credential is the key in ZANAUTH_KEY_FILE when one is named, and the client secret otherwise.
func credential() zanauth.Credential {
	file := os.Getenv("ZANAUTH_KEY_FILE")
	if file == "" {
		return zanauth.SecretCredential(env("ZANAUTH_CLIENT_SECRET"))
	}
	text, err := os.ReadFile(file)
	if err != nil {
		log.Fatal(err)
	}
	block, _ := pem.Decode(text)
	if block == nil {
		log.Fatalf("%s is not a PEM file", file)
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		log.Fatal(err)
	}
	return zanauth.PrivateKeyCredential(key, "", "") // "": the algorithm follows from the key
}

// env returns a required environment variable or exits naming the missing one.
func env(name string) string {
	v := os.Getenv(name)
	if v == "" {
		log.Fatalf("set %s (see the README)", name)
	}
	return v
}
