// Example: sign a user in from a CLI app through their browser without a client secret (PKCE).
//
//	ZANAUTH_ISSUER=...  ZANAUTH_PUBLIC_CLIENT_ID=...  go run ./examples/public_pkce
//
// Register http://127.0.0.1:4000/callback as the application's redirect URI first.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	zanauth "github.com/zanhosting/zanauth-go"
)

const redirectURI = "http://127.0.0.1:4000/callback"

func main() {
	ctx := context.Background()
	client, err := zanauth.NewClient(env("ZANAUTH_ISSUER"), env("ZANAUTH_PUBLIC_CLIENT_ID"), nil)
	if err != nil {
		log.Fatal(err)
	}

	start, err := client.SignIn.Start(ctx, redirectURI, &zanauth.SignInOptions{Scopes: []string{"openid", "profile", "email"}})
	if err != nil {
		log.Fatal(err)
	}

	callbacks := make(chan string, 1)
	server := &http.Server{
		Addr: "127.0.0.1:4000",
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/callback" {
				http.NotFound(w, r)
				return
			}
			fmt.Fprintln(w, "You can close this window.")
			select {
			case callbacks <- "http://" + r.Host + r.URL.RequestURI():
			default:
			}
		}),
	}
	go func() {
		if err := server.ListenAndServe(); err != http.ErrServerClosed {
			log.Fatal(err)
		}
	}()
	defer server.Shutdown(ctx)

	fmt.Println("Open this address in your browser:")
	fmt.Println(start.URL)

	deadline := time.After(5 * time.Minute)
	for {
		select {
		case callbackURL := <-callbacks:
			sess, err := client.SignIn.Finish(ctx, callbackURL, start.Pending)
			// A wrong iss or state is not the answer to this sign-in: keep waiting for the one that is.
			var refused *zanauth.Error
			if errors.As(err, &refused) && (refused.Code == zanauth.ErrInvalidIssuer || refused.Code == zanauth.ErrInvalidState) {
				continue
			}
			if err != nil {
				log.Fatal(err)
			}
			fmt.Printf("Signed in as %s\n", sess.Claims.Subject)
			return
		case <-deadline:
			log.Fatal("no sign-in within five minutes")
		}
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
