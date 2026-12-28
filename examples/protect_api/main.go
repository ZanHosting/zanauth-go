// Example: protect an HTTP API so it requires a valid access token or sealed session cookie for its audience.
//
//	ZANAUTH_ISSUER=...  ZANAUTH_CLIENT_ID=...  ZANAUTH_AUDIENCE=...  go run ./examples/protect_api
//
// Listens on port 8081 (or PORT if set). Test it with a token from the machine_token example:
// curl -H "Authorization: Bearer $TOKEN" localhost:8081/hello
package main

import (
	"fmt"
	"log"
	"net/http"
	"os"

	zanauth "github.com/zanhosting/zanauth-go"
)

func main() {
	// A resource server only verifies tokens, so it needs no secret of its own.
	client, err := zanauth.NewClient(env("ZANAUTH_ISSUER"), env("ZANAUTH_CLIENT_ID"), nil)
	if err != nil {
		log.Fatal(err)
	}
	audience := env("ZANAUTH_AUDIENCE")

	mux := http.NewServeMux()
	mux.Handle("/hello", client.Request.RequireAuth(audience)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, _ := zanauth.AuthFromContext(r.Context())
		fmt.Fprintf(w, "Hello, %s\n", auth.Claims.Subject)
	})))

	port := os.Getenv("PORT")
	if port == "" {
		port = "8081"
	}
	log.Println("listening on http://localhost:" + port + "/hello")
	log.Fatal(http.ListenAndServe("localhost:"+port, mux))
}

// env returns a required environment variable or exits naming the missing one.
func env(name string) string {
	v := os.Getenv(name)
	if v == "" {
		log.Fatalf("set %s (see the README)", name)
	}
	return v
}
