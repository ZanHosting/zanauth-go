# ZanAuth Go SDK (`github.com/zanhosting/zanauth-go`)

This module is the official Go SDK for ZanAuth. Because ZanAuth implements standard OpenID Connect, you can connect with any OpenID Connect library and don't need to use this SDK. It is an optional, open-source shortcut that handles the parts that are easy to get wrong (such as PKCE, `state`, `nonce`, the `iss` callback check, local token verification, and sealed session cookies) so you don't have to build them yourself.

- **Go 1.26 or later:** Running `go mod init` writes your toolchain's exact version (such as `go 1.26.12`) into `go.mod`, which works fine. The module uses only the Go standard library, so it adds no external dependencies and no `go.sum`. Signing with ML-DSA requires Go 1.27 or later; on Go 1.26, ML-DSA tokens and keys return `unsupported_algorithm` while every other algorithm works normally.
- **License and version:** Licensed under the Apache License 2.0. This is version 0.202701.0.

```sh
go get github.com/zanhosting/zanauth-go
```

The package name is `zanauth`, so import it as `zanauth "github.com/zanhosting/zanauth-go"`.

## Quickstart: a working sign-in with `net/http`

Before running the example, register an application in ZanAuth with `http://localhost:8080/callback` as its callback URL and collect its issuer URL, client ID, and client secret (see [QUICKSTART.md](QUICKSTART.md) for a step-by-step walkthrough). Export those values in your environment and start the program:

```sh
export ZANAUTH_ISSUER=https://your-address.zanauth.com
export ZANAUTH_CLIENT_ID=...
export ZANAUTH_CLIENT_SECRET=...
go run .
```

Open `http://localhost:8080/login` in your browser. On your first visit, choose **Create an account**, pick **Email code** (or set a password), and choose **Continue without one** when ZanAuth offers a backup sign-in method. Users of your app are stored separately from your ZanAuth dashboard account. If port 8080 is already in use, change the port in `main.go` and update the redirect URI registered for your app in ZanAuth. Also register `http://localhost:8080/` as your sign-out redirect URI (the program passes it from `/logout`); ZanAuth requires an exact match, including the trailing slash. The examples are in the repository, not in the installed package: get it with `git clone https://github.com/zanhosting/zanauth-go`. The same program lives in [examples/web_sign_in](examples/web_sign_in/main.go), alongside five additional examples: [protect an API](examples/protect_api/main.go), [machine to machine](examples/machine_token/main.go), [a command-line sign-in](examples/public_pkce/main.go), [the management API](examples/manage_api/main.go), and [a service's own account](examples/account/main.go).

```go
package main

import (
	"errors"
	"fmt"
	"html"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	zanauth "github.com/zanhosting/zanauth-go"
)

func main() {
	// Key used to seal session cookies. Generating a random key on startup signs everyone out
	// on restart; in production, load a persistent 32-byte key from your secret store.
	sessionKey := zanauth.GenerateSessionKey()

	client, err := zanauth.NewClient(
		env("ZANAUTH_ISSUER"),
		env("ZANAUTH_CLIENT_ID"),
		zanauth.SecretCredential(env("ZANAUTH_CLIENT_SECRET")),
		zanauth.WithSessionKeys(sessionKey),
	)
	if err != nil {
		log.Fatal(err)
	}

	const redirectURI = "http://localhost:8080/callback"

	// Mark cookies Secure everywhere except plain http://localhost, where Safari drops Secure
	// cookies and sign-in would fail with "missing pending cookie".
	secure := !strings.HasPrefix(redirectURI, "http://localhost")

	http.HandleFunc("/{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintln(w, `<a href="/login">Sign in</a> <a href="/me">Who am I</a>`)
	})

	http.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		res, err := client.SignIn.Start(r.Context(), redirectURI, &zanauth.SignInOptions{
			Scopes: []string{"openid", "profile", "email"},
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		sealed, err := client.Session.Seal(res.Pending)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		sealed.Write(w, http.Cookie{
			Path:     "/",
			HttpOnly: true,
			Secure:   secure,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   int(res.Pending.ExpiresAt - time.Now().Unix()), // as long as the pending sign-in
		})
		http.Redirect(w, r, res.URL, http.StatusFound)
	})

	http.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("za_pending")
		if err != nil {
			http.Error(w, "missing pending cookie", http.StatusBadRequest)
			return
		}
		pending, err := client.Session.OpenPending(c.Value)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		sess, err := client.SignIn.Finish(r.Context(), "http://"+r.Host+r.URL.RequestURI(), pending)
		// Keep the pending sign-in until Finish succeeds or ZanAuth permanently rejects the code, so
		// reloading the page can retry after a temporary error.
		var failed *zanauth.Error
		if err == nil || (errors.As(err, &failed) && failed.OAuthError == "invalid_grant") {
			http.SetCookie(w, &http.Cookie{
				Name:     "za_pending",
				Path:     "/",
				HttpOnly: true,
				Secure:   secure,
				SameSite: http.SameSiteLaxMode,
				MaxAge:   -1,
			})
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		sealed, err := client.Session.Seal(sess)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		// Write one cookie, or two for a large session; Write also clears any leftover second cookie.
		sealed.Write(w, http.Cookie{
			Path:     "/",
			HttpOnly: true,
			Secure:   secure,
			SameSite: http.SameSiteLaxMode,
		})
		http.Redirect(w, r, "/me", http.StatusFound)
	})

	http.HandleFunc("/me", func(w http.ResponseWriter, r *http.Request) {
		sess, err := client.Session.OpenCookies(zanauth.Cookies(r))
		if err != nil {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		accountURL, err := client.Account.URL(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		// The button's request says which site it comes from, so ZanAuth signs the user out without asking.
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `Signed in as %s. <a href="%s">Account</a> <form method="post" action="/logout"><button>Sign out</button></form>`,
			html.EscapeString(sess.Subject), html.EscapeString(accountURL))
	})

	http.HandleFunc("/logout", func(w http.ResponseWriter, r *http.Request) {
		// Only this app's own form signs out: another site's link is a GET, and its POST brings no SameSite=Lax cookie.
		if _, err := r.Cookie("za_session"); r.Method != http.MethodPost || err != nil {
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		// The return URI must be registered in ZanAuth exactly as written here, including the trailing slash.
		sess, _ := client.Session.OpenCookies(zanauth.Cookies(r))
		logoutURL, err := client.SignOut.URL(r.Context(), sess, "http://localhost:8080/")
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		// Clear both session cookies (large sessions use two), then redirect to ZanAuth to end the session.
		for _, name := range []string{"za_session", "za_session.1"} {
			http.SetCookie(w, &http.Cookie{Name: name, Path: "/", HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode, MaxAge: -1})
		}
		http.Redirect(w, r, logoutURL, http.StatusFound)
	})

	log.Fatal(http.ListenAndServe("localhost:8080", nil))
}

// env returns a required environment variable or exits naming the missing one.
func env(name string) string {
	v := os.Getenv(name)
	if v == "" {
		log.Fatalf("set %s (see the README)", name)
	}
	return v
}
```

## What the SDK does

### The user's IP address

ZanAuth needs the user's IP address when the organization or the app has the IP address check on, or a static key is limited to address ranges: without it, such a session is refused at its refresh and such a key reads as not active. Put it on the context with `ctx = zanauth.WithClientIP(ctx, ip)`; `SignIn.Finish`, `Session.Refresh`, `Tokens.Introspect` and `Request.Authenticate` send it: pass it when you finish the sign-in and at every refresh. An app that passes it only at the refresh can still sign out a user who has both IPv4 and IPv6. Pass the address your server saw the request come from. If your app is behind a proxy or load balancer, use the address your own proxy recorded, and never a header that a visitor can set. ZanAuth uses it only when your app has a client secret.

### 1. Sign-in, sign-out, and account pages

- **Start:** Call `client.SignIn.Start(ctx, redirectURI, &zanauth.SignInOptions{Scopes: []string{"openid", "profile", "email"}})`. Those three scopes are the default. The other options are `Prompt`, `LoginHint`, `InviteKey` (the `za_invite_key` of an invite link), `UILocales`, `Resource` (the API the token is for), and `ExtraParameters` (more authorization URL parameters, such as `max_age`; naming one the SDK sets itself, such as `state` or `prompt`, returns `invalid_config`). Every sign-in automatically uses PKCE (`S256`), `state`, and `nonce`. Seal `start.Pending` with `client.Session.Seal` and read it back with `client.Session.OpenPending`.
- **Finish:** Call `client.SignIn.Finish(ctx, callbackURL, pending)` to verify the RFC 9207 `iss` parameter, compare `state` in constant time, exchange the authorization code with `code_verifier`, and verify the ID token's `nonce`.
- **Store:** Call `sealed, err := client.Session.Seal(sess)` and write the cookies with `sealed.Write(w, attributes)`. Read them back with `client.Session.OpenCookies(zanauth.Cookies(r))`, or use `Open(value)` if you already have a joined cookie string. The session holds `AccessToken`, `AccessTokenExpiresAt`, `RefreshToken`, `Subject`, `Issuer`, and `ExpiresAt` (times are Unix seconds). The ID token's claims are available in `sess.Claims` after `Finish` (and after a `Refresh` that returns a new ID token), and aren't stored in the cookie.
- **Refresh:** Call `client.Session.Refresh(ctx, sess)` to rotate tokens.
- **Sign out:** Call `logoutURL, err := client.SignOut.URL(ctx, sess, "https://app.example.test/")` to build the sign-out redirect URL.
- **Account page:** Call `accountURL, err := client.Account.URL(ctx)` to get the hosted account page URL.

#### ZanAuth-initiated sign-in

If your app registers an `initiate_login_uri`, ZanAuth can initiate sign-in by redirecting the user to that URL with `iss` and `login_hint` query parameters. An invite link also leads there and carries `za_invite_key`. Pass it on, or the invited user can't sign up.

```go
clients := map[string]*zanauth.Client{firstIssuer: first, secondIssuer: second}
q := r.URL.Query()
res, err := zanauth.StartFromInitiateLogin(r.Context(), q.Get("iss"), q.Get("login_hint"),
	func(issuer string) *zanauth.Client { return clients[issuer] }, redirectURI,
	&zanauth.SignInOptions{InviteKey: q.Get("za_invite_key")})
// Seal res.Pending and redirect to res.URL, just like after client.SignIn.Start.
```

If no client matches the issuer, the function returns `ErrUnknownIssuer` (`unknown_issuer`) without sending any network request. Issuer URLs are compared verbatim, except that a single trailing slash is ignored.

#### Signing out without a confirmation prompt

Web apps sign users out immediately because the browser's `Referer` header identifies the calling app. If your pages omit `Referer` (for example, with `Referrer-Policy: no-referrer`), or if your app runs on mobile or desktop with no `Referer` at all, ZanAuth asks the user to confirm before signing them out unless the request includes `id_token_hint`. For public apps (clients with no client credential), the session keeps the latest ID token and `SignOut.URL(ctx, session, returnTo)` passes it as `id_token_hint` automatically. Store the returned session as-is (for example, in your own session store) and sign-out skips the confirmation prompt. `Session.Seal` never writes the ID token into the cookie, so cookie-backed sessions keep their existing behavior and size. Apps with a client credential do not retain the ID token, and a token from another issuer is never sent.

### 2. Protect an API

Call `client.Request.Authenticate(ctx, r, audience)` directly, or wire in `client.Request.Middleware(audience)` or `client.Request.RequireAuth(audience)`:

```go
res := client.Request.Authenticate(r.Context(), r, "https://api.example.test")
if !res.SignedIn {
    // res.Code, res.Reason, and res.RequestID say why (never a token).
    http.Error(w, res.Reason, http.StatusUnauthorized)
    return
}
// res.Claims.Subject is verified locally using cached discovery + JWKS.
// res.Token is the access token, and res.Claims.HasScope("items:read") checks a scope.
```

The client keeps ZanAuth's discovery document and keys for up to 10 minutes; while they can't be read again it goes on using its copy until 24 hours after the last good read, and then refuses tokens until it can read them.

For static API keys (non-JWT Bearer credentials), `Request.Authenticate` calls `client.Tokens.Introspect(ctx, staticKey)` automatically. The answer has `Active`, `Subject`, `ClientID`, `Scope`, `ExpiresAt`, and `Raw` (every field ZanAuth sent). JWT access tokens are always verified locally.

### 3. Machine to machine

With a client secret:

```go
client, err := zanauth.NewClient(issuer, clientID, zanauth.SecretCredential(secret))
tok, err := client.Machine.Token(ctx, []string{"items:read"}, "https://api.example.com")
```

With RFC 7523 `private_key_jwt` (supporting Ed25519, P-256/P-384 ECDSA, RSA, or ML-DSA):

```go
client, err := zanauth.NewClient(issuer, clientID, zanauth.PrivateKeyCredential(privKey, "", kid)) // "": the algorithm follows from the key
tok, err := client.Machine.Token(ctx, []string{"items:read"}, "https://api.example.com")
```

Set `ZANAUTH_AUDIENCE` to your API's audience value, which is shown on that app's page in ZanAuth. To call the API as a machine, create a **service** and assign it a role in that API. [The Machines guide](https://zanauth.com/docs/guides/machines) explains how to configure both. Note that an access token carrying roles has an empty `scope`.

Machine tokens are cached until 20 seconds before they expire.

### 4. Management API (`client.API`)

The customer-area management API (`client.API`) is documented under [Management API](#management-api-clientapi) below.

### 5. Public apps (CLI, desktop, native)

Pass `nil` as the credential when building a client for a public application:

```go
client, err := zanauth.NewClient(issuer, clientID, nil)
start, err := client.SignIn.Start(ctx, "http://127.0.0.1:4000/callback", nil)
// Open start.URL in the browser, receive callback, then:
sess, err := client.SignIn.Finish(ctx, callbackURL, start.Pending)
```

## Session cookie format

Every ZanAuth SDK uses the same sealed cookie format:

- Each cookie value is encoded as base64url without padding over the version byte `0x01`, a 12-byte random nonce, and the AES-256-GCM ciphertext with its 16-byte authentication tag.
- The cookie name is bound as additional authenticated data (AAD), so a `pending` cookie can't be replayed as a `session` cookie.
- A session larger than 3,800 bytes is split across `za_session` and `za_session.1`. If a session still exceeds two cookies, `Seal` fails with `invalid_config`, and your application should store the session in its own backend instead.
- Session keys are 32 random bytes; `zanauth.GenerateSessionKey()` makes one. Pass multiple keys to `WithSessionKeys(newKey, oldKey)` for zero-downtime key rotation (`Seal` encrypts with the first key, and `Open` tries each key in order).

## Supported signature algorithms

- `EdDSA` (`crypto/ed25519`)
- `ES256` / `ES384` (`crypto/ecdsa`)
- `RS256` (`crypto/rsa`)
- `ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87` (`crypto/mldsa`, Go 1.27 and later)

The `none` algorithm is never accepted, and only algorithms advertised in the issuer's discovery document are allowed.

To see an API accept a machine's token, start [the protect_api example](examples/protect_api/main.go) and run the machine token example with `EXAMPLE_API_URL=http://localhost:8081/hello`; it sends the token there and prints the answer. protect_api listens on port 8081; set `PORT` for another one and use it in that address.

The public-app example needs a second app, a public one without a secret, with `http://127.0.0.1:4000/callback` as its redirect URI. Its client ID goes in `ZANAUTH_PUBLIC_CLIENT_ID`.

The machine-token example signs with a key instead of the secret when `ZANAUTH_KEY_FILE` names one: an unencrypted PKCS#8 PEM private key. This makes the key and prints the public half, which you add to the machine in ZanAuth (adding a secret or a key to a machine takes the Credentials manager role):

```sh
openssl genpkey -algorithm ed25519 -out machine-key.pem && openssl pkey -in machine-key.pem -pubout
```

## Management API (`client.API`)

The `client.API` namespace exposes ZanAuth's customer-area management API and is generated from ZanAuth's OpenAPI document. Each method mirrors its HTTP route: fixed path segments become field names, and path IDs become function arguments. For searchable collections, `List` iterates through all pages automatically, `ListPage` fetches a single page, and `overview` returns the summary data shown alongside the list. Create methods return the new resource's `id` and `location`.

Requests go to `https://zanauth.com` by default, and you can override that URL with `WithAPIURL` (https; plain http only for localhost). Unless you pass a key, the client authenticates with its own machine token, which works only when the client's issuer is ZanAuth's own organization. For any other client, pass `WithAPIToken` using **a static key from your own ZanAuth account**, not an app's client secret.

```go
client, _ := zanauth.NewClient("https://auth.zanauth.com", "manage", nil,
	zanauth.WithAPIToken(func(context.Context) (string, error) { return os.Getenv("ZANAUTH_KEY"), nil }))
for planet, err := range client.API.Galaxies.SolarSystems.Planets.List(ctx, galaxyID, solarSystemID, nil) { /* planet is the JSON of one planet */ }
client.API.Galaxies.SolarSystems.Planets.Update(ctx, galaxyID, solarSystemID, planetID, map[string]any{"display_name": "Shop"})
```

To run [the example](examples/manage_api/main.go), create a static key under **Advanced** on your ZanAuth account page (it is shown only once), copy your organization's two IDs from its dashboard URL (`/galaxies/GALAXY_ID/solar_systems/SOLAR_SYSTEM_ID/…`), and run `go run ./examples/manage_api` with `ZANAUTH_KEY`, `ZANAUTH_GALAXY_ID`, and `ZANAUTH_SOLAR_SYSTEM_ID` set (plus `ZANAUTH_API_URL` if you aren't targeting `zanauth.com`). The program lists your apps and reads the first one.

A refused input (HTTP 422) names each field in the error's message. The message contains the API's own explanation, which can repeat a value you sent, such as a redirect URI. A program reads the fields from `Problem`, the whole answer as JSON, under `errors`:

```go
_, err = client.API.Galaxies.Update(ctx, galaxyID, map[string]any{"display_name": ""})
var failure *zanauth.Error
if errors.As(err, &failure) && failure.Status == http.StatusUnprocessableEntity {
	fmt.Println(string(failure.Problem))
}
```

## Account API (`client.Account`)

With `client.Account`, a service can manage its own account just as a user does on the account page. Every call requires an account token obtained for the service's own account (don't use an organization API key or a user's sign-in token). Request one from the token endpoint using the service's own credentials, passing the account page URL as the resource:

```go
home, err := client.Account.URL(ctx)
tok, err := client.Machine.Token(ctx, nil, home) // tok.Token is the account token
```

| Call | Description |
|---|---|
| `Get(ctx, token)` | Read the program's account details. |
| `Credentials.Create(ctx, token, body)` | Create a new credential. |
| `Credentials.List(ctx, token, body)` | Search credentials, one kind at a time. |
| `Credentials.Delete(ctx, token, id)` | Revoke a credential. |
| `RoleInvites.Accept(ctx, token, id)` | Accept a pending role invite. |
| `RoleInvites.Decline(ctx, token, id)` | Decline a pending role invite. |
| `DeleteSatellite(ctx, token, id)` | Revoke an authorized app and end all of its active sessions. |
| `EndSignIn(ctx, token, id)` | Sign the account out of one browser and the apps signed in through it. |

`client.Account.Userinfo(ctx, accessToken)` returns the claims for the user associated with an app's access token.

## Tests

Run `go test ./...` to execute the test suite. None of the tests require a ZanAuth account or network access.

## Security and contributing

Anything marked as internal may change at any time.

To report a security vulnerability privately, see [SECURITY.md](SECURITY.md). To submit changes, see [CONTRIBUTING.md](CONTRIBUTING.md). For release notes, see [CHANGELOG.md](CHANGELOG.md).
