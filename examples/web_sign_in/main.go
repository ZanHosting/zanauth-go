// Example: web application that signs users in with a ZanAuth organization and displays who they are.
//
//	ZANAUTH_ISSUER=...  ZANAUTH_CLIENT_ID=...  ZANAUTH_CLIENT_SECRET=...  go run ./examples/web_sign_in
//
// Register http://localhost:8080/callback as the application's redirect URI first.
package main

import (
	"context"
	"errors"
	"fmt"
	"html"
	"log"
	"net"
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
		sess, err := client.SignIn.Finish(withClientIP(r), "http://"+r.Host+r.URL.RequestURI(), pending)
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
		if sess.RefreshToken != "" && time.Now().Unix() >= sess.AccessTokenExpiresAt-30 {
			refreshed, err := client.Session.Refresh(withClientIP(r), sess)
			if err != nil {
				// Only invalid_grant ends the session. After anything else, such as an outage, it stays and the next request tries again.
				var failed *zanauth.Error
				if !errors.As(err, &failed) || failed.OAuthError != "invalid_grant" {
					log.Printf("Refresh failed: %v", err)
					http.Error(w, "We couldn't refresh your session right now. Reload the page to try again.", http.StatusServiceUnavailable)
					return
				}
				for _, name := range []string{"za_session", "za_session.1"} {
					http.SetCookie(w, &http.Cookie{Name: name, Path: "/", HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode, MaxAge: -1})
				}
				http.Redirect(w, r, "/login", http.StatusFound)
				return
			}
			sess = refreshed
			sealed, err := client.Session.Seal(sess)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			sealed.Write(w, http.Cookie{Path: "/", HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode})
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

// withClientIP puts the user's IP address on the request's context, as this server saw the request come from.
// Behind a proxy or load balancer, use the address your own proxy recorded, and never a header that a visitor can set.
func withClientIP(r *http.Request) context.Context {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.Context()
	}
	// A link-local IPv6 address comes with its network interface after a %, which is no part of the address.
	ip, _, _ := strings.Cut(host, "%")
	return zanauth.WithClientIP(r.Context(), ip)
}

// env returns a required environment variable or exits naming the missing one.
func env(name string) string {
	v := os.Getenv(name)
	if v == "" {
		log.Fatalf("set %s (see the README)", name)
	}
	return v
}
