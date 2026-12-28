package zanauth

import (
	"context"
	"strings"
)

// StartFromInitiateLogin begins a sign-in triggered by a request to the app's
// initiate_login_uri (OpenID Connect Core section 4). iss and loginHint come from
// that request, and clientFor returns the Client for the given issuer (or nil).
// The client's issuer must match iss exactly (ignoring a single trailing slash),
// or StartFromInitiateLogin returns ErrUnknownIssuer without making any requests.
// Returns the same result as SignIn.Start.
func StartFromInitiateLogin(ctx context.Context, iss, loginHint string, clientFor func(issuer string) *Client, redirectURI string, opts *SignInOptions) (*SignInStart, error) {
	if iss != "" {
		bare, slashed := strings.CutSuffix(iss, "/")
		other := iss + "/"
		if slashed {
			other = bare
		}
		for _, candidate := range []string{iss, other} {
			client := clientFor(candidate)
			if client == nil || client.issuer != bare {
				continue
			}
			var options SignInOptions
			if opts != nil {
				options = *opts
			}
			if loginHint != "" {
				options.LoginHint = loginHint
			}
			return client.SignIn.Start(ctx, redirectURI, &options)
		}
	}
	return nil, newError(ErrUnknownIssuer, "no sign-in client is configured for this issuer")
}
