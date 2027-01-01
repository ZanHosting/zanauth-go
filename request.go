package zanauth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
)

type authContextKey struct{}

// AuthResult is the outcome of Request.Authenticate. When SignedIn is true, Claims and
// Token are set, and Session too if the request was signed in by its session cookie.
// Otherwise Code, Reason, and RequestID say why it is not signed in.
type AuthResult struct {
	SignedIn  bool
	Claims    *Claims
	Session   *Session
	Token     string
	Code      ErrorCode
	Reason    string
	RequestID string
}

func signedOut(err *Error) AuthResult {
	return AuthResult{Code: err.Code, Reason: err.Message, RequestID: err.RequestID}
}

// RequestService authenticates incoming net/http requests using either a
// Bearer access token or a sealed session cookie.
type RequestService struct {
	client *Client
}

// Authenticate inspects an incoming HTTP request and returns either a verified
// identity (SignedIn=true) or why the request is not signed in (SignedIn=false).
// A Bearer value that looks like a JWT (three dot-separated segments) is
// verified locally with no network call once discovery and JWKS are cached.
// A non-JWT Bearer value (such as a static API key) is checked via RFC 7662
// introspection.
func (s *RequestService) Authenticate(ctx context.Context, r *http.Request, audience string) AuthResult {
	if r == nil {
		return signedOut(newError(ErrInvalidToken, "request is nil"))
	}
	// A wrong client IP is refused whatever the request carries.
	if err := setClientIP(ctx, url.Values{}); err != nil {
		return signedOut(asZanAuthError(err, ErrInvalidConfig))
	}

	// 1. Authorization: Bearer <token>
	if authz := r.Header.Get("Authorization"); authz != "" {
		scheme, token, ok := strings.Cut(authz, " ")
		tok := strings.TrimSpace(token)
		if !ok || !strings.EqualFold(scheme, "Bearer") || tok == "" {
			return signedOut(newError(ErrInvalidToken, "malformed Authorization header"))
		}
		// Without a client credential we cannot introspect, so treat any Bearer value as a JWT.
		if strings.Count(tok, ".") == 2 || s.client.credential == nil {
			claims, err := s.client.Tokens.VerifyAccessToken(ctx, tok, audience)
			if err != nil {
				return signedOut(asZanAuthError(err, ErrInvalidToken))
			}
			return AuthResult{SignedIn: true, Claims: claims, Token: tok}
		}
		intr, err := s.client.Tokens.Introspect(ctx, tok)
		if err != nil {
			return signedOut(asZanAuthError(err, ErrInvalidToken))
		}
		if !intr.Active {
			return signedOut(newError(ErrInvalidToken, "credential is not active"))
		}
		if audience == "" {
			return signedOut(newError(ErrInvalidConfig, "expected audience is empty"))
		}
		aud, _ := claimAudience(intr.Raw)
		if !audienceContains(aud, audience) {
			return signedOut(newError(ErrInvalidAudience, "credential audience does not match expected audience"))
		}
		iat, _ := claimInt64(intr.Raw, "iat")
		nbf, _ := claimInt64(intr.Raw, "nbf")
		return AuthResult{
			SignedIn: true,
			Token:    tok,
			Claims: &Claims{
				Issuer:    claimString(intr.Raw, "iss"),
				Subject:   intr.Subject,
				Audience:  aud,
				ExpiresAt: intr.ExpiresAt,
				NotBefore: nbf,
				IssuedAt:  iat,
				TokenID:   claimString(intr.Raw, "jti"),
				ClientID:  intr.ClientID,
				Scope:     intr.Scope,
				Raw:       intr.Raw,
			},
		}
	}

	// 2. Sealed session cookie (when session keys are configured)
	if len(s.client.heldSessionKeys()) > 0 && s.client.sessionCookieName != "" {
		cookies := Cookies(r)
		if cookies[s.client.sessionCookieName] != "" {
			sess, err := s.client.Session.OpenCookies(cookies)
			if err != nil {
				return signedOut(asZanAuthError(err, ErrInvalidSession))
			}
			claims, err := s.client.Tokens.VerifyAccessToken(ctx, sess.AccessToken, audience)
			if err != nil {
				return signedOut(asZanAuthError(err, ErrInvalidToken))
			}
			return AuthResult{SignedIn: true, Claims: claims, Session: sess, Token: sess.AccessToken}
		}
	}

	return signedOut(newError(ErrMissingCredential, "no credentials presented"))
}

// Middleware authenticates every incoming request and stores the AuthResult in
// the request context (retrievable via AuthFromContext). Unauthenticated requests
// still reach next so handlers can decide how to respond.
func (s *RequestService) Middleware(audience string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			res := s.Authenticate(r.Context(), r, audience)
			ctx := context.WithValue(r.Context(), authContextKey{}, res)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RequireAuth is like Middleware, except it responds with 401 Unauthorized and
// a JSON error body whenever the request is not signed in.
func (s *RequestService) RequireAuth(audience string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			res := s.Authenticate(r.Context(), r, audience)
			if !res.SignedIn {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("WWW-Authenticate", `Bearer realm="zanauth"`)
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]string{
					"error":   string(res.Code),
					"message": res.Reason,
				})
				return
			}
			ctx := context.WithValue(r.Context(), authContextKey{}, res)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// AuthFromContext returns the AuthResult stored by Middleware or RequireAuth.
func AuthFromContext(ctx context.Context) (AuthResult, bool) {
	if ctx == nil {
		return AuthResult{}, false
	}
	res, ok := ctx.Value(authContextKey{}).(AuthResult)
	return res, ok
}

func asZanAuthError(err error, fallback ErrorCode) *Error {
	if ze, ok := err.(*Error); ok {
		return ze
	}
	return newError(fallback, "authentication failed")
}
