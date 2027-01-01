package zanauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
)

var defaultScopes = []string{"openid", "profile", "email"}

// SignInOptions configures SignIn.Start.
type SignInOptions struct {
	// Scopes defaults to openid, profile, and email.
	Scopes    []string
	Prompt    string
	LoginHint string
	// InviteKey is the za_invite_key of an invite link, so that an invited user can sign up.
	InviteKey string
	UILocales string
	Resource  string
	// ExtraParameters are added to the authorization URL. Naming a parameter that the
	// SDK sets itself (such as state, scope, or prompt) is refused with invalid_config.
	ExtraParameters map[string]string
}

// reservedParameters are the authorization URL parameters that the SDK sets itself.
var reservedParameters = []string{
	"response_type", "client_id", "redirect_uri", "scope", "state", "nonce",
	"code_challenge", "code_challenge_method", "prompt", "login_hint", "ui_locales", "resource",
}

// SignInStart is returned by SignIn.Start.
type SignInStart struct {
	URL     string
	Pending *PendingSignIn
}

// SignInService implements the OAuth 2.1 Authorization Code + PKCE S256 sign-in flow.
type SignInService struct {
	client *Client
}

// SignOutService builds end-session URLs.
type SignOutService struct {
	client *Client
}

// AccountService provides the issuer's hosted account URL, userinfo, and account API calls.
//
// Account API calls require an account token—a token issued to a program for its own account
// using its own credentials, never an organization API key or a user's sign-in token. Obtain one
// with client.Machine.Token using the URL returned by Account.URL as the resource.
type AccountService struct {
	*AccountAPI
	client *Client
}

func randomBase64URL(n int) (string, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func pkceS256Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// Start generates a PKCE S256 verifier, state, and nonce, and returns the
// authorization URL plus the PendingSignIn state the app must store until Finish.
func (s *SignInService) Start(ctx context.Context, redirectURI string, opts *SignInOptions) (*SignInStart, error) {
	if redirectURI == "" {
		return nil, newError(ErrInvalidConfig, "redirect_uri is required")
	}
	if opts != nil {
		for _, name := range reservedParameters {
			if _, named := opts.ExtraParameters[name]; named {
				return nil, newError(ErrInvalidConfig, "extra parameters must not name "+name+", which the SDK sets itself")
			}
		}
	}
	doc, err := s.client.discovery(ctx)
	if err != nil {
		return nil, err
	}
	if doc.AuthorizationEndpoint == "" {
		return nil, newError(ErrDiscoveryFailed, "discovery document is missing authorization_endpoint")
	}

	u, err := url.Parse(doc.AuthorizationEndpoint)
	if err != nil {
		return nil, newError(ErrDiscoveryFailed, "invalid authorization_endpoint URL")
	}

	state, err := randomBase64URL(32)
	if err != nil {
		return nil, newError(ErrInvalidCallback, "failed to generate state")
	}
	nonce, err := randomBase64URL(32)
	if err != nil {
		return nil, newError(ErrInvalidCallback, "failed to generate nonce")
	}
	verifier, err := randomBase64URL(32)
	if err != nil {
		return nil, newError(ErrInvalidCallback, "failed to generate PKCE code verifier")
	}

	scopes := defaultScopes
	q := u.Query()
	if opts != nil {
		if len(opts.Scopes) > 0 {
			scopes = opts.Scopes
		}
		for name, value := range opts.ExtraParameters {
			q.Set(name, value)
		}
		if opts.Prompt != "" {
			q.Set("prompt", opts.Prompt)
		}
		// After ExtraParameters: an app may still send it there, and the option counts over it.
		if opts.InviteKey != "" {
			q.Set("za_invite_key", opts.InviteKey)
		}
		if opts.LoginHint != "" {
			q.Set("login_hint", opts.LoginHint)
		}
		if opts.UILocales != "" {
			q.Set("ui_locales", opts.UILocales)
		}
		if opts.Resource != "" {
			q.Set("resource", opts.Resource)
		}
	}

	q.Set("response_type", "code")
	q.Set("client_id", s.client.clientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", strings.Join(scopes, " "))
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", pkceS256Challenge(verifier))
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()

	pending := &PendingSignIn{
		State:        state,
		Nonce:        nonce,
		CodeVerifier: verifier,
		RedirectURI:  redirectURI,
		ExpiresAt:    s.client.now().Unix() + pendingLifetimeSec,
	}
	return &SignInStart{
		URL:     u.String(),
		Pending: pending,
	}, nil
}

// Finish validates the callback URL (including RFC 9207 iss and state), exchanges
// the authorization code with the PKCE verifier, and verifies the returned ID token.
func (s *SignInService) Finish(ctx context.Context, callbackURL string, pending *PendingSignIn) (*Session, error) {
	form := url.Values{}
	if err := setClientIP(ctx, form); err != nil {
		return nil, err
	}
	if pending == nil {
		return nil, newError(ErrInvalidCallback, "pending state is required")
	}
	if pending.ExpiresAt > 0 && s.client.now().Unix() >= pending.ExpiresAt {
		return nil, newError(ErrPendingExpired, "pending sign-in has expired")
	}
	if pending.State == "" || pending.Nonce == "" || pending.CodeVerifier == "" || pending.RedirectURI == "" {
		return nil, newError(ErrInvalidCallback, "pending state is incomplete")
	}

	u, err := url.Parse(callbackURL)
	if err != nil {
		return nil, newError(ErrInvalidCallback, "invalid callback URL")
	}
	q := u.Query()

	// RFC 9207: always verify the iss parameter on the callback.
	iss := q.Get("iss")
	if iss != s.client.issuer {
		return nil, newError(ErrInvalidIssuer, "callback iss parameter missing or does not match issuer")
	}

	// Constant-time state check.
	state := q.Get("state")
	if state == "" || subtle.ConstantTimeCompare([]byte(state), []byte(pending.State)) != 1 {
		return nil, newError(ErrInvalidState, "callback state does not match pending state")
	}

	if oauthErr := q.Get("error"); oauthErr != "" {
		refusal := newError(ErrInvalidCallback, callbackRefusal(oauthErr, q.Get("error_description")))
		refusal.OAuthError = oauthErr
		return nil, refusal
	}

	code := q.Get("code")
	if code == "" {
		return nil, newError(ErrInvalidCallback, "callback is missing authorization code")
	}

	doc, err := s.client.discovery(ctx)
	if err != nil {
		return nil, err
	}
	if doc.TokenEndpoint == "" {
		return nil, newError(ErrDiscoveryFailed, "discovery document is missing token_endpoint")
	}

	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", pending.RedirectURI)
	form.Set("code_verifier", pending.CodeVerifier)
	if s.client.credential == nil {
		// Public app: identify via client_id without a secret.
		form.Set("client_id", s.client.clientID)
	} else {
		if err := s.client.applyClientAuth(doc, form, nil); err != nil {
			return nil, err
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, doc.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, newError(ErrNetworkError, "failed to build token exchange request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	if s.client.credential != nil {
		s.client.applyClientAuthHeader(doc, req)
	}

	resp, err := s.client.noRedirect().Do(req)
	if err != nil {
		return nil, newError(ErrNetworkError, "token exchange request failed")
	}
	defer resp.Body.Close()

	reqID := requestIDFromHeader(resp.Header)
	body, tooLarge, err := readBoundedBody(resp.Body, maxWellKnownBytes)
	if err != nil || tooLarge {
		return nil, newHTTPError(ErrHTTPError, "token response unreadable or too large", resp.StatusCode, reqID)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, parseOAuthError(body, resp.StatusCode, reqID)
	}

	var tr tokenResponse
	if err := json.Unmarshal(body, &tr); err != nil {
		return nil, newHTTPError(ErrHTTPError, "invalid token response JSON", resp.StatusCode, reqID)
	}
	if tr.AccessToken == "" {
		return nil, newHTTPError(ErrInvalidToken, "token response missing access_token", resp.StatusCode, reqID)
	}
	if tr.ExpiresIn <= 0 {
		return nil, newHTTPError(ErrInvalidToken, "token response has invalid expires_in", resp.StatusCode, reqID)
	}
	if tr.IDToken == "" {
		return nil, newHTTPError(ErrInvalidToken, "token response missing id_token", resp.StatusCode, reqID)
	}
	if tr.SessionExp <= 0 {
		return nil, newHTTPError(ErrInvalidToken, "token response missing za_session_exp", resp.StatusCode, reqID)
	}

	claims, err := s.client.Tokens.VerifyIDToken(ctx, tr.IDToken, pending.Nonce)
	if err != nil {
		return nil, err
	}

	now := s.client.now().Unix()
	session := &Session{
		AccessToken:          tr.AccessToken,
		AccessTokenExpiresAt: now + tr.ExpiresIn,
		RefreshToken:         tr.RefreshToken,
		Subject:              claims.Subject,
		Issuer:               claims.Issuer,
		Claims:               claims,
		ExpiresAt:            tr.SessionExp,
	}
	if s.client.credential == nil {
		session.IDToken = tr.IDToken
	}
	return session, nil
}

// URL builds ZanAuth's end-session URL with client_id, plus id_token_hint when
// the session includes an ID token (public apps) to skip the confirmation prompt.
func (s *SignOutService) URL(ctx context.Context, session *Session, returnTo string) (string, error) {
	doc, err := s.client.discovery(ctx)
	if err != nil {
		return "", err
	}
	if doc.EndSessionEndpoint == "" {
		return "", newError(ErrDiscoveryFailed, "discovery document is missing end_session_endpoint")
	}

	u, err := url.Parse(doc.EndSessionEndpoint)
	if err != nil {
		return "", newError(ErrDiscoveryFailed, "invalid end_session_endpoint URL")
	}
	q := u.Query()
	q.Set("client_id", s.client.clientID)
	if returnTo != "" {
		if err := requireReturnURL(returnTo); err != nil {
			return "", newError(ErrInvalidConfig, "returnTo must be an absolute https URL (http only for localhost)")
		}
		q.Set("post_logout_redirect_uri", returnTo)
	}
	if session != nil && session.IDToken != "" && session.Issuer == s.client.issuer {
		q.Set("id_token_hint", session.IDToken)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// URL returns the issuer's hosted account page URL (za_account_endpoint).
func (s *AccountService) URL(ctx context.Context) (string, error) {
	doc, err := s.client.discovery(ctx)
	if err != nil {
		return "", err
	}
	if doc.ZAAccountEndpoint == "" {
		return "", newError(ErrDiscoveryFailed, "discovery document is missing za_account_endpoint")
	}
	return doc.ZAAccountEndpoint, nil
}

// Userinfo fetches the claims about the user represented by the given access token.
func (s *AccountService) Userinfo(ctx context.Context, accessToken string) (map[string]any, error) {
	if accessToken == "" {
		return nil, newError(ErrMissingCredential, "userinfo needs the person's access token")
	}
	doc, err := s.client.discovery(ctx)
	if err != nil {
		return nil, err
	}
	if doc.UserinfoEndpoint == "" {
		return nil, newError(ErrDiscoveryFailed, "discovery document is missing userinfo_endpoint")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, doc.UserinfoEndpoint, nil)
	if err != nil {
		return nil, newError(ErrNetworkError, "failed to build userinfo request")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("User-Agent", userAgent)

	// Do not follow redirects so the bearer token is never forwarded to another host.
	httpClient := s.client.noRedirect()
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, newError(ErrNetworkError, "userinfo request failed")
	}
	defer resp.Body.Close()

	reqID := requestIDFromHeader(resp.Header)
	body, tooLarge, err := readBoundedBody(resp.Body, maxWellKnownBytes)
	if err != nil || tooLarge {
		return nil, newHTTPError(ErrHTTPError, "userinfo answer unreadable or too large", resp.StatusCode, reqID)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, parseOAuthError(body, resp.StatusCode, reqID)
	}
	var claims map[string]any
	if err := json.Unmarshal(body, &claims); err != nil || claims == nil {
		return nil, newHTTPError(ErrHTTPError, "userinfo answer is not a JSON object", resp.StatusCode, reqID)
	}
	return claims, nil
}

// callbackRefusal formats the OAuth error and description returned on the callback.
func callbackRefusal(code, description string) string {
	if description == "" {
		return "authorization refused: " + code
	}
	return "authorization refused: " + code + ": " + description
}
