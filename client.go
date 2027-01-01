package zanauth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

func requireHTTPSURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return newError(ErrInvalidConfig, "URL must include scheme and host")
	}
	if u.Scheme != "https" {
		return newError(ErrInvalidConfig, "URL must use https scheme")
	}
	return nil
}

// requireReturnURL behaves like requireHTTPSURL, except it allows plain HTTP for
// loopback addresses (localhost, 127.0.0.1, or ::1) during local development.
func requireReturnURL(raw string) error {
	if u, err := url.Parse(raw); err == nil && u.Scheme == "http" {
		switch u.Hostname() {
		case "localhost", "127.0.0.1", "::1":
			return nil
		}
	}
	return requireHTTPSURL(raw)
}

// Credential authenticates a confidential client or machine client.
// Use SecretCredential for a client secret, PrivateKeyCredential for
// private_key_jwt (RFC 7523), or nil for a public app.
type Credential interface {
	isZanAuthCredential()
}

// Secrets are held in functions here and in Client: fmt shows a function as an address under every verb, and
// would follow a pointer under a verb that doesn't fit it.
type secretCredential struct {
	secret func() string
}

func (secretCredential) isZanAuthCredential() {}

// SecretCredential authenticates using a client_secret.
func SecretCredential(secret string) Credential {
	return secretCredential{secret: func() string { return secret }}
}

type privateKeyCredential struct {
	key func() any
	alg string
	kid string
}

func (privateKeyCredential) isZanAuthCredential() {}

// PrivateKeyCredential authenticates using RFC 7523 private_key_jwt.
// key must be one of ed25519.PrivateKey, *ecdsa.PrivateKey (P-256 or P-384),
// *rsa.PrivateKey, or *mldsa.PrivateKey. If alg is empty it is inferred from key.
func PrivateKeyCredential(key any, alg, kid string) Credential {
	return privateKeyCredential{key: func() any { return key }, alg: alg, kid: kid}
}

// Option configures a Client.
type Option func(*Client) error

// WithHTTPClient sets a custom *http.Client for outbound requests.
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) error {
		if hc == nil {
			return newError(ErrInvalidConfig, "http client must not be nil")
		}
		c.httpClient = hc
		return nil
	}
}

// WithClock overrides the clock used for expiry checks and cache rate-limiting.
func WithClock(now func() time.Time) Option {
	return func(c *Client) error {
		if now == nil {
			return newError(ErrInvalidConfig, "clock function must not be nil")
		}
		c.now = now
		return nil
	}
}

// WithSessionKeys configures one or more 32-byte AES-256-GCM keys for session
// cookies. Seal uses the first key; Open tries each in order for rotation.
func WithSessionKeys(keys ...[]byte) Option {
	return func(c *Client) error {
		if err := validateKeys(keys); err != nil {
			return err
		}
		copied := make([][]byte, len(keys))
		for i, k := range keys {
			copied[i] = slices.Clone(k)
		}
		c.sessionKeys = func() [][]byte { return copied }
		return nil
	}
}

// WithCookieNames overrides the session and pending cookie names used as AAD.
func WithCookieNames(sessionCookie, pendingCookie string) Option {
	return func(c *Client) error {
		if sessionCookie == "" || pendingCookie == "" {
			return newError(ErrInvalidConfig, "cookie names must be non-empty")
		}
		c.sessionCookieName = sessionCookie
		c.pendingCookieName = pendingCookie
		return nil
	}
}

// Client is the single entry point to ZanAuth for one issuer address.
// An app serving multiple issuer hostnames creates one Client per issuer.
type Client struct {
	issuer            string
	clientID          string
	credential        Credential
	httpClient        *http.Client
	now               func() time.Time
	sessionKeys       func() [][]byte
	sessionCookieName string
	pendingCookieName string
	apiURL            string
	apiToken          func(context.Context) (string, error)

	doc  cached[*discoveryDocument]
	jwks cached[map[string]jsonWebKey]

	SignIn  *SignInService
	Session *SessionService
	SignOut *SignOutService
	Tokens  *TokensService
	Request *RequestService
	Machine *MachineService
	Account *AccountService
	// API exposes the customer-area API generated from ZanAuth's OpenAPI specification.
	API *API
}

// NewClient constructs a ZanAuth Client for one issuer URL and client_id.
// Pass nil for credential when configuring a public app (SPA, mobile, CLI).
func NewClient(issuer, clientID string, credential Credential, opts ...Option) (*Client, error) {
	normIss := normalizeIssuer(issuer)
	if normIss == "" {
		return nil, newError(ErrInvalidConfig, "issuer is required")
	}
	u, err := url.Parse(normIss)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, newError(ErrInvalidConfig, "issuer must be a valid URL with scheme and host")
	}
	if u.Scheme != "https" {
		return nil, newError(ErrInvalidConfig, "issuer must use https scheme")
	}
	if clientID == "" {
		return nil, newError(ErrInvalidConfig, "client_id is required")
	}

	c := &Client{
		issuer:            normIss,
		clientID:          clientID,
		credential:        credential,
		httpClient:        &http.Client{Timeout: 10 * time.Second},
		now:               time.Now,
		sessionCookieName: defaultSessionCookie,
		pendingCookieName: defaultPendingCookie,
		apiURL:            defaultAPIURL,
	}
	for _, opt := range opts {
		if opt != nil {
			if err := opt(c); err != nil {
				return nil, err
			}
		}
	}

	c.SignIn = &SignInService{client: c}
	c.Session = &SessionService{client: c}
	c.SignOut = &SignOutService{client: c}
	c.Tokens = &TokensService{client: c}
	c.Request = &RequestService{client: c}
	c.Machine = &MachineService{client: c}
	c.Account = &AccountService{AccountAPI: newAccountAPI(c), client: c}
	c.API = newAPI(c)
	return c, nil
}

// noRedirect is the client for calls that carry a secret or a token: a redirect is the answer, not followed.
func (c *Client) noRedirect() *http.Client {
	hc := *c.httpClient
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &hc
}

// heldSessionKeys are the keys WithSessionKeys configured, or none.
func (c *Client) heldSessionKeys() [][]byte {
	if c.sessionKeys == nil {
		return nil
	}
	return c.sessionKeys()
}

// Issuer returns the normalized issuer URL configured on this Client.
func (c *Client) Issuer() string { return c.issuer }

// ClientID returns the client_id configured on this Client.
func (c *Client) ClientID() string { return c.clientID }

func (c *Client) useBasicAuth(doc *discoveryDocument) bool {
	_, isSecret := c.credential.(secretCredential)
	if !isSecret {
		return false
	}
	if doc == nil || len(doc.TokenEndpointAuthMethodsSupported) == 0 {
		return true
	}
	for _, m := range doc.TokenEndpointAuthMethodsSupported {
		if m == "client_secret_basic" {
			return true
		}
	}
	return false
}

func (c *Client) applyClientAuth(doc *discoveryDocument, form url.Values, _ http.Header) error {
	if c.credential == nil {
		return newError(ErrMissingCredential, "client credential is required")
	}
	switch cred := c.credential.(type) {
	case secretCredential:
		if cred.secret() == "" {
			return newError(ErrMissingCredential, "client secret is empty")
		}
		if !c.useBasicAuth(doc) {
			form.Set("client_id", c.clientID)
			form.Set("client_secret", cred.secret())
		}
		return nil
	case privateKeyCredential:
		alg := cred.alg
		if alg == "" {
			var err error
			alg, err = inferAlg(cred.key())
			if err != nil {
				return err
			}
		}
		if doc != nil && len(doc.TokenEndpointAuthSigningAlgValues) > 0 {
			if !slices.Contains(doc.TokenEndpointAuthSigningAlgValues, alg) {
				return newError(ErrAlgorithmNotAllowed, "client assertion algorithm is not allowed by discovery")
			}
		}
		now := c.now().Unix()
		jti, err := randomBase64URL(16)
		if err != nil {
			return newError(ErrInvalidKey, "failed to generate assertion jti")
		}
		aud := ""
		if doc != nil {
			aud = doc.TokenEndpoint
		}
		assertion, err := signJWT(alg, cred.kid, cred.key(), nil, map[string]any{
			"iss": c.clientID,
			"sub": c.clientID,
			"aud": aud,
			"jti": jti,
			"iat": now,
			"exp": now + assertionLifetimeSec,
		})
		if err != nil {
			return err
		}
		form.Set("client_id", c.clientID)
		form.Set("client_assertion_type", jwtBearerAssertionType)
		form.Set("client_assertion", assertion)
		return nil
	default:
		return newError(ErrMissingCredential, "unsupported credential type")
	}
}

func (c *Client) applyClientAuthHeader(doc *discoveryDocument, req *http.Request) {
	if cred, ok := c.credential.(secretCredential); ok && c.useBasicAuth(doc) {
		req.SetBasicAuth(url.QueryEscape(c.clientID), url.QueryEscape(cred.secret()))
	}
}

func parseOAuthError(body []byte, status int, reqID string) *Error {
	var oe struct {
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	if err := json.Unmarshal(body, &oe); err == nil && oe.Error != "" {
		msg := oe.Error
		if oe.ErrorDescription != "" {
			msg = oe.Error + ": " + oe.ErrorDescription
		}
		refusal := newHTTPError(ErrOAuthError, msg, status, reqID)
		refusal.OAuthError = oe.Error
		return refusal
	}
	return newHTTPError(ErrHTTPError, strings.TrimSpace("oauth endpoint returned error status"), status, reqID)
}
