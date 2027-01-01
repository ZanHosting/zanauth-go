package zanauth

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

const (
	sessionCookieVersion byte  = 0x01
	sessionKeySize             = 32
	sessionNonceSize           = 12
	sessionTagSize             = 16
	pendingLifetimeSec   int64 = 7500
	defaultSessionCookie       = "za_session"
	defaultPendingCookie       = "za_pending"
)

// Session holds the user's tokens and expiry timestamps (Unix seconds).
type Session struct {
	AccessToken          string `json:"access_token"`
	AccessTokenExpiresAt int64  `json:"access_token_ends"`
	RefreshToken         string `json:"refresh_token"`
	Subject              string `json:"sub"`
	Issuer               string `json:"iss"`
	ExpiresAt            int64  `json:"ends"`
	// Claims from the verified ID token, set by SignIn.Finish and by a Refresh
	// that returns a new ID token. These claims are not stored in the cookie.
	Claims *Claims `json:"-"`
	// IDToken is the latest ID token, retained only for public apps (clients with no
	// client credential) so sign-out can pass id_token_hint and skip the confirmation
	// prompt. It is part of the session when you marshal it to JSON yourself; Seal
	// omits it from sealed session cookies.
	IDToken string `json:"id_token,omitempty"`
}

// PendingSignIn holds the short-lived state needed between SignIn.Start and SignIn.Finish.
type PendingSignIn struct {
	State        string `json:"state"`
	Nonce        string `json:"nonce"`
	CodeVerifier string `json:"code_verifier"`
	RedirectURI  string `json:"redirect_uri"`
	ExpiresAt    int64  `json:"ends"`
}

// Sealable is what Session.Seal accepts: a *Session or a *PendingSignIn.
type Sealable interface{ sealable() }

func (*Session) sealable()       {}
func (*PendingSignIn) sealable() {}

// GenerateSessionKey returns a new random 32-byte key for WithSessionKeys.
func GenerateSessionKey() []byte {
	key := make([]byte, sessionKeySize)
	_, _ = rand.Read(key) // crypto/rand.Read never returns an error
	return key
}

// SessionService seals, opens, and refreshes ZanAuth sessions.
type SessionService struct {
	client *Client
}

func validateKeys(keys [][]byte) error {
	if len(keys) == 0 {
		return newError(ErrInvalidConfig, "at least one 32-byte key is required")
	}
	for _, k := range keys {
		if len(k) != sessionKeySize {
			return newError(ErrInvalidConfig, "session key must be exactly 32 bytes")
		}
	}
	return nil
}

func sealPayload(plaintext []byte, cookieName string, keys [][]byte) (string, error) {
	if err := validateKeys(keys); err != nil {
		return "", err
	}
	if cookieName == "" {
		return "", newError(ErrInvalidConfig, "cookie name is required as AAD")
	}

	block, err := aes.NewCipher(keys[0])
	if err != nil {
		return "", newError(ErrInvalidKey, "failed to initialize AES-256 cipher")
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", newError(ErrInvalidKey, "failed to initialize AES-GCM")
	}

	nonce := make([]byte, sessionNonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", newError(ErrInvalidSession, "failed to generate random nonce")
	}

	sealed := gcm.Seal(nil, nonce, plaintext, []byte(cookieName))
	out := make([]byte, 1+sessionNonceSize+len(sealed))
	out[0] = sessionCookieVersion
	copy(out[1:1+sessionNonceSize], nonce)
	copy(out[1+sessionNonceSize:], sealed)
	return base64.RawURLEncoding.EncodeToString(out), nil
}

func openPayload(value string, cookieName string, keys [][]byte) ([]byte, error) {
	if err := validateKeys(keys); err != nil {
		return nil, err
	}
	if cookieName == "" {
		return nil, newError(ErrInvalidConfig, "cookie name is required as AAD")
	}
	raw, err := decodeBase64URLStrict(value)
	if err != nil {
		return nil, newError(ErrInvalidSession, "invalid cookie encoding")
	}
	minLen := 1 + sessionNonceSize + sessionTagSize
	if len(raw) < minLen {
		return nil, newError(ErrInvalidSession, "cookie value is too short")
	}
	if raw[0] != sessionCookieVersion {
		return nil, newError(ErrInvalidSession, "unsupported session cookie version")
	}

	nonce := raw[1 : 1+sessionNonceSize]
	ciphertext := raw[1+sessionNonceSize:]
	aad := []byte(cookieName)

	for _, k := range keys {
		block, err := aes.NewCipher(k)
		if err != nil {
			continue
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			continue
		}
		pt, err := gcm.Open(nil, nonce, ciphertext, aad)
		if err == nil {
			return pt, nil
		}
	}
	return nil, newError(ErrInvalidSession, "failed to decrypt session cookie")
}

// maxCookieValue is the maximum length of a single cookie value. Longer sessions
// are split across name and name.1 (at most two cookies, since many servers
// reject Cookie headers larger than 8 KB).
const maxCookieValue = 3800

// SealedCookies describes the cookies to set and clear in the browser for a session.
type SealedCookies struct {
	Cookies map[string]string // cookies to set, keyed by name (name, plus name.1 when split)
	Clear   []string          // leftover cookie names to expire from a previously split session
}

// Cookies returns a map of the request's cookies; when a name repeats,
// the first value wins, matching http.Request.Cookie.
func Cookies(r *http.Request) map[string]string {
	out := map[string]string{}
	for _, c := range r.Cookies() {
		if _, seen := out[c.Name]; !seen {
			out[c.Name] = c.Value
		}
	}
	return out
}

// Write sets and clears the session cookies, applying Path, Domain, Secure,
// HttpOnly, SameSite, and MaxAge from attributes.
func (s *SealedCookies) Write(w http.ResponseWriter, attributes http.Cookie) {
	for _, name := range slices.Sorted(maps.Keys(s.Cookies)) {
		cookie := attributes
		cookie.Name, cookie.Value = name, s.Cookies[name]
		http.SetCookie(w, &cookie)
	}
	for _, name := range s.Clear {
		cookie := attributes
		cookie.Name, cookie.Value, cookie.MaxAge = name, "", -1
		http.SetCookie(w, &cookie)
	}
}

// Seal encrypts a *Session or a *PendingSignIn into cross-language cookies using the first
// key. The cookie name is bound as AES-GCM additional authenticated data. Sessions too
// large for two cookies return ErrInvalidConfig and should be stored server-side.
func (s *SessionService) Seal(value Sealable, keys ...[]byte) (*SealedCookies, error) {
	name := s.client.sessionCookieName
	if _, pending := value.(*PendingSignIn); pending {
		name = s.client.pendingCookieName
	}
	return s.SealNamed(name, value, keys...)
}

// SealNamed is Seal with an explicit cookie name.
func (s *SessionService) SealNamed(cookieName string, value Sealable, keys ...[]byte) (*SealedCookies, error) {
	var payload any
	switch v := value.(type) {
	case *Session:
		if v == nil {
			return nil, newError(ErrInvalidSession, "session is nil")
		}
		// The cookie never holds the ID token, so seal a copy without it.
		cookie := *v
		cookie.IDToken = ""
		payload = &cookie
	case *PendingSignIn:
		if v == nil {
			return nil, newError(ErrInvalidCallback, "pending sign-in is nil")
		}
		payload = v
	default:
		return nil, newError(ErrInvalidSession, "there is nothing to seal")
	}
	effective := keys
	if len(effective) == 0 {
		effective = s.client.heldSessionKeys()
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return nil, newError(ErrInvalidSession, "failed to encode the cookie value")
	}
	sealed, err := sealPayload(b, cookieName, effective)
	if err != nil {
		return nil, err
	}
	second := cookieName + ".1"
	switch {
	case len(sealed) <= maxCookieValue:
		return &SealedCookies{Cookies: map[string]string{cookieName: sealed}, Clear: []string{second}}, nil
	case len(sealed) <= 2*maxCookieValue:
		return &SealedCookies{Cookies: map[string]string{cookieName: sealed[:maxCookieValue], second: sealed[maxCookieValue:]}, Clear: []string{}}, nil
	}
	return nil, newError(ErrInvalidConfig, "the organization's algorithm makes the session too large for cookies")
}

// Open decrypts a whole sealed value, trying each key in order. It returns
// ErrTokenExpired past the session's ExpiresAt.
func (s *SessionService) Open(value string, keys ...[]byte) (*Session, error) {
	return s.OpenNamed(s.client.sessionCookieName, value, keys...)
}

// OpenCookies decrypts a session from a request's cookie map (from Cookies),
// reassembling the parts of a split session automatically.
func (s *SessionService) OpenCookies(cookies map[string]string, keys ...[]byte) (*Session, error) {
	name := s.client.sessionCookieName
	return s.OpenNamed(name, joinCookies(cookies, name), keys...)
}

// joinCookies reassembles a split sealed cookie value from name and name.1,
// returning "" if the first cookie is missing.
func joinCookies(cookies map[string]string, name string) string {
	if cookies[name] == "" {
		return ""
	}
	return cookies[name] + cookies[name+".1"]
}

// OpenNamed decrypts a sealed session cookie bound to an explicit cookie name.
func (s *SessionService) OpenNamed(cookieName, value string, keys ...[]byte) (*Session, error) {
	effective := keys
	if len(effective) == 0 {
		effective = s.client.heldSessionKeys()
	}
	if value == "" {
		return nil, newError(ErrInvalidSession, "there is no session cookie")
	}
	if len(value) > 2*maxCookieValue {
		return nil, newError(ErrInvalidSession, "cookie value is too long")
	}
	pt, err := openPayload(value, cookieName, effective)
	if err != nil {
		return nil, err
	}
	var sess Session
	if err := json.Unmarshal(pt, &sess); err != nil {
		return nil, newError(ErrInvalidSession, "invalid session JSON")
	}
	if sess.ExpiresAt <= 0 || s.client.now().Unix() >= sess.ExpiresAt {
		return nil, newError(ErrTokenExpired, "session has expired")
	}
	return &sess, nil
}

// OpenPending decrypts a pending sign-in cookie value.
func (s *SessionService) OpenPending(cookieValue string, keys ...[]byte) (*PendingSignIn, error) {
	return s.OpenPendingNamed(s.client.pendingCookieName, cookieValue, keys...)
}

// OpenPendingNamed decrypts a pending sign-in cookie bound to an explicit cookie name.
func (s *SessionService) OpenPendingNamed(cookieName, cookieValue string, keys ...[]byte) (*PendingSignIn, error) {
	effective := keys
	if len(effective) == 0 {
		effective = s.client.heldSessionKeys()
	}
	pt, err := openPayload(cookieValue, cookieName, effective)
	if err != nil {
		return nil, err
	}
	var p PendingSignIn
	if err := json.Unmarshal(pt, &p); err != nil {
		return nil, newError(ErrInvalidSession, "invalid pending state JSON")
	}
	if p.ExpiresAt <= 0 || s.client.now().Unix() >= p.ExpiresAt {
		return nil, newError(ErrPendingExpired, "pending sign-in has expired")
	}
	return &p, nil
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
	Scope        string `json:"scope"`
	SessionExp   int64  `json:"za_session_exp,omitempty"`
}

// Refresh exchanges the session's refresh token at the issuer's token_endpoint
// and returns the updated Session (preserving the existing refresh token if
// the server did not rotate it).
func (s *SessionService) Refresh(ctx context.Context, sess *Session) (*Session, error) {
	if sess == nil || sess.RefreshToken == "" {
		return nil, newError(ErrInvalidSession, "session has no refresh token")
	}
	form := url.Values{}
	if err := setClientIP(ctx, form); err != nil {
		return nil, err
	}
	doc, err := s.client.discovery(ctx)
	if err != nil {
		return nil, err
	}
	if doc.TokenEndpoint == "" {
		return nil, newError(ErrDiscoveryFailed, "discovery document is missing token_endpoint")
	}

	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", sess.RefreshToken)
	if s.client.credential == nil {
		// Public app: identify via client_id without a secret.
		form.Set("client_id", s.client.clientID)
	} else if err := s.client.applyClientAuth(doc, form, nil); err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, doc.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, newError(ErrNetworkError, "failed to build refresh request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	s.client.applyClientAuthHeader(doc, req)

	resp, err := s.client.noRedirect().Do(req)
	if err != nil {
		return nil, newError(ErrNetworkError, "refresh request failed")
	}
	defer resp.Body.Close()

	reqID := requestIDFromHeader(resp.Header)
	body, tooLarge, err := readBoundedBody(resp.Body, maxWellKnownBytes)
	if err != nil || tooLarge {
		return nil, newHTTPError(ErrHTTPError, "refresh response unreadable or too large", resp.StatusCode, reqID)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, parseOAuthError(body, resp.StatusCode, reqID)
	}

	var tr tokenResponse
	if err := json.Unmarshal(body, &tr); err != nil {
		return nil, newHTTPError(ErrHTTPError, "invalid refresh response JSON", resp.StatusCode, reqID)
	}
	if tr.AccessToken == "" {
		return nil, newHTTPError(ErrInvalidToken, "refresh response missing access_token", resp.StatusCode, reqID)
	}
	if tr.ExpiresIn <= 0 {
		return nil, newHTTPError(ErrInvalidToken, "refresh response has invalid expires_in", resp.StatusCode, reqID)
	}
	var claims *Claims
	if tr.IDToken != "" {
		if claims, err = s.sameSubject(ctx, sess, tr.IDToken); err != nil {
			return nil, err
		}
	}

	now := s.client.now().Unix()
	next := &Session{
		AccessToken:          tr.AccessToken,
		AccessTokenExpiresAt: now + tr.ExpiresIn,
		RefreshToken:         tr.RefreshToken,
		Subject:              sess.Subject,
		Issuer:               sess.Issuer,
		ExpiresAt:            sess.ExpiresAt,
		Claims:               claims,
	}
	if s.client.credential == nil {
		next.IDToken = sess.IDToken
		if tr.IDToken != "" {
			next.IDToken = tr.IDToken
		}
	}
	if next.RefreshToken == "" {
		next.RefreshToken = sess.RefreshToken
	}
	if tr.SessionExp > 0 {
		next.ExpiresAt = tr.SessionExp
	}
	return next, nil
}

// sameSubject verifies a refreshed ID token and confirms it belongs to the same
// subject and issuer as the existing session, as required by OpenID Connect Core 12.2.
func (s *SessionService) sameSubject(ctx context.Context, sess *Session, idToken string) (*Claims, error) {
	claims, err := s.client.Tokens.checkIDToken(ctx, idToken)
	if err != nil {
		return nil, err
	}
	if sess.Subject == "" || claims.Issuer != sess.Issuer || claims.Subject != sess.Subject {
		return nil, newError(ErrSubjectMismatch, "the refreshed ID token is for another subject or issuer")
	}
	return claims, nil
}
