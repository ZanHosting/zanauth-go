package zanauth

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

const (
	// clockLeewaySeconds is the leeway, in seconds, for iat and nbf.
	// exp is always strict (no leeway).
	clockLeewaySeconds int64 = 30

	// maxTokenBytes bounds parsing work before splitting or decoding
	// an untrusted compact JWT.
	maxTokenBytes = 64 * 1024
)

// Claims contains the verified claims of an access token or ID token.
type Claims struct {
	Issuer    string         `json:"iss"`
	Subject   string         `json:"sub"`
	Audience  []string       `json:"aud"`
	ExpiresAt int64          `json:"exp"`
	NotBefore int64          `json:"nbf,omitempty"`
	IssuedAt  int64          `json:"iat,omitempty"`
	TokenID   string         `json:"jti,omitempty"`
	ClientID  string         `json:"client_id,omitempty"`
	Scope     string         `json:"scope,omitempty"`
	Raw       map[string]any `json:"-"`
}

// HasScope reports whether the token was granted the named scope.
func (c *Claims) HasScope(name string) bool {
	return c != nil && slices.Contains(strings.Fields(c.Scope), name)
}

// Introspection is the answer to an RFC 7662 introspection request. Raw holds every
// field ZanAuth sent.
type Introspection struct {
	Active    bool           `json:"active"`
	Subject   string         `json:"sub,omitempty"`
	ClientID  string         `json:"client_id,omitempty"`
	Scope     string         `json:"scope,omitempty"`
	ExpiresAt int64          `json:"exp,omitempty"`
	Raw       map[string]any `json:"-"`
}

// TokensService handles local JWT verification and RFC 7662 introspection.
type TokensService struct {
	client *Client
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ,omitempty"`
	Kid string `json:"kid,omitempty"`
	// Set when the header has a crit member, whatever its value.
	hasCrit bool
}

type parsedJWT struct {
	header       jwtHeader
	claims       map[string]any
	signingInput []byte
	signature    []byte
}

func parseCompactJWT(token string) (*parsedJWT, error) {
	if len(token) > maxTokenBytes {
		return nil, newError(ErrTokenMalformed, "token exceeds maximum allowed size")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, newError(ErrTokenMalformed, "token must have three dot-separated segments")
	}
	hb, err := decodeBase64URLStrict(parts[0])
	if err != nil {
		return nil, newError(ErrTokenMalformed, "invalid token header encoding")
	}
	pb, err := decodeBase64URLStrict(parts[1])
	if err != nil {
		return nil, newError(ErrTokenMalformed, "invalid token payload encoding")
	}
	sb, err := decodeBase64URLStrict(parts[2])
	if err != nil {
		return nil, newError(ErrTokenMalformed, "invalid token signature encoding")
	}

	var header map[string]any
	if err := json.Unmarshal(hb, &header); err != nil || header == nil || loneSurrogate(hb) {
		return nil, newError(ErrTokenMalformed, "invalid token header JSON")
	}
	var payload map[string]any
	if err := json.Unmarshal(pb, &payload); err != nil || payload == nil || loneSurrogate(pb) {
		return nil, newError(ErrTokenMalformed, "invalid token payload JSON")
	}
	// A member that is no string counts as missing, except typ: a typ of another kind is a wrong typ.
	hdr := jwtHeader{Alg: claimString(header, "alg"), Typ: claimString(header, "typ"), Kid: claimString(header, "kid")}
	if header["typ"] != nil && hdr.Typ == "" {
		hdr.Typ = "not a string"
	}
	_, hdr.hasCrit = header["crit"]
	if hdr.Alg == "" {
		return nil, newError(ErrTokenMalformed, "token header is missing alg")
	}

	return &parsedJWT{
		header:       hdr,
		claims:       payload,
		signingInput: []byte(parts[0] + "." + parts[1]),
		signature:    sb,
	}, nil
}

// loneSurrogate reports whether JSON escapes half a surrogate pair, such as "\ud800". encoding/json reads it as
// U+FFFD without a word; it is no text, and the other SDKs refuse it.
func loneSurrogate(text []byte) bool {
	code := func(at int) int64 {
		if at+6 > len(text) || text[at] != '\\' || text[at+1] != 'u' {
			return 0
		}
		value, err := strconv.ParseInt(string(text[at+2:at+6]), 16, 32)
		if err != nil {
			return 0
		}
		return value
	}
	// A backslash stands only inside a string, so the text can be read without following its structure.
	for at := 0; at < len(text); at++ {
		if text[at] != '\\' {
			continue
		}
		switch value := code(at); {
		case value >= 0xD800 && value <= 0xDBFF:
			if low := code(at + 6); low < 0xDC00 || low > 0xDFFF {
				return true
			}
			at += 11
		case value >= 0xDC00 && value <= 0xDFFF:
			return true
		default:
			at++ // the escaped character, such as a second backslash
		}
	}
	return false
}

func claimString(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok {
		return ""
	}
	s, _ := v.(string)
	return s
}

func claimInt64(m map[string]any, key string) (int64, bool) {
	v, ok := m[key]
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case float64:
		if n != float64(int64(n)) {
			return 0, false
		}
		return int64(n), true
	case json.Number:
		i, err := n.Int64()
		if err != nil {
			return 0, false
		}
		return i, true
	default:
		return 0, false
	}
}

func claimAudience(m map[string]any) ([]string, bool) {
	v, ok := m["aud"]
	if !ok {
		return nil, false
	}
	switch a := v.(type) {
	case string:
		if a == "" {
			return nil, false
		}
		return []string{a}, true
	case []any:
		out := make([]string, 0, len(a))
		for _, item := range a {
			s, ok := item.(string)
			if !ok || s == "" {
				return nil, false
			}
			out = append(out, s)
		}
		if len(out) == 0 {
			return nil, false
		}
		return out, true
	default:
		return nil, false
	}
}

func audienceContains(aud []string, expected string) bool {
	for _, a := range aud {
		if a == expected {
			return true
		}
	}
	return false
}

// VerifyAccessToken verifies an RFC 9068 access token (typ: "at+jwt") locally
// using the issuer's discovery metadata and cached JWKS.
func (s *TokensService) VerifyAccessToken(ctx context.Context, token, audience string) (*Claims, error) {
	if token == "" {
		return nil, newError(ErrTokenMalformed, "access token is empty")
	}
	if audience == "" {
		return nil, newError(ErrInvalidConfig, "expected audience is empty")
	}

	parsed, err := parseCompactJWT(token)
	if err != nil {
		return nil, err
	}

	if !strings.EqualFold(parsed.header.Typ, "at+jwt") && !strings.EqualFold(parsed.header.Typ, "application/at+jwt") {
		return nil, newError(ErrInvalidTokenType, "access token must have typ at+jwt or application/at+jwt")
	}

	claims, err := s.client.verifyJWT(ctx, parsed, audience)
	if err != nil {
		return nil, err
	}
	return claims, nil
}

// VerifyIDToken verifies an OpenID Connect ID token locally using the issuer's
// discovery metadata and cached JWKS.
func (s *TokensService) VerifyIDToken(ctx context.Context, token, nonce string) (*Claims, error) {
	if nonce == "" {
		return nil, newError(ErrInvalidConfig, "expected nonce is empty")
	}
	claims, err := s.checkIDToken(ctx, token)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(claimString(claims.Raw, "nonce")), []byte(nonce)) != 1 {
		return nil, newError(ErrInvalidNonce, "ID token nonce does not match expected nonce")
	}
	return claims, nil
}

// checkIDToken runs all ID token checks except the nonce check, since refreshed
// ID tokens are not required to echo the original nonce.
func (s *TokensService) checkIDToken(ctx context.Context, token string) (*Claims, error) {
	if token == "" {
		return nil, newError(ErrTokenMalformed, "ID token is empty")
	}

	parsed, err := parseCompactJWT(token)
	if err != nil {
		return nil, err
	}

	if parsed.header.Typ != "" && !strings.EqualFold(parsed.header.Typ, "JWT") {
		return nil, newError(ErrInvalidTokenType, "invalid typ header for ID token")
	}

	claims, err := s.client.verifyJWT(ctx, parsed, s.client.clientID)
	if err != nil {
		return nil, err
	}

	// OpenID Connect Core 3.1.3.7: when aud holds multiple values, azp must
	// be present and match the client_id.
	if len(claims.Audience) > 1 {
		azp := claimString(parsed.claims, "azp")
		if azp == "" || subtle.ConstantTimeCompare([]byte(azp), []byte(s.client.clientID)) != 1 {
			return nil, newError(ErrInvalidAudience, "ID token with multiple audiences must have matching azp claim")
		}
	}
	return claims, nil
}

func (c *Client) verifyJWT(ctx context.Context, parsed *parsedJWT, expectedAud string) (*Claims, error) {
	alg := parsed.header.Alg
	if alg == "" {
		return nil, newError(ErrTokenMalformed, "token header is missing alg")
	}
	if strings.EqualFold(alg, "none") {
		return nil, newError(ErrAlgorithmNotAllowed, "algorithm none is never accepted")
	}

	doc, err := c.discovery(ctx)
	if err != nil {
		return nil, err
	}
	if !doc.allowsAlg(alg) {
		return nil, newError(ErrAlgorithmNotAllowed, "signing algorithm is not allowed by discovery")
	}
	if !isSupportedAlg(alg) {
		return nil, newError(ErrUnsupportedAlg, "unsupported signing algorithm: "+alg)
	}
	// RFC 7515 4.1.11: a critical extension the reader doesn't support makes the token invalid.
	if parsed.header.hasCrit {
		return nil, newError(ErrInvalidToken, "JWT header has critical extensions (crit), and this SDK supports none.")
	}

	// Claim checks before any JWKS refetch.
	iss := claimString(parsed.claims, "iss")
	if iss != c.issuer {
		return nil, newError(ErrInvalidIssuer, "token issuer does not match expected issuer")
	}

	aud, ok := claimAudience(parsed.claims)
	if !ok || !audienceContains(aud, expectedAud) {
		return nil, newError(ErrInvalidAudience, "token audience does not match expected audience")
	}

	nowUnix := c.now().Unix()
	exp, ok := claimInt64(parsed.claims, "exp")
	if !ok {
		return nil, newError(ErrInvalidToken, "token is missing numeric exp claim")
	}
	// Strict exp: no leeway.
	if nowUnix >= exp {
		return nil, newError(ErrTokenExpired, "token has expired")
	}

	var nbf int64
	if v, has := claimInt64(parsed.claims, "nbf"); has {
		if nowUnix+clockLeewaySeconds < v {
			return nil, newError(ErrTokenNotYetValid, "token is not yet valid (nbf)")
		}
		nbf = v
	}

	iat, ok := claimInt64(parsed.claims, "iat")
	if !ok {
		return nil, newError(ErrInvalidToken, "token is missing numeric iat claim")
	}
	if nowUnix+clockLeewaySeconds < iat {
		return nil, newError(ErrTokenNotYetValid, "token issued in the future (iat)")
	}

	sub := claimString(parsed.claims, "sub")
	if sub == "" {
		return nil, newError(ErrInvalidToken, "token is missing the sub claim")
	}

	if parsed.header.Kid == "" {
		return nil, newError(ErrTokenMalformed, "token header is missing kid")
	}

	key, err := c.lookupJWK(ctx, parsed.header.Kid)
	if err != nil {
		return nil, err
	}

	valid, err := verifySignature(alg, key, parsed.signingInput, parsed.signature)
	if err != nil {
		return nil, err
	}
	if !valid {
		return nil, newError(ErrInvalidSignature, "token signature verification failed")
	}

	return &Claims{
		Issuer:    iss,
		Subject:   sub,
		Audience:  aud,
		ExpiresAt: exp,
		NotBefore: nbf,
		IssuedAt:  iat,
		TokenID:   claimString(parsed.claims, "jti"),
		ClientID:  claimString(parsed.claims, "client_id"),
		Scope:     claimString(parsed.claims, "scope"),
		Raw:       parsed.claims,
	}, nil
}

// Introspect performs an RFC 7662 token introspection request against the issuer's
// introspection_endpoint. In ZanAuth, introspection is for static API keys;
// JWT access tokens are verified locally with VerifyAccessToken.
func (s *TokensService) Introspect(ctx context.Context, staticKey string) (*Introspection, error) {
	if staticKey == "" {
		return nil, newError(ErrTokenMalformed, "static key is empty")
	}
	form := url.Values{}
	if err := setClientIP(ctx, form); err != nil {
		return nil, err
	}
	doc, err := s.client.discovery(ctx)
	if err != nil {
		return nil, err
	}
	if doc.IntrospectionEndpoint == "" {
		return nil, newError(ErrDiscoveryFailed, "discovery document is missing introspection_endpoint")
	}

	form.Set("token", staticKey)
	if err := s.client.applyClientAuth(doc, form, nil); err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, doc.IntrospectionEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, newError(ErrNetworkError, "failed to build introspection request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	s.client.applyClientAuthHeader(doc, req)

	resp, err := s.client.noRedirect().Do(req)
	if err != nil {
		return nil, newError(ErrNetworkError, "introspection request failed")
	}
	defer resp.Body.Close()

	reqID := requestIDFromHeader(resp.Header)
	body, tooLarge, err := readBoundedBody(resp.Body, maxWellKnownBytes)
	if err != nil || tooLarge {
		return nil, newHTTPError(ErrHTTPError, "introspection response unreadable or too large", resp.StatusCode, reqID)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, parseOAuthError(body, resp.StatusCode, reqID)
	}

	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil || raw == nil {
		return nil, newHTTPError(ErrHTTPError, "invalid introspection response JSON", resp.StatusCode, reqID)
	}
	active, _ := raw["active"].(bool)
	exp, _ := claimInt64(raw, "exp")
	return &Introspection{
		Active:    active,
		Subject:   claimString(raw, "sub"),
		ClientID:  claimString(raw, "client_id"),
		Scope:     claimString(raw, "scope"),
		ExpiresAt: exp,
		Raw:       raw,
	}, nil
}
