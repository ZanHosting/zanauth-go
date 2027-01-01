package zanauth

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
)

const (
	machineRefreshMarginSec int64 = 20
	assertionLifetimeSec    int64 = 50
	jwtBearerAssertionType        = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
)

// AccessToken holds a machine-to-machine access token and its expiry time.
type AccessToken struct {
	Token     string
	TokenType string
	ExpiresAt int64
	Scope     string
	Resource  string
}

// MachineService obtains and caches OAuth 2.0 client_credentials access tokens.
type MachineService struct {
	client *Client
	mu     sync.Mutex
	cache  map[string]*AccessToken
}

func machineCacheKey(scopes []string, resource string) string {
	sorted := make([]string, 0, len(scopes))
	for _, s := range scopes {
		s = strings.TrimSpace(s)
		if s != "" {
			sorted = append(sorted, s)
		}
	}
	sort.Strings(sorted)
	return resource + "\x00" + strings.Join(sorted, " ")
}

// Token returns a cached client_credentials access token if it has more than
// 20 seconds remaining, otherwise requests a new one from the token endpoint.
func (m *MachineService) Token(ctx context.Context, scopes []string, resource string) (*AccessToken, error) {
	if m.client.credential == nil {
		return nil, newError(ErrMissingCredential, "machine token requires a client credential")
	}

	key := machineCacheKey(scopes, resource)
	now := m.client.now().Unix()

	m.mu.Lock()
	if cached, ok := m.cache[key]; ok && cached.ExpiresAt-now > machineRefreshMarginSec {
		out := *cached
		m.mu.Unlock()
		return &out, nil
	}
	m.mu.Unlock()

	doc, err := m.client.discovery(ctx)
	if err != nil {
		return nil, err
	}
	if doc.TokenEndpoint == "" {
		return nil, newError(ErrDiscoveryFailed, "discovery document is missing token_endpoint")
	}

	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	if resource != "" {
		form.Set("resource", resource)
	}
	if len(scopes) > 0 {
		trimmed := make([]string, 0, len(scopes))
		for _, s := range scopes {
			s = strings.TrimSpace(s)
			if s != "" {
				trimmed = append(trimmed, s)
			}
		}
		if len(trimmed) > 0 {
			form.Set("scope", strings.Join(trimmed, " "))
		}
	}

	if err := m.client.applyClientAuth(doc, form, nil); err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, doc.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, newError(ErrNetworkError, "failed to build client_credentials request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	m.client.applyClientAuthHeader(doc, req)

	resp, err := m.client.noRedirect().Do(req)
	if err != nil {
		return nil, newError(ErrNetworkError, "client_credentials request failed")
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

	tokType := tr.TokenType
	if tokType == "" {
		tokType = "Bearer"
	}
	tok := &AccessToken{
		Token:     tr.AccessToken,
		TokenType: tokType,
		ExpiresAt: m.client.now().Unix() + tr.ExpiresIn,
		Scope:     tr.Scope,
		Resource:  resource,
	}

	m.mu.Lock()
	if m.cache == nil {
		m.cache = make(map[string]*AccessToken)
	}
	m.cache[key] = tok
	out := *tok
	m.mu.Unlock()
	return &out, nil
}

// drop removes a cached token if it still matches token (for example after an API 401).
func (m *MachineService) drop(scopes []string, resource, token string) {
	key := machineCacheKey(scopes, resource)
	m.mu.Lock()
	if cached, ok := m.cache[key]; ok && subtle.ConstantTimeCompare([]byte(cached.Token), []byte(token)) == 1 {
		delete(m.cache, key)
	}
	m.mu.Unlock()
}
