package zanauth

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

const (
	discoveryPath     = "/.well-known/openid-configuration"
	maxWellKnownBytes = 256 * 1024
)

// discoveryDocument holds the OpenID Connect Discovery metadata for an issuer.
type discoveryDocument struct {
	Issuer                                 string   `json:"issuer"`
	AuthorizationEndpoint                  string   `json:"authorization_endpoint"`
	TokenEndpoint                          string   `json:"token_endpoint"`
	IntrospectionEndpoint                  string   `json:"introspection_endpoint,omitempty"`
	UserinfoEndpoint                       string   `json:"userinfo_endpoint,omitempty"`
	EndSessionEndpoint                     string   `json:"end_session_endpoint,omitempty"`
	ZAAccountEndpoint                      string   `json:"za_account_endpoint,omitempty"`
	JWKSURI                                string   `json:"jwks_uri"`
	IDTokenSigningAlgValuesSupported       []string `json:"id_token_signing_alg_values_supported,omitempty"`
	CodeChallengeMethodsSupported          []string `json:"code_challenge_methods_supported,omitempty"`
	TokenEndpointAuthMethodsSupported      []string `json:"token_endpoint_auth_methods_supported,omitempty"`
	TokenEndpointAuthSigningAlgValues      []string `json:"token_endpoint_auth_signing_alg_values_supported,omitempty"`
	UILocalesSupported                     []string `json:"ui_locales_supported,omitempty"`
	AuthorizationResponseIssParamSupported bool     `json:"authorization_response_iss_parameter_supported,omitempty"`
}

func (d *discoveryDocument) allowsAlg(alg string) bool {
	if alg == "" || strings.EqualFold(alg, "none") {
		return false
	}
	if len(d.IDTokenSigningAlgValuesSupported) == 0 {
		return false
	}
	for _, a := range d.IDTokenSigningAlgValuesSupported {
		if a == alg {
			return true
		}
	}
	return false
}

// insecureEndpoint returns the name of the first endpoint URL that does not use HTTPS, or "".
func (d *discoveryDocument) insecureEndpoint() string {
	for _, ep := range []struct{ name, url string }{
		{"authorization_endpoint", d.AuthorizationEndpoint},
		{"token_endpoint", d.TokenEndpoint},
		{"introspection_endpoint", d.IntrospectionEndpoint},
		{"userinfo_endpoint", d.UserinfoEndpoint},
		{"end_session_endpoint", d.EndSessionEndpoint},
		{"za_account_endpoint", d.ZAAccountEndpoint},
		{"jwks_uri", d.JWKSURI},
	} {
		if ep.url != "" && requireHTTPSURL(ep.url) != nil {
			return ep.name
		}
	}
	return ""
}

// normalizeIssuer trims whitespace and trailing slashes from the configured issuer.
// Issuer values received externally (tokens, callbacks, discovery) must match it exactly.
func normalizeIssuer(iss string) string {
	return strings.TrimRight(strings.TrimSpace(iss), "/")
}

func requestIDFromHeader(h http.Header) string {
	if id := h.Get("X-Request-Id"); id != "" {
		return id
	}
	return h.Get("X-Request-ID")
}

func readBoundedBody(r io.Reader, limit int) ([]byte, bool, error) {
	body, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil {
		return nil, false, err
	}
	if len(body) > limit {
		return nil, true, nil
	}
	return body, false, nil
}

func (c *Client) discovery(ctx context.Context) (*discoveryDocument, error) {
	return c.doc.get(ctx, c.now, nil, c.fetchDiscovery)
}

func (c *Client) fetchDiscovery(ctx context.Context) (*discoveryDocument, error) {
	urlStr := c.issuer + discoveryPath
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
	if err != nil {
		return nil, newError(ErrDiscoveryFailed, "invalid discovery URL")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, newError(ErrNetworkError, "failed to fetch discovery document")
	}
	defer resp.Body.Close()

	reqID := requestIDFromHeader(resp.Header)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, newHTTPError(ErrHTTPError, "discovery endpoint returned non-2xx status", resp.StatusCode, reqID)
	}

	body, tooLarge, err := readBoundedBody(resp.Body, maxWellKnownBytes)
	if err != nil || tooLarge {
		return nil, newHTTPError(ErrHTTPError, "discovery document unreadable or too large", resp.StatusCode, reqID)
	}

	var doc discoveryDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, newHTTPError(ErrDiscoveryFailed, "invalid discovery document JSON", resp.StatusCode, reqID)
	}
	if doc.Issuer != c.issuer {
		return nil, newHTTPError(ErrDiscoveryFailed, "discovery issuer does not match configured issuer", resp.StatusCode, reqID)
	}
	if name := doc.insecureEndpoint(); name != "" {
		return nil, newHTTPError(ErrDiscoveryFailed, name+" must use https scheme", resp.StatusCode, reqID)
	}

	return &doc, nil
}

func (c *Client) lookupJWK(ctx context.Context, kid string) (*jsonWebKey, error) {
	hasKid := func(keys map[string]jsonWebKey) bool { _, ok := keys[kid]; return ok }
	keys, err := c.jwks.get(ctx, c.now, hasKid, c.fetchJWKS)
	if err != nil {
		return nil, err
	}
	k, ok := keys[kid]
	if !ok {
		return nil, newError(ErrUnknownKeyID, "unknown signing key id")
	}
	return &k, nil
}

func (c *Client) fetchJWKS(ctx context.Context) (map[string]jsonWebKey, error) {
	doc, err := c.discovery(ctx)
	if err != nil {
		return nil, err
	}
	if doc.JWKSURI == "" {
		return nil, newError(ErrJWKSFailed, "discovery document is missing jwks_uri")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, doc.JWKSURI, nil)
	if err != nil {
		return nil, newError(ErrJWKSFailed, "invalid jwks_uri")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, newError(ErrNetworkError, "failed to fetch JWKS")
	}
	defer resp.Body.Close()

	reqID := requestIDFromHeader(resp.Header)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, newHTTPError(ErrHTTPError, "JWKS endpoint returned non-2xx status", resp.StatusCode, reqID)
	}

	body, tooLarge, err := readBoundedBody(resp.Body, maxWellKnownBytes)
	if err != nil || tooLarge {
		return nil, newHTTPError(ErrHTTPError, "JWKS response unreadable or too large", resp.StatusCode, reqID)
	}

	var set jsonWebKeySet
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, newHTTPError(ErrJWKSFailed, "invalid JWKS JSON", resp.StatusCode, reqID)
	}

	next := make(map[string]jsonWebKey, len(set.Keys))
	for _, k := range set.Keys {
		if k.Kid != "" && k.Kty != "" {
			if _, dup := next[k.Kid]; dup {
				return nil, newHTTPError(ErrJWKSFailed, "JWKS contains duplicate key id", resp.StatusCode, reqID)
			}
			next[k.Kid] = k
		}
	}

	return next, nil
}
