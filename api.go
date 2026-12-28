package zanauth

// Hand-written helpers for client.API and client.Account that send generated requests to ZanAuth.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"iter"
	"net/http"
	"net/url"
	"path"
	"strings"
)

const (
	defaultAPIURL = "https://zanauth.com"
	maxAPIBytes   = 8 << 20
	// Path IDs that could traverse to another route are replaced with this sentinel and rejected.
	badSegment = "\x00"
)

// WithAPIURL sets the base URL for client.API calls. The default is "https://zanauth.com".
func WithAPIURL(apiURL string) Option {
	return func(c *Client) error {
		u, err := url.Parse(apiURL)
		if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
			return newError(ErrInvalidConfig, "api URL must be an http or https URL")
		}
		c.apiURL = strings.TrimRight(apiURL, "/")
		return nil
	}
}

// WithAPIToken supplies the bearer token for client.API: either a static key or an
// access token for the API URL. If omitted, the client uses its own machine token.
func WithAPIToken(token func(context.Context) (string, error)) Option {
	return func(c *Client) error {
		if token == nil {
			return newError(ErrInvalidConfig, "api token function must not be nil")
		}
		c.apiToken = token
		return nil
	}
}

// CallOption configures a single client.API call.
type CallOption func(*callOptions)

type callOptions struct {
	idempotencyKey string
	query          url.Values
}

// WithQuery sends optional query parameters with a call; each generated call names the ones ZanAuth reads.
func WithQuery(query url.Values) CallOption {
	return func(o *callOptions) {
		if o.query == nil {
			o.query = url.Values{}
		}
		for name, values := range query {
			o.query[name] = values
		}
	}
}

// WithIdempotencyKey sets the Idempotency-Key header for write requests.
// If omitted, the SDK generates a random key automatically.
func WithIdempotencyKey(key string) CallOption {
	return func(o *callOptions) { o.idempotencyKey = key }
}

// apiRoute pairs a base URL lookup with the bearer token provider for a generated call.
type apiRoute struct {
	base, bearer func(context.Context) (string, error)
}

func (c *Client) apiRoute() apiRoute {
	return apiRoute{
		base:   func(context.Context) (string, error) { return c.apiURL, nil },
		bearer: c.apiBearer,
	}
}

// accountRoute targets the hosted account endpoint using the program's account token.
func (c *Client) accountRoute(accountToken string) apiRoute {
	return apiRoute{
		base: func(ctx context.Context) (string, error) {
			home, err := c.Account.URL(ctx)
			return strings.TrimRight(home, "/"), err
		},
		bearer: func(context.Context) (string, error) {
			if accountToken == "" {
				return "", newError(ErrMissingCredential, "an account call needs an account token")
			}
			return accountToken, nil
		},
	}
}

func segment(value string) string {
	if value == "" || value == "." || value == ".." {
		return badSegment
	}
	return url.PathEscape(value)
}

func (c *Client) apiCall(ctx context.Context, to apiRoute, method, path string, body any, opts []CallOption) (json.RawMessage, error) {
	return c.apiSend(ctx, to, method, path, body, method == http.MethodGet, opts)
}

// apiRead sends a read-only POST request, such as a search.
func (c *Client) apiRead(ctx context.Context, to apiRoute, path string, body map[string]any, opts []CallOption) (json.RawMessage, error) {
	if body == nil {
		body = map[string]any{}
	}
	return c.apiSend(ctx, to, http.MethodPost, path, body, true, opts)
}

// apiPages yields every row from a paginated search, one page at a time.
func (c *Client) apiPages(ctx context.Context, to apiRoute, path string, body map[string]any, opts []CallOption) iter.Seq2[json.RawMessage, error] {
	return func(yield func(json.RawMessage, error) bool) {
		wanted := map[string]any{}
		for k, v := range body {
			wanted[k] = v
		}
		page := 1
		if first, ok := wanted["page"].(int); ok {
			page = first
		}
		for {
			wanted["page"] = page
			raw, err := c.apiRead(ctx, to, path, wanted, opts)
			if err != nil {
				yield(nil, err)
				return
			}
			var answer struct {
				Rows       []json.RawMessage `json:"rows"`
				Pagination struct {
					NextPage int `json:"next_page"`
				} `json:"pagination"`
			}
			if err := json.Unmarshal(raw, &answer); err != nil {
				yield(nil, newError(ErrHTTPError, "search answer could not be read"))
				return
			}
			for _, row := range answer.Rows {
				if !yield(row, nil) {
					return
				}
			}
			if answer.Pagination.NextPage <= page {
				return
			}
			page = answer.Pagination.NextPage
		}
	}
}

func (c *Client) apiBearer(ctx context.Context) (string, error) {
	if c.apiToken != nil {
		return c.apiToken(ctx)
	}
	token, err := c.Machine.Token(ctx, nil, c.apiURL)
	if err != nil {
		return "", err
	}
	return token.Token, nil
}

func (c *Client) apiSend(ctx context.Context, to apiRoute, method, route string, body any, read bool, opts []CallOption) (json.RawMessage, error) {
	if strings.Contains(route, badSegment) {
		return nil, newError(ErrInvalidConfig, "an id in the path is empty or not an id")
	}
	var options callOptions
	for _, opt := range opts {
		opt(&options)
	}
	var data []byte
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, newError(ErrInvalidConfig, "request body cannot be written as JSON")
		}
		data = encoded
	}
	if !read && options.idempotencyKey == "" {
		var key [16]byte
		rand.Read(key[:])
		options.idempotencyKey = hex.EncodeToString(key[:])
	}
	bearer, err := to.bearer(ctx)
	if err != nil {
		return nil, err
	}
	home, err := to.base(ctx)
	if err != nil {
		return nil, err
	}
	base, err := url.Parse(home)
	if err != nil {
		return nil, newError(ErrInvalidConfig, "api URL cannot be read")
	}
	target := home + route
	if len(options.query) > 0 {
		target += "?" + options.query.Encode()
	}

	// Handle redirects manually so the bearer token is never forwarded to another host.
	httpClient := *c.httpClient
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	for followed := false; ; followed = true {
		req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(data))
		if err != nil {
			return nil, newError(ErrInvalidConfig, "request cannot be built")
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("User-Agent", userAgent)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if !read {
			req.Header.Set("Idempotency-Key", options.idempotencyKey)
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			return nil, newError(ErrNetworkError, "could not reach ZanAuth")
		}
		answer, tooLarge, readErr := readBoundedBody(resp.Body, maxAPIBytes)
		resp.Body.Close()
		requestID := requestIDFromHeader(resp.Header)
		if readErr != nil || tooLarge {
			return nil, newHTTPError(ErrHTTPError, "answer unreadable or too large", resp.StatusCode, requestID)
		}

		moved, _ := resp.Location()
		switch {
		case resp.StatusCode == http.StatusSeeOther && moved != nil:
			return json.Marshal(map[string]string{"location": moved.String()})
		case resp.StatusCode == http.StatusTemporaryRedirect && moved != nil && !followed &&
			moved.Scheme == base.Scheme && moved.Host == base.Host:
			target = moved.String()
			continue
		case resp.StatusCode == http.StatusNoContent:
			return nil, nil
		case resp.StatusCode < 200 || resp.StatusCode >= 300:
			var problem struct {
				Title  string `json:"title"`
				Detail string `json:"detail"`
			}
			message := "ZanAuth refused the call"
			if json.Unmarshal(answer, &problem) == nil {
				if problem.Detail != "" {
					message = problem.Detail
				} else if problem.Title != "" {
					message = problem.Title
				}
			}
			if resp.StatusCode == http.StatusUnprocessableEntity {
				message = withFields(message, answer)
			}
			failure := newHTTPError(ErrHTTPError, message, resp.StatusCode, requestID)
			if json.Valid(answer) {
				failure.Problem = answer
			}
			return nil, failure
		case len(answer) == 0 && moved != nil:
			// Create responses have no body, only the Location header of the new resource.
			return json.Marshal(map[string]string{"id": path.Base(moved.Path), "location": moved.String()})
		case len(answer) == 0:
			return nil, nil
		case !json.Valid(answer):
			return nil, newHTTPError(ErrHTTPError, "answer is not JSON", resp.StatusCode, requestID)
		}
		return answer, nil
	}
}

// withFields lets a refused input's message go on to name each field and say what is wrong with it, the first ten
// of them.
func withFields(message string, answer []byte) string {
	var fields []string
	add := func(name string, messages []string) {
		if len(messages) == 0 {
			return
		}
		text := strings.Join(messages, " ")
		if name != "" {
			text = name + ": " + text
		}
		fields = append(fields, text)
	}
	var walk func(node json.RawMessage, path string)
	walk = func(node json.RawMessage, path string) {
		var one struct {
			Messages []string        `json:"messages"`
			Children json.RawMessage `json:"children"`
		}
		if json.Unmarshal(node, &one) != nil {
			return
		}
		add(path, one.Messages)
		for _, child := range members(one.Children) {
			if path != "" {
				child.name = path + "." + child.name
			}
			walk(child.value, child.name)
		}
	}
	var problem struct {
		Errors json.RawMessage `json:"errors"`
	}
	if json.Unmarshal(answer, &problem) != nil {
		return message
	}
	for _, part := range members(problem.Errors) {
		switch part.name {
		case "body":
			walk(part.value, "")
		case "parameters":
			var parameters []struct {
				Name     string   `json:"name"`
				Messages []string `json:"messages"`
			}
			if json.Unmarshal(part.value, &parameters) == nil {
				for _, one := range parameters {
					add(one.Name, one.Messages)
				}
			}
		}
	}
	if len(fields) == 0 {
		return message
	}
	more := ""
	if len(fields) > 10 {
		more = fmt.Sprintf("; and %d more.", len(fields)-10)
		fields = fields[:10]
	}
	return message + " " + strings.Join(fields, "; ") + more
}

type member struct {
	name  string
	value json.RawMessage
}

// members is a JSON object's members in the order they were written, which a map would lose.
func members(object json.RawMessage) []member {
	decoder := json.NewDecoder(bytes.NewReader(object))
	if start, err := decoder.Token(); err != nil || start != json.Delim('{') {
		return nil
	}
	var list []member
	for decoder.More() {
		name, err := decoder.Token()
		var value json.RawMessage
		if err != nil || decoder.Decode(&value) != nil {
			break
		}
		list = append(list, member{name: fmt.Sprint(name), value: value})
	}
	return list
}
