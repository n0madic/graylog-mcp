package graylog

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// maxResponseBodySize caps how much of a Graylog response is read into memory.
const maxResponseBodySize = 10 << 20

// ErrResponseTooLarge is returned when a successful Graylog response exceeds
// maxResponseBodySize. Parsing the truncated JSON would fail with an opaque error.
// Callers add the hint that fits their parameters.
var ErrResponseTooLarge = errors.New("response from Graylog is too large")

// ErrInvalidCredentials is returned by CurrentUser when Graylog rejects the
// client's credentials.
var ErrInvalidCredentials = errors.New("credentials rejected by Graylog")

// DefaultRelativeRange is the relative search range in seconds used when a
// search sets neither a range nor from/to.
const DefaultRelativeRange = 300

type Client struct {
	baseURL    string
	username   string
	password   string
	httpClient *http.Client
	// unauthorizedHint goes into every 401 *APIError of this client.
	unauthorizedHint string
}

func NewClient(baseURL, username, password string, tlsSkipVerify bool, timeout time.Duration) *Client {
	t, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		t = &http.Transport{}
	}
	transport := t.Clone()
	transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: tlsSkipVerify} //nolint:gosec
	return &Client{
		baseURL:  strings.TrimRight(baseURL, "/"),
		username: username,
		password: password,
		httpClient: &http.Client{
			Timeout:   timeout,
			Transport: transport,
		},
	}
}

// NewSSRFSafeClient creates a Client whose transport resolves DNS and checks
// every resolved IP against ipBlocker before connecting. This prevents DNS
// rebinding attacks where a hostname resolves to a public IP at validation time
// but to a private IP when the HTTP client actually connects.
func NewSSRFSafeClient(tlsSkipVerify bool, timeout time.Duration, ipBlocker func(net.IP) bool) *Client {
	t, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		t = &http.Transport{}
	}
	transport := t.Clone()
	transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: tlsSkipVerify} //nolint:gosec

	// No proxy: a proxy would connect to the target itself, bypassing the
	// checked dialer. Every hop, redirects included, dials through it.
	transport.Proxy = nil
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	transport.DialContext = ssrfSafeDialContext(dialer, ipBlocker)

	return &Client{
		httpClient: &http.Client{
			Timeout:   timeout,
			Transport: transport,
		},
	}
}

// ssrfSafeDialContext returns a DialContext function that resolves DNS itself,
// checks each IP against ipBlocker, and connects directly to the verified IP.
func ssrfSafeDialContext(dialer *net.Dialer, ipBlocker func(net.IP) bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid address %q: %w", addr, err)
		}

		// If host is already an IP literal, check it directly.
		if ip := net.ParseIP(host); ip != nil {
			if ipBlocker(ip) {
				return nil, fmt.Errorf("connection to %s blocked: private or special-use address", host)
			}
			return dialer.DialContext(ctx, network, addr)
		}

		// Resolve DNS and check every returned IP.
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("DNS resolution failed for %s: %w", host, err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("no addresses found for %s", host)
		}

		for _, ipAddr := range ips {
			if ipBlocker(ipAddr.IP) {
				return nil, fmt.Errorf("connection to %s (%s) blocked: private or special-use address", host, ipAddr.IP)
			}
		}

		// Connect to the first resolved IP directly, preventing a second DNS lookup.
		return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
	}
}

// CloneWithAuth returns a lightweight client that reuses the same underlying
// http.Client/Transport while overriding base URL and credentials.
func (c *Client) CloneWithAuth(baseURL, username, password string) *Client {
	if c == nil {
		return nil
	}
	return &Client{
		baseURL:    strings.TrimRight(baseURL, "/"),
		username:   username,
		password:   password,
		httpClient: c.httpClient,
	}
}

// WithUnauthorizedHint returns a copy of c whose 401 errors (*APIError) carry
// hint, which tells the caller which credentials Graylog rejected.
func (c *Client) WithUnauthorizedHint(hint string) *Client {
	clone := *c
	clone.unauthorizedHint = hint
	return &clone
}

func (c *Client) doGet(ctx context.Context, path string, params url.Values) ([]byte, error) {
	u, err := url.JoinPath(c.baseURL, path)
	if err != nil {
		return nil, fmt.Errorf("building request URL: %w", err)
	}
	if len(params) > 0 {
		u += "?" + params.Encode()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}

	return c.do(req, path)
}

func (c *Client) doPost(ctx context.Context, path string, body any) ([]byte, error) {
	jsonBody, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("marshaling request body: %w", err)
	}

	u, err := url.JoinPath(c.baseURL, path)
	if err != nil {
		return nil, fmt.Errorf("building request URL: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(jsonBody))
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	return c.do(req, path)
}

// do sends req with Basic Auth and the headers Graylog requires and returns the
// response body. Non-2xx statuses become *APIError; a successful response larger
// than maxResponseBodySize becomes ErrResponseTooLarge.
func (c *Client) do(req *http.Request, path string) ([]byte, error) {
	req.SetBasicAuth(c.username, c.password)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Requested-By", "XMLHttpRequest")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("executing request: %w", err)
	}
	defer resp.Body.Close()

	// Read one byte past the cap to tell a full-size body from a truncated one.
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodySize+1))
	if err != nil {
		return nil, fmt.Errorf("reading response body: %w", err)
	}
	tooLarge := len(body) > maxResponseBodySize
	if tooLarge {
		body = body[:maxResponseBodySize]
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		apiErr := &APIError{
			StatusCode: resp.StatusCode,
			Body:       string(body),
			Path:       path,
		}
		if resp.StatusCode == http.StatusUnauthorized {
			apiErr.Hint = c.unauthorizedHint
		}
		return nil, apiErr
	}
	if tooLarge {
		return nil, fmt.Errorf("%w: over %d MiB", ErrResponseTooLarge, maxResponseBodySize>>20)
	}

	return body, nil
}

func (c *Client) Search(ctx context.Context, params SearchParams) (*SearchResponse, error) {
	// Build time range
	var tr viewsTimeRange
	if params.From != "" && params.To != "" {
		tr = viewsTimeRange{Type: "absolute", From: params.From, To: params.To}
	} else {
		r := params.Range
		if r == 0 {
			r = DefaultRelativeRange
		}
		tr = viewsTimeRange{Type: "relative", Range: r}
	}

	// Build filter for stream IDs
	var filter *viewsFilter
	if len(params.StreamIDs) > 0 {
		streamFilters := make([]*viewsFilter, len(params.StreamIDs))
		for i, id := range params.StreamIDs {
			streamFilters[i] = &viewsFilter{Type: "stream", ID: id}
		}
		filter = &viewsFilter{Type: "or", Filters: streamFilters}
	}

	// Build sort
	var sortItems []viewsSortItem
	if params.Sort != "" {
		parts := strings.SplitN(params.Sort, ":", 2)
		if len(parts) == 2 {
			sortItems = []viewsSortItem{{Field: parts[0], Order: strings.ToUpper(parts[1])}}
		}
	}

	// Build fields list
	var fields []string
	if params.Fields != "" {
		for _, f := range strings.Split(params.Fields, ",") {
			fields = append(fields, strings.TrimSpace(f))
		}
	}

	limit := params.Limit
	if limit == 0 {
		limit = 50
	}

	reqBody := viewsSearchRequest{
		Queries: []viewsQuery{{
			ID:        "q1",
			TimeRange: tr,
			Query:     viewsBackendQuery{Type: "elasticsearch", QueryString: params.Query},
			Filter:    filter,
			SearchTypes: []viewsSearchType{{
				ID:     "msgs",
				Type:   "messages",
				Limit:  limit,
				Offset: params.Offset,
				Sort:   sortItems,
				Fields: fields,
			}},
		}},
	}

	data, err := c.doPost(ctx, "/api/views/search/sync", reqBody)
	if err != nil {
		return nil, err
	}

	var viewsResp viewsSearchResponse
	if err := json.Unmarshal(data, &viewsResp); err != nil {
		return nil, fmt.Errorf("parsing views search response: %w", err)
	}

	// Extract results from Views response
	queryResult, ok := viewsResp.Results["q1"]
	if !ok {
		return nil, fmt.Errorf("unexpected Graylog response: missing query result 'q1'")
	}
	if len(queryResult.Errors) > 0 {
		descs := make([]string, 0, len(queryResult.Errors))
		for _, e := range queryResult.Errors {
			d := e.Description
			if d == "" {
				d = e.Type
			}
			if d != "" {
				descs = append(descs, d)
			}
		}
		if len(descs) > 0 {
			return nil, fmt.Errorf("Graylog query error: %s", strings.Join(descs, "; "))
		}
	}
	searchTypeResult, ok := queryResult.SearchTypes["msgs"]
	if !ok {
		return nil, fmt.Errorf("unexpected Graylog response: missing search type 'msgs' in query result")
	}

	// Convert viewsResultMessage → MessageWrapper directly from map
	messages := make([]MessageWrapper, len(searchTypeResult.Messages))
	for i, vrm := range searchTypeResult.Messages {
		messages[i] = MessageWrapper{
			Message: messageFromMap(vrm.Message),
			Index:   vrm.Index,
		}
	}

	return &SearchResponse{
		Messages:     messages,
		TotalResults: searchTypeResult.TotalResults,
	}, nil
}

// CurrentUser returns the name of the Graylog user the client's credentials
// belong to. Graylog names the user only for credentials it accepted, and
// answers others with 200 without a username or with 401: both give an error
// wrapping ErrInvalidCredentials. is_valid is not checked: it says whether a
// session exists, and the check creates none for token or password
// credentials, so an accepted token gets is_valid=false.
func (c *Client) CurrentUser(ctx context.Context) (string, error) {
	data, err := c.doGet(ctx, "/api/system/sessions", nil)
	if err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusUnauthorized {
			return "", fmt.Errorf("%w: %w", ErrInvalidCredentials, err)
		}
		return "", err
	}

	var resp SessionValidation
	if err := json.Unmarshal(data, &resp); err != nil {
		return "", fmt.Errorf("parsing session response: %w", err)
	}
	if resp.Username == "" {
		return "", ErrInvalidCredentials
	}
	return resp.Username, nil
}

func (c *Client) GetStreams(ctx context.Context) (*StreamsResponse, error) {
	data, err := c.doGet(ctx, "/api/streams", nil)
	if err != nil {
		return nil, err
	}

	var resp StreamsResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("parsing streams response: %w", err)
	}
	return &resp, nil
}

func (c *Client) GetFields(ctx context.Context) (FieldsResponse, error) {
	data, err := c.doGet(ctx, "/api/system/fields", nil)
	if err != nil {
		return nil, err
	}

	// API returns stringArrayMap: {"fields": ["name1", "name2", ...]}
	var wrapper struct {
		Fields []string `json:"fields"`
	}
	if err := json.Unmarshal(data, &wrapper); err != nil {
		return nil, fmt.Errorf("parsing fields response: %w", err)
	}

	resp := make(FieldsResponse)
	for _, name := range wrapper.Fields {
		resp[name] = FieldInfo{FieldName: name}
	}
	return resp, nil
}

func (c *Client) Aggregate(ctx context.Context, req ScriptingAggregateRequest) (*ScriptingTabularResponse, error) {
	data, err := c.doPost(ctx, "/api/search/aggregate", req)
	if err != nil {
		return nil, err
	}

	var resp ScriptingTabularResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("parsing aggregate response: %w", err)
	}
	return &resp, nil
}

func (c *Client) GetMessage(ctx context.Context, index, messageID string) (*MessageWrapper, error) {
	// url.PathEscape keeps "." and "..", and url.JoinPath resolves them, so such
	// a segment would move the request outside /api/messages. "/", "\" and "%"
	// are escaped, but a proxy or Graylog may decode them back into a path.
	for _, seg := range []string{index, messageID} {
		if seg == "" || seg == "." || seg == ".." || strings.ContainsAny(seg, `/\%`) {
			return nil, fmt.Errorf("invalid index or message ID %q", seg)
		}
	}

	path := fmt.Sprintf("/api/messages/%s/%s", url.PathEscape(index), url.PathEscape(messageID))
	data, err := c.doGet(ctx, path, nil)
	if err != nil {
		return nil, err
	}

	// /api/messages/{index}/{id} returns:
	// {"message": {"fields": {actual _id, timestamp, source, message, ...}, ...metadata...}, "index": "..."}
	// The actual message data is nested inside message.fields, not at the top level.
	var raw struct {
		Message struct {
			Fields map[string]any `json:"fields"`
		} `json:"message"`
		Index string `json:"index"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parsing message response: %w", err)
	}

	return &MessageWrapper{Message: messageFromMap(raw.Message.Fields), Index: raw.Index}, nil
}
