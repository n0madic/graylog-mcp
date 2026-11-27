package tools

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/n0madic/graylog-mcp/graylog"
)

func TestSearchLogsHandlerRejectsInvalidNumericParams(t *testing.T) {
	client := graylog.NewClient("https://graylog.example.com", "token", "token", false, 2*time.Second)
	handler := searchLogsHandler(func(_ context.Context) *graylog.Client { return client })

	tests := []struct {
		name string
		args map[string]any
	}{
		{name: "negative offset", args: map[string]any{"query": "*", "offset": float64(-1)}},
		{name: "fractional offset", args: map[string]any{"query": "*", "offset": 1.5}},
		{name: "negative range", args: map[string]any{"query": "*", "range": float64(-5)}},
		{name: "fractional range", args: map[string]any{"query": "*", "range": 10.25}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := mcp.CallToolRequest{}
			req.Params.Arguments = tt.args

			result, err := handler(context.Background(), req)
			if err != nil {
				t.Fatalf("handler returned error: %v", err)
			}
			if result == nil {
				t.Fatal("expected non-nil result")
			}
			if !result.IsError {
				t.Fatalf("expected IsError=true for invalid args %#v", tt.args)
			}
		})
	}
}

func TestExecuteSearchDedupHonorsLimit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/views/search/sync" {
			http.NotFound(w, r)
			return
		}
		writeViewsSearchResponse(w, 20, []testLogMessage{
			{ID: "id-1", Timestamp: "2024-01-01T00:00:00.000Z", Source: "svc-a", Message: "duplicate-a", Index: "idx"},
			{ID: "id-2", Timestamp: "2024-01-01T00:00:01.000Z", Source: "svc-a", Message: "duplicate-a", Index: "idx"},
			{ID: "id-3", Timestamp: "2024-01-01T00:00:02.000Z", Source: "svc-b", Message: "duplicate-b", Index: "idx"},
			{ID: "id-4", Timestamp: "2024-01-01T00:00:03.000Z", Source: "svc-b", Message: "duplicate-b", Index: "idx"},
			{ID: "id-5", Timestamp: "2024-01-01T00:00:04.000Z", Source: "svc-c", Message: "unique-1", Index: "idx"},
			{ID: "id-6", Timestamp: "2024-01-01T00:00:05.000Z", Source: "svc-d", Message: "unique-2", Index: "idx"},
			{ID: "id-7", Timestamp: "2024-01-01T00:00:06.000Z", Source: "svc-e", Message: "unique-3", Index: "idx"},
			{ID: "id-8", Timestamp: "2024-01-01T00:00:07.000Z", Source: "svc-f", Message: "unique-4", Index: "idx"},
		})
	}))
	defer server.Close()

	client := graylog.NewClient(server.URL, "token", "token", false, 2*time.Second)
	result, err := executeSearch(context.Background(), client, graylog.SearchParams{
		Query: "*",
		Limit: 3,
	}, true, false, 50000)
	if err != nil {
		t.Fatalf("executeSearch returned error: %v", err)
	}

	payload := decodeToolResultJSON(t, result)
	deduplicated, ok := payload["deduplicated"].([]any)
	if !ok {
		t.Fatalf("deduplicated has unexpected type %T", payload["deduplicated"])
	}
	if len(deduplicated) != 3 {
		t.Fatalf("expected 3 deduplicated rows, got %d", len(deduplicated))
	}

	uniqueCount, ok := payload["unique_in_batch"].(float64)
	if !ok {
		t.Fatalf("unique_in_batch has unexpected type %T", payload["unique_in_batch"])
	}
	if uniqueCount != 6 {
		t.Fatalf("expected unique_in_batch=6, got %v", uniqueCount)
	}

	hasMore, ok := payload["has_more"].(bool)
	if !ok {
		t.Fatalf("has_more has unexpected type %T", payload["has_more"])
	}
	if !hasMore {
		t.Fatalf("expected has_more=true after dedup limit cap")
	}

	if _, exists := payload["query_time_ms"]; exists {
		t.Fatal("query_time_ms should not be present in search_logs response")
	}
}

func TestExecuteSearchDedupWithOffset(t *testing.T) {
	// 8 messages, 6 unique after dedup. With offset=2, limit=2 we should get unique[2] and unique[3].
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeViewsSearchResponse(w, 20, []testLogMessage{
			{ID: "id-1", Timestamp: "2024-01-01T00:00:00.000Z", Source: "svc-a", Message: "dup-a", Index: "idx"},
			{ID: "id-2", Timestamp: "2024-01-01T00:00:01.000Z", Source: "svc-a", Message: "dup-a", Index: "idx"},
			{ID: "id-3", Timestamp: "2024-01-01T00:00:02.000Z", Source: "svc-b", Message: "dup-b", Index: "idx"},
			{ID: "id-4", Timestamp: "2024-01-01T00:00:03.000Z", Source: "svc-b", Message: "dup-b", Index: "idx"},
			{ID: "id-5", Timestamp: "2024-01-01T00:00:04.000Z", Source: "svc-c", Message: "unique-1", Index: "idx"},
			{ID: "id-6", Timestamp: "2024-01-01T00:00:05.000Z", Source: "svc-d", Message: "unique-2", Index: "idx"},
			{ID: "id-7", Timestamp: "2024-01-01T00:00:06.000Z", Source: "svc-e", Message: "unique-3", Index: "idx"},
			{ID: "id-8", Timestamp: "2024-01-01T00:00:07.000Z", Source: "svc-f", Message: "unique-4", Index: "idx"},
		})
	}))
	defer server.Close()

	client := graylog.NewClient(server.URL, "token", "token", false, 2*time.Second)
	result, err := executeSearch(context.Background(), client, graylog.SearchParams{
		Query:  "*",
		Limit:  2,
		Offset: 2,
	}, true, false, 50000)
	if err != nil {
		t.Fatalf("executeSearch returned error: %v", err)
	}

	payload := decodeToolResultJSON(t, result)
	deduplicated, ok := payload["deduplicated"].([]any)
	if !ok {
		t.Fatalf("deduplicated has unexpected type %T", payload["deduplicated"])
	}
	if len(deduplicated) != 2 {
		t.Fatalf("expected 2 deduplicated rows, got %d", len(deduplicated))
	}

	// Verify offset=2 means we skip the first 2 unique groups (dup-a, dup-b)
	// and get unique-1, unique-2
	first := deduplicated[0].(map[string]any)["message"].(map[string]any)
	if first["message"] != "unique-1" {
		t.Fatalf("expected first result to be unique-1 after offset, got %v", first["message"])
	}
	second := deduplicated[1].(map[string]any)["message"].(map[string]any)
	if second["message"] != "unique-2" {
		t.Fatalf("expected second result to be unique-2 after offset, got %v", second["message"])
	}

	if uniqueCount := payload["unique_in_batch"].(float64); uniqueCount != 6 {
		t.Fatalf("expected unique_in_batch=6, got %v", uniqueCount)
	}
	if offset := payload["offset"].(float64); offset != 2 {
		t.Fatalf("expected offset=2 in response, got %v", offset)
	}
	if !payload["has_more"].(bool) {
		t.Fatal("expected has_more=true (2 more unique results remain)")
	}
}

func TestExecuteSearchDedupRespectsFields(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeViewsSearchResponse(w, 1, []testLogMessage{
			{
				ID: "id-1", Timestamp: "2024-01-01T00:00:00.000Z", Source: "svc-a", Message: "hello", Index: "idx",
				Extra: map[string]any{"level": "ERROR", "facility": "kern", "http_method": "GET"},
			},
		})
	}))
	defer server.Close()

	client := graylog.NewClient(server.URL, "token", "token", false, 2*time.Second)
	result, err := executeSearch(context.Background(), client, graylog.SearchParams{
		Query:  "*",
		Limit:  10,
		Fields: "timestamp,source,message,level",
	}, true, false, 50000)
	if err != nil {
		t.Fatalf("executeSearch returned error: %v", err)
	}

	payload := decodeToolResultJSON(t, result)
	deduplicated := payload["deduplicated"].([]any)
	if len(deduplicated) != 1 {
		t.Fatalf("expected 1 result, got %d", len(deduplicated))
	}

	msg := deduplicated[0].(map[string]any)["message"].(map[string]any)
	// "level" should be present (in fieldList)
	if msg["level"] != "ERROR" {
		t.Fatalf("expected level=ERROR, got %v", msg["level"])
	}
	// "facility" and "http_method" should be filtered out
	if _, exists := msg["facility"]; exists {
		t.Fatal("facility should be filtered out when fields param is set")
	}
	if _, exists := msg["http_method"]; exists {
		t.Fatal("http_method should be filtered out when fields param is set")
	}
}

func TestExecuteSearchTemplateize(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeViewsSearchResponse(w, 10, []testLogMessage{
			{ID: "id-1", Timestamp: "2024-01-01T00:00:00.000Z", Source: "svc-a", Message: "Connection to 10.0.0.1 failed: timeout", Index: "idx"},
			{ID: "id-2", Timestamp: "2024-01-01T00:00:01.000Z", Source: "svc-a", Message: "Connection to 10.0.0.2 failed: timeout", Index: "idx"},
			{ID: "id-3", Timestamp: "2024-01-01T00:00:02.000Z", Source: "svc-a", Message: "Connection to 10.0.0.3 failed: timeout", Index: "idx"},
			{ID: "id-4", Timestamp: "2024-01-01T00:00:03.000Z", Source: "svc-b", Message: "User admin logged in", Index: "idx"},
			{ID: "id-5", Timestamp: "2024-01-01T00:00:04.000Z", Source: "svc-b", Message: "User root logged in", Index: "idx"},
		})
	}))
	defer server.Close()

	client := graylog.NewClient(server.URL, "token", "token", false, 2*time.Second)
	result, err := executeSearch(context.Background(), client, graylog.SearchParams{
		Query: "*",
		Limit: 50,
	}, false, true, 50000)
	if err != nil {
		t.Fatalf("executeSearch returned error: %v", err)
	}
	if result.IsError {
		t.Fatalf("expected success, got error: %v", result.Content)
	}

	payload := decodeToolResultJSON(t, result)

	templates, ok := payload["templates"].([]any)
	if !ok {
		t.Fatalf("templates has unexpected type %T", payload["templates"])
	}
	if len(templates) == 0 {
		t.Fatal("expected at least one template")
	}

	totalResults, ok := payload["total_results"].(float64)
	if !ok || totalResults != 10 {
		t.Fatalf("expected total_results=10, got %v", payload["total_results"])
	}

	templateCount, ok := payload["template_count"].(float64)
	if !ok || templateCount == 0 {
		t.Fatalf("expected template_count > 0, got %v", payload["template_count"])
	}

	messagesAnalyzed, ok := payload["messages_analyzed"].(float64)
	if !ok || messagesAnalyzed != 5 {
		t.Fatalf("expected messages_analyzed=5, got %v", payload["messages_analyzed"])
	}

	// Verify each template has expected fields.
	for i, tmpl := range templates {
		tmplMap, ok := tmpl.(map[string]any)
		if !ok {
			t.Fatalf("template[%d] has unexpected type %T", i, tmpl)
		}
		if _, ok := tmplMap["template"].(string); !ok {
			t.Fatalf("template[%d] missing 'template' string field", i)
		}
		if _, ok := tmplMap["count"].(float64); !ok {
			t.Fatalf("template[%d] missing 'count' field", i)
		}
		if _, ok := tmplMap["message_ids"].([]any); !ok {
			t.Fatalf("template[%d] missing 'message_ids' array field", i)
		}
	}
}

func newSearchTestServer(t *testing.T, totalResults int, messages []testLogMessage) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/views/search/sync" {
			http.NotFound(w, r)
			return
		}
		writeViewsSearchResponse(w, totalResults, messages)
	}))
}

func runExecuteSearch(t *testing.T, serverURL string, params graylog.SearchParams, deduplicate, extractTemplates bool, maxSize int) map[string]any {
	t.Helper()
	client := graylog.NewClient(serverURL, "token", "token", false, 2*time.Second)
	result, err := executeSearch(context.Background(), client, params, deduplicate, extractTemplates, maxSize)
	if err != nil {
		t.Fatalf("executeSearch returned error: %v", err)
	}
	if result.IsError {
		t.Fatalf("expected success, got error: %v", result.Content)
	}
	return decodeToolResultJSON(t, result)
}

// Regression: extract_templates ignored offset, so every page returned the same
// first templates with has_more=true.
func TestExecuteSearchTemplatesHonorOffset(t *testing.T) {
	var messages []testLogMessage
	add := func(n int, id, text string) {
		for i := 0; i < n; i++ {
			messages = append(messages, testLogMessage{ID: fmt.Sprintf("%s-%d", id, i), Message: text, Index: "idx"})
		}
	}
	add(3, "conn", "Connection to backend failed: timeout")
	add(2, "user", "User admin logged in from host")
	add(1, "disk", "Disk full on volume")

	server := newSearchTestServer(t, len(messages), messages)
	defer server.Close()

	payload := runExecuteSearch(t, server.URL, graylog.SearchParams{Query: "*", Limit: 1, Offset: 1}, false, true, 50000)
	templates := payload["templates"].([]any)
	if len(templates) != 1 {
		t.Fatalf("expected 1 template, got %d", len(templates))
	}
	if tmpl := templates[0].(map[string]any)["template"].(string); !strings.Contains(tmpl, "User") {
		t.Fatalf("expected the second most frequent template at offset=1, got %q", tmpl)
	}
	if payload["template_count"].(float64) != 3 {
		t.Fatalf("expected template_count=3, got %v", payload["template_count"])
	}
	if payload["offset"].(float64) != 1 || payload["limit"].(float64) != 1 {
		t.Fatalf("expected offset=1 limit=1 in response, got offset=%v limit=%v", payload["offset"], payload["limit"])
	}
	if !payload["has_more"].(bool) || payload["next_offset"].(float64) != 2 {
		t.Fatalf("expected has_more=true next_offset=2, got has_more=%v next_offset=%v", payload["has_more"], payload["next_offset"])
	}

	payload = runExecuteSearch(t, server.URL, graylog.SearchParams{Query: "*", Limit: 1, Offset: 2}, false, true, 50000)
	templates = payload["templates"].([]any)
	if len(templates) != 1 || !strings.Contains(templates[0].(map[string]any)["template"].(string), "Disk") {
		t.Fatalf("expected the last template at offset=2, got %#v", templates)
	}
	if payload["has_more"].(bool) {
		t.Fatal("expected has_more=false on the last template page")
	}
	if _, ok := payload["next_offset"]; ok {
		t.Fatal("next_offset must be absent when has_more=false")
	}
}

// Regression: each template page fetched a batch sized by offset+limit, so
// template counts — and their order — differed between pages, duplicating or
// skipping templates. Every page must analyze the same batch.
func TestExecuteSearchTemplatePagesAnalyzeSameBatch(t *testing.T) {
	var fetchLimits []int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		call, err := parseContextSearchCall(r)
		if err != nil {
			t.Errorf("failed to parse search call: %v", err)
			return
		}
		fetchLimits = append(fetchLimits, call.Limit)
		// One template in the batch, while Graylog matches many more messages.
		writeViewsSearchResponse(w, 1000, []testLogMessage{
			{ID: "id-1", Message: "same line", Index: "idx"},
			{ID: "id-2", Message: "same line", Index: "idx"},
		})
	}))
	defer server.Close()

	payload := runExecuteSearch(t, server.URL, graylog.SearchParams{Query: "*", Limit: 1, Offset: 0}, false, true, 50000)
	if payload["has_more"].(bool) {
		t.Fatal("expected has_more=false: later pages analyze the same batch and cannot find new templates")
	}
	runExecuteSearch(t, server.URL, graylog.SearchParams{Query: "*", Limit: 1, Offset: 2}, false, true, 50000)

	if len(fetchLimits) != 2 || fetchLimits[0] != fetchLimits[1] {
		t.Fatalf("expected the same fetch limit for every page, got %v", fetchLimits)
	}
}

// Regression: dedup has_more compared a group offset with the raw message total,
// reporting more pages after every group had been shown.
func TestExecuteSearchDedupHasMoreFalseWhenBatchExhausted(t *testing.T) {
	server := newSearchTestServer(t, 3, []testLogMessage{
		{ID: "id-1", Source: "svc", Message: "dup", Index: "idx"},
		{ID: "id-2", Source: "svc", Message: "dup", Index: "idx"},
		{ID: "id-3", Source: "svc", Message: "unique", Index: "idx"},
	})
	defer server.Close()

	payload := runExecuteSearch(t, server.URL, graylog.SearchParams{Query: "*", Limit: 2}, true, false, 50000)
	if len(payload["deduplicated"].([]any)) != 2 {
		t.Fatalf("expected 2 groups, got %v", payload["deduplicated"])
	}
	if payload["has_more"].(bool) {
		t.Fatal("expected has_more=false: all raw messages fetched and all groups returned")
	}
	if payload["messages_analyzed"].(float64) != 3 {
		t.Fatalf("expected messages_analyzed=3, got %v", payload["messages_analyzed"])
	}
}

// Regression: an offset past the groups of a capped batch returned empty pages
// with has_more=true forever.
func TestExecuteSearchDedupOffsetBeyondCappedBatchStopsPaging(t *testing.T) {
	server := newSearchTestServer(t, 1000000, []testLogMessage{
		{ID: "id-1", Source: "svc", Message: "a", Index: "idx"},
		{ID: "id-2", Source: "svc", Message: "b", Index: "idx"},
	})
	defer server.Close()

	payload := runExecuteSearch(t, server.URL, graylog.SearchParams{Query: "*", Limit: 50, Offset: 4000}, true, false, 50000)
	deduplicated, ok := payload["deduplicated"].([]any)
	if !ok || len(deduplicated) != 0 {
		t.Fatalf("expected empty deduplicated array, got %#v", payload["deduplicated"])
	}
	if payload["has_more"].(bool) {
		t.Fatal("expected has_more=false: the 10000-message batch cannot grow")
	}
}

// Regression: an empty result in dedup/template mode fell through to the plain
// response shape with the overfetch limit and a zero offset.
func TestExecuteSearchGroupedModesKeepShapeOnEmptyResult(t *testing.T) {
	server := newSearchTestServer(t, 0, nil)
	defer server.Close()

	for _, tc := range []struct {
		name             string
		deduplicate      bool
		extractTemplates bool
		key              string
	}{
		{name: "templates", extractTemplates: true, key: "templates"},
		{name: "dedup", deduplicate: true, key: "deduplicated"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := runExecuteSearch(t, server.URL, graylog.SearchParams{Query: "nomatch", Limit: 20, Offset: 10}, tc.deduplicate, tc.extractTemplates, 50000)
			items, ok := payload[tc.key].([]any)
			if !ok || len(items) != 0 {
				t.Fatalf("expected empty %s array, got %#v", tc.key, payload[tc.key])
			}
			if _, ok := payload["messages"]; ok {
				t.Fatal("grouped mode must not return the plain 'messages' shape")
			}
			if payload["limit"].(float64) != 20 || payload["offset"].(float64) != 10 {
				t.Fatalf("expected requested limit=20 offset=10, got limit=%v offset=%v", payload["limit"], payload["offset"])
			}
			if payload["has_more"].(bool) {
				t.Fatal("expected has_more=false for an empty result")
			}
		})
	}
}

// Regression: when size fitting dropped messages, the response kept the original
// limit and paging by offset+limit skipped the dropped messages.
func TestExecuteSearchFittingReportsNextOffset(t *testing.T) {
	blob := strings.Repeat("x", 1000)
	messages := make([]testLogMessage, 8)
	for i := range messages {
		messages[i] = testLogMessage{ID: fmt.Sprintf("id-%d", i), Message: "m", Index: "idx", Extra: map[string]any{"blob": blob}}
	}
	server := newSearchTestServer(t, 100, messages)
	defer server.Close()

	payload := runExecuteSearch(t, server.URL, graylog.SearchParams{Query: "*", Limit: 8, Offset: 10}, false, false, 3000)
	returned := len(payload["messages"].([]any))
	if returned >= 8 {
		t.Fatalf("expected fitting to drop messages, got %d", returned)
	}
	if !payload["has_more"].(bool) {
		t.Fatal("expected has_more=true")
	}
	if got := payload["next_offset"].(float64); got != float64(10+returned) {
		t.Fatalf("expected next_offset=%d, got %v", 10+returned, got)
	}

	payload = runExecuteSearch(t, server.URL, graylog.SearchParams{Query: "*", Limit: 8, Offset: 10}, false, false, 50000)
	if got := payload["next_offset"].(float64); got != 18 {
		t.Fatalf("expected next_offset=18 without fitting, got %v", got)
	}
}

func TestSearchLogsRejectsExtractTemplatesWithDeduplicate(t *testing.T) {
	client := graylog.NewClient("https://graylog.example.com", "token", "token", false, 2*time.Second)
	handler := searchLogsHandler(func(_ context.Context) *graylog.Client { return client })

	req := mcp.CallToolRequest{}
	req.Params.Arguments = map[string]any{
		"query":             "*",
		"extract_templates": true,
		"deduplicate":       true,
	}

	result, err := handler(context.Background(), req)
	if err != nil {
		t.Fatalf("handler returned error: %v", err)
	}
	if !result.IsError {
		t.Fatal("expected IsError=true when both extract_templates and deduplicate are set")
	}
}

func TestExecuteSearchOmitsQueryTimeInNonDedupMode(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/views/search/sync" {
			http.NotFound(w, r)
			return
		}
		writeViewsSearchResponse(w, 1, []testLogMessage{
			{ID: "id-1", Timestamp: "2024-01-01T00:00:00.000Z", Source: "svc-a", Message: "hello", Index: "idx"},
		})
	}))
	defer server.Close()

	client := graylog.NewClient(server.URL, "token", "token", false, 2*time.Second)
	result, err := executeSearch(context.Background(), client, graylog.SearchParams{
		Query: "*",
		Limit: 10,
	}, false, false, 50000)
	if err != nil {
		t.Fatalf("executeSearch returned error: %v", err)
	}

	payload := decodeToolResultJSON(t, result)
	if _, exists := payload["query_time_ms"]; exists {
		t.Fatal("query_time_ms should not be present in non-dedup search_logs response")
	}
}
