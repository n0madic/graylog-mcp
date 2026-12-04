package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/n0madic/graylog-mcp/graylog"
)

// Regression: list_fields and list_streams returned responses of any size,
// bypassing defaultMaxResultSize, so large Graylog setups flooded the LLM context.
func TestListToolsFitDefaultMaxResultSize(t *testing.T) {
	const n = 5000
	fields := make([]string, n)
	streams := make([]map[string]any, n)
	for i := 0; i < n; i++ {
		fields[i] = fmt.Sprintf("custom_field_with_a_long_name_%05d", i)
		streams[i] = map[string]any{
			"id":          fmt.Sprintf("stream-%05d", i),
			"title":       fmt.Sprintf("Stream %05d", i),
			"description": strings.Repeat("d", 50),
		}
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/system/fields":
			_ = json.NewEncoder(w).Encode(map[string]any{"fields": fields})
		case "/api/streams":
			_ = json.NewEncoder(w).Encode(map[string]any{"streams": streams, "total": n})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := graylog.NewClient(server.URL, "token", "token", false, 2*time.Second)
	getClient := func(_ context.Context) *graylog.Client { return client }

	for _, tc := range []struct {
		name    string
		handler func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error)
		key     string
	}{
		{name: "list_fields", handler: listFieldsHandler(getClient), key: "fields"},
		{name: "list_streams", handler: listStreamsHandler(getClient), key: "streams"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, err := tc.handler(context.Background(), mcp.CallToolRequest{})
			if err != nil {
				t.Fatalf("handler returned error: %v", err)
			}
			text := result.Content[0].(mcp.TextContent).Text
			if len(text) > defaultMaxResultSize {
				t.Fatalf("response is %d bytes, want <= %d", len(text), defaultMaxResultSize)
			}

			payload := decodeToolResultJSON(t, result)
			if truncated, _ := payload["response_truncated"].(bool); !truncated {
				t.Fatal("expected response_truncated=true")
			}
			if total := payload["total"].(float64); total != n {
				t.Fatalf("expected total=%d (full count), got %v", n, total)
			}
			items := payload[tc.key].([]any)
			if len(items) == 0 || len(items) >= n {
				t.Fatalf("expected a non-empty truncated list, got %d items", len(items))
			}
			if _, ok := payload["hint"].(string); !ok {
				t.Fatal("expected a hint on how to narrow the list")
			}
		})
	}
}

// Regression: a list emptied by its filter serialized as null instead of [].
func TestListToolsReturnEmptyArrays(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/system/fields":
			_ = json.NewEncoder(w).Encode(map[string]any{"fields": []string{"source"}})
		case "/api/streams":
			_ = json.NewEncoder(w).Encode(map[string]any{"streams": []map[string]any{{"id": "s1", "title": "Main"}}, "total": 1})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := graylog.NewClient(server.URL, "token", "token", false, 2*time.Second)
	getClient := func(_ context.Context) *graylog.Client { return client }

	for _, tc := range []struct {
		name    string
		handler func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error)
		filter  string
		key     string
	}{
		{name: "list_fields", handler: listFieldsHandler(getClient), filter: "name_filter", key: "fields"},
		{name: "list_streams", handler: listStreamsHandler(getClient), filter: "title_filter", key: "streams"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := mcp.CallToolRequest{}
			req.Params.Arguments = map[string]any{tc.filter: "no-such-item"}
			result, err := tc.handler(context.Background(), req)
			if err != nil {
				t.Fatalf("handler returned error: %v", err)
			}
			payload := decodeToolResultJSON(t, result)
			if items, ok := payload[tc.key].([]any); !ok || len(items) != 0 {
				t.Fatalf("expected an empty %s array, got %#v", tc.key, payload[tc.key])
			}
		})
	}
}

// Regression: when a single list item exceeded the size limit, the whole
// oversized list was returned.
func TestFitListResultLastResortStaysWithinLimit(t *testing.T) {
	const maxSize = 1000
	result := map[string]any{"fields": []string{strings.Repeat("f", 2*maxSize)}, "total": 1}

	toolResult, err := fitListResult[string](result, "fields", "use name_filter", maxSize)
	if err != nil {
		t.Fatalf("fitListResult returned error: %v", err)
	}
	if text := toolResult.Content[0].(mcp.TextContent).Text; len(text) > maxSize {
		t.Fatalf("response is %d bytes, want <= %d", len(text), maxSize)
	}
	payload := decodeToolResultJSON(t, toolResult)
	if items, ok := payload["fields"].([]any); !ok || len(items) != 0 {
		t.Fatalf("expected an empty fields array, got %#v", payload["fields"])
	}
	if payload["total"].(float64) != 1 || payload["hint"] != "use name_filter" {
		t.Fatalf("expected total=1 and the hint, got total=%v hint=%v", payload["total"], payload["hint"])
	}
	if truncated, _ := payload["response_truncated"].(bool); !truncated {
		t.Fatal("expected response_truncated=true")
	}
}

// Regression: the size-cap error told every tool to reduce 'limit' or select
// 'fields', parameters that only search_logs has.
func TestOversizedGraylogResponseHints(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", 11<<20)))
	}))
	defer server.Close()

	client := graylog.NewClient(server.URL, "token", "token", false, 10*time.Second)
	errorText := func(t *testing.T, result *mcp.CallToolResult, err error) string {
		t.Helper()
		if err != nil {
			t.Fatalf("handler returned error: %v", err)
		}
		if !result.IsError {
			t.Fatal("expected IsError=true")
		}
		return result.Content[0].(mcp.TextContent).Text
	}

	t.Run("list_fields", func(t *testing.T) {
		result, err := listFieldsHandler(func(_ context.Context) *graylog.Client { return client })(context.Background(), mcp.CallToolRequest{})
		text := errorText(t, result, err)
		if !strings.Contains(text, "too large") || strings.Contains(text, "limit") || strings.Contains(text, "fields'") {
			t.Fatalf("expected a size error without search parameter hints, got %q", text)
		}
	})
	t.Run("search_logs", func(t *testing.T) {
		result, err := executeSearch(context.Background(), client, graylog.SearchParams{Query: "*", Limit: 50}, false, false, defaultMaxResultSize)
		text := errorText(t, result, err)
		if !strings.Contains(text, "too large") || !strings.Contains(text, "'limit'") {
			t.Fatalf("expected a size error with a 'limit' hint, got %q", text)
		}
	})
}
