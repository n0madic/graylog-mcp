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
