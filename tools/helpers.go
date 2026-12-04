package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"unicode/utf8"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/n0madic/graylog-mcp/graylog"
)

// defaultMaxResultSize is the maximum response size in bytes for all tools.
const defaultMaxResultSize = 50000

// maxSearchLimit is Elasticsearch's max result window: the largest number of
// messages a single Graylog search can return, and the largest offset+limit.
const maxSearchLimit = 10000

// MaxGraylogCallsPerTool is the largest number of sequential Graylog requests a
// single tool call makes; the HTTP server's write timeout is sized from it.
const MaxGraylogCallsPerTool = max(contextGraylogCalls, dedupGraylogCalls)

// withSizeHint returns err's message, followed by hint when err is
// graylog.ErrResponseTooLarge: only the tool knows which parameters shrink the response.
func withSizeHint(err error, hint string) string {
	if errors.Is(err, graylog.ErrResponseTooLarge) {
		return err.Error() + "; " + hint
	}
	return err.Error()
}

// copyPresent copies the keys that exist in src into dst.
func copyPresent(dst, src map[string]any, keys ...string) {
	for _, k := range keys {
		if v, ok := src[k]; ok {
			dst[k] = v
		}
	}
}

// setPagination records has_more and, when another page exists, next_offset —
// the offset to request next. next_offset accounts for results dropped by size
// fitting, so callers must not derive the next page from offset+limit.
func setPagination(result map[string]any, offset, returned int, hasMore bool) {
	result["has_more"] = hasMore
	if hasMore {
		result["next_offset"] = offset + returned
	} else {
		delete(result, "next_offset")
	}
}

// pageGroups applies the caller's offset/limit to grouped results (dedup groups
// or templates) built from one fetched batch of raw messages. hasMore is true
// when the batch has groups past this page, or when the page is full and the
// next page's larger batch may yield more groups (canFetchMore).
func pageGroups[T any](groups []T, offset, limit int, canFetchMore bool) ([]T, bool) {
	total := len(groups)
	start := min(offset, total)
	end := min(start+limit, total)
	page := groups[start:end]
	if page == nil {
		page = []T{} // serialize as [] rather than null
	}
	hasMore := end < total || (len(page) == limit && canFetchMore)
	return page, hasMore
}

// ClientFunc resolves the Graylog client for a given request context.
// In stdio mode it returns the static client ignoring the context;
// in HTTP mode it extracts the per-request client injected by the auth middleware.
type ClientFunc func(ctx context.Context) *graylog.Client

// truncateString truncates s to at most maxBytes bytes, ensuring the cut
// happens at a valid UTF-8 boundary. If truncation occurs, "...[truncated]"
// is appended (the total may exceed maxBytes by the suffix length).
func truncateString(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	// Walk backwards from maxBytes to find a valid UTF-8 boundary
	for maxBytes > 0 && !utf8.RuneStart(s[maxBytes]) {
		maxBytes--
	}
	return s[:maxBytes] + "...[truncated]"
}

func toolSuccess(data any) *mcp.CallToolResult {
	b, err := json.Marshal(data)
	if err != nil {
		return toolError(fmt.Sprintf("failed to marshal response: %v", err))
	}
	return mcp.NewToolResultText(string(b))
}

func toolSuccessJSON(data []byte) *mcp.CallToolResult {
	return mcp.NewToolResultText(string(data))
}

func toolError(msg string) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		IsError: true,
		Content: []mcp.Content{
			mcp.TextContent{
				Type: "text",
				Text: msg,
			},
		},
	}
}

func getStringParam(args map[string]any, key string) string {
	if v, ok := args[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func getStrictNonNegativeIntParam(args map[string]any, key string, defaultVal int) (int, error) {
	v, ok := args[key]
	// JSON null means "not set": some clients send every optional parameter.
	if !ok || v == nil {
		return defaultVal, nil
	}

	var value int
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || math.Trunc(n) != n {
			return 0, fmt.Errorf("'%s' must be an integer", key)
		}
		if n > math.MaxInt32 || n < math.MinInt32 {
			return 0, fmt.Errorf("'%s' is out of range", key)
		}
		value = int(n)
	case int:
		value = n
	case json.Number:
		i, err := n.Int64()
		if err != nil {
			return 0, fmt.Errorf("'%s' must be an integer", key)
		}
		if i > math.MaxInt32 || i < math.MinInt32 {
			return 0, fmt.Errorf("'%s' is out of range", key)
		}
		value = int(i)
	default:
		return 0, fmt.Errorf("'%s' must be an integer", key)
	}

	if value < 0 {
		return 0, fmt.Errorf("'%s' must be >= 0", key)
	}

	return value, nil
}

func getBoolParam(args map[string]any, key string) bool {
	if v, ok := args[key]; ok {
		if b, ok := v.(bool); ok {
			return b
		}
	}
	return false
}

// filterMessageExtraFields removes Extra map entries not in fieldSet from a Message.
// Known struct fields (_id, timestamp, source, message) are unaffected.
func filterMessageExtraFields(extra map[string]any, fieldSet map[string]bool) {
	for k := range extra {
		if !fieldSet[k] {
			delete(extra, k)
		}
	}
}
