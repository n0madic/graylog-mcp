package tools

import (
	"encoding/json"

	"github.com/mark3labs/mcp-go/mcp"
)

type resultAdapter struct {
	truncateMsgs func(maxLen int)      // phase 1 — truncate message content
	reduceMsgs   func() bool           // phase 2 — reduce message count by ~half, returns false when can't reduce further
	lastResort   func() map[string]any // optional: return metadata-only fallback
}

// fitListResult fits a result whose payload is a single list under key
// (list_fields, list_streams) by halving that list. Other keys such as the full
// "total" count are kept; hint tells the caller how to narrow the list. If even
// one item is too large, the list is returned empty.
func fitListResult[T any](result map[string]any, key, hint string, maxSize int) (*mcp.CallToolResult, error) {
	return fitResult(result, maxSize, resultAdapter{
		truncateMsgs: func(int) {}, // list items have no message bodies
		reduceMsgs: func() bool {
			items, ok := result[key].([]T)
			if !ok || len(items) <= 1 {
				return false
			}
			result[key] = items[:len(items)/2]
			result["hint"] = hint
			return true
		},
		lastResort: func() map[string]any {
			return map[string]any{
				key:                  []T{},
				"total":              result["total"],
				"hint":               hint,
				"response_truncated": true,
				"error":              "Even a single item exceeds the response size limit.",
			}
		},
	})
}

func fitResult(result map[string]any, maxSize int, adapter resultAdapter) (*mcp.CallToolResult, error) {
	if maxSize <= 0 {
		return toolSuccess(result), nil
	}

	jsonBytes, err := json.Marshal(result)
	if err != nil {
		return toolError("failed to marshal response: " + err.Error()), nil
	}

	if len(jsonBytes) <= maxSize {
		return toolSuccessJSON(jsonBytes), nil
	}

	// Phase 1: Progressive message truncation
	for _, truncLen := range []int{500, 200, 100, 50} {
		adapter.truncateMsgs(truncLen)
		result["response_truncated"] = true
		jsonBytes, err = json.Marshal(result)
		if err != nil {
			return toolError("failed to marshal response: " + err.Error()), nil
		}
		if len(jsonBytes) <= maxSize {
			return toolSuccessJSON(jsonBytes), nil
		}
	}

	// Phase 2: Reduce message count (bounded to prevent infinite loops)
	for i := 0; i < 20; i++ {
		if !adapter.reduceMsgs() {
			break
		}
		result["response_truncated"] = true
		jsonBytes, err = json.Marshal(result)
		if err != nil {
			return toolError("failed to marshal response: " + err.Error()), nil
		}
		if len(jsonBytes) <= maxSize {
			return toolSuccessJSON(jsonBytes), nil
		}
	}

	// Last resort
	if adapter.lastResort != nil {
		metadata := adapter.lastResort()
		jsonBytes, err = json.Marshal(metadata)
		if err != nil {
			return toolError("failed to marshal response: " + err.Error()), nil
		}
		return toolSuccessJSON(jsonBytes), nil
	}

	// Defensive: ensure response_truncated is set even if all reduction phases
	// failed to bring the response below maxSize (e.g. single oversized message).
	result["response_truncated"] = true
	jsonBytes, err = json.Marshal(result)
	if err != nil {
		return toolError("failed to marshal response: " + err.Error()), nil
	}
	return toolSuccessJSON(jsonBytes), nil
}
