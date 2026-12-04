package tools

import (
	"sort"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/n0madic/go-ulp"
	"github.com/n0madic/graylog-mcp/graylog"
)

// TemplateResult represents a single log template extracted by ULP.
type TemplateResult struct {
	Template   string   `json:"template"`
	Count      int      `json:"count"`
	MessageIDs []string `json:"message_ids"`
}

// emptyMessagePlaceholder replaces empty messages before parsing: ULP skips
// empty lines, which would break the line → message mapping.
const emptyMessagePlaceholder = "<empty message>"

// maxTemplateLineBytes caps each line fed to ULP: its line scanner fails on lines
// over 1 MiB, which would fail the whole batch. Templates are truncated far
// below this for the response anyway.
const maxTemplateLineBytes = 64 << 10

// templateizeMessages extracts log templates from messages using ULP pattern mining.
// It returns templates sorted by count (most frequent first).
func templateizeMessages(messages []graylog.MessageWrapper) ([]TemplateResult, error) {
	if len(messages) == 0 {
		return nil, nil
	}

	// Build lines for ULP parser, mapping line index → message ID.
	lines := make([]string, len(messages))
	messageIDs := make([]string, len(messages))
	for i, mw := range messages {
		// ULP reads line-by-line; replace newlines so each message stays on one line.
		line := strings.ReplaceAll(mw.Message.Message, "\n", " ")
		line = strings.ReplaceAll(line, "\r", " ")
		if line == "" {
			line = emptyMessagePlaceholder
		}
		lines[i] = truncateString(line, maxTemplateLineBytes)
		messageIDs[i] = mw.Message.ID
	}

	input := strings.NewReader(strings.Join(lines, "\n"))
	parser, err := ulp.New()
	if err != nil {
		return nil, err
	}
	parsed, err := parser.Parse(input)
	if err != nil {
		return nil, err
	}

	// Build group EventID → []LineID lookup for fast template→message mapping.
	groupEvents := make(map[string][]int, len(parsed.Groups))
	for _, g := range parsed.Groups {
		for _, ev := range g.Events {
			groupEvents[g.EventID] = append(groupEvents[g.EventID], ev.LineID)
		}
	}

	results := make([]TemplateResult, 0, len(parsed.Templates))
	for _, tmpl := range parsed.Templates {
		ids := make([]string, 0)
		for _, eid := range tmpl.EventIDs {
			for _, lineID := range groupEvents[eid] {
				// ULP numbers lines from 1: line N is messages[N-1].
				if idx := lineID - 1; idx >= 0 && idx < len(messageIDs) {
					ids = append(ids, messageIDs[idx])
				}
			}
		}

		results = append(results, TemplateResult{
			Template:   tmpl.Template,
			Count:      tmpl.Count,
			MessageIDs: ids,
		})
	}

	// Sort by count descending (most frequent first). Stable sort keeps ULP's
	// deterministic order for equal counts, so pages are consistent across calls.
	sort.SliceStable(results, func(i, j int) bool {
		return results[i].Count > results[j].Count
	})

	return results, nil
}

// capTemplateMessageIDs caps the MessageIDs slice on each template to maxIDs.
func capTemplateMessageIDs(results []TemplateResult, maxIDs int) {
	for i := range results {
		if len(results[i].MessageIDs) > maxIDs {
			results[i].MessageIDs = results[i].MessageIDs[:maxIDs]
		}
	}
}

// fitTemplateSearchResult applies progressive fitting to a templateized search result.
func fitTemplateSearchResult(result map[string]any, maxSize int) (*mcp.CallToolResult, error) {
	adapter := resultAdapter{
		truncateMsgs: func(maxLen int) {
			if templates, ok := result["templates"].([]TemplateResult); ok {
				for i := range templates {
					templates[i].Template = truncateString(templates[i].Template, maxLen)
				}
			}
		},
		reduceMsgs: func() bool {
			templates, ok := result["templates"].([]TemplateResult)
			if !ok || len(templates) <= 1 {
				return false
			}
			newCount := len(templates) / 2
			result["templates"] = templates[:newCount]
			offset, _ := result["offset"].(int)
			setPagination(result, offset, newCount, true)
			return true
		},
		lastResort: func() map[string]any {
			// Reached with a single oversized template left at offset: next_offset
			// skips it. has_more is true if halving dropped templates after it.
			metadata := map[string]any{
				"response_truncated": true,
				"error":              "Response too large even after truncation: the template at 'offset' was not returned. Narrow the query, or continue from 'next_offset' (when present) to skip it.",
			}
			copyPresent(metadata, result, "total_results", "template_count", "messages_analyzed", "batch_size_capped", "limit", "offset", "from", "to")
			offset, _ := result["offset"].(int)
			hasMore, _ := result["has_more"].(bool)
			setPagination(metadata, offset, 1, hasMore)
			return metadata
		},
	}

	return fitResult(result, maxSize, adapter)
}
