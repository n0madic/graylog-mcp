package tools

import (
	"context"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/n0madic/graylog-mcp/dedup"
	"github.com/n0madic/graylog-mcp/graylog"
)

func searchLogsTool() mcp.Tool {
	return mcp.NewTool("search_logs",
		mcp.WithDescription("Search Graylog logs globally using Lucene query syntax. Returns matching log messages with metadata."),
		mcp.WithString("query",
			mcp.Required(),
			mcp.Description("Lucene query string (e.g. 'level:ERROR AND service:auth')"),
		),
		mcp.WithString("stream_id",
			mcp.Description("Graylog stream ID to search within"),
		),
		mcp.WithNumber("range",
			mcp.Description("Time range in seconds for relative search (default: 300). Ignored if from/to are set."),
		),
		mcp.WithString("from",
			mcp.Description("Start time in ISO8601 format (e.g. '2024-01-15T10:00:00.000Z'). Must be used with 'to'."),
		),
		mcp.WithString("to",
			mcp.Description("End time in ISO8601 format. Must be used with 'from'."),
		),
		mcp.WithNumber("limit",
			mcp.Description("Maximum number of messages to return (default: 50, max: 10000)"),
		),
		mcp.WithNumber("offset",
			mcp.Description("Number of results to skip for pagination (default: 0): messages, or groups/templates with deduplicate/extract_templates. For the next page pass 'next_offset' from the previous response."),
		),
		mcp.WithString("fields",
			mcp.Description("Comma-separated list of fields to return (e.g. 'timestamp,source,message,level')"),
		),
		mcp.WithString("sort",
			mcp.Description("Sort order as 'field:asc' or 'field:desc' (e.g. 'timestamp:desc')"),
		),
		mcp.WithBoolean("deduplicate",
			mcp.Description("If true, deduplicate similar messages and show count"),
		),
		mcp.WithBoolean("extract_templates",
			mcp.Description("If true, extract log templates using pattern mining (ULP). Groups similar messages and replaces dynamic parts with <*>. Analyzes up to limit*3 messages; every page (offset) analyzes the same batch, so raise 'limit' to cover more messages. Mutually exclusive with 'deduplicate'."),
		),
	)
}

func searchLogsHandler(getClient ClientFunc) func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	return func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		args := request.GetArguments()

		query := getStringParam(args, "query")
		if query == "" {
			return toolError("'query' parameter is required"), nil
		}

		from := getStringParam(args, "from")
		to := getStringParam(args, "to")
		if (from == "") != (to == "") {
			return toolError("'from' and 'to' must be used together"), nil
		}

		limit, err := getStrictNonNegativeIntParam(args, "limit", 50)
		if err != nil {
			return toolError(err.Error()), nil
		}
		if limit > maxSearchLimit {
			limit = maxSearchLimit
		}
		if limit < 1 {
			limit = 50
		}

		params := graylog.SearchParams{
			Query:  query,
			From:   from,
			To:     to,
			Limit:  limit,
			Fields: getStringParam(args, "fields"),
			Sort:   getStringParam(args, "sort"),
		}

		if streamID := getStringParam(args, "stream_id"); streamID != "" {
			params.StreamIDs = []string{streamID}
		}

		rangeVal, err := getStrictNonNegativeIntParam(args, "range", 0)
		if err != nil {
			return toolError(err.Error()), nil
		}
		params.Range = rangeVal

		offset, err := getStrictNonNegativeIntParam(args, "offset", 0)
		if err != nil {
			return toolError(err.Error()), nil
		}
		params.Offset = offset

		deduplicate := getBoolParam(args, "deduplicate")
		extractTemplates := getBoolParam(args, "extract_templates")
		if extractTemplates && deduplicate {
			return toolError("'extract_templates' and 'deduplicate' are mutually exclusive"), nil
		}

		c := getClient(ctx)
		if c == nil {
			return toolError("no Graylog credentials: Authorization header required"), nil
		}
		return executeSearch(ctx, c, params, deduplicate, extractTemplates, defaultMaxResultSize)
	}
}

// dedupFetchMultiplier controls how many more messages to fetch from Graylog
// when deduplication is enabled, to increase the chance of getting enough
// unique results despite duplicate messages in the stream.
const dedupFetchMultiplier = 3

func executeSearch(ctx context.Context, client *graylog.Client, params graylog.SearchParams, deduplicate bool, extractTemplates bool, maxResultSize int) (*mcp.CallToolResult, error) {
	requestedLimit := params.Limit
	originalOffset := params.Offset
	grouped := deduplicate || extractTemplates

	// When deduplicating or extracting templates, fetch from offset=0 so processing
	// works across the full range. Offset is applied to the groups afterwards.
	if grouped {
		params.Offset = 0
		fetchFor := originalOffset + requestedLimit
		if extractTemplates {
			// Template counts, and so their order, depend on the analyzed batch.
			// Size it by limit only so every page analyzes the same batch.
			fetchFor = requestedLimit
		}
		params.Limit = min(fetchFor*dedupFetchMultiplier, maxSearchLimit)
	}

	resp, err := client.Search(ctx, params)
	if err != nil {
		if apiErr, ok := err.(*graylog.APIError); ok {
			return toolError(apiErr.Error()), nil
		}
		return toolError("Search failed: " + err.Error()), nil
	}

	var fieldList []string
	if params.Fields != "" {
		for _, f := range strings.Split(params.Fields, ",") {
			fieldList = append(fieldList, strings.TrimSpace(f))
		}
	}

	if extractTemplates {
		templates, err := templateizeMessages(resp.Messages)
		if err != nil {
			return toolError("Template extraction failed: " + err.Error()), nil
		}
		capTemplateMessageIDs(templates, 5)

		// The batch does not grow with offset, so later pages cannot find new templates.
		page, hasMore := pageGroups(templates, originalOffset, requestedLimit, false)
		result := map[string]any{
			"templates":         page,
			"total_results":     resp.TotalResults,
			"template_count":    len(templates),
			"messages_analyzed": len(resp.Messages),
			"limit":             requestedLimit,
			"offset":            originalOffset,
		}
		setPagination(result, originalOffset, len(page), hasMore)
		return fitTemplateSearchResult(result, maxResultSize)
	}

	if deduplicate {
		// Always hash by all fields — fieldList is for output filtering only.
		dedupResults := dedup.Deduplicate(resp.Messages, nil)
		uniqueCount := len(dedupResults)

		// Cap message_ids before fitting so the cap holds even when fitting is skipped.
		dedup.CapMessageIDs(dedupResults, 5)

		// Groups keep first-occurrence order, so a larger batch on a later page only
		// appends groups. It can find new ones if Graylog has more messages and the
		// batch can still grow.
		canFetchMore := len(resp.Messages) < resp.TotalResults && params.Limit < maxSearchLimit
		page, hasMore := pageGroups(dedupResults, originalOffset, requestedLimit, canFetchMore)
		if len(fieldList) > 0 {
			filterDedupResultFields(page, fieldList)
		}

		result := map[string]any{
			"deduplicated":      page,
			"total_raw_results": resp.TotalResults,
			"unique_in_batch":   uniqueCount,
			"messages_analyzed": len(resp.Messages),
			"limit":             requestedLimit,
			"offset":            originalOffset,
		}
		setPagination(result, originalOffset, len(page), hasMore)
		return fitSearchResult(result, maxResultSize, true)
	}

	messages := make([]map[string]any, len(resp.Messages))
	for i, wrapper := range resp.Messages {
		messages[i] = map[string]any{
			"message": wrapper.Message.ToFilteredMap(fieldList),
			"index":   wrapper.Index,
		}
	}

	result := map[string]any{
		"messages":      messages,
		"total_results": resp.TotalResults,
		"limit":         requestedLimit,
		"offset":        originalOffset,
	}
	hasMore := len(messages) > 0 && originalOffset+len(messages) < resp.TotalResults
	setPagination(result, originalOffset, len(messages), hasMore)

	return fitSearchResult(result, maxResultSize, false)
}

func fitSearchResult(result map[string]any, maxSize int, isDedup bool) (*mcp.CallToolResult, error) {
	adapter := resultAdapter{
		truncateMsgs: func(maxLen int) {
			truncateMessagesInResult(result, maxLen, isDedup)
		},
		reduceMsgs: func() bool {
			count := searchMessageCount(result, isDedup)
			if count <= 1 {
				return false
			}
			newCount := count / 2
			reduceMessagesInResult(result, newCount, isDedup)
			offset, _ := result["offset"].(int)
			setPagination(result, offset, newCount, true)
			return true
		},
		lastResort: func() map[string]any {
			totalKey := "total_results"
			if isDedup {
				totalKey = "total_raw_results"
			}
			metadata := map[string]any{
				totalKey:             result[totalKey],
				"limit":              result["limit"],
				"offset":             result["offset"],
				"has_more":           true,
				"response_truncated": true,
				"error":              "Response too large even after truncation. Use 'fields' parameter to select specific fields or reduce 'limit'.",
			}
			if isDedup {
				metadata["unique_in_batch"] = result["unique_in_batch"]
			}
			return metadata
		},
	}

	return fitResult(result, maxSize, adapter)
}

// filterDedupResultFields removes Extra fields not in fieldList from each DedupResult.
// Known struct fields (timestamp, source, message) are always kept; _id is omitted by MarshalJSON.
func filterDedupResultFields(results []dedup.DedupResult, fieldList []string) {
	fieldSet := make(map[string]bool, len(fieldList))
	for _, f := range fieldList {
		fieldSet[f] = true
	}
	for i := range results {
		for k := range results[i].Message.Extra {
			if !fieldSet[k] {
				delete(results[i].Message.Extra, k)
			}
		}
	}
}

func truncateMessagesInResult(result map[string]any, maxLen int, isDedup bool) {
	if isDedup {
		if dedupResults, ok := result["deduplicated"].([]dedup.DedupResult); ok {
			for i := range dedupResults {
				dedupResults[i].Message.Message = truncateString(dedupResults[i].Message.Message, maxLen)
			}
		}
	} else {
		if messages, ok := result["messages"].([]map[string]any); ok {
			for _, wrapper := range messages {
				if msgMap, ok := wrapper["message"].(map[string]any); ok {
					if msgStr, ok := msgMap["message"].(string); ok {
						msgMap["message"] = truncateString(msgStr, maxLen)
					}
				}
			}
		}
	}
}

func searchMessageCount(result map[string]any, isDedup bool) int {
	if isDedup {
		if dedupResults, ok := result["deduplicated"].([]dedup.DedupResult); ok {
			return len(dedupResults)
		}
	} else {
		if messages, ok := result["messages"].([]map[string]any); ok {
			return len(messages)
		}
	}
	return 0
}

func reduceMessagesInResult(result map[string]any, count int, isDedup bool) {
	if isDedup {
		if dedupResults, ok := result["deduplicated"].([]dedup.DedupResult); ok {
			if count < len(dedupResults) {
				result["deduplicated"] = dedupResults[:count]
			}
		}
	} else {
		if messages, ok := result["messages"].([]map[string]any); ok {
			if count < len(messages) {
				result["messages"] = messages[:count]
			}
		}
	}
}
