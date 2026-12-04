package tools

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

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
			mcp.Description("Number of results to skip for pagination (default: 0): messages, or groups/templates with deduplicate/extract_templates. For the next page pass 'next_offset' together with 'from'/'to' from the previous response, so every page searches the same time window. Without deduplicate/extract_templates, offset+limit cannot exceed 10000."),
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

// maxBatchShrinks bounds the retries of a grouped search whose batch exceeded
// Graylog's response size cap; each retry asks for a quarter of the messages.
const maxBatchShrinks = 2

// dedupGraylogCalls is the most Graylog requests one dedup search makes: the
// first batch, then the largest batch with every shrink.
const dedupGraylogCalls = 2 + maxBatchShrinks

// graylogTimeLayout is the ISO 8601 form Graylog accepts in absolute time ranges.
const graylogTimeLayout = "2006-01-02T15:04:05.000Z07:00"

// Hints for a Graylog response over the client's size cap.
const (
	plainSizeHint   = "reduce 'limit' or select specific 'fields'"
	groupedSizeHint = "narrow the query or time range"
)

func executeSearch(ctx context.Context, client *graylog.Client, params graylog.SearchParams, deduplicate bool, extractTemplates bool, maxResultSize int) (*mcp.CallToolResult, error) {
	grouped := deduplicate || extractTemplates
	if !grouped {
		// Elasticsearch serves only the first maxSearchLimit results of a query.
		if params.Offset >= maxSearchLimit {
			return toolError(fmt.Sprintf("'offset' must be below %d: Graylog returns only the first %d results of a query; narrow the query or time range", maxSearchLimit, maxSearchLimit)), nil
		}
		params.Limit = min(params.Limit, maxSearchLimit-params.Offset)
	}
	requestedLimit := params.Limit
	originalOffset := params.Offset
	pinTimeRange(&params, time.Now())

	var fieldList []string
	if params.Fields != "" {
		for _, f := range strings.Split(params.Fields, ",") {
			fieldList = append(fieldList, strings.TrimSpace(f))
		}
	}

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

	if extractTemplates {
		resp, capped, err := fetchBatch(ctx, client, params)
		if err != nil {
			return searchFailure(err, "reduce 'limit' or "+groupedSizeHint), nil
		}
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
			"from":              params.From,
			"to":                params.To,
		}
		if capped {
			result["batch_size_capped"] = true
		}
		setPagination(result, originalOffset, len(page), hasMore)
		return fitTemplateSearchResult(result, maxResultSize)
	}

	if deduplicate {
		resp, capped, err := fetchBatch(ctx, client, params)
		if err != nil {
			return searchFailure(err, groupedSizeHint), nil
		}
		// Always hash by all fields — fieldList is for output filtering only.
		dedupResults := dedup.Deduplicate(resp.Messages, nil)

		// Groups keep first-occurrence order, so a larger batch only appends groups.
		// It can find new ones if Graylog has more messages and the batch can grow.
		canFetchMore := !capped && len(resp.Messages) < resp.TotalResults && params.Limit < maxSearchLimit
		if canFetchMore && len(dedupResults) < originalOffset+requestedLimit {
			// Too few groups for this page: retry once with the largest batch, so
			// has_more=false means no reachable message holds a new group.
			params.Limit = maxSearchLimit
			bigger, biggerCapped, err := fetchBatch(ctx, client, params)
			switch {
			case errors.Is(err, graylog.ErrResponseTooLarge):
				capped = true // no larger batch fits: keep the first one
			case err != nil:
				return searchFailure(err, groupedSizeHint), nil
			case len(bigger.Messages) > len(resp.Messages):
				resp, capped = bigger, biggerCapped
				dedupResults = dedup.Deduplicate(resp.Messages, nil)
			default:
				capped = biggerCapped
			}
			canFetchMore = false
		}
		uniqueCount := len(dedupResults)

		// Cap message_ids before fitting so the cap holds even when fitting is skipped.
		dedup.CapMessageIDs(dedupResults, 5)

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
			"from":              params.From,
			"to":                params.To,
		}
		if capped {
			result["batch_size_capped"] = true
		}
		setPagination(result, originalOffset, len(page), hasMore)
		return fitSearchResult(result, maxResultSize, true)
	}

	resp, err := client.Search(ctx, params)
	if err != nil {
		return searchFailure(err, plainSizeHint), nil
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
		"from":          params.From,
		"to":            params.To,
	}
	// Results past the result window exist but cannot be paged to.
	hasMore := len(messages) > 0 && originalOffset+len(messages) < min(resp.TotalResults, maxSearchLimit)
	setPagination(result, originalOffset, len(messages), hasMore)

	return fitSearchResult(result, maxResultSize, false)
}

// pinTimeRange replaces a relative range with the absolute window it covers at
// now. Every Graylog request of the call then searches the same messages, and
// the caller can pass the returned from/to back to page through that window.
func pinTimeRange(params *graylog.SearchParams, now time.Time) {
	if params.From != "" && params.To != "" {
		return
	}
	rangeSeconds := params.Range
	if rangeSeconds <= 0 {
		rangeSeconds = graylog.DefaultRelativeRange
	}
	now = now.UTC()
	params.From = now.Add(-time.Duration(rangeSeconds) * time.Second).Format(graylogTimeLayout)
	params.To = now.Format(graylogTimeLayout)
	params.Range = 0
}

// fetchBatch runs the search of a grouped mode. When Graylog's response is over
// the client's size cap, it retries with a quarter of the batch, at most
// maxBatchShrinks times; capped reports a batch smaller than requested.
func fetchBatch(ctx context.Context, client *graylog.Client, params graylog.SearchParams) (resp *graylog.SearchResponse, capped bool, err error) {
	for shrinks := 0; ; shrinks++ {
		resp, err = client.Search(ctx, params)
		if !errors.Is(err, graylog.ErrResponseTooLarge) || shrinks == maxBatchShrinks || params.Limit < 4 {
			return resp, shrinks > 0, err
		}
		params.Limit /= 4
	}
}

// searchFailure turns a failed search into a tool error; sizeHint says how to
// shrink a response over the client's size cap.
func searchFailure(err error, sizeHint string) *mcp.CallToolResult {
	if apiErr, ok := err.(*graylog.APIError); ok {
		return toolError(apiErr.Error())
	}
	return toolError("Search failed: " + withSizeHint(err, sizeHint))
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
			// Reached with a single oversized result left at offset: next_offset
			// skips it. has_more is true if halving dropped results after it.
			metadata := map[string]any{
				"response_truncated": true,
				"error":              "Response too large even after truncation: the result at 'offset' was not returned. Use 'fields' to select specific fields, or continue from 'next_offset' (when present) to skip it.",
			}
			copyPresent(metadata, result, "total_results", "total_raw_results", "unique_in_batch", "messages_analyzed", "batch_size_capped", "limit", "offset", "from", "to")
			offset, _ := result["offset"].(int)
			hasMore, _ := result["has_more"].(bool)
			setPagination(metadata, offset, 1, hasMore)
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
