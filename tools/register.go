package tools

import (
	"github.com/mark3labs/mcp-go/server"
)

// All returns every tool definition with its handler: the MCP server registers
// them, the CLI runs them as subcommands.
func All(getClient ClientFunc) []server.ServerTool {
	return []server.ServerTool{
		{Tool: searchLogsTool(), Handler: searchLogsHandler(getClient)},
		{Tool: listStreamsTool(), Handler: listStreamsHandler(getClient)},
		{Tool: listFieldsTool(), Handler: listFieldsHandler(getClient)},
		{Tool: getLogContextTool(), Handler: getLogContextHandler(getClient)},
		{Tool: aggregateLogsTool(), Handler: aggregateLogsHandler(getClient)},
	}
}

func RegisterAll(s *server.MCPServer, getClient ClientFunc) {
	s.AddTools(All(getClient)...)
}
