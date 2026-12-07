package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/n0madic/graylog-mcp/config"
	"github.com/n0madic/graylog-mcp/tools"
	"github.com/urfave/cli/v3"
)

// newApp builds the command line. Without a subcommand the root command runs
// the MCP server; each tool is a subcommand that runs one tool call.
func newApp(stdout, stderr io.Writer) (*cli.Command, error) {
	// Tool calls get their client from the context, as in http transport.
	toolList := tools.All(clientFromContext)
	commands := make([]*cli.Command, 0, len(toolList))
	for _, st := range toolList {
		cmd, err := toolCommand(st)
		if err != nil {
			return nil, err
		}
		commands = append(commands, cmd)
	}

	return &cli.Command{
		Name:         "graylog-mcp",
		Usage:        "MCP server for Graylog log search; with a tool name, runs one tool call and prints its JSON result",
		Flags:        config.Flags(),
		Commands:     commands,
		Writer:       stdout,
		ErrWriter:    stderr,
		OnUsageError: usageError,
		Action: func(_ context.Context, cmd *cli.Command) error {
			if cmd.Args().Present() {
				return fmt.Errorf("unknown command %q: run '%s help' for usage", cmd.Args().First(), cmd.Name)
			}
			cfg, err := config.Load(cmd, false)
			if err != nil {
				return fmt.Errorf("configuration error: %w", err)
			}
			return runServer(cfg)
		},
	}, nil
}

// usageError keeps urfave/cli from printing the error and the help itself:
// main prints the returned error once, with a pointer to the help.
func usageError(_ context.Context, cmd *cli.Command, err error, _ bool) error {
	return fmt.Errorf("%w\nRun '%s --help' for usage.", err, cmd.FullName())
}

// toolCommand turns a tool into a subcommand with one flag per input schema
// property, so the CLI follows the tool definitions without its own copy.
func toolCommand(st server.ServerTool) (*cli.Command, error) {
	schema := st.Tool.InputSchema
	params := slices.Sorted(maps.Keys(schema.Properties))
	flags := make([]cli.Flag, 0, len(params))
	for _, name := range params {
		f, err := toolFlag(name, schema.Properties[name], slices.Contains(schema.Required, name))
		if err != nil {
			return nil, fmt.Errorf("tool %s: %w", st.Tool.Name, err)
		}
		flags = append(flags, f)
	}

	return &cli.Command{
		Name:         st.Tool.Name,
		Usage:        st.Tool.Description,
		Flags:        flags,
		OnUsageError: usageError,
		Action: func(ctx context.Context, cmd *cli.Command) error {
			return runTool(ctx, cmd, st, params)
		},
	}, nil
}

// toolFlag maps a JSON Schema property to a flag of the matching type. Defaults
// stay hidden: the handler applies them and the descriptions state them.
func toolFlag(name string, property any, required bool) (cli.Flag, error) {
	prop, _ := property.(map[string]any)
	usage, _ := prop["description"].(string)
	if required {
		usage += " (required)" // urfave/cli help does not mark required flags
	}
	switch prop["type"] {
	case "string":
		return &cli.StringFlag{Name: name, Usage: usage, Required: required, HideDefault: true}, nil
	case "number":
		return &cli.FloatFlag{Name: name, Usage: usage, Required: required, HideDefault: true}, nil
	case "boolean":
		return &cli.BoolFlag{Name: name, Usage: usage, Required: required, HideDefault: true}, nil
	}
	return nil, fmt.Errorf("parameter %q: unsupported type %v", name, prop["type"])
}

// runTool calls the tool handler with the flags that were set and prints the
// result as indented JSON. A tool error becomes the returned error.
func runTool(ctx context.Context, cmd *cli.Command, st server.ServerTool, params []string) error {
	if cmd.Args().Present() {
		return fmt.Errorf("unexpected argument %q\nRun '%s --help' for usage.", cmd.Args().First(), cmd.FullName())
	}
	cfg, err := config.Load(cmd, true)
	if err != nil {
		return fmt.Errorf("configuration error: %w", err)
	}

	// Only the one-shot call handles signals: the server keeps the default
	// behavior, so Ctrl-C still stops it.
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx = context.WithValue(ctx, clientContextKey, newStaticClient(cfg))

	// Unset flags stay absent, so the handler applies its own defaults. Numbers
	// arrive as float64, as they do from a JSON client.
	args := make(map[string]any)
	for _, name := range params {
		if cmd.IsSet(name) {
			args[name] = cmd.Value(name)
		}
	}

	result, err := st.Handler(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{Name: st.Tool.Name, Arguments: args},
	})
	if err != nil {
		return err
	}
	text, err := resultText(result)
	if err != nil {
		return err
	}
	if result.IsError {
		return errors.New(text)
	}
	return writeResult(cmd.Root().Writer, text)
}

// resultText joins the text content of a tool result; tools return only text.
func resultText(result *mcp.CallToolResult) (string, error) {
	var b strings.Builder
	for _, content := range result.Content {
		text, ok := content.(mcp.TextContent)
		if !ok {
			return "", fmt.Errorf("unsupported tool result content %T", content)
		}
		b.WriteString(text.Text)
	}
	return b.String(), nil
}

// writeResult writes text as indented JSON, or as is when it is not JSON.
// json.Marshal escapes <, > and & for HTML; the output is read in a terminal,
// so they are written as the characters.
func writeResult(w io.Writer, text string) error {
	out := []byte(text)
	var indented bytes.Buffer
	if err := json.Indent(&indented, out, "", "  "); err == nil {
		out = unescapeHTML(indented.Bytes())
	}
	_, err := w.Write(append(out, '\n'))
	return err
}

// htmlEscapes maps the hex digits of the escapes json.Marshal writes for HTML
// safety to the characters they stand for.
var htmlEscapes = map[string]byte{"003c": '<', "003e": '>', "0026": '&'}

// unescapeHTML turns the htmlEscapes in valid JSON text back into characters.
// Every other escape, an escaped backslash included, is copied as is, so text
// that only looks like an escape stays intact.
func unescapeHTML(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		if b[i] != '\\' {
			out = append(out, b[i])
			continue
		}
		if i+5 < len(b) && b[i+1] == 'u' {
			if c, ok := htmlEscapes[string(b[i+2:i+6])]; ok {
				out = append(out, c)
				i += 5
				continue
			}
		}
		// Another escape: copy the backslash with the character it escapes.
		out = append(out, b[i:min(i+2, len(b))]...)
		i++
	}
	return out
}
