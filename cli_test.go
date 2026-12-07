package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/n0madic/graylog-mcp/config"
	"github.com/n0madic/graylog-mcp/tools"
	"github.com/urfave/cli/v3"
)

// clearGraylogEnv unsets every configuration env var for the test, so the
// developer's own environment cannot leak into it.
func clearGraylogEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"GRAYLOG_URL", "GRAYLOG_USERNAME", "GRAYLOG_PASSWORD", "GRAYLOG_TOKEN",
		"GRAYLOG_TLS_SKIP_VERIFY", "GRAYLOG_TIMEOUT", "GRAYLOG_MCP_TRANSPORT", "GRAYLOG_MCP_HTTP_BIND",
	} {
		t.Setenv(key, "") // registers the restore on cleanup
		os.Unsetenv(key)
	}
}

// runApp runs the command line with args after the program name.
func runApp(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	var out, errOut bytes.Buffer
	app, err := newApp(&out, &errOut)
	if err != nil {
		t.Fatalf("newApp: %v", err)
	}
	err = app.Run(context.Background(), append([]string{"graylog-mcp"}, args...))
	return out.String(), errOut.String(), err
}

type graylogRequest struct {
	Path string
	Auth string
	Body map[string]any
}

// fakeGraylog answers every request with status and, on 200, a Views API search
// result holding one message. It records the requests it receives.
func fakeGraylog(t *testing.T, status int) (*httptest.Server, func() []graylogRequest) {
	t.Helper()
	var mu sync.Mutex
	var requests []graylogRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req := graylogRequest{Path: r.URL.Path, Auth: r.Header.Get("Authorization")}
		_ = json.NewDecoder(r.Body).Decode(&req.Body)
		mu.Lock()
		requests = append(requests, req)
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		if status != http.StatusOK {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"message":"boom"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"results": map[string]any{"q1": map[string]any{"search_types": map[string]any{"msgs": map[string]any{
				"total_results": 1,
				"messages": []any{map[string]any{
					"index": "graylog_0",
					"message": map[string]any{
						"_id": "m1", "timestamp": "2026-12-07T10:00:00.000Z", "source": "app", "message": "FAIL: boom",
					},
				}},
			}}}},
		})
	}))
	t.Cleanup(srv.Close)
	return srv, func() []graylogRequest {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(requests)
	}
}

// Every tool must be reachable as a subcommand with a flag per parameter, and
// no tool parameter may shadow a global flag.
func TestToolCommandsCoverAllTools(t *testing.T) {
	app, err := newApp(io.Discard, io.Discard)
	if err != nil {
		t.Fatalf("newApp: %v", err)
	}
	globals := map[string]bool{"help": true, "h": true}
	for _, f := range config.Flags() {
		for _, name := range f.Names() {
			globals[name] = true
		}
	}

	for _, st := range tools.All(nil) {
		cmd := app.Command(st.Tool.Name)
		if cmd == nil {
			t.Errorf("no subcommand for tool %s", st.Tool.Name)
			continue
		}
		for name := range st.Tool.InputSchema.Properties {
			if globals[name] {
				t.Errorf("%s: parameter %q collides with a global flag", st.Tool.Name, name)
			}
			if !slices.ContainsFunc(cmd.Flags, func(f cli.Flag) bool { return slices.Contains(f.Names(), name) }) {
				t.Errorf("%s: no flag for parameter %q", st.Tool.Name, name)
			}
		}
	}
}

func TestRunToolSearchLogs(t *testing.T) {
	clearGraylogEnv(t)
	srv, requests := fakeGraylog(t, http.StatusOK)
	t.Setenv("GRAYLOG_TOKEN", "secret-token")

	// A global flag after the tool name must work too.
	stdout, stderr, err := runApp(t, "search_logs", "--query", "FAIL", "--limit", "5", "--url", srv.URL)
	if err != nil {
		t.Fatalf("run: %v (stderr: %s)", err, stderr)
	}
	if stderr != "" {
		t.Errorf("unexpected stderr: %s", stderr)
	}
	if !strings.Contains(stdout, "\n  \"") {
		t.Errorf("expected indented JSON, got: %s", stdout)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(stdout), &payload); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, stdout)
	}
	if msgs, _ := payload["messages"].([]any); len(msgs) != 1 {
		t.Errorf("expected 1 message, got: %v", payload["messages"])
	}

	reqs := requests()
	if len(reqs) != 1 || reqs[0].Path != "/api/views/search/sync" {
		t.Fatalf("expected one Views search request, got: %+v", reqs)
	}
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("secret-token:token"))
	if reqs[0].Auth != wantAuth {
		t.Errorf("Authorization = %q, want %q", reqs[0].Auth, wantAuth)
	}
	query := reqs[0].Body["queries"].([]any)[0].(map[string]any)
	if got := query["query"].(map[string]any)["query_string"]; got != "FAIL" {
		t.Errorf("query_string = %v, want FAIL", got)
	}
	if got := query["search_types"].([]any)[0].(map[string]any)["limit"]; got != float64(5) {
		t.Errorf("limit = %v, want 5", got)
	}
}

// Flags must reach the handler with the types a JSON client sends, and unset
// flags must stay absent so the handler applies its own defaults.
func TestRunToolArgumentTypes(t *testing.T) {
	clearGraylogEnv(t)
	t.Setenv("GRAYLOG_URL", "http://127.0.0.1:1")
	t.Setenv("GRAYLOG_TOKEN", "secret-token")

	var got map[string]any
	probe := server.ServerTool{
		Tool: mcp.NewTool("probe",
			mcp.WithString("s"),
			mcp.WithNumber("n"),
			mcp.WithBoolean("b"),
			mcp.WithString("unset"),
		),
		Handler: func(_ context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			got = req.GetArguments()
			return mcp.NewToolResultText(`{}`), nil
		},
	}

	for _, tc := range []struct {
		args []string
		want map[string]any
	}{
		{args: []string{"--s", "x", "--n", "5", "--b"}, want: map[string]any{"s": "x", "n": float64(5), "b": true}},
		{args: []string{"--b=false", "--n", "2.5"}, want: map[string]any{"b": false, "n": 2.5}},
		{args: nil, want: map[string]any{}},
	} {
		cmd, err := toolCommand(probe)
		if err != nil {
			t.Fatalf("toolCommand: %v", err)
		}
		root := &cli.Command{Name: "graylog-mcp", Flags: config.Flags(), Commands: []*cli.Command{cmd}, Writer: io.Discard}
		got = nil
		if err := root.Run(context.Background(), append([]string{"graylog-mcp", "probe"}, tc.args...)); err != nil {
			t.Fatalf("%v: run: %v", tc.args, err)
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%v: arguments = %#v, want %#v", tc.args, got, tc.want)
		}
	}
}

// A parameter type without a flag mapping must fail loudly, not be passed as a string.
func TestToolCommandRejectsUnsupportedParamType(t *testing.T) {
	st := server.ServerTool{Tool: mcp.NewTool("probe", mcp.WithArray("items"))}
	if _, err := toolCommand(st); err == nil {
		t.Fatal("expected an error for an array parameter")
	}
}

func TestRunToolGraylogError(t *testing.T) {
	clearGraylogEnv(t)
	srv, _ := fakeGraylog(t, http.StatusInternalServerError)
	t.Setenv("GRAYLOG_URL", srv.URL)
	t.Setenv("GRAYLOG_TOKEN", "secret-token")

	stdout, _, err := runApp(t, "search_logs", "--query", "FAIL")
	if err == nil || !strings.Contains(err.Error(), "status=500") {
		t.Fatalf("expected the Graylog API error, got: %v", err)
	}
	if stdout != "" {
		t.Errorf("expected empty stdout, got: %s", stdout)
	}
}

func TestRunUsageErrors(t *testing.T) {
	clearGraylogEnv(t)
	srv, requests := fakeGraylog(t, http.StatusOK)
	t.Setenv("GRAYLOG_URL", srv.URL)
	t.Setenv("GRAYLOG_TOKEN", "secret-token")

	for _, tc := range []struct {
		args    []string
		wantErr string
	}{
		{args: []string{"nope"}, wantErr: `unknown command "nope"`},
		{args: []string{"search_logs"}, wantErr: "query"},
		{args: []string{"search_logs", "--query", "x", "--limit", "abc"}, wantErr: "abc"},
		{args: []string{"search_logs", "--query", "x", "--bogus"}, wantErr: "bogus"},
		{args: []string{"search_logs", "--query", "x", "extra"}, wantErr: `unexpected argument "extra"`},
	} {
		_, _, err := runApp(t, tc.args...)
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%v: error = %v, want it to mention %q", tc.args, err, tc.wantErr)
		}
	}
	if reqs := requests(); len(reqs) != 0 {
		t.Errorf("usage errors must not reach Graylog, got %d requests", len(reqs))
	}
}

func TestHelpWithoutCredentials(t *testing.T) {
	clearGraylogEnv(t)

	stdout, _, err := runApp(t, "help")
	if err != nil {
		t.Fatalf("help: %v", err)
	}
	for _, st := range tools.All(nil) {
		if !strings.Contains(stdout, st.Tool.Name) {
			t.Errorf("help does not list %s:\n%s", st.Tool.Name, stdout)
		}
	}

	for _, args := range [][]string{{"help", "search_logs"}, {"search_logs", "--help"}, {"search_logs", "-h"}} {
		stdout, _, err := runApp(t, args...)
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		if !strings.Contains(stdout, "--query") || !strings.Contains(stdout, "(required)") {
			t.Errorf("%v: help does not show the required --query flag:\n%s", args, stdout)
		}
	}
}

// A secret given as a global flag after the tool name is on the command line
// too, even when it equals the env var, so it must get the warning.
func TestRunToolWarnsAboutSecretFlag(t *testing.T) {
	clearGraylogEnv(t)
	srv, _ := fakeGraylog(t, http.StatusOK)
	t.Setenv("GRAYLOG_URL", srv.URL)
	t.Setenv("GRAYLOG_TOKEN", "secret-token")

	_, stderr, err := runApp(t, "search_logs", "--query", "FAIL", "--token", "secret-token")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if !strings.Contains(stderr, "WARNING: --token passed via CLI flag") {
		t.Errorf("expected the --token warning, got stderr:\n%s", stderr)
	}
}

// Regression: json.Indent kept the escapes json.Marshal writes for <, > and &,
// so template wildcards printed as escape sequences instead of <*>.
func TestWriteResultUnescapesHTML(t *testing.T) {
	// literal is a backslash followed by "u003c": text that only looks like an
	// escape must survive the unescaping.
	literal := `\` + "u003c"
	want := map[string]any{"template": "Connection to <*> failed && retry", "literal": literal}
	text, err := json.Marshal(want)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var out bytes.Buffer
	if err := writeResult(&out, string(text)); err != nil {
		t.Fatalf("writeResult: %v", err)
	}
	if !strings.Contains(out.String(), `"Connection to <*> failed && retry"`) {
		t.Errorf("expected unescaped <, > and &, got:\n%s", out.String())
	}
	var got map[string]any
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, out.String())
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("output decodes to %#v, want %#v", got, want)
	}

	out.Reset()
	if err := writeResult(&out, "plain <text> & more"); err != nil {
		t.Fatalf("writeResult: %v", err)
	}
	if out.String() != "plain <text> & more\n" {
		t.Errorf("non-JSON text must be written as is, got %q", out.String())
	}
}

func TestRunToolRequiresCredentials(t *testing.T) {
	clearGraylogEnv(t)

	_, _, err := runApp(t, "search_logs", "--query", "x")
	if err == nil || !strings.Contains(err.Error(), "GRAYLOG_URL") {
		t.Fatalf("expected a missing GRAYLOG_URL error, got: %v", err)
	}
}
