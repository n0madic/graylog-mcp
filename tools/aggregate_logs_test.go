package tools

import (
	"fmt"
	"reflect"
	"runtime"
	"testing"
	"time"

	"github.com/n0madic/graylog-mcp/graylog"
)

// allocatedBytes reports the bytes allocated while fn runs.
func allocatedBytes(fn func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// Regression: every row map was sized by the schema Graylog sent, so a long
// schema with many short rows allocated far more than the response held.
func TestTabularToRowsSizesRowsByTheirValues(t *testing.T) {
	schema := make([]graylog.ScriptingSchemaEntry, 50000)
	for i := range schema {
		schema[i].Name = fmt.Sprintf("col-%d", i)
	}
	dataRows := make([][]any, 100)
	for i := range dataRows {
		dataRows[i] = []any{}
	}

	var rows []map[string]any
	allocated := allocatedBytes(func() {
		rows = tabularToRows(schema, dataRows)
	})
	if len(rows) != len(dataRows) {
		t.Fatalf("expected %d rows, got %d", len(dataRows), len(rows))
	}
	if allocated > 8<<20 {
		t.Fatalf("tabularToRows allocated %d MiB for empty rows, want under 8 MiB", allocated>>20)
	}
}

// Regression: every row walked the whole schema Graylog sent, so a long schema
// with many short rows took rows x schema steps: within the 10 MiB response
// cap, minutes of CPU per tool call.
func TestTabularToRowsWorkBoundedByRowValues(t *testing.T) {
	schema := make([]graylog.ScriptingSchemaEntry, 200000) // 4e9 steps before the fix
	dataRows := make([][]any, 20000)
	for i := range dataRows {
		dataRows[i] = []any{}
	}

	start := time.Now()
	rows := tabularToRows(schema, dataRows)
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("tabularToRows took %v for empty rows, want under 250ms", elapsed)
	}
	if len(rows) != len(dataRows) {
		t.Fatalf("expected %d rows, got %d", len(dataRows), len(rows))
	}
}

func TestTabularToRows(t *testing.T) {
	schema := []graylog.ScriptingSchemaEntry{{Name: "grouping: source"}, {Name: "metric: count()"}}
	rows := tabularToRows(schema, [][]any{{"svc-a", 3.0}, {"svc-b"}})

	want := []map[string]any{
		{"grouping: source": "svc-a", "metric: count()": 3.0},
		{"grouping: source": "svc-b"},
	}
	if !reflect.DeepEqual(rows, want) {
		t.Fatalf("rows = %v, want %v", rows, want)
	}
}
