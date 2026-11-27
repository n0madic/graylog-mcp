package tools

import "testing"

// Regression: clients that send optional parameters as JSON null (e.g. strict
// function-calling modes) got "'limit' must be an integer" on every call.
func TestGetStrictNonNegativeIntParamTreatsNullAsAbsent(t *testing.T) {
	got, err := getStrictNonNegativeIntParam(map[string]any{"limit": nil}, "limit", 50)
	if err != nil {
		t.Fatalf("expected no error for null param, got %v", err)
	}
	if got != 50 {
		t.Fatalf("expected default 50 for null param, got %d", got)
	}
}
